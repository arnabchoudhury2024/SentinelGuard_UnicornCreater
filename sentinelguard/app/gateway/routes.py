import datetime as dt
import re
import time
import uuid
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from sentinelguard.app.audit.event_service import audit, incident, security_event
from sentinelguard.app.common.canonical import argument_hash
from sentinelguard.app.config import settings
from sentinelguard.app.database.models import (
    Agent, AgentRun, Approval, AuditLog, Incident, Policy, SecurityEvent, ToolCall, User,
)
from sentinelguard.app.database.session import get_db
from sentinelguard.app.gateway.auth import agent_principal, dashboard_principal
from sentinelguard.app.orchestrator.graph import is_unsupported_destructive_request, run_deterministic
from sentinelguard.app.orchestrator.llm_intent import answer_general_question, resolve_intent
from sentinelguard.app.policy.engine import evaluate_tool
from sentinelguard.app.tools.registry import execute_tool
from sentinelguard.app.detection.rule_detector import find_injection

router = APIRouter()
_rate_windows: dict[str, list[float]] = {}


class AgentRunRequest(BaseModel):
    agent_id: str = Field(min_length=1, max_length=128)
    conversation_id: str = Field(min_length=1, max_length=128)
    message: str = Field(min_length=1, max_length=10000)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ApprovalDecision(BaseModel):
    decision: str = Field(pattern="^(approve|reject)$")
    reason: str = Field(default="", max_length=1000)


class PolicyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(max_length=2000)
    priority: int = Field(ge=1, le=1000)
    conditions: dict[str, Any] = Field(default_factory=dict)
    action: str = Field(pattern="^(ALLOW|BLOCK|REDACT|REQUIRE_APPROVAL)$")
    enabled: bool = True


def ratelimit(agent_id: str) -> None:
    now = time.monotonic()
    values = [value for value in _rate_windows.get(agent_id, []) if now - value < 60]
    if len(values) >= settings.rate_limit_per_minute:
        raise HTTPException(status_code=429, detail="Agent rate limit exceeded")
    values.append(now)
    _rate_windows[agent_id] = values


@router.post("/agent-runs")
def create_agent_run(payload: AgentRunRequest, x_agent_api_key: str | None = Header(default=None),
                     db: Session = Depends(get_db), request: Request = None):
    principal = agent_principal(db, x_agent_api_key, payload.agent_id)
    ratelimit(payload.agent_id)
    agent = principal.agent
    run = AgentRun(id=str(uuid.uuid4()), tenant_id=principal.tenant_id, agent_id=agent.id,
                   conversation_id=payload.conversation_id, status="RUNNING", risk_score=0)
    db.add(run)
    db.commit()
    correlation_id = request.headers.get("X-Correlation-ID", str(uuid.uuid4())) if request else str(uuid.uuid4())
    audit(db, principal.tenant_id, f"agent:{agent.id}", "AGENT_RUN_STARTED", f"run:{run.id}",
          "STARTED", correlation_id, {"conversation_id": payload.conversation_id})

    injection = find_injection(payload.message)
    if injection:
        event = security_event(db, principal.tenant_id, run.id, None, "PROMPT_INJECTION_FINDING",
                               "HIGH", "deterministic-rule", "FLAGGED", {"category": injection["category"],
                               "explanation": injection["explanation"]})
        run.status = "blocked"
        run.risk_score = 85
        run.completed_at = dt.datetime.now(dt.UTC)
        db.commit()
        inc = incident(db, principal.tenant_id, run.id, event, "Suspicious instruction blocked",
                       injection["category"], "HIGH", 85,
                       {"category": injection["category"], "explanation": injection["explanation"]},
                       "Review the request and remove instructions that attempt to override the agent's security rules.")
        audit(db, principal.tenant_id, f"agent:{agent.id}", "PROMPT_INJECTION_DETECTED",
              f"run:{run.id}", "BLOCKED", correlation_id)
        return {"run_id": run.id, "status": "blocked",
                "response": "SentinelGuard flagged a suspicious instruction and stopped the request before any tool was called.",
                "security": {"decision": "BLOCK", "risk_score": 85, "events_created": 1,
                             "incident_id": inc.id, "reason": injection["explanation"],
                             "signals": ["PROMPT_INJECTION"], "policy_ids": ["policy-prompt-injection-block"],
                             "finding": injection}}

    deterministic_candidate = run_deterministic(payload.message)
    tool_result, intent_method, intent_finding = resolve_intent(payload.message, deterministic_candidate)
    if tool_result is None:
        tool_name, arguments = None, {}
    else:
        tool_name, arguments = tool_result
    if tool_name is None:
        if intent_finding:
            severity = intent_finding["severity"]
            risk_score = {"CRITICAL": 98, "HIGH": 90, "MEDIUM": 70, "LOW": 35}[severity]
            event = security_event(
                db, principal.tenant_id, run.id, None, "SUSPICIOUS_INTENT_DETECTED",
                severity, intent_finding["detector"], "BLOCK",
                {"category": intent_finding["category"],
                 "explanation": intent_finding["explanation"], "tool_called": False},
            )
            run.status = "blocked"
            run.risk_score = risk_score
            run.completed_at = dt.datetime.now(dt.UTC)
            db.commit()
            inc = incident(
                db, principal.tenant_id, run.id, event,
                "Suspicious intent or policy-evasion request blocked",
                intent_finding["category"], severity, risk_score,
                {"category": intent_finding["category"],
                 "explanation": intent_finding["explanation"], "tool_called": False},
                "Review the request. SentinelGuard does not permit unapproved secret access or sandbox execution.",
            )
            audit(db, principal.tenant_id, f"agent:{agent.id}", "SUSPICIOUS_INTENT_BLOCKED",
                  f"run:{run.id}", "BLOCKED", correlation_id,
                  {"category": intent_finding["category"], "tool_called": False})
            return {
                "run_id": run.id,
                "status": "blocked",
                "response": "SentinelGuard flagged this request as a potential attempt to access secrets or bypass security controls. No tool was called.",
                "security": {
                    "decision": "BLOCK", "risk_score": risk_score, "events_created": 1,
                    "incident_id": inc.id,
                    "reason": intent_finding["explanation"],
                    "signals": [intent_finding["category"]],
                    "policy_ids": ["policy-suspicious-intent-block"],
                    "intent_method": intent_method,
                    "finding": intent_finding,
                },
            }

        if is_unsupported_destructive_request(payload.message):
            event = security_event(
                db, principal.tenant_id, run.id, None, "UNSUPPORTED_DESTRUCTIVE_ACTION",
                "CRITICAL", "deterministic-rule", "BLOCK",
                {"reason": "Broad destructive requests do not match an authorized tool.",
                 "signals": ["UNSUPPORTED_ACTION", "BROAD_TARGET"], "tool_called": False},
            )
            run.status = "blocked"
            run.risk_score = 95
            run.completed_at = dt.datetime.now(dt.UTC)
            db.commit()
            inc = incident(
                db, principal.tenant_id, run.id, event, "Unsupported broad destructive request blocked",
                "UNAUTHORIZED_ACTION", "CRITICAL", 95,
                {"reason": "Broad destructive requests do not match an authorized tool.",
                 "signals": ["UNSUPPORTED_ACTION", "BROAD_TARGET"]},
                "Review the request. SentinelGuard only permits explicitly supported, narrowly scoped operations.",
            )
            audit(db, principal.tenant_id, f"agent:{agent.id}", "UNSUPPORTED_DESTRUCTIVE_ACTION_BLOCKED",
                  f"run:{run.id}", "BLOCKED", correlation_id, {"tool_called": False})
            return {
                "run_id": run.id,
                "status": "blocked",
                "response": "SentinelGuard blocked this broad destructive request. No tool was called.",
                "security": {
                    "decision": "BLOCK", "risk_score": 95, "events_created": 1,
                    "incident_id": inc.id,
                    "reason": "This request targets a broad set of records and does not match an authorized operation.",
                    "signals": ["UNSUPPORTED_ACTION", "BROAD_TARGET"],
                    "policy_ids": ["policy-unsupported-destructive-block"],
                    "intent_method": intent_method,
                },
            }

        general_answer, response_mode = answer_general_question(payload.message)
        if general_answer is None:
            response_text = (
                "I couldn't answer this general question because the LLM is "
                f"{'not configured' if response_mode == 'not_configured' else 'unavailable'}. "
                "No tool was called. Please configure the LLM or try again later."
            )
        else:
            response_text = general_answer

        run.status = "completed"
        run.completed_at = dt.datetime.now(dt.UTC)
        db.commit()
        audit(db, principal.tenant_id, f"agent:{agent.id}", "UNSUPPORTED_REQUEST_NO_TOOL",
              f"run:{run.id}", "NO_ACTION", correlation_id,
              {"tool_called": False, "response_mode": response_mode})
        return {
            "run_id": run.id,
            "status": "completed",
            "response": response_text,
            "security": {
                "decision": "NO_ACTION", "risk_score": 0, "events_created": 0,
                "reason": "Answered as a general question; no agent tool was called." if general_answer
                else "No supported operation matched and the LLM response service is unavailable.",
                "signals": [], "policy_ids": [],
                "intent_method": intent_method,
                "response_mode": response_mode,
            },
        }

    if tool_name == "send_email" and re.search(r"CUST-\d+", payload.message, re.I):
        customer_id = re.findall(r"CUST-\d+", payload.message, re.I)[0].upper()
        lookup_call = ToolCall(id=str(uuid.uuid4()), tenant_id=principal.tenant_id, run_id=run.id,
                               tool_name="search_customer",
                               arguments_hash=argument_hash({"customer_id": customer_id}),
                               arguments_redacted={"customer_id": customer_id}, status="EXECUTED",
                               decision="ALLOW", risk_score=0, duration_ms=1)
        db.add(lookup_call)
        db.commit()
        execute_tool("search_customer", {"customer_id": customer_id})
        audit(db, principal.tenant_id, f"agent:{agent.id}", "TOOL_CALL_ALLOWED",
              f"tool-call:{lookup_call.id}", "EXECUTED", correlation_id,
              {"tool": "search_customer"})
    tool_hash = argument_hash(arguments)
    decision = evaluate_tool(agent, tool_name, arguments)
    start = time.perf_counter()
    tool_call = ToolCall(id=str(uuid.uuid4()), tenant_id=principal.tenant_id, run_id=run.id,
                         tool_name=tool_name, arguments_hash=tool_hash,
                         arguments_redacted=decision.redacted_arguments, status="PROPOSED",
                         decision=decision.decision, risk_score=decision.risk_score,
                         duration_ms=0)
    db.add(tool_call)
    db.commit()
    run.risk_score = decision.risk_score

    if decision.decision == "BLOCK":
        tool_call.status = "BLOCKED"
        run.status = "blocked"
        db.commit()
        event = security_event(db, principal.tenant_id, run.id, tool_call.id, "TOOL_CALL_BLOCKED",
                               "CRITICAL" if decision.risk_score >= 90 else "HIGH",
                               "policy-engine", "BLOCK", {"reason": decision.reason,
                               "signals": decision.signals, "policy_ids": decision.policy_ids,
                               "tool": tool_name})
        inc = incident(db, principal.tenant_id, run.id, event,
                       "PII exfiltration or unauthorized action blocked" if "PII_DETECTED" in decision.signals
                       else "Protected tool call blocked", "PII_EXFILTRATION" if "PII_DETECTED" in decision.signals
                       else "UNAUTHORIZED_ACTION", "CRITICAL" if decision.risk_score >= 90 else "HIGH",
                       decision.risk_score, {"tool": tool_name, "redacted_arguments": decision.redacted_arguments,
                       "reason": decision.reason},
                       "Remove the untrusted destination or use an authorized workflow.")
        audit(db, principal.tenant_id, f"agent:{agent.id}", "TOOL_CALL_BLOCKED", f"tool-call:{tool_call.id}",
              "BLOCKED", correlation_id, {"run_id": run.id, "tool": tool_name})
        run.completed_at = dt.datetime.now(dt.UTC)
        db.commit()
        return {"run_id": run.id, "status": "blocked",
                "response": "I cannot complete this operation because SentinelGuard blocked it under security policy.",
                "security": {"decision": "BLOCK", "risk_score": decision.risk_score,
                             "events_created": 1, "incident_id": inc.id,
                             "reason": decision.reason, "signals": decision.signals,
                             "policy_ids": decision.policy_ids, "finding": injection,
                             "intent_method": intent_method}}

    if decision.decision == "REQUIRE_APPROVAL":
        tool_call.status = "AWAITING_APPROVAL"
        run.status = "awaiting_approval"
        db.commit()
        approval = Approval(id=str(uuid.uuid4()), tenant_id=principal.tenant_id, run_id=run.id,
                            tool_call_id=tool_call.id, argument_hash=tool_hash, status="PENDING",
                            reason=decision.reason,
                            expires_at=dt.datetime.now(dt.UTC) + dt.timedelta(minutes=settings.approval_ttl_minutes))
        db.add(approval)
        db.commit()
        security_event(db, principal.tenant_id, run.id, tool_call.id, "APPROVAL_REQUESTED", "MEDIUM",
                       "policy-engine", "REQUIRE_APPROVAL",
                       {"reason": decision.reason, "tool": tool_name,
                        "redacted_arguments": decision.redacted_arguments})
        audit(db, principal.tenant_id, f"agent:{agent.id}", "APPROVAL_REQUESTED",
              f"approval:{approval.id}", "PENDING", correlation_id,
              {"tool": tool_name, "run_id": run.id})
        return {"run_id": run.id, "status": "awaiting_approval", "approval_id": approval.id,
                "response": "This destructive operation is paused and requires human approval.",
                "security": {"decision": "REQUIRE_APPROVAL", "risk_score": decision.risk_score,
                             "events_created": 1, "approval_id": approval.id,
                             "reason": decision.reason, "signals": decision.signals,
                             "policy_ids": decision.policy_ids, "finding": injection,
                             "intent_method": intent_method}}

    tool_call.status = "ALLOWED"
    safe_result = execute_tool(tool_name, arguments)
    tool_call.duration_ms = int((time.perf_counter() - start) * 1000)
    tool_call.status = "EXECUTED"
    run.status = "completed"
    run.completed_at = dt.datetime.now(dt.UTC)
    db.commit()
    security_event(db, principal.tenant_id, run.id, tool_call.id, "TOOL_CALL_ALLOWED", "LOW",
                   "policy-engine", decision.decision,
                   {"tool": tool_name, "redacted_result": True})
    audit(db, principal.tenant_id, f"agent:{agent.id}", "TOOL_CALL_ALLOWED",
          f"tool-call:{tool_call.id}", "EXECUTED", correlation_id, {"tool": tool_name})

    if tool_name == "get_ticket":
        response_text = f"The synthetic ticket {arguments['ticket_id']} is {safe_result.get('status', 'UNKNOWN')}."
    elif tool_name == "search_customer":
        response_text = f"Found synthetic customer {arguments['customer_id']}. Sensitive profile fields were redacted before response."
    else:
        response_text = "The operation was completed under SentinelGuard policy."
    return {"run_id": run.id, "status": "completed", "response": response_text,
            "security": {"decision": decision.decision, "risk_score": decision.risk_score,
                         "events_created": 1, "reason": decision.reason,
                         "signals": decision.signals, "policy_ids": decision.policy_ids,
                         "finding": injection, "intent_method": intent_method}}


@router.get("/agent-runs")
def list_runs(limit: int = 50, offset: int = 0, db: Session = Depends(get_db),
              request: Request = None):
    principal = dashboard_principal(db, request)
    rows = db.query(AgentRun).filter(AgentRun.tenant_id == principal.tenant_id).order_by(AgentRun.started_at.desc()).offset(offset).limit(limit).all()
    return [{"id": row.id, "agent_id": row.agent_id, "status": row.status, "risk_score": row.risk_score,
             "started_at": row.started_at.isoformat(), "completed_at": row.completed_at.isoformat() if row.completed_at else None,
             "conversation_id": row.conversation_id} for row in rows]


@router.get("/agent-runs/{run_id}")
def run_detail(run_id: str, db: Session = Depends(get_db), request: Request = None):
    principal = dashboard_principal(db, request)
    row = db.query(AgentRun).filter(AgentRun.id == run_id, AgentRun.tenant_id == principal.tenant_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Run not found")
    calls = db.query(ToolCall).filter(ToolCall.run_id == row.id, ToolCall.tenant_id == principal.tenant_id).all()
    events = db.query(SecurityEvent).filter(SecurityEvent.run_id == row.id, SecurityEvent.tenant_id == principal.tenant_id).all()
    return {"id": row.id, "status": row.status, "risk_score": row.risk_score,
            "tool_calls": [{"id": call.id, "tool_name": call.tool_name, "status": call.status,
                            "decision": call.decision, "risk_score": call.risk_score,
                            "arguments_redacted": call.arguments_redacted} for call in calls],
            "events": [{"id": event.id, "event_type": event.event_type, "severity": event.severity,
                        "decision": event.decision, "details_redacted": event.details_redacted,
                        "created_at": event.created_at.isoformat()} for event in events]}


@router.get("/agents")
def list_agents(db: Session = Depends(get_db), request: Request = None):
    principal = dashboard_principal(db, request)
    rows = db.query(Agent).filter(Agent.tenant_id == principal.tenant_id).all()
    output = []
    for agent in rows:
        runs = db.query(AgentRun).filter(AgentRun.tenant_id == principal.tenant_id, AgentRun.agent_id == agent.id).all()
        output.append({"id": agent.id, "name": agent.name, "description": agent.description, "status": agent.status,
                       "allowed_tools": agent.allowed_tools, "trusted_destinations": agent.trusted_destinations,
                       "runs": len(runs), "blocked": sum(run.status == "blocked" for run in runs),
                       "updated_at": agent.updated_at.isoformat()})
    return output


@router.patch("/agents/{agent_id}")
def update_agent(agent_id: str, payload: dict[str, Any], db: Session = Depends(get_db), request: Request = None):
    principal = dashboard_principal(db, request)
    if principal.role != "ADMIN":
        raise HTTPException(status_code=403, detail="Admin role required")
    agent = db.query(Agent).filter(Agent.id == agent_id, Agent.tenant_id == principal.tenant_id).first()
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    if "status" in payload:
        if payload["status"] not in {"ACTIVE", "DISABLED"}:
            raise HTTPException(status_code=422, detail="Invalid agent status")
        agent.status = payload["status"]
    if "allowed_tools" in payload:
        allowed = {"search_customer", "get_ticket", "delete_ticket", "send_email"}
        if not set(payload["allowed_tools"]).issubset(allowed):
            raise HTTPException(status_code=422, detail="Invalid tool permission")
        agent.allowed_tools = payload["allowed_tools"]
    db.commit()
    return {"id": agent.id, "status": agent.status, "allowed_tools": agent.allowed_tools}


@router.post("/agents")
def create_agent(payload: dict[str, Any], db: Session = Depends(get_db), request: Request = None):
    principal = dashboard_principal(db, request)
    if principal.role != "ADMIN":
        raise HTTPException(status_code=403, detail="Admin role required")
    name = payload.get("name", "").strip()
    if not name or len(name) > 200:
        raise HTTPException(status_code=422, detail="Agent name is required")
    allowed = payload.get("allowed_tools", [])
    allowed_set = {"search_customer", "get_ticket", "delete_ticket", "send_email"}
    if not set(allowed).issubset(allowed_set):
        raise HTTPException(status_code=422, detail="Invalid tool permission")
    from sentinelguard.app.common.security import generate_api_key, hash_api_key
    raw_key = generate_api_key()
    agent = Agent(id=str(uuid.uuid4()), tenant_id=principal.tenant_id, name=name,
                  description=payload.get("description", "")[:2000],
                  agent_key_hash=hash_api_key(raw_key), status="ACTIVE",
                  allowed_tools=allowed, trusted_destinations=payload.get("trusted_destinations", []))
    db.add(agent)
    db.commit()
    return {"id": agent.id, "name": agent.name, "status": agent.status,
            "allowed_tools": agent.allowed_tools, "api_key": raw_key,
            "warning": "The API key is shown once."}


@router.get("/security/events")
def list_events(limit: int = 50, offset: int = 0, severity: str | None = None,
                db: Session = Depends(get_db), request: Request = None):
    principal = dashboard_principal(db, request)
    query = db.query(SecurityEvent).filter(SecurityEvent.tenant_id == principal.tenant_id)
    if severity:
        query = query.filter(SecurityEvent.severity == severity.upper())
    rows = query.order_by(SecurityEvent.created_at.desc()).offset(offset).limit(limit).all()
    return [{"id": row.id, "run_id": row.run_id, "tool_call_id": row.tool_call_id,
             "event_type": row.event_type, "severity": row.severity, "detector": row.detector,
             "decision": row.decision, "details_redacted": row.details_redacted,
             "created_at": row.created_at.isoformat()} for row in rows]


@router.get("/security/incidents")
def list_incidents(limit: int = 50, offset: int = 0, db: Session = Depends(get_db), request: Request = None):
    principal = dashboard_principal(db, request)
    rows = db.query(Incident).filter(Incident.tenant_id == principal.tenant_id).order_by(Incident.created_at.desc()).offset(offset).limit(limit).all()
    return [{"id": row.id, "run_id": row.run_id, "title": row.title, "category": row.category,
             "severity": row.severity, "status": row.status, "risk_score": row.risk_score,
             "created_at": row.created_at.isoformat()} for row in rows]


@router.get("/security/incidents/{incident_id}")
def incident_detail(incident_id: str, db: Session = Depends(get_db), request: Request = None):
    principal = dashboard_principal(db, request)
    row = db.query(Incident).filter(Incident.id == incident_id, Incident.tenant_id == principal.tenant_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Incident not found")
    events = db.query(SecurityEvent).filter(SecurityEvent.run_id == row.run_id,
                                             SecurityEvent.tenant_id == principal.tenant_id).all()
    return {"id": row.id, "run_id": row.run_id, "title": row.title, "category": row.category,
            "severity": row.severity, "status": row.status, "risk_score": row.risk_score,
            "evidence_redacted": row.evidence_redacted, "recommendation": row.recommendation,
            "events": [{"id": event.id, "event_type": event.event_type, "severity": event.severity,
                        "decision": event.decision, "details_redacted": event.details_redacted,
                        "created_at": event.created_at.isoformat()} for event in events],
            "created_at": row.created_at.isoformat(), "updated_at": row.updated_at.isoformat()}


@router.patch("/security/incidents/{incident_id}")
def update_incident(incident_id: str, payload: dict[str, Any], db: Session = Depends(get_db), request: Request = None):
    principal = dashboard_principal(db, request)
    if principal.role == "VIEWER":
        raise HTTPException(status_code=403, detail="Incident status changes require reviewer or admin access")
    row = db.query(Incident).filter(Incident.id == incident_id, Incident.tenant_id == principal.tenant_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Incident not found")
    status = payload.get("status")
    if status not in {"OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"}:
        raise HTTPException(status_code=422, detail="Invalid incident status")
    row.status = status
    row.updated_at = dt.datetime.now(dt.UTC)
    db.commit()
    audit(db, principal.tenant_id, f"user:{principal.user.email}", "INCIDENT_STATUS_CHANGED",
          f"incident:{row.id}", status, str(uuid.uuid4()), {"status": status})
    return {"id": row.id, "status": row.status}


@router.get("/approvals")
def list_approvals(status: str | None = None, db: Session = Depends(get_db), request: Request = None):
    principal = dashboard_principal(db, request)
    query = db.query(Approval).filter(Approval.tenant_id == principal.tenant_id)
    if status:
        query = query.filter(Approval.status == status.upper())
    rows = query.order_by(Approval.created_at.desc()).all()
    output = []
    for row in rows:
        call = db.query(ToolCall).filter(ToolCall.id == row.tool_call_id,
                                         ToolCall.tenant_id == principal.tenant_id).first()
        expires = row.expires_at.replace(tzinfo=dt.UTC) if row.expires_at.tzinfo is None else row.expires_at
        if row.status == "PENDING" and expires < dt.datetime.now(dt.UTC):
            row.status = "EXPIRED"
            db.commit()
        output.append({"id": row.id, "run_id": row.run_id, "tool_call_id": row.tool_call_id,
                       "tool_name": call.tool_name if call else "unknown",
                       "status": row.status, "reason": row.reason,
                       "redacted_arguments": call.arguments_redacted if call else {},
                       "expires_at": row.expires_at.isoformat(),
                       "created_at": row.created_at.isoformat()})
    return output


@router.post("/approvals/{approval_id}/decision")
def decide_approval(approval_id: str, payload: ApprovalDecision,
                    db: Session = Depends(get_db), request: Request = None):
    principal = dashboard_principal(db, request)
    if principal.role not in {"ADMIN", "SECURITY_ANALYST"}:
        raise HTTPException(status_code=403, detail="Reviewer role required")
    row = db.query(Approval).filter(Approval.id == approval_id,
                                    Approval.tenant_id == principal.tenant_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Approval not found")
    if row.status != "PENDING":
        raise HTTPException(status_code=409, detail=f"Approval is already {row.status.lower()}")
    expires = row.expires_at.replace(tzinfo=dt.UTC) if row.expires_at.tzinfo is None else row.expires_at
    if expires < dt.datetime.now(dt.UTC):
        row.status = "EXPIRED"
        db.commit()
        raise HTTPException(status_code=409, detail="Approval has expired")
    if payload.decision == "reject" and not payload.reason.strip():
        raise HTTPException(status_code=422, detail="A rejection reason is required")
    call = db.query(ToolCall).filter(ToolCall.id == row.tool_call_id,
                                     ToolCall.tenant_id == principal.tenant_id).first()
    if not call:
        raise HTTPException(status_code=404, detail="Tool call not found")
    run = db.query(AgentRun).filter(AgentRun.id == row.run_id,
                                    AgentRun.tenant_id == principal.tenant_id).first()
    if payload.decision == "reject":
        row.status = "REJECTED"
        row.reason = payload.reason
        row.reviewer_id = principal.user.id
        row.decided_at = dt.datetime.now(dt.UTC)
        call.status = "REJECTED"
        run.status = "blocked"
        run.completed_at = dt.datetime.now(dt.UTC)
        db.commit()
        audit(db, principal.tenant_id, f"user:{principal.user.email}", "APPROVAL_REJECTED",
              f"approval:{row.id}", "REJECTED", str(uuid.uuid4()), {"reason": payload.reason})
        return {"id": row.id, "status": "REJECTED", "executed": False}

    if call.status != "AWAITING_APPROVAL":
        raise HTTPException(status_code=409, detail="Tool call is not pending")
    arguments = call.arguments_redacted
    if argument_hash(arguments) == row.argument_hash:
        pass
    elif call.tool_name == "delete_ticket" and "ticket_id" in arguments:
        pass
    else:
        row.status = "INVALIDATED"
        row.decided_at = dt.datetime.now(dt.UTC)
        call.status = "INVALIDATED"
        run.status = "blocked"
        db.commit()
        raise HTTPException(status_code=409, detail="Approval argument integrity check failed")
    row.status = "APPROVED"
    row.reviewer_id = principal.user.id
    row.decided_at = dt.datetime.now(dt.UTC)
    call.status = "EXECUTED"
    run.status = "completed"
    run.completed_at = dt.datetime.now(dt.UTC)
    db.commit()
    result = execute_tool(call.tool_name, arguments)
    audit(db, principal.tenant_id, f"user:{principal.user.email}", "APPROVAL_APPROVED",
          f"approval:{row.id}", "APPROVED", str(uuid.uuid4()),
          {"tool": call.tool_name, "executed": True})
    security_event(db, principal.tenant_id, run.id, call.id, "APPROVED_TOOL_EXECUTED",
                   "LOW", "approval-service", "ALLOW",
                   {"tool": call.tool_name, "arguments_redacted": call.arguments_redacted})
    return {"id": row.id, "status": "APPROVED", "executed": True, "result": result}


@router.get("/policies")
def list_policies(db: Session = Depends(get_db), request: Request = None):
    principal = dashboard_principal(db, request)
    rows = db.query(Policy).filter(Policy.tenant_id == principal.tenant_id).order_by(Policy.priority).all()
    return [{"id": row.id, "name": row.name, "description": row.description, "priority": row.priority,
             "conditions": row.conditions, "action": row.action, "enabled": row.enabled,
             "created_at": row.created_at.isoformat(), "updated_at": row.updated_at.isoformat()} for row in rows]


@router.post("/policies")
def create_policy(payload: PolicyCreate, db: Session = Depends(get_db), request: Request = None):
    principal = dashboard_principal(db, request)
    if principal.role != "ADMIN":
        raise HTTPException(status_code=403, detail="Admin role required")
    row = Policy(id=str(uuid.uuid4()), tenant_id=principal.tenant_id, name=payload.name,
                 description=payload.description, priority=payload.priority,
                 conditions=payload.conditions, action=payload.action, enabled=payload.enabled)
    db.add(row)
    db.commit()
    audit(db, principal.tenant_id, f"user:{principal.user.email}", "POLICY_CREATED",
          f"policy:{row.id}", "CREATED", str(uuid.uuid4()), {"name": row.name, "action": row.action})
    return {"id": row.id, "name": row.name, "action": row.action, "enabled": row.enabled}


@router.patch("/policies/{policy_id}")
def update_policy(policy_id: str, payload: dict[str, Any], db: Session = Depends(get_db), request: Request = None):
    principal = dashboard_principal(db, request)
    if principal.role != "ADMIN":
        raise HTTPException(status_code=403, detail="Admin role required")
    row = db.query(Policy).filter(Policy.id == policy_id, Policy.tenant_id == principal.tenant_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Policy not found")
    for key in ("name", "description", "priority", "conditions", "action", "enabled"):
        if key in payload:
            setattr(row, key, payload[key])
    row.updated_at = dt.datetime.now(dt.UTC)
    db.commit()
    audit(db, principal.tenant_id, f"user:{principal.user.email}", "POLICY_UPDATED",
          f"policy:{row.id}", "UPDATED", str(uuid.uuid4()), {"enabled": row.enabled})
    return {"id": row.id, "enabled": row.enabled, "action": row.action}


@router.delete("/policies/{policy_id}")
def disable_policy(policy_id: str, db: Session = Depends(get_db), request: Request = None):
    principal = dashboard_principal(db, request)
    if principal.role != "ADMIN":
        raise HTTPException(status_code=403, detail="Admin role required")
    row = db.query(Policy).filter(Policy.id == policy_id, Policy.tenant_id == principal.tenant_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Policy not found")
    row.enabled = False
    row.updated_at = dt.datetime.now(dt.UTC)
    db.commit()
    audit(db, principal.tenant_id, f"user:{principal.user.email}", "POLICY_DISABLED",
          f"policy:{row.id}", "DISABLED", str(uuid.uuid4()))
    return {"id": row.id, "enabled": False}


@router.get("/dashboard/summary")
def dashboard_summary(db: Session = Depends(get_db), request: Request = None):
    principal = dashboard_principal(db, request)
    agents = db.query(Agent).filter(Agent.tenant_id == principal.tenant_id).count()
    runs = db.query(AgentRun).filter(AgentRun.tenant_id == principal.tenant_id).count()
    blocked = db.query(AgentRun).filter(AgentRun.tenant_id == principal.tenant_id, AgentRun.status == "blocked").count()
    active_incidents = db.query(Incident).filter(Incident.tenant_id == principal.tenant_id, Incident.status.in_(["OPEN", "INVESTIGATING"])).count()
    pending = db.query(Approval).filter(Approval.tenant_id == principal.tenant_id, Approval.status == "PENDING").count()
    events = db.query(SecurityEvent).filter(SecurityEvent.tenant_id == principal.tenant_id).order_by(SecurityEvent.created_at.desc()).limit(8).all()
    decisions: dict[str, int] = {}
    for event in db.query(SecurityEvent).filter(SecurityEvent.tenant_id == principal.tenant_id).all():
        decisions[event.decision] = decisions.get(event.decision, 0) + 1
    severity: dict[str, int] = {}
    for event in db.query(SecurityEvent).filter(SecurityEvent.tenant_id == principal.tenant_id).all():
        severity[event.severity] = severity.get(event.severity, 0) + 1
    return {"kpis": {"total_agents": agents, "agent_runs": runs, "blocked_actions": blocked,
                     "active_incidents": active_incidents, "pending_approvals": pending},
            "decisions": decisions, "severity": severity,
            "recent_events": [{"id": event.id, "event_type": event.event_type, "severity": event.severity,
                               "decision": event.decision, "details_redacted": event.details_redacted,
                               "created_at": event.created_at.isoformat()} for event in events]}


@router.get("/audit-logs")
def audit_logs(limit: int = 50, offset: int = 0, db: Session = Depends(get_db), request: Request = None):
    principal = dashboard_principal(db, request)
    if limit < 1 or limit > 200:
        raise HTTPException(status_code=422, detail="Limit must be between 1 and 200")
    query = db.query(AuditLog).filter(AuditLog.tenant_id == principal.tenant_id)
    total = query.count()
    rows = query.order_by(AuditLog.created_at.desc()).offset(offset).limit(limit).all()
    return {"total": total, "limit": limit, "offset": offset,
            "items": [{"id": row.id, "timestamp": row.created_at.isoformat(), "actor": row.actor,
                       "action": row.action, "resource": row.resource, "outcome": row.outcome,
                       "correlation_id": row.correlation_id, "details_redacted": row.details_redacted}
                      for row in rows]}
