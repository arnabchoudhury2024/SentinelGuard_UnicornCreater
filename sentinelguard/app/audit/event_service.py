import uuid
from sqlalchemy.orm import Session

from sentinelguard.app.database.models import AuditLog, Incident, SecurityEvent


def audit(db: Session, tenant_id: str, actor: str, action: str, resource: str, outcome: str, correlation_id: str, details: dict | None = None) -> AuditLog:
    row = AuditLog(id=str(uuid.uuid4()), tenant_id=tenant_id, actor=actor, action=action, resource=resource,
                   outcome=outcome, correlation_id=correlation_id, details_redacted=details or {})
    db.add(row)
    db.commit()
    return row


def security_event(db: Session, tenant_id: str, run_id: str | None, tool_call_id: str | None,
                   event_type: str, severity: str, detector: str, decision: str, details: dict) -> SecurityEvent:
    row = SecurityEvent(id=str(uuid.uuid4()), tenant_id=tenant_id, run_id=run_id, tool_call_id=tool_call_id,
                        event_type=event_type, severity=severity, detector=detector, decision=decision,
                        details_redacted=details)
    db.add(row)
    db.commit()
    return row


def incident(db: Session, tenant_id: str, run_id: str, event: SecurityEvent, title: str, category: str,
             severity: str, risk_score: int, evidence: dict, recommendation: str) -> Incident:
    row = Incident(id=str(uuid.uuid4()), tenant_id=tenant_id, run_id=run_id, event_id=event.id, title=title,
                   category=category, severity=severity, status="OPEN", risk_score=risk_score,
                   evidence_redacted=evidence, recommendation=recommendation)
    db.add(row)
    db.commit()
    return row
