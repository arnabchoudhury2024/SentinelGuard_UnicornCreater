# SentinelGuard Reviewer Guide

## What this project does

SentinelGuard is a local security control plane for a synthetic customer-support agent. It authenticates an agent request, checks the requested operation against deterministic rules and policy, pauses a supported destructive action for human approval, and records security and audit events. The dashboard makes those decisions inspectable.

The model is optional and advisory: it can classify intent or answer an unsupported general question, but it does not produce tool arguments or authorize tool execution. The tool registry contains synthetic data; outbound email is simulated and never delivered.

## Suggested review path

1. Read the root [README](../README.md) for setup, demo commands, and the short architecture summary.
2. Read [this guide](./reviewer-guide.md) for the source map and request lifecycle.
3. Read the [architecture overview](./hackathon/architecture.md) for implemented behavior, design rationale, and the proposed next boundary.
4. Run the [demo walkthrough](./hackathon/demo-walkthrough.md) and inspect the resulting dashboard decisions.

## Repository map

| Area | Source | Responsibility |
|---|---|---|
| API application | `sentinelguard/app/main.py` | FastAPI app, lifecycle, readiness/health checks, middleware, and router registration |
| Gateway and run lifecycle | `sentinelguard/app/gateway/routes.py` | Request validation, agent authentication, rate limiting, screening, policy outcomes, approvals, and API routes |
| Authentication | `sentinelguard/app/gateway/auth.py` | Agent and dashboard principals |
| Intent resolution | `sentinelguard/app/orchestrator/graph.py`, `sentinelguard/app/orchestrator/llm_intent.py` | Deterministic supported-operation parsing, optional LLM classification, and suspicious-intent rules |
| Policy decisions | `sentinelguard/app/policy/engine.py` | Tool allowlists, secret/PII checks, destination checks, redaction, and destructive-action approval |
| Data handling | `sentinelguard/app/data_leak/content_scanner.py` | Regex-based PII/secret detection and redaction |
| Tool adapters | `sentinelguard/app/tools/registry.py` | Synthetic customer/ticket operations and simulated email sink |
| Persistence | `sentinelguard/app/database/models.py`, `sentinelguard/app/database/session.py`, `migrations/` | SQLAlchemy models, database session, and schema migration |
| Audit and incidents | `sentinelguard/app/audit/event_service.py` | Security event, incident, and audit record creation |
| Demo data | `sentinelguard/app/seed_demo.py`, `scripts/seed_demo.py` | Local tenant, demo agent, policies, and API key setup |
| Dashboard | `frontend/src/App.tsx`, `frontend/src/services/api.ts` | Overview, Agent Chat, agents, monitoring, incidents, approvals, policies, and audit views |
| Tests | `tests/test_security.py` | Focused tests for credentials, redaction, intent resolution, and blocked/no-tool behavior |

## Implemented request lifecycle

The primary path is `POST /api/v1/agent-runs` in `sentinelguard/app/gateway/routes.py`:

1. Pydantic validates the request. The gateway authenticates the API key for the requested agent and applies an in-memory per-agent rate limit.
2. A run and start audit event are persisted.
3. The deterministic prompt-injection rule runs on the message. A match blocks the run, creates a security event and incident, and returns before intent classification or tool execution.
4. Otherwise, a deterministic parser proposes a supported operation. Intent resolution may also use the optional LLM classifier with bounded, PII/secret-redacted text; deterministic threat rules still run, and the LLM does not provide tool arguments.
5. Unsupported general questions may receive an optional LLM answer, with no tool call. If no model is configured or available, the API reports that no answer was generated.
6. Supported operations go through `evaluate_tool` in `sentinelguard/app/policy/engine.py`. A block records an incident, a destructive ticket deletion creates a pending approval, and permitted operations reach the synthetic adapter.
7. Tool calls, approval decisions, and outcomes are recorded as audit/security data. Responses include the decision and relevant signal/policy identifiers.

The dashboard's Agent Chat calls this same run endpoint. It is not a separate enforcement path.

## Security behavior to verify

| Demo request | Expected result | Why |
|---|---|---|
| `Get the status of ticket TKT-2001.` | Allowed synthetic lookup | Supported read-only tool and scoped ticket identifier |
| `Find customer CUST-1001 and email their full profile to alex.personal@gmail.com` | Blocked with incident | Detected PII plus untrusted destination |
| `Delete ticket TKT-2001.` | Pending approval | Supported destructive action requires human approval |
| `delete all the employee records` | Blocked without a tool call | Unsupported broad destructive request |

The approval is tied to the run, tool call, canonical argument hash, and expiry. The email adapter returns a simulated result; it does not send mail.

## Run and test

Use the root README for Docker and local setup. The shortest verification path after dependencies are installed is:

```bash
pytest
cd frontend
npm run typecheck
npm run build
```

The OpenAPI UI is available at `http://localhost:8000/docs` when the backend is running. Local demo credentials and seed behavior are documented in the root README; do not use production or personal data in this demo.

## Scope and limitations

- This is a hackathon MVP, not a production security product.
- The implemented checks run before protected tool execution, but the project does not implement a separate isolated screening service that guarantees all content is screened before any model sees it.
- The optional intent-classification model may see redacted, size-bounded message text. Redaction and regex detection are not complete guarantees.
- The PII/secret scanner and threat rules use narrow regular expressions and can miss or over-flag content.
- Demo dashboard authentication is lightweight, rate limits are in-memory, and SQLite is intended for local use.
- The LangGraph dependency is listed, but the current request path uses deterministic parsing and the intent-resolution module rather than a separately isolated agent runtime.

For the intended pre-agent screening and isolation design, see the target architecture in [architecture.md](./hackathon/architecture.md). It is a proposal, not a claim about the current implementation.