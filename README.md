# SentinelGuard

SentinelGuard is a local-first MVP demonstrating security controls around AI-agent tool use. In its synthetic customer-support workflow, it authenticates an agent request, checks it against deterministic security rules and policy, and records the outcome. A request can be allowed, blocked, or paused for human approval before a protected action.

The dashboard makes decisions, incidents, approvals, and audit events visible. All demo records are synthetic; the email tool is simulated and never sends real email. The current run endpoint resolves supported operations directly; it does not run a separate autonomous agent runtime.

## Start Here

- [Project description](PROJECT_DESCRIPTION.md) — standalone submission summary.
- [Reviewer guide](docs/reviewer-guide.md) — source map, request lifecycle, security behavior, and test commands.
- [Hackathon handoff](docs/hackathon/README.md) — architecture rationale and demo walkthrough.
- [Interactive API reference](http://localhost:8000/docs) — available when the backend is running.

## How It Works

```text
Agent client or dashboard
  -> FastAPI gateway: authenticate, rate-limit, create run
  -> early deterministic check and intent resolution
  -> policy engine: allow, block, redact, or require approval
  -> synthetic tool adapter, when allowed
  -> audit and security events in SQLite
```

Optional OpenAI intent classification can contribute a finding, but it does not supply tool arguments or authorize actions. Input sent to the classifier is size-bounded and redacted by the current scanner. Without a configured API key, supported requests use deterministic intent parsing.

**Stack:** Python 3.12, FastAPI, SQLAlchemy, Alembic, SQLite, React, TypeScript, Vite, Tailwind CSS, and Recharts.

## Run the Demo

Prerequisite: Docker with the Compose plugin.

```bash
docker compose up --build
```

Open the dashboard at [http://localhost:5173](http://localhost:5173). The API and interactive API docs are at [http://localhost:8000](http://localhost:8000) and [http://localhost:8000/docs](http://localhost:8000/docs). Compose initializes the database and seeds the synthetic demo data. It does not pass an OpenAI key, so the deterministic fallback is used.

In **Agent Chat**, try the built-in examples:

- Ticket status lookup: allowed synthetic read.
- Send a customer profile to a personal email: blocked by PII and destination policy.
- Delete a ticket: paused until a reviewer approves it.

The [demo walkthrough](docs/hackathon/demo-walkthrough.md) includes repeatable API requests and expected outcomes.

## Local Development

Prerequisites: Python 3.12, Node.js, and npm.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
alembic upgrade head
python scripts/seed_demo.py
uvicorn sentinelguard.app.main:app --reload --port 8000
```

In another terminal:

```bash
cd frontend
npm install
npm run dev
```

The seeded demo agent key is `sg_agent_demo_customer_support_2026`. Agent Chat uses `VITE_DEMO_AGENT_API_KEY` or this local demo fallback. Do not reuse the demo key outside a local demonstration.

To enable optional OpenAI intent classification in a local run, set `OPENAI_API_KEY` to a valid key and `LLM_INTENT_ENABLED=true` in `.env`. The `.env.example` value `OPENAI_API_KEY=key` is a placeholder, not a working credential; replace it or leave the key empty. Never commit a real key.

The dashboard uses a seeded demo administrator identity and an `X-Demo-Role` header. It does not implement real login or password verification; do not expose this demo deployment publicly.

## Security Behavior and Scope

- Agent API keys are verified before a run is processed; requests are rate-limited per agent in the current process.
- An early deterministic prompt-injection check can block a request before intent classification.
- Tool candidates are checked against agent status, tool allowlists, PII/secrets, destination trust, and destructive-action rules.
- Supported ticket deletion pauses for approval. Approval is associated with its run, tool call, canonical argument hash, and expiry.
- Security events, incidents, and audit records are available through the dashboard and API.
- Optional model output is advisory; deterministic policy code controls tool execution.

This MVP enforces policy before protected tool side effects, but it does not implement a separate isolated pre-agent screening service or a production-grade agent runtime. Detection relies on limited rules and regex scanning, so it can miss or over-flag content. Authentication, in-memory rate limiting, and SQLite are demo choices, not a production deployment architecture.

## Tests

```bash
pytest
cd frontend
npm run typecheck
npm run build
```
