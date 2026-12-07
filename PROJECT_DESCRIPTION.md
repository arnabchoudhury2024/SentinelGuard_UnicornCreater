# SentinelGuard: Project Description

## Overview

SentinelGuard is a local-first MVP that demonstrates how to place security policy between an AI-agent request and the tools it can use. The project simulates a customer-support workflow and makes security decisions visible in a web dashboard.

Instead of trusting a model to follow safety instructions, SentinelGuard applies deterministic checks and policy in the API layer. Supported actions can be allowed, risky actions can be blocked, and destructive ticket deletion is paused for human approval. Decisions and incidents are recorded for review.

## Problem

An AI agent with access to customer data or operational tools can turn an unsafe request into a consequential action. Prompt instructions alone are not a reliable authorization boundary. Systems need to verify who is making a request, which capabilities that agent may use, whether data can be sent to a destination, and whether a sensitive action requires human review.

## Approach

SentinelGuard provides a FastAPI gateway, a policy engine, a synthetic tool registry, and a React dashboard. An agent request is authenticated, checked for selected suspicious patterns, resolved to a supported operation, and evaluated against tool permissions and data-handling rules. The result is an allow, block, redaction, or approval decision. Audit and security events make the outcome inspectable.

Optional OpenAI intent classification can contribute a finding, but it does not supply tool arguments or grant authorization. Deterministic operation parsing and policy enforcement remain in the application. The demo uses synthetic customer and ticket records; outbound email is simulated and never delivered.

## Demonstration

The seeded workflow lets a reviewer compare three outcomes:

- A scoped ticket-status lookup is allowed.
- A request to send a customer profile to an untrusted personal address is blocked and recorded as an incident.
- A ticket deletion is paused until a human approves it.

Run the application with Docker Compose using `docker compose up --build`, then open `http://localhost:5173`. The API reference is available at `http://localhost:8000/docs`. See [README.md](README.md) for setup details and [docs/hackathon/demo-walkthrough.md](docs/hackathon/demo-walkthrough.md) for the full presentation sequence.

## Implementation

- **Backend:** Python 3.12, FastAPI, Pydantic, SQLAlchemy, Alembic, and SQLite
- **Dashboard:** React, TypeScript, Vite, Tailwind CSS, and Recharts
- **Security controls:** Agent API-key verification, per-agent tool allowlists, regex-based PII/secret scanning, destination checks, destructive-action approval, and audit/security events
- **Optional AI:** OpenAI-based intent classification with redacted, size-bounded input

## Scope

This is a hackathon MVP, not a production security product. It enforces checks before protected tool side effects, but it does not provide a separate isolated screening service that guarantees all content is screened before any model call. It also does not run a separate autonomous agent runtime. Detection patterns are limited; the dashboard identity, in-memory rate limit, and SQLite database are demo choices. See the [reviewer guide](docs/reviewer-guide.md) and [architecture overview](docs/hackathon/architecture.md) for implementation details and proposed design boundaries.