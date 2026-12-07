# SentinelGuard Architecture

## Purpose

SentinelGuard is a security control plane for agent-driven workflows. It authenticates callers, screens requests, enforces per-agent tool permissions, applies data-handling rules, pauses sensitive operations for human approval, and records security events.

The core security claim is not that an LLM can reliably detect every threat. It is that an agent does not receive authority to perform an operation unless an independent policy boundary permits it.

## Current MVP architecture

```mermaid
flowchart LR
    C[Agent client or dashboard] --> G[FastAPI gateway]
    G --> A[Agent authentication and rate limit]
    A --> R[Create run and audit event]
    R --> I[Early prompt-injection rule]
    I -->|Finding| B[Block, create event and incident]
    I -->|No finding| IR[Intent resolution]
    IR -->|Suspicious intent| B2[Block and create incident]
    IR -->|No supported tool| Q[Optional general answer<br/>no tool execution]
    IR -->|Supported tool candidate| P[Policy engine]
    P -->|Block| B3[Block and create incident]
    P -->|Require approval| H[Approval queue]
    H -->|Approved| T[Guarded tool adapter]
    H -->|Rejected or expired| S[Stop]
    P -->|Allow or redact| T
    T --> O[Response and audit/security event]
    B --> D[(SQLite)]
    B2 --> D
    B3 --> D
    H --> D
    O --> D
```

### What is implemented

- Agent authentication, request validation, and rate limiting at the API boundary.
- A deterministic prompt-injection check on the incoming message.
- Deterministic intent parsing plus optional LLM intent classification. The LLM sees redacted text and does not provide tool arguments or authorization.
- Deterministic suspicious-intent checks for selected secret-access, policy-evasion, and broad destructive patterns.
- A policy engine that checks agent status, tool allowlists, secrets, PII, destinations, and destructive operations.
- Human approval for supported destructive ticket deletion.
- A synthetic tool registry and audit/security event records.
- A general-answer path that does not invoke tools.

### Current limitations to state clearly

- The route processes the request and intent before calling the tool adapter; this is pre-tool enforcement, not a fully isolated pre-agent screening service.
- The optional LLM intent classifier is itself a model call. The current early rule may stop obvious injection before it, but the code does not establish a comprehensive “no content reaches any model until screened” guarantee.
- `analyze_untrusted_content` exists as a detector helper but is not wired into the request path.
- The rule detectors are narrow patterns, not comprehensive threat detection.
- The demo tool registry uses synthetic data and simulates outbound email.
- SQLite and demo authentication are MVP choices, not a production deployment architecture.

## Target architecture: pre-agent security gateway

```mermaid
flowchart TB
    U[Untrusted user input, retrieved text, files] --> ING[Ingress boundary<br/>authenticate, validate, assign run ID]
    ING --> Q[Screening and quarantine boundary]
    Q --> D[Deterministic checks<br/>injection, intent, data labels]
    Q --> M[Optional isolated classifier<br/>redacted, bounded input]
    D --> PDP[Policy decision point<br/>default deny for protected actions]
    M --> PDP
    PDP -->|Block or quarantine| AL[Alert, incident, audit<br/>no agent invocation]
    PDP -->|Approval required| AP[Human approval<br/>bound to exact action]
    PDP -->|Allow minimal task| ENV[Build typed task envelope]
    AP -->|Approve| ENV
    AP -->|Reject, expire, or invalidated| AL
    ENV --> AR[Isolated agent runtime<br/>no ambient credentials]
    AR --> TB[Capability/tool broker]
    TB --> V[Validate tool, tenant, scope,<br/>arguments, destination]
    V --> PDP2[Policy and data-loss checks]
    PDP2 -->|Block or approval| AL
    PDP2 -->|Allow| TOOL[Restricted tool adapter]
    TOOL --> OUT[Output screening and redaction]
    OUT --> AUD[Audit result and return response]
```

### Boundary responsibilities

1. **Ingress boundary:** Authenticate the caller, validate the request shape and size, associate a tenant and run ID, and rate-limit. Treat all user-supplied fields as untrusted.
2. **Screening boundary:** Check direct user input and any retrieved or tool-provided content before it is added to an agent context. Use deterministic rules for known high-confidence patterns. If an optional classifier is used, send only bounded, redacted content and treat its output as a finding, not a decision.
3. **Policy decision point:** Convert findings and context into an explicit `ALLOW`, `BLOCK`, `QUARANTINE`, `REDACT`, or `REQUIRE_APPROVAL` decision. Protected operations fail closed when mandatory policy checks cannot run.
4. **Task-envelope builder:** Pass only the minimum validated intent and relevant data needed by the agent. Keep untrusted text clearly delineated as data; do not promote it into trusted instructions.
5. **Isolated runtime:** Run the agent without direct database credentials, secret-store access, or unrestricted network access. The runtime can request capabilities but cannot grant itself new ones.
6. **Tool broker:** Enforce tool allowlists, tenant boundaries, schemas, destination trust, argument integrity, and approval requirements at the execution boundary. Re-check each proposed call regardless of earlier screening.
7. **Output and audit boundary:** Scan tool results and agent responses for sensitive data, redact where policy permits, and persist the decision and evidence in a redacted form.

## Design principles

- **Deny by default:** Unknown tools, invalid arguments, missing policy results, and ambiguous protected actions do not execute.
- **Separate detection from authorization:** Rules and models may raise findings; policy code decides.
- **Enforce at the capability boundary:** Agent text instructions are not a substitute for tool permissions.
- **Minimize authority and context:** Give the runtime only the tools, data, and task scope required.
- **Screen both directions:** Inspect inputs and outputs, including content retrieved during execution.
- **Keep evidence useful but safe:** Record detector, category, severity, policy outcome, and redacted evidence; avoid storing raw secrets or PII unnecessarily.
- **Make approvals precise:** Bind approval to the tenant, run, tool, exact canonical arguments, reviewer, expiry, and one-time execution.
