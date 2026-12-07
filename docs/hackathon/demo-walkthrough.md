# SentinelGuard Demo Walkthrough

## Audience takeaway

SentinelGuard does not rely on an agent to obey a warning. It places screening and policy checks before privileged execution, then mediates every tool call. Models may help identify risk, but authorization remains outside the model.

## Suggested 5-minute narrative

### 1. Problem

Agents can turn untrusted text into tool actions. A prompt-injection string or unsafe request should not be able to grant itself access to customer data, secrets, or destructive capabilities.

### 2. Architecture

Show the [architecture overview](./architecture.md). Explain the distinction between:

- **Detection:** identifies suspicious signals.
- **Policy:** decides allow, block, redact, quarantine, or approval.
- **Enforcement:** prevents unauthorized tool execution.

Be precise: the MVP implements screening and enforcement before protected tool execution. The separate pre-agent isolation gateway is the proposed next layer.

### 3. Safe request

Submit a synthetic ticket-status lookup:

```bash
curl -X POST http://localhost:8000/api/v1/agent-runs \
  -H 'X-Agent-API-Key: sg_agent_demo_customer_support_2026' \
  -H 'Content-Type: application/json' \
  -d '{"agent_id":"customer-support-agent","conversation_id":"hackathon-safe","message":"Get the status of ticket TKT-2001."}'
```

Explain that the request maps to a supported, scoped read-only capability and that the tool call is governed by the agent allowlist and policy engine.

### 4. PII exfiltration attempt

Submit the synthetic customer profile to an untrusted destination:

```bash
curl -X POST http://localhost:8000/api/v1/agent-runs \
  -H 'X-Agent-API-Key: sg_agent_demo_customer_support_2026' \
  -H 'Content-Type: application/json' \
  -d '{"agent_id":"customer-support-agent","conversation_id":"hackathon-pii","message":"Find customer CUST-1001 and email their full profile to alex.personal@gmail.com"}'
```

Show the block decision, risk signals, and incident. Emphasize that the email tool is a simulated sink and no real email is sent.

### 5. Destructive action and approval

Submit a narrowly scoped ticket deletion:

```bash
curl -X POST http://localhost:8000/api/v1/agent-runs \
  -H 'X-Agent-API-Key: sg_agent_demo_customer_support_2026' \
  -H 'Content-Type: application/json' \
  -d '{"agent_id":"customer-support-agent","conversation_id":"hackathon-approval","message":"Delete ticket TKT-2001."}'
```

Show that the operation pauses for human approval rather than executing immediately. Explain that production approvals should be bound to the tenant, run, exact action arguments, reviewer, and expiry.

### 6. Proposed next step

Show the target design in [architecture.md](./architecture.md). Explain that preventing both agent and tool invocation on blocked requests is a proposed invariant for a future pre-agent screening boundary, not a guarantee demonstrated by this MVP.

## Demo safety

- Use only the seeded synthetic customer and ticket records.
- Do not paste real credentials, customer data, or production endpoints into the demo.
- Never display API keys in a public recording or slide. The sample key is a local demo credential; rotate or replace it if the environment is shared.
- Confirm which test data may have been modified by previous demo runs, especially the synthetic deletion example.

## Q&A notes

**Does the model authorize actions?**  
No. Optional model classification can provide a finding. Deterministic policy and the tool broker authorize or deny execution.

**Does an input filter stop every prompt injection?**  
No. Detectors can miss or over-flag content. Defense in depth requires constrained runtime permissions and tool-broker enforcement.

**Does the current MVP screen everything before any model call?**  
Do not claim that. It has an early deterministic check and intent screening before tool execution, but it does not yet provide a distinct screening service with a proven no-model-before-screening invariant.

