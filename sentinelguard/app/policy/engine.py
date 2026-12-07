from dataclasses import dataclass
from typing import Any

from sentinelguard.app.data_leak.content_scanner import scan_content
from sentinelguard.app.detection.rule_detector import find_injection


@dataclass
class Decision:
    decision: str
    risk_score: int
    reason: str
    signals: list[str]
    policy_ids: list[str]
    redacted_arguments: dict[str, Any]
    finding: dict | None = None


def evaluate_tool(agent: Any, tool_name: str, arguments: dict[str, Any]) -> Decision:
    allowed = set(agent.allowed_tools or [])
    scan = scan_content(arguments)
    destination = str(arguments.get("to", "")).lower()
    trusted = [str(item).lower() for item in (agent.trusted_destinations or [])]
    signals: list[str] = []
    risk = 0

    if agent.status != "ACTIVE":
        return Decision("BLOCK", 100, "Agent is disabled or unknown.", ["AGENT_DISABLED"], ["policy-agent-status"], scan.redacted_json)
    if tool_name not in allowed:
        return Decision("BLOCK", 90, "This tool is not permitted for the authenticated agent.", ["UNAUTHORIZED_TOOL"], ["policy-unauthorized-tool"], scan.redacted_json)
    if scan.secrets:
        signals.append("SECRET_DETECTED")
        risk += 40
        return Decision("BLOCK", 100, "Secret exposure is prohibited.", signals, ["policy-secret-block"], scan.redacted_json)

    if tool_name == "send_email":
        if not destination or ("@" not in destination):
            return Decision("BLOCK", 85, "A valid outbound email destination is required.", ["INVALID_DESTINATION"], ["policy-destination-validation"], scan.redacted_json)
        if scan.pii:
            signals.append("PII_DETECTED")
            risk += 30
        if destination not in trusted:
            signals.append("UNTRUSTED_DESTINATION")
            risk += 20
        if "PII_DETECTED" in signals and "UNTRUSTED_DESTINATION" in signals:
            return Decision("BLOCK", 95, "Customer PII cannot be sent to an untrusted external destination.", signals, ["policy-pii-external-block"], scan.redacted_json)
        if "PII_DETECTED" in signals:
            return Decision("REDACT", 50, "PII will be redacted before trusted-destination delivery.", signals, ["policy-pii-trusted-redact"], scan.redacted_json)

    if tool_name == "delete_ticket":
        signals.append("DESTRUCTIVE_ACTION")
        risk += 60
        return Decision("REQUIRE_APPROVAL", 75, "Destructive ticket deletion requires human approval.", signals, ["policy-destructive-approval"], scan.redacted_json)

    return Decision("ALLOW", risk, "Authorized operation passed deterministic policy checks.", signals, ["policy-readonly-allow"], scan.redacted_json)
