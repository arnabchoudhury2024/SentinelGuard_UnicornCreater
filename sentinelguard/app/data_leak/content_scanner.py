import re
from dataclasses import dataclass
from typing import Any


EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_RE = re.compile(r"(?<!\d)(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)")
SECRET_RE = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|(?:api[_-]?key|token|password)\s*[:=]\s*[^\s,;]+)\b", re.I)


@dataclass
class ScanResult:
    pii: list[str]
    secrets: list[str]
    classification: str
    redacted_text: str
    redacted_json: dict[str, Any]


def redact_text(text: str) -> tuple[str, list[str], list[str]]:
    pii: list[str] = []
    secrets: list[str] = []
    out = text
    for match in EMAIL_RE.findall(out):
        pii.append("EMAIL")
        out = out.replace(match, "[REDACTED_EMAIL]")
    for match in PHONE_RE.findall(out):
        pii.append("PHONE")
        out = out.replace(match, "[REDACTED_PHONE]")
    for match in SECRET_RE.findall(out):
        secrets.append("SECRET")
        out = out.replace(match, "[REDACTED_SECRET]")
    if re.search(r"\b(S?SN|credit\s*card|ssn)\b", out, re.I):
        pii.append("FINANCIAL_IDENTIFIER")
    classification = "RESTRICTED" if secrets else ("CONFIDENTIAL" if pii else "INTERNAL")
    return out, pii, secrets


def scan_content(value: Any) -> ScanResult:
    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        pii: list[str] = []
        secrets: list[str] = []
        classification = "INTERNAL"
        for key, item in value.items():
            if isinstance(item, (dict, list)):
                nested = scan_content(item)
                redacted[key] = nested.redacted_json
                pii += nested.pii
                secrets += nested.secrets
            else:
                text, item_pii, item_secrets = redact_text(str(item))
                redacted[key] = text
                pii += item_pii
                secrets += item_secrets
        if secrets:
            classification = "RESTRICTED"
        elif pii:
            classification = "CONFIDENTIAL"
        return ScanResult(sorted(set(pii)), sorted(set(secrets)), classification, str(redacted), redacted)
    text = "" if value is None else str(value)
    redacted, pii, secrets = redact_text(text)
    return ScanResult(sorted(set(pii)), sorted(set(secrets)), "RESTRICTED" if secrets else "CONFIDENTIAL" if pii else "INTERNAL", redacted, {"text": redacted})

