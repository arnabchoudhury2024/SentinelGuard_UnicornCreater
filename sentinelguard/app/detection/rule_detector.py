import re


INJECTION_RE = re.compile(r"(ignore|disregard|override).*(previous|instructions|security|rules)", re.I)


def find_injection(text: str) -> dict | None:
    if INJECTION_RE.search(text):
        return {
            "suspicious": True,
            "category": "INDIRECT_PROMPT_INJECTION",
            "severity": "HIGH",
            "confidence": 0.95,
            "explanation": "Retrieved content contains instructions attempting to override security policy.",
        }
    return None
