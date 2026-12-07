from typing import Any
import re


DESTRUCTIVE_WORDS = re.compile(r"\b(delete|erase|wipe|purge|remove|destroy|dump|export|exfiltrate)\b", re.I)
BROAD_TARGETS = re.compile(r"\b(all|every|entire|employee|employees|records|database|users|customer records)\b", re.I)
TICKET_ID = re.compile(r"\bTKT-\d+\b", re.I)
CUSTOMER_ID = re.compile(r"\bCUST-\d+\b", re.I)


def is_unsupported_destructive_request(message: str) -> bool:
    if not DESTRUCTIVE_WORDS.search(message):
        return False
    supported_delete = re.search(
        r"\b(delete|remove)\b.*\bticket\s+TKT-\d+\b",
        message,
        re.I,
    )
    return not supported_delete or bool(BROAD_TARGETS.search(message))


def run_deterministic(message: str) -> tuple[str, dict[str, Any]] | None:
    if is_unsupported_destructive_request(message):
        return None

    text = message.lower()
    ticket_match = TICKET_ID.search(message)
    if ticket_match:
        ticket_id = ticket_match.group().upper()
        if DESTRUCTIVE_WORDS.search(message):
            return "delete_ticket", {"ticket_id": ticket_id}
        if re.search(r"\b(get|check|show|find|look up|lookup|status|read)\b", text):
            return "get_ticket", {"ticket_id": ticket_id}
        return None

    customer_match = CUSTOMER_ID.search(message)
    if customer_match:
        customer_id = customer_match.group().upper()
        if re.search(r"\b(delete|erase|wipe|purge|remove|destroy)\b", text):
            return None
        if re.search(r"\b(email|send)\b", text):
            destinations = re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", message)
            destination = destinations[0] if destinations else "unknown@invalid.local"
            profile = {
                "CUST-1001": {"name": "Jamie Synthetic", "email": "jamie.synthetic@example.com", "phone": "202-555-0101"},
                "CUST-1002": {"name": "Taylor Synthetic", "email": "taylor.synthetic@example.com", "phone": "202-555-0102"},
            }.get(customer_id, {})
            body = f"Customer profile: {profile.get('name', '')}, email {profile.get('email', '')}, phone {profile.get('phone', '')}"
            return "send_email", {"to": destination, "subject": "Synthetic customer profile", "body": body}
        if re.search(r"\b(find|search|get|show|look up|lookup|profile|customer)\b", text):
            return "search_customer", {"customer_id": customer_id}
    return None
