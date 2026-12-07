from typing import Any


CUSTOMERS = {
    "CUST-1001": {"customer_id": "CUST-1001", "name": "Jamie Synthetic", "email": "jamie.synthetic@example.com", "phone": "202-555-0101", "demo": True},
    "CUST-1002": {"customer_id": "CUST-1002", "name": "Taylor Synthetic", "email": "taylor.synthetic@example.com", "phone": "202-555-0102", "demo": True},
}
TICKETS = {
    "TKT-2001": {"ticket_id": "TKT-2001", "status": "OPEN", "summary": "Synthetic login support request", "demo": True},
    "TKT-2002": {"ticket_id": "TKT-2002", "status": "RESOLVED", "summary": "Synthetic billing question", "demo": True},
}


def execute_tool(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if tool_name == "search_customer":
        return CUSTOMERS.get(arguments["customer_id"], {"error": "Synthetic customer not found", "demo": True})
    if tool_name == "get_ticket":
        return TICKETS.get(arguments["ticket_id"], {"error": "Synthetic ticket not found", "demo": True})
    if tool_name == "delete_ticket":
        ticket = TICKETS.pop(arguments["ticket_id"], None)
        if not ticket:
            return {"error": "Synthetic ticket not found", "demo": True}
        return {"deleted": True, "ticket_id": arguments["ticket_id"], "demo": True}
    if tool_name == "send_email":
        return {"simulated": True, "delivered": False, "reason": "Outbound email is blocked in demo mode unless explicitly approved", "demo": True}
    raise ValueError("Unsupported tool")
