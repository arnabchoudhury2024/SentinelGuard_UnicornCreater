from dataclasses import dataclass

from fastapi import Header, HTTPException, Request
from sqlalchemy.orm import Session

from sentinelguard.app.common.security import verify_api_key
from sentinelguard.app.database.models import Agent, ApiKey, User


@dataclass
class Principal:
    tenant_id: str
    agent: Agent | None = None
    user: User | None = None
    role: str = "AGENT"


def dashboard_principal(db: Session, request: Request) -> Principal:
    role = request.headers.get("X-Demo-Role", "ADMIN").upper()
    if role not in {"ADMIN", "SECURITY_ANALYST", "VIEWER"}:
        role = "ADMIN"
    user = db.query(User).filter(User.email == "admin@sentinelguard.local").first()
    if not user:
        raise HTTPException(status_code=503, detail="Demo user is not seeded")
    return Principal(tenant_id=user.tenant_id, user=user, role=role)


def agent_principal(db: Session, x_agent_api_key: str | None, requested_agent_id: str) -> Principal:
    if not x_agent_api_key:
        raise HTTPException(status_code=401, detail="Agent API key is required")
    agent = db.query(Agent).filter(Agent.id == requested_agent_id).first()
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    valid = verify_api_key(x_agent_api_key, agent.agent_key_hash)
    if not valid:
        api_key = db.query(ApiKey).filter(ApiKey.agent_id == agent.id, ApiKey.status == "ACTIVE").all()
        valid = any(verify_api_key(x_agent_api_key, item.key_hash) for item in api_key)
    if not valid:
        raise HTTPException(status_code=401, detail="Invalid agent API key")
    if agent.status != "ACTIVE":
        raise HTTPException(status_code=403, detail="Agent is disabled")
    return Principal(tenant_id=agent.tenant_id, agent=agent)
