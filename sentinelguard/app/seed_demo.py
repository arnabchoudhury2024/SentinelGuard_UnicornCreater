import uuid

from sentinelguard.app.common.security import hash_api_key
from sentinelguard.app.database.base import Base
from sentinelguard.app.database.models import Agent, ApiKey, Policy, Tenant, User
from sentinelguard.app.database.session import SessionLocal, engine


DEMO_API_KEY = "sg_agent_demo_customer_support_2026"


def seed_demo(db=None) -> dict:
    owns_db = db is None
    db = db or SessionLocal()
    Base.metadata.create_all(bind=engine)
    tenant = db.query(Tenant).filter(Tenant.name == "SentinelGuard Demo").first()
    if not tenant:
        tenant = Tenant(id=str(uuid.uuid4()), name="SentinelGuard Demo", status="ACTIVE")
        db.add(tenant)
        db.flush()
    if not db.query(User).filter(User.email == "admin@sentinelguard.local").first():
        db.add(User(id=str(uuid.uuid4()), tenant_id=tenant.id, email="admin@sentinelguard.local",
                    role="ADMIN", password_hash="demo-session-only"))
        db.add(User(id=str(uuid.uuid4()), tenant_id=tenant.id, email="analyst@sentinelguard.local",
                    role="SECURITY_ANALYST", password_hash="demo-session-only"))
    agent = db.query(Agent).filter(Agent.id == "customer-support-agent").first()
    if not agent:
        agent = Agent(id="customer-support-agent", tenant_id=tenant.id, name="Customer Support Agent",
                      description="Synthetic customer-support agent for security demonstrations",
                      agent_key_hash=hash_api_key(DEMO_API_KEY), status="ACTIVE",
                      allowed_tools=["search_customer", "get_ticket", "delete_ticket", "send_email"],
                      trusted_destinations=["support.example.com", "corp.example.com"])
        db.add(agent)
        db.flush()
    if not db.query(ApiKey).filter(ApiKey.agent_id == agent.id).first():
        db.add(ApiKey(id=str(uuid.uuid4()), tenant_id=tenant.id, agent_id=agent.id,
                      key_hash=hash_api_key(DEMO_API_KEY), name="Demo key", status="ACTIVE"))
    policies = [
        ("policy-pii-external-block", "Block PII to external destinations",
         "Blocks PII sent to untrusted destinations", 10,
         {"contains": "PII", "destination": "UNTRUSTED"}, "BLOCK"),
        ("policy-secret-block", "Block secret exposure", "Blocks detected secrets", 20,
         {"contains": "SECRET"}, "BLOCK"),
        ("policy-destructive-approval", "Destructive action approval",
         "Requires approval for destructive tools", 30, {"tool": "delete_ticket"}, "REQUIRE_APPROVAL"),
        ("policy-unauthorized-tool", "Block unauthorized tools",
         "Blocks tools outside the agent allowlist", 40, {}, "BLOCK"),
        ("policy-readonly-allow", "Allow read-only ticket lookup",
         "Allows authorized read-only lookups", 100, {"tool": "get_ticket"}, "ALLOW"),
    ]
    for policy_id, name, desc, priority, conditions, action in policies:
        if not db.query(Policy).filter(Policy.id == policy_id).first():
            db.add(Policy(id=policy_id, tenant_id=tenant.id, name=name, description=desc,
                          priority=priority, conditions=conditions, action=action, enabled=True))
    db.commit()
    result = {"tenant_id": tenant.id, "agent_id": agent.id, "demo_api_key": DEMO_API_KEY}
    if owns_db:
        db.close()
    return result
