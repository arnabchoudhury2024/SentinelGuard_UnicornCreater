from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
    app_name: str = "SentinelGuard"
    app_env: str = "development"
    debug: bool = True
    api_v1_prefix: str = "/api/v1"
    secret_key: str = "replace-this-for-local-development"
    database_url: str = "sqlite:///./data/sentinelguard.db"
    openai_api_key: str = ""
    openai_model: str = "gpt-4o-mini"
    llm_detection_enabled: bool = False
    llm_intent_enabled: bool = True
    llm_request_timeout_seconds: int = 8
    presidio_enabled: bool = True
    cors_origins: str = "http://localhost:5173"
    demo_mode: bool = True
    demo_admin_email: str = "admin@sentinelguard.local"
    demo_admin_password: str = "change-me"
    agent_api_key_prefix: str = "sg_agent_"
    approval_ttl_minutes: int = 15
    rate_limit_per_minute: int = 60


settings = Settings()
