"""Runtime settings, loaded from environment variables (see .env.example)."""

from __future__ import annotations

import json
from functools import lru_cache
from typing import Annotated, Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+asyncpg://tripwire:tripwire@localhost:5432/tripwire"
    redis_url: str = "redis://localhost:6379/0"

    tripwire_policy_path: str = "policies/demo.yaml"
    tripwire_classifier_dir: str = "models/injection-classifier"
    tripwire_llm_judge_enabled: bool = False
    tripwire_llm_judge_model: str = ""  # required when the judge is enabled
    tripwire_llm_judge_timeout_s: float = 5.0
    tripwire_pii_mode: Literal["patterns", "ner", "off"] = "patterns"
    tripwire_classifier_threads: int = 2  # onnxruntime intra_op_num_threads
    tripwire_mode: Literal["enforce", "shadow"] = "enforce"
    # Deployment environment. production: new keys default to MCP session scope
    # `header`, and `key` scope is refused unless forced (docs/mcp.md#sessions).
    tripwire_env: Literal["development", "production"] = "development"

    # MCP proxy (docs/mcp.md)
    tripwire_mcp_upstreams: str = "mcp/upstreams.yaml"
    tripwire_approval_timeout_s: float = 120.0
    # Host/Origin allow-lists for /v1/mcp (DNS-rebinding protection of the SDK).
    tripwire_mcp_allowed_hosts: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["localhost:*", "127.0.0.1:*", "[::1]:*", "gateway:*"]
    )
    tripwire_mcp_allowed_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["http://localhost:*", "http://127.0.0.1:*", "http://[::1]:*"]
    )

    jwt_secret: SecretStr = SecretStr("change-me")
    admin_email: str = ""
    admin_password: SecretStr = SecretStr("")
    demo_readonly_password: SecretStr = SecretStr("")

    cors_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["http://localhost:3000"]
    )

    playground_provider: Literal["anthropic", "openai"] = "anthropic"
    playground_model: str = ""
    playground_daily_run_cap: int = 50  # live (real-model) runs per UTC day, all visitors
    playground_ip_hourly_limit: int = 5
    playground_max_steps: int = 8
    playground_max_output_tokens: int = 4000  # per run and side
    playground_max_concurrent: int = 4
    # The playground always runs under this policy, whatever the active policy is.
    playground_policy_path: str = "policies/demo.yaml"
    # Proxies you run in front of the gateway. 0: the client IP is the TCP peer.
    # N: the client IP is the address the outermost of your N proxies appended to
    # X-Forwarded-For (the N-th entry from the right); entries to its left were
    # sent by the client and are ignored, so they cannot be spoofed.
    tripwire_trusted_proxy_hops: int = Field(default=0, ge=0, le=10)
    # Deprecated: same as TRIPWIRE_TRUSTED_PROXY_HOPS=1 when the hops are not set.
    playground_trust_forwarded: bool = False
    # Requests per minute per client IP on routes that need no API key or sign-in
    # (playground, /v1/auth). 0 turns the limit off.
    tripwire_public_rate_limit_per_min: int = Field(default=120, ge=0)

    anthropic_api_key: SecretStr = SecretStr("")
    openai_api_key: SecretStr = SecretStr("")

    otel_exporter_otlp_endpoint: str = ""
    log_level: str = "INFO"
    log_json: bool = True

    @property
    def proxy_hops(self) -> int:
        if self.tripwire_trusted_proxy_hops:
            return self.tripwire_trusted_proxy_hops
        return 1 if self.playground_trust_forwarded else 0

    @field_validator(
        "cors_origins", "tripwire_mcp_allowed_hosts", "tripwire_mcp_allowed_origins", mode="before"
    )
    @classmethod
    def _split_origins(cls, v: object) -> object:
        """Comma-separated (`a,b`) or JSON (`["a","b"]`) lists from the environment."""
        if isinstance(v, str):
            if v.strip().startswith("["):
                return json.loads(v)
            return [o.strip() for o in v.split(",") if o.strip()]
        return v


@lru_cache
def get_settings() -> Settings:
    return Settings()
