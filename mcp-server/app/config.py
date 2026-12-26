from __future__ import annotations

from functools import lru_cache

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class MCPSettings(BaseSettings):
    """Runtime settings for the TriageIQ MCP server (holds zero database credentials)."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    triageiq_web_url: str = Field(default="http://127.0.0.1:3000", alias="TRIAGEIQ_WEB_URL")
    triageiq_agent_url: str = Field(default="", alias="TRIAGEIQ_AGENT_URL")
    agent_service_token: str = Field(default="", alias="AGENT_SERVICE_TOKEN")
    mcp_server_token: str = Field(default="", alias="MCP_SERVER_TOKEN")
    triageiq_default_session: str = Field(
        default="demo-mcp-default", alias="TRIAGEIQ_DEFAULT_SESSION"
    )
    live_mode_enabled: bool = Field(default=False, alias="LIVE_MODE_ENABLED")
    mcp_mask_usernames: bool = Field(default=True, alias="MCP_MASK_USERNAMES")
    mcp_rate_limit_per_min: int = Field(default=60, alias="MCP_RATE_LIMIT_PER_MIN")
    mcp_request_timeout_s: float = Field(default=15.0, alias="MCP_REQUEST_TIMEOUT_S")
    mcp_max_response_chars: int = Field(default=24000, alias="MCP_MAX_RESPONSE_CHARS")

    @field_validator("triageiq_web_url", "triageiq_agent_url", mode="before")
    @classmethod
    def _strip_trailing_slash(cls, v: str) -> str:
        return v.strip().rstrip("/") if isinstance(v, str) else v


@lru_cache(maxsize=1)
def get_mcp_settings() -> MCPSettings:
    return MCPSettings()
