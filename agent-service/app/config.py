from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration for the AI Investigator service."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    gemini_api_key: str | None = Field(default=None, alias="GEMINI_API_KEY")
    # Unverified hardcoded defaults removed: callers must configure GEMINI_MODEL explicitly via env.
    gemini_model: str | None = Field(default=None, alias="GEMINI_MODEL")
    judge_model: str | None = Field(default=None, alias="JUDGE_MODEL")
    gemini_temperature: float = Field(default=0.2, alias="GEMINI_TEMPERATURE")
    agent_service_token: str = Field(default="", alias="AGENT_SERVICE_TOKEN")
    agent_timeout_seconds: float = Field(default=20.0, alias="AGENT_TIMEOUT_SECONDS")
    agent_max_requests_per_minute: int = Field(default=12, alias="AGENT_MAX_REQUESTS_PER_MINUTE")
    llm_allow_live_data: bool = Field(default=False, alias="LLM_ALLOW_LIVE_DATA")
    agent_checkpoint_db: str = Field(default="checkpoints.sqlite", alias="AGENT_CHECKPOINT_DB")
    agent_cache_ttl_seconds: int = Field(default=600, alias="AGENT_CACHE_TTL_SECONDS")
    agent_circuit_breaker_threshold: int = Field(default=3, alias="AGENT_CIRCUIT_BREAKER_THRESHOLD")
    agent_circuit_breaker_cooldown_seconds: int = Field(
        default=60,
        alias="AGENT_CIRCUIT_BREAKER_COOLDOWN_SECONDS",
    )
    agent_max_tool_iterations: int = Field(default=6, alias="AGENT_MAX_TOOL_ITERATIONS")

    # Phase 2 RAG configuration
    embedding_model: str = Field(default="gemini-embedding-001", alias="EMBEDDING_MODEL")
    embedding_dim: int = Field(default=768, alias="EMBEDDING_DIM")
    reranker: Literal["llm", "deterministic", "none"] = Field(
        default="deterministic", alias="RERANKER"
    )
    rag_top_k: int = Field(default=5, alias="RAG_TOP_K")
    rag_rrf_k: int = Field(default=60, alias="RAG_RRF_K")
    rag_memory_boost: float = Field(default=0.0025, ge=0.0, le=0.004, alias="RAG_MEMORY_BOOST")
    rag_enabled: bool = Field(default=True, alias="RAG_ENABLED")
    rag_index_dir: str = Field(default="kb_index", alias="RAG_INDEX_DIR")
    rag_embedding_cache_dir: str = Field(
        default=".cache/embeddings", alias="RAG_EMBEDDING_CACHE_DIR"
    )

    @field_validator("gemini_model", "judge_model", "gemini_api_key", mode="before")
    @classmethod
    def _empty_str_to_none(cls, value: str | None) -> str | None:
        if isinstance(value, str):
            stripped = value.strip()
            return stripped or None
        return value


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
