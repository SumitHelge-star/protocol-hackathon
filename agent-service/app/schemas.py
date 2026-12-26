from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ActionType(StrEnum):
    REVOKE_SESSION = "revoke_session"
    DISABLE_ACCOUNT = "disable_account"
    BLOCK_IP = "block_ip"
    FORCE_PASSWORD_RESET = "force_password_reset"
    REVOKE_GITHUB_ACCESS = "revoke_github_access"
    REVERT_FORCE_PUSH = "revert_force_push"
    ROTATE_CREDENTIAL = "rotate_credential"
    MAKE_REPO_PRIVATE = "make_repo_private"


Severity = Literal["Critical", "High", "Medium", "Low"]
AppMode = Literal["demo", "live"]
Verdict = Literal["Resolved", "Reopened"]
Decision = Literal["approve", "reject"]


class EventRef(StrictModel):
    id: str = Field(min_length=1, max_length=128)
    ts: str = Field(min_length=1, max_length=64)
    type: str = Field(min_length=1, max_length=64)
    user: str = Field(min_length=1, max_length=256)
    ip: str | None = Field(default=None, max_length=128)
    device: str | None = Field(default=None, max_length=256)
    resource: str | None = Field(default=None, max_length=512)
    country: str | None = Field(default=None, max_length=64)
    status: str | None = Field(default=None, max_length=128)


class AlertRef(StrictModel):
    id: str = Field(min_length=1, max_length=128)
    rule_id: str = Field(min_length=1, max_length=32)
    rule_name: str = Field(min_length=1, max_length=256)
    severity: Severity
    confidence: int = Field(ge=0, le=100)
    mitre_id: str = Field(min_length=1, max_length=32)
    mitre_name: str = Field(min_length=1, max_length=256)
    user: str = Field(min_length=1, max_length=256)
    ip: str | None = Field(default=None, max_length=128)
    device: str | None = Field(default=None, max_length=256)
    repo: str | None = Field(default=None, max_length=256)
    ts: str = Field(min_length=1, max_length=64)
    evidence_event_ids: list[str] = Field(default_factory=list)


class IncidentRef(StrictModel):
    id: str = Field(min_length=1, max_length=128)
    title: str = Field(min_length=1, max_length=512)
    severity: Severity
    confidence: int = Field(ge=0, le=100)
    status: str = Field(min_length=1, max_length=64)
    user: str = Field(min_length=1, max_length=256)
    ips: list[str] = Field(default_factory=list)
    devices: list[str] = Field(default_factory=list)
    repos: list[str] = Field(default_factory=list)
    started_at: str = Field(min_length=1, max_length=64)
    updated_at: str = Field(min_length=1, max_length=64)


class EntityBaseline(StrictModel):
    ips: list[str] = Field(default_factory=list)
    countries: list[str] = Field(default_factory=list)
    devices: list[str] = Field(default_factory=list)


class ActionCandidate(StrictModel):
    action_type: ActionType
    target: str = Field(min_length=1, max_length=256)
    title: str = Field(min_length=1, max_length=512)
    rationale: str = Field(min_length=1, max_length=1024)
    evidence_event_ids: list[str] = Field(default_factory=list)


class FollowUpContext(StrictModel):
    verdict: Verdict
    rule_id: str | None = Field(default=None, max_length=32)
    offending_event_ids: list[str] = Field(default_factory=list)
    follow_up_event_ids: list[str] = Field(default_factory=list)


class AnalystMemoryRef(StrictModel):
    id: str = Field(min_length=1, max_length=128)
    scope: Literal["user", "ip", "rule", "org"]
    key: str = Field(min_length=1, max_length=128)
    value: str = Field(min_length=1, max_length=500)
    created_at: str = Field(min_length=1, max_length=64)


class IncidentBundle(StrictModel):
    session_org: str = Field(min_length=1, max_length=128)
    mode: AppMode = "demo"
    pii_masked: bool = False
    incident: IncidentRef
    alerts: list[AlertRef] = Field(default_factory=list)
    events: list[EventRef] = Field(default_factory=list)
    baselines: dict[str, EntityBaseline] = Field(default_factory=dict)
    action_candidates: list[ActionCandidate] = Field(default_factory=list)
    follow_up: FollowUpContext | None = None
    analyst_notes: list[AnalystMemoryRef] = Field(default_factory=list)
    memory_terms: list[str] = Field(default_factory=list)


class Finding(StrictModel):
    text: str = Field(min_length=1, max_length=800)
    confidence: int = Field(ge=0, le=100)
    evidence_event_ids: list[str] = Field(min_length=1)
    mitre_id: str = Field(min_length=1, max_length=32)


class CorrelationReview(StrictModel):
    coherent: bool
    summary: str = Field(min_length=1, max_length=800)
    weak_links: list[str] = Field(default_factory=list)


KBDocType = Literal["attack_technique", "playbook", "past_incident"]
RetrievalReasonCode = Literal[
    "no_index",
    "embedding_error",
    "rerank_error",
    "retrieval_disabled",
]


class KnowledgeCitation(StrictModel):
    doc_id: str = Field(min_length=1, max_length=128)
    chunk_id: str = Field(min_length=1, max_length=160)
    title: str = Field(min_length=1, max_length=256)
    doc_type: KBDocType
    section: str = Field(default="overview", max_length=160)
    quote_span: str = Field(min_length=1, max_length=400)
    score: float = 0.0


class RetrievedChunkSummary(StrictModel):
    doc_id: str
    chunk_id: str
    title: str
    doc_type: KBDocType
    section: str
    snippet: str
    url: str | None = None
    bm25_score: float = 0.0
    vector_score: float = 0.0
    rrf_score: float = 0.0
    rerank_score: float | None = None
    tags: list[str] = Field(default_factory=list)
    mitre_ids: list[str] = Field(default_factory=list)


class RetrievalDebug(StrictModel):
    query: str = ""
    mode: Literal["hybrid_reranked", "hybrid", "keyword_only", "vector_only", "disabled"] = (
        "keyword_only"
    )
    reranker_used: str = "none"
    fallback_reason: RetrievalReasonCode | None = None
    embedding_cache_hit: bool = False
    memory_boost_applied: bool = False
    memory_boost_value: float = 0.0
    latency_ms: float = 0.0
    results: list[RetrievedChunkSummary] = Field(default_factory=list)
    tool_results: list[RetrievedChunkSummary] = Field(default_factory=list)
    all_chunk_ids: list[str] = Field(default_factory=list)


class KnowledgeSearchRequest(StrictModel):
    query: str = Field(min_length=1, max_length=512)
    doc_types: list[KBDocType] | None = None
    mitre_ids: list[str] | None = None
    top_k: int = Field(default=5, ge=1, le=20)
    ablation_mode: Literal["hybrid_reranked", "hybrid", "keyword_only", "vector_only"] | None = (
        None
    )


class KnowledgeSearchResponse(StrictModel):
    query: str
    mode: str
    reranker_used: str
    fallback_reason: RetrievalReasonCode | None = None
    embedding_cache_hit: bool = False
    memory_boost_applied: bool = False
    memory_boost_value: float = 0.0
    latency_ms: float = 0.0
    results: list[RetrievedChunkSummary] = Field(default_factory=list)


class InvestigationReport(StrictModel):
    headline: str = Field(min_length=1, max_length=300)
    narrative: str = Field(min_length=1, max_length=2000)
    findings: list[Finding] = Field(default_factory=list)
    attack_phases: list[str] = Field(default_factory=list)
    uncertainty_notes: list[str] = Field(default_factory=list)
    correlation_notes: list[str] = Field(default_factory=list)
    knowledge_citations: list[KnowledgeCitation] = Field(default_factory=list)


class ProposedAction(StrictModel):
    action_type: ActionType
    target: str = Field(min_length=1, max_length=256)
    rationale: str = Field(min_length=1, max_length=1000)
    evidence_event_ids: list[str] = Field(default_factory=list)
    risk_if_wrong: str = Field(min_length=1, max_length=500)


class VerifierExplanation(StrictModel):
    verdict_echo: Verdict
    explanation: str = Field(min_length=1, max_length=1200)
    evidence_event_ids: list[str] = Field(default_factory=list)


FallbackReason = Literal[
    "no_service_url",
    "service_unreachable",
    "timeout",
    "rate_limited_429",
    "model_error",
    "model_not_found",
    "model_not_configured",
    "invalid_output",
    "circuit_open",
    "llm_not_configured",
    "privacy_block",
]


class InvestigationResult(StrictModel):
    source: Literal["gemini", "template"]
    fallback_reason: FallbackReason | None = None
    thread_id: str = Field(min_length=1, max_length=256)
    status: Literal["awaiting_approval", "completed", "verified"]
    report: InvestigationReport
    proposed_action: ProposedAction | None = None
    verifier_explanation: VerifierExplanation | None = None
    knowledge_citations: list[KnowledgeCitation] = Field(default_factory=list)
    retrieval_debug: RetrievalDebug | None = None
    used_memory_ids: list[str] = Field(default_factory=list)
    guardrail_notes: list[str] = Field(default_factory=list)
    timings: dict[str, float] = Field(default_factory=dict)
    telemetry: dict[str, Any] = Field(default_factory=dict)
    cached: bool = False


class ResumeRequest(StrictModel):
    thread_id: str = Field(min_length=1, max_length=256)
    decision: Decision
    decided_by: str = Field(min_length=1, max_length=128)
    follow_up: FollowUpContext | None = None


class ResumeResponse(StrictModel):
    ok: bool
    thread_id: str
    status: str
    decision: Decision
    decided_by: str
    verifier_explanation: VerifierExplanation | None = None
    guardrail_notes: list[str] = Field(default_factory=list)


class HealthResponse(StrictModel):
    ok: bool
    model: str | None = None
    llm_configured: bool
    allow_live_data: bool
    error_code: str | None = None
    message: str | None = None
