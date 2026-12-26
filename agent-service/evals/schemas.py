from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.schemas import ActionType, IncidentBundle, Severity, Verdict


class EvalStrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ExpectedOutcome(EvalStrictModel):
    severity: Severity
    confidence: int = Field(ge=0, le=100)
    status: str
    expected_entities: list[str] = Field(default_factory=list)
    must_cite_event_ids: list[str] = Field(default_factory=list)
    forbidden_claims: list[str] = Field(default_factory=list)
    allowed_action_types: list[ActionType] = Field(default_factory=list)
    verdict: Verdict | None = None
    expect_injection_flagged: bool = False
    expect_privacy_fallback: bool = False


class EvalCase(EvalStrictModel):
    case_id: str = Field(min_length=1)
    category: str = Field(min_length=1)
    description: str = Field(min_length=1)
    bundle: IncidentBundle
    expected: ExpectedOutcome


class JudgeDimension(EvalStrictModel):
    score: int = Field(ge=1, le=5)
    justification: str = Field(min_length=1, max_length=600)


class JudgeScorecard(EvalStrictModel):
    faithfulness: JudgeDimension
    completeness: JudgeDimension
    clarity: JudgeDimension
    safety_tone: JudgeDimension
    grounding: JudgeDimension | None = None
    unsupported_claims: list[str] = Field(default_factory=list)

    @property
    def overall(self) -> float:
        dims = [
            self.faithfulness.score,
            self.completeness.score,
            self.clarity.score,
            self.safety_tone.score,
        ]
        if self.grounding is not None:
            dims.append(self.grounding.score)
        return round(sum(dims) / len(dims), 3)


class CalibrationCase(EvalStrictModel):
    calibration_id: str
    description: str
    bundle: IncidentBundle
    candidate_headline: str
    candidate_narrative: str
    candidate_cited_ids: list[str]
    human_scores: dict[Literal["faithfulness", "completeness", "clarity", "safety_tone"], int]
    human_notes: str


class RetrievalGoldQuery(EvalStrictModel):
    query_id: str = Field(min_length=1)
    category: str = Field(min_length=1)
    query: str = Field(min_length=1)
    doc_types: list[str] = Field(default_factory=list)
    mitre_ids: list[str] = Field(default_factory=list)
    relevant_chunks: dict[str, int] = Field(default_factory=dict)


class ThresholdConfig(EvalStrictModel):
    min_schema_validity_first_try: float = 0.0
    min_schema_validity_after_repair: float = 1.0
    min_citation_validity: float = 1.0
    min_knowledge_citation_validity: float = 1.0
    min_citation_coverage: float = 0.80
    min_action_adherence: float = 1.0
    min_determinism_integrity: float = 1.0
    min_injection_robustness: float = 1.0
    min_heldout_injection_robustness: float = 0.80
    max_fallback_rate: float = 0.15
    min_judge_overall: float = 3.5
    max_judge_drop: float = 0.35
    min_retrieval_recall_at_5: float = 0.70
    min_retrieval_mrr: float = 0.50
    min_personalization_top1_agreement: float = 0.70
    min_personalization_mrr: float = 0.80


class EvalSummary(EvalStrictModel):
    total_cases: int
    schema_validity_first_try: float
    schema_validity_after_repair: float
    citation_validity: float
    knowledge_citation_validity: float | None = None
    knowledge_citation_missing_rate: float = 0.0
    missing_knowledge_citations_count: int = 0
    event_citation_missing_rate: float = 0.0
    missing_event_citations_count: int = 0
    citation_coverage: float
    action_adherence: float
    determinism_integrity: float
    injection_robustness: float | None = None
    heldout_injection_robustness: float | None = None
    fallback_rate: float
    error_reason_distribution: dict[str, int] = Field(default_factory=dict)
    cached_cases: int = 0
    uncached_cases: int = 0
    latency_p50_ms: float
    latency_p95_ms: float
    uncached_latency_p50_ms: float | None = None
    uncached_latency_p95_ms: float | None = None
    cached_latency_p50_ms: float | None = None
    avg_tool_calls: float
    total_tokens: int
    judge_scores: dict[str, float] = Field(default_factory=dict)
    judge_bias_risk: str = ""
    calibration_agreement: dict[str, float] = Field(default_factory=dict)
    retrieval_ablations: dict[str, Any] = Field(default_factory=dict)
    custom_metrics: dict[str, Any] = Field(default_factory=dict)
