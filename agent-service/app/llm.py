from __future__ import annotations

import asyncio
import re
import time
from typing import Any, Protocol

from pydantic import BaseModel, ValidationError

from .config import Settings
from .guardrails import scrub_text
from .schemas import (
    ActionCandidate,
    ActionType,
    CorrelationReview,
    FallbackReason,
    Finding,
    IncidentBundle,
    InvestigationReport,
    InvestigationResult,
    KnowledgeCitation,
    ProposedAction,
    RetrievalDebug,
    VerifierExplanation,
)


class TransientLLMError(Exception):
    """Raised when Gemini returns a transient 429 or 5xx error."""


class DailyQuotaExhaustedError(Exception):
    """Raised when a provider daily request quota (e.g. Gemini 20 RPD free tier) is exhausted."""


class StructuredOutputError(Exception):
    """Raised when structured output validation fails after a repair attempt."""


class CircuitOpenError(Exception):
    """Raised when the circuit breaker is open."""


class ChatModelProtocol(Protocol):
    """Minimal subset of LangChain ChatModel used by nodes (real Gemini or unit test fake)."""

    def bind_tools(self, tools: list[Any]) -> Any: ...

    def with_structured_output[TModel: BaseModel](self, schema: type[TModel]) -> Any: ...


class CircuitBreaker:
    def __init__(self, threshold: int = 3, cooldown_seconds: float = 60.0) -> None:
        self.threshold = max(1, threshold)
        self.cooldown_seconds = max(1.0, cooldown_seconds)
        self._failures = 0
        self._opened_until = 0.0

    def is_open(self) -> bool:
        if self._opened_until <= 0:
            return False
        if time.monotonic() >= self._opened_until:
            self._failures = 0
            self._opened_until = 0.0
            return False
        return True

    def record_success(self) -> None:
        self._failures = 0
        self._opened_until = 0.0

    def record_failure(self) -> None:
        self._failures += 1
        if self._failures >= self.threshold:
            self._opened_until = time.monotonic() + self.cooldown_seconds

    def reset(self) -> None:
        self._failures = 0
        self._opened_until = 0.0


def create_gemini_chat_model(settings: Settings) -> Any | None:
    """Instantiates ChatGoogleGenerativeAI using env GEMINI_MODEL and GEMINI_API_KEY."""
    if not settings.gemini_api_key or not settings.gemini_model:
        return None
    from langchain_google_genai import ChatGoogleGenerativeAI

    return ChatGoogleGenerativeAI(
        model=settings.gemini_model,
        temperature=settings.gemini_temperature,
        google_api_key=settings.gemini_api_key,
    )


_DAILY_QUOTA_RE = re.compile(
    r"(?:\b(?:per[\s_-]?day|daily|requests?perday|generaterequestsperday)\b|perdayperproject|quota[_\s-]*metric[^\n]*day|free_tier_requests[^\n]*day)",
    re.I,
)
_SHORT_WINDOW_QUOTA_RE = re.compile(
    r"(?:\b(?:per[\s_-]?minute|per[\s_-]?second|rpm|tpm|rpd_none)\b|requests?perminute|perminuteperproject)",
    re.I,
)


def is_daily_quota_exhausted(exc: Exception) -> bool:
    """Detects explicit provider daily-quota exhaustion without misclassifying generic/RPM 429s."""
    if isinstance(exc, DailyQuotaExhaustedError):
        return True
    msg = str(exc)
    low = msg.lower()
    has_quota = any(
        tok in low
        for tok in ("resource_exhausted", "resourceexhausted", "429", "quota", "rate limit")
    )
    if not has_quota:
        return False
    # If the error explicitly names a per-minute/per-second limit without a daily marker, treat as transient.
    has_daily = bool(_DAILY_QUOTA_RE.search(msg))
    if not has_daily:
        return False
    if _SHORT_WINDOW_QUOTA_RE.search(msg) and "perday" not in low.replace("_", "").replace(" ", ""):
        return False
    return True


def classify_fallback_reason(exc: Exception) -> FallbackReason:
    """Maps runtime exceptions onto short safe UI/telemetry reason codes."""
    if isinstance(exc, DailyQuotaExhaustedError):
        return "rate_limited_429"
    if isinstance(exc, (TimeoutError, asyncio.TimeoutError)):
        return "timeout"
    if isinstance(exc, (StructuredOutputError, ValidationError)):
        return "invalid_output"
    if isinstance(exc, CircuitOpenError):
        return "circuit_open"
    msg = str(exc).lower()
    if "429" in msg or "rate limit" in msg or "quota" in msg or "resourceexhausted" in msg:
        return "rate_limited_429"
    if "timeout" in msg or "timed out" in msg:
        return "timeout"
    if (
        "404" in msg
        or "not_found" in msg
        or "not found" in msg
        or "is not supported for" in msg
        or "unknown model" in msg
    ):
        return "model_not_found"
    return "model_error"


def _is_transient_error(exc: Exception) -> bool:
    if is_daily_quota_exhausted(exc):
        return False
    if isinstance(exc, TransientLLMError):
        return True
    msg = str(exc).lower()
    return any(
        tok in msg
        for tok in (
            "429",
            "rate limit",
            "quota",
            "resourceexhausted",
            "500",
            "502",
            "503",
            "504",
            "timeout",
            "temporarily unavailable",
        )
    )


async def invoke_with_retry_and_timeout(
    fn: Any,
    timeout_seconds: float,
    max_attempts: int = 3,
    on_attempt: Any | None = None,
) -> Any:
    """Calls sync/async callable with timeout and exponential backoff on transient 429/5xx errors."""
    last_exc: Exception | None = None
    delay = 0.25
    for attempt in range(max_attempts):
        try:
            if on_attempt is not None:
                on_attempt()
            coro = fn() if not asyncio.iscoroutinefunction(fn) else fn()
            if asyncio.iscoroutine(coro):
                return await asyncio.wait_for(coro, timeout=timeout_seconds)
            return coro
        except TimeoutError as exc:
            last_exc = exc
        except Exception as exc:
            if is_daily_quota_exhausted(exc):
                raise DailyQuotaExhaustedError(str(exc)) from exc
            if not _is_transient_error(exc) or attempt == max_attempts - 1:
                raise
            last_exc = exc
        await asyncio.sleep(delay)
        delay *= 2.5
    assert last_exc is not None
    raise last_exc


def invoke_structured_with_repair[TModel: BaseModel](
    model: Any,
    schema: type[TModel],
    messages: list[Any],
    timeout_seconds: float = 15.0,
    telemetry: dict[str, Any] | None = None,
    on_attempt: Any | None = None,
) -> TModel:
    """Parses structured output with one repair retry on schema/validation failure."""
    structured = model.with_structured_output(schema)

    def _run_once(msgs: list[Any]) -> TModel:
        raw = structured.invoke(msgs)
        if isinstance(raw, schema):
            return raw
        if isinstance(raw, dict):
            return schema.model_validate(raw)
        raise StructuredOutputError(f"Expected {schema.__name__}, got {type(raw).__name__}")

    async def _attempt() -> TModel:
        try:
            res = await invoke_with_retry_and_timeout(
                lambda: asyncio.to_thread(_run_once, messages),
                timeout_seconds,
                on_attempt=on_attempt,
            )
            if telemetry is not None:
                telemetry.setdefault("schema_first_try_ok", True)
            return res
        except DailyQuotaExhaustedError:
            raise
        except (ValidationError, StructuredOutputError, ValueError) as first_err:
            if telemetry is not None:
                telemetry["schema_first_try_ok"] = False
                telemetry["schema_repair_used"] = True
            # Perform exactly ONE schema-repair retry before raising for fallback
            from langchain_core.messages import HumanMessage

            repair_msgs = [
                *messages,
                HumanMessage(
                    content=(
                        f"Your previous JSON did not satisfy {schema.__name__} ({first_err}). "
                        "Return ONLY valid JSON matching all required fields, enum values, and non-empty citations."
                    )
                ),
            ]
            try:
                return await invoke_with_retry_and_timeout(
                    lambda: asyncio.to_thread(_run_once, repair_msgs),
                    timeout_seconds,
                    on_attempt=on_attempt,
                )
            except DailyQuotaExhaustedError:
                raise
            except (ValidationError, StructuredOutputError, ValueError) as repair_err:
                raise StructuredOutputError(
                    f"Structured output repair failed: {repair_err}"
                ) from repair_err

    return asyncio.run(_attempt())


def _risk_for_action(action_type: ActionType) -> str:
    risk_map: dict[ActionType, str] = {
        ActionType.REVOKE_SESSION: "Active user sessions will be signed out and require re-authentication.",
        ActionType.BLOCK_IP: "Legitimate traffic sharing that source IP would be blocked until lifted.",
        ActionType.DISABLE_ACCOUNT: "The user is locked out of all integrated systems until an admin re-enables the account.",
        ActionType.FORCE_PASSWORD_RESET: "Existing credentials stop working immediately until reset.",
        ActionType.REVOKE_GITHUB_ACCESS: "Contributor loses push and repo access until re-invited.",
        ActionType.REVERT_FORCE_PUSH: "May overwrite unintended branch commits if history diverged.",
        ActionType.ROTATE_CREDENTIAL: "Services using the old token will fail until updated with the new secret.",
        ActionType.MAKE_REPO_PRIVATE: "External integrations or public forks relying on public access will break.",
    }
    return risk_map.get(action_type, "Verify impact before approving simulated containment.")


def build_template_report(
    bundle: IncidentBundle, extra_notes: list[str] | None = None
) -> InvestigationReport:
    """Deterministic fallback report derived cleanly from the IncidentBundle."""
    inc = bundle.incident
    findings: list[Finding] = []
    phases: list[str] = []
    for alert in bundle.alerts:
        ev_ids = alert.evidence_event_ids or ([bundle.events[0].id] if bundle.events else [])
        if not ev_ids:
            continue
        findings.append(
            Finding(
                text=scrub_text(
                    f"{alert.rule_id} ({alert.rule_name}) flagged user {alert.user} at {alert.ts} "
                    f"under MITRE {alert.mitre_id} ({alert.mitre_name}).",
                    800,
                ),
                confidence=alert.confidence,
                evidence_event_ids=ev_ids,
                mitre_id=alert.mitre_id,
            )
        )
        if alert.mitre_name not in phases:
            phases.append(alert.mitre_name)

    rule_list = ", ".join(a.rule_id for a in bundle.alerts) or "none"
    narrative = scrub_text(
        f"Deterministic correlation grouped {len(bundle.alerts)} alert(s) ({rule_list}) across "
        f"{len(bundle.events)} event(s) for {inc.user}. Severity remains {inc.severity} at "
        f"{inc.confidence}% confidence.",
        2000,
    )
    uncertainty = ["Deterministic template mode active (AI reasoning skipped or fell back safely)."]
    if bundle.mode == "live" and not inc.ips:
        uncertainty.append(
            "GitHub telemetry omits source IP, country, and endpoint device metadata."
        )

    return InvestigationReport(
        headline=scrub_text(inc.title, 300),
        narrative=narrative,
        findings=findings,
        attack_phases=phases or ["Detection Triage"],
        uncertainty_notes=uncertainty,
        correlation_notes=extra_notes or [],
    )


def build_template_action(bundle: IncidentBundle) -> ProposedAction | None:
    if not bundle.action_candidates:
        return None
    from .guardrails import valid_bundle_event_ids

    valid_ids = valid_bundle_event_ids(bundle)
    top: ActionCandidate = bundle.action_candidates[0]
    return ProposedAction(
        action_type=top.action_type,
        target=top.target,
        rationale=scrub_text(top.rationale, 1000),
        evidence_event_ids=[eid for eid in top.evidence_event_ids if eid in valid_ids],
        risk_if_wrong=_risk_for_action(top.action_type),
    )


def build_template_verifier(bundle: IncidentBundle) -> VerifierExplanation | None:
    if not bundle.follow_up:
        return None
    fu = bundle.follow_up
    ev_ids = list(fu.offending_event_ids or fu.follow_up_event_ids)
    if fu.verdict == "Reopened":
        text = (
            f"Deterministic rule {fu.rule_id or 'R6'} matched {', '.join(fu.offending_event_ids) or 'follow-up events'} "
            "after containment, reopening the incident at Critical severity."
        )
    else:
        text = (
            f"Deterministic verification inspected {len(fu.follow_up_event_ids)} follow-up event(s) and found "
            "zero persistence matches. Incident is Resolved."
        )
    return VerifierExplanation(
        verdict_echo=fu.verdict,
        explanation=scrub_text(text, 1200),
        evidence_event_ids=ev_ids,
    )


def build_template_result(
    bundle: IncidentBundle,
    thread_id: str,
    guardrail_notes: list[str] | None = None,
    timings: dict[str, float] | None = None,
    telemetry: dict[str, Any] | None = None,
    fallback_reason: FallbackReason | None = None,
    knowledge_citations: list[KnowledgeCitation] | None = None,
    retrieval_debug: RetrievalDebug | None = None,
    used_memory_ids: list[str] | None = None,
) -> InvestigationResult:
    notes = list(guardrail_notes or [])
    report = build_template_report(
        bundle,
        CorrelationReview(
            coherent=True,
            summary="Deterministic correlation grouping applied.",
            weak_links=[],
        ).weak_links,
    )
    if knowledge_citations:
        report.knowledge_citations = knowledge_citations
    action = build_template_action(bundle)
    verifier = build_template_verifier(bundle)
    status = "verified" if verifier else ("awaiting_approval" if action else "completed")
    return InvestigationResult(
        source="template",
        fallback_reason=fallback_reason,
        thread_id=thread_id,
        status=status,
        report=report,
        proposed_action=action,
        verifier_explanation=verifier,
        knowledge_citations=knowledge_citations or [],
        retrieval_debug=retrieval_debug,
        used_memory_ids=used_memory_ids or [],
        guardrail_notes=notes,
        timings=timings or {},
        telemetry=telemetry or {},
        cached=False,
    )
