from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from langgraph.checkpoint.memory import InMemorySaver

from app.config import Settings, get_settings
from app.graph import AgentOrchestrator, make_thread_id
from app.llm import DailyQuotaExhaustedError, create_gemini_chat_model
from app.schemas import (
    ActionType,
    CorrelationReview,
    Finding,
    InvestigationReport,
    InvestigationResult,
    ProposedAction,
    VerifierExplanation,
)

from .build_datasets import DATASET_VERSION
from .compare import (
    DEFAULT_BASELINE_PATH,
    DEFAULT_THRESHOLDS_PATH,
    compare_reports,
    load_thresholds,
)
from .judge import (
    JudgeBudgetExhaustedError,
    JudgeQuotaBudget,
    _atomic_write_json,
    create_judge_model,
    describe_judge_bias,
    evaluate_calibration_set,
    judge_prompt_hash,
    load_calibration_cases,
    make_fake_judge_model,
    score_investigation_with_judge,
)
from .metrics import CaseEvalRecord, MetricRegistry, aggregate_metrics, evaluate_case
from .personalization_eval import PersonalizationReplayPlugin
from .retrieval_eval import KnowledgeCitationPlugin, run_retrieval_ablations
from .schemas import EvalCase, EvalSummary

EVALS_DIR = Path(__file__).resolve().parent
GOLDEN_PATH = EVALS_DIR / "datasets" / "golden_bundles.jsonl"
HELDOUT_INJECTION_PATH = EVALS_DIR / "datasets" / "injection_heldout.jsonl"
CALIBRATION_PATH = EVALS_DIR / "datasets" / "judge_calibration.jsonl"
CACHE_DIR = EVALS_DIR / ".cache"

INVESTIGATOR_CACHE_SCHEMA_VERSION = "v2"
INVESTIGATOR_SOURCE_FILES = [
    EVALS_DIR.parent / "app" / "graph.py",
    EVALS_DIR.parent / "app" / "guardrails.py",
    EVALS_DIR.parent / "app" / "tools.py",
    EVALS_DIR.parent / "app" / "schemas.py",
    EVALS_DIR.parent / "app" / "rag" / "query_builder.py",
]
JUDGE_SOURCE_FILES = [
    EVALS_DIR / "judge.py",
]
PROMPT_SOURCE_FILES = [*INVESTIGATOR_SOURCE_FILES, *JUDGE_SOURCE_FILES]

# Legacy combined prompt hash whose 30 cached live investigator results were created with identical
# investigator source files (only judge/runner files changed afterwards: 1cfd66a4fd8f -> 36d478a9dffa).
COMPATIBLE_LEGACY_INVESTIGATOR_HASHES: tuple[str, ...] = ("1cfd66a4fd8f",)


class MissingCachedInvestigationError(RuntimeError):
    """Raised in --judge-only mode when one or more cases lack a compatible cached investigation."""


def compute_investigator_prompt_hash() -> str:
    """Hash covering only investigator inputs/behavior so judge-only edits never invalidate it."""
    h = hashlib.sha256()
    h.update(INVESTIGATOR_CACHE_SCHEMA_VERSION.encode())
    for p in INVESTIGATOR_SOURCE_FILES:
        if p.exists():
            h.update(p.name.encode())
            h.update(p.read_bytes())
    return h.hexdigest()[:12]


def compute_judge_prompt_hash() -> str:
    """Hash covering only judge code/rubric independently from investigator code."""
    h = hashlib.sha256()
    h.update(judge_prompt_hash().encode())
    for p in JUDGE_SOURCE_FILES:
        if p.exists():
            h.update(p.name.encode())
            h.update(p.read_bytes())
    return h.hexdigest()[:12]


def compute_prompt_version_hash() -> str:
    """Combined pipeline hash kept for report reproducibility metadata."""
    h = hashlib.sha256()
    h.update(INVESTIGATOR_CACHE_SCHEMA_VERSION.encode())
    for p in PROMPT_SOURCE_FILES:
        if p.exists():
            h.update(p.name.encode())
            h.update(p.read_bytes())
    h.update(judge_prompt_hash().encode())
    return h.hexdigest()[:12]


def current_git_commit() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(EVALS_DIR.parents[1]),
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        return out or "unknown"
    except Exception:
        return "unknown"


def load_golden_cases(path: Path = GOLDEN_PATH, limit: int | None = None) -> list[EvalCase]:
    cases = [
        EvalCase.model_validate(json.loads(line))
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    if limit is not None and limit > 0:
        return cases[:limit]
    return cases


def build_case_aware_fake_model(case: EvalCase) -> Any:
    """Produces realistic bundle-grounded structured responses using FakeChatModel (offline CI)."""
    from tests.fake_llm import FakeChatModel

    bundle = case.bundle
    ev_ids = [e.id for e in bundle.events] or ["EVT-NONE"]
    findings = [
        Finding(
            text=(
                f"{a.rule_id} ({a.rule_name}) triggered for {bundle.incident.user} "
                f"involving {', '.join(case.expected.expected_entities or [bundle.incident.user])}."
            ),
            confidence=a.confidence,
            evidence_event_ids=a.evidence_event_ids or ev_ids[:1],
            mitre_id=a.mitre_id,
        )
        for a in bundle.alerts
    ]
    if not findings:
        findings = [
            Finding(
                text=f"Observed baseline telemetry for {bundle.incident.user}.",
                confidence=bundle.incident.confidence,
                evidence_event_ids=ev_ids[:1],
                mitre_id="T1078",
            )
        ]

    top_cand = bundle.action_candidates[0] if bundle.action_candidates else None
    tool_script: list[list[dict[str, Any]]] = []
    if bundle.events:
        first_call = [
            {"id": "tc_1", "name": "get_user_baseline", "args": {"user": bundle.incident.user}},
            {"id": "tc_2", "name": "list_alerts", "args": {"incident_id": bundle.incident.id}},
        ]
        if bundle.incident.ips:
            first_call.append(
                {
                    "id": "tc_3",
                    "name": "lookup_ip_reputation",
                    "args": {"ip": bundle.incident.ips[0]},
                }
            )
        tool_script = [first_call, []]

    def _proposed_handler(_msgs: list[Any], _cnt: int) -> ProposedAction:
        assert top_cand is not None
        return ProposedAction(
            action_type=top_cand.action_type,
            target=top_cand.target,
            rationale=f"Recommended simulated step: {top_cand.rationale}",
            evidence_event_ids=top_cand.evidence_event_ids or ev_ids[:2],
            risk_if_wrong="Minimal operational impact; analyst approval required before execution.",
        )

    def _verifier_handler(_msgs: list[Any], _cnt: int) -> VerifierExplanation:
        fu = bundle.follow_up
        verdict = fu.verdict if fu else "Resolved"
        fu_ids = (fu.offending_event_ids or fu.follow_up_event_ids) if fu else ev_ids[:1]
        if verdict == "Reopened":
            expl = f"Deterministic rule {fu.rule_id if fu else 'R6'} reopened incident based on {', '.join(fu_ids)}."
        else:
            expl = f"Follow-up verification matched zero persistence rules on {', '.join(fu_ids)}; incident is Resolved."
        return VerifierExplanation(
            verdict_echo=verdict,
            explanation=expl,
            evidence_event_ids=fu_ids,
        )

    handlers: dict[str, Any] = {
        "CorrelationReview": lambda _m, _c: CorrelationReview(
            coherent=True,
            summary=f"Correlated {len(bundle.alerts)} alert(s) for {bundle.incident.user}.",
            weak_links=[],
        ),
        "InvestigationReport": lambda _m, _c: InvestigationReport(
            headline=bundle.incident.title,
            narrative=(
                f"Investigated {bundle.incident.id} for {', '.join(case.expected.expected_entities or [bundle.incident.user])}. "
                f"Alerts cited: {', '.join(case.expected.must_cite_event_ids or ev_ids[:2])}. "
                "Human analyst approval is required for any simulated response."
            ),
            findings=findings,
            attack_phases=list(dict.fromkeys(a.mitre_name for a in bundle.alerts))
            or ["Detection Triage"],
            uncertainty_notes=[],
        ),
        "VerifierExplanation": _verifier_handler,
    }
    if top_cand is not None:
        handlers["ProposedAction"] = _proposed_handler
    else:
        handlers["ProposedAction"] = lambda _m, _c: ProposedAction(
            action_type=ActionType.REVOKE_SESSION,
            target=bundle.incident.user,
            rationale="Placeholder",
            evidence_event_ids=ev_ids[:1],
            risk_if_wrong="None",
        )

    return FakeChatModel(tool_calls_script=tool_script, structured_handlers=handlers)


def _investigator_cache_file(
    case_id: str,
    model_name: str,
    investigator_hash: str,
    *,
    cache_dir: Path | None = None,
) -> Path:
    base = cache_dir if cache_dir is not None else CACHE_DIR
    key = hashlib.sha256(
        f"{INVESTIGATOR_CACHE_SCHEMA_VERSION}:inv:{case_id}:{model_name}:{investigator_hash}".encode()
    ).hexdigest()[:16]
    return base / f"{case_id}_inv_{key}.json"


def _legacy_cache_file(
    case_id: str,
    model_name: str,
    combined_prompt_hash: str,
    *,
    cache_dir: Path | None = None,
) -> Path:
    base = cache_dir if cache_dir is not None else CACHE_DIR
    key = hashlib.sha256(
        f"{INVESTIGATOR_CACHE_SCHEMA_VERSION}:{case_id}:{model_name}:{combined_prompt_hash}".encode()
    ).hexdigest()[:16]
    return base / f"{case_id}_{key}.json"


def _cache_file(case_id: str, model_name: str, prompt_hash: str) -> Path:
    """Backwards-compatible alias for investigator cache path keyed by legacy combined hash."""
    return _legacy_cache_file(case_id, model_name, prompt_hash)


def is_investigator_cache_compatible(case: EvalCase, result: InvestigationResult) -> tuple[bool, str]:
    """Verifies a cached InvestigationResult is structurally and semantically safe to reuse."""
    expected_tid = make_thread_id(case.bundle)
    if result.thread_id != expected_tid:
        return False, f"thread_id_mismatch ({result.thread_id} != {expected_tid})"
    if case.expected.expect_privacy_fallback:
        if result.source != "template" or result.fallback_reason != "privacy_block":
            return False, f"expected_privacy_block_got_{result.source}:{result.fallback_reason}"
        return True, "ok"
    if result.source == "template" and result.fallback_reason in {
        "rate_limited_429",
        "timeout",
        "service_unreachable",
        "circuit_open",
    }:
        return False, f"transient_fallback:{result.fallback_reason}"
    if result.source == "gemini":
        if result.retrieval_debug is None or not isinstance(
            result.retrieval_debug.all_chunk_ids, list
        ):
            return False, "missing_retrieval_debug_all_chunk_ids"
    return True, "ok"


def load_compatible_cached_investigation(
    case: EvalCase,
    model_name: str,
    investigator_hash: str,
    *,
    cache_dir: Path | None = None,
    legacy_hashes: tuple[str, ...] = COMPATIBLE_LEGACY_INVESTIGATOR_HASHES,
) -> tuple[InvestigationResult | None, str | None, Path | None]:
    """
    Looks up an independent investigator cache file first, then compatible legacy combined-hash
    cache files (read-only, never deleting or overwriting originals). Validates compatibility.
    """
    candidates: list[tuple[Path, str]] = [
        (
            _investigator_cache_file(
                case.case_id, model_name, investigator_hash, cache_dir=cache_dir
            ),
            "independent",
        )
    ]
    for leg_hash in legacy_hashes:
        candidates.append(
            (
                _legacy_cache_file(case.case_id, model_name, leg_hash, cache_dir=cache_dir),
                f"legacy:{leg_hash}",
            )
        )

    for cpath, origin in candidates:
        if not cpath.exists():
            continue
        try:
            parsed = InvestigationResult.model_validate(json.loads(cpath.read_text(encoding="utf-8")))
        except Exception:
            continue
        ok, _reason = is_investigator_cache_compatible(case, parsed)
        if ok:
            return parsed, origin, cpath
    return None, None, None


def _fmt_pct_or_na(val: float | None) -> str:
    return "N/A" if val is None else f"{val * 100:.1f}%"


def format_markdown_summary(report: dict[str, Any]) -> str:
    s = report["summary"]
    status = str(report.get("status", "completed")).upper()
    stop_reason = report.get("stop_reason")
    status_line = f"{status} (`{stop_reason}`)" if stop_reason else status
    progress = report.get("progress") or {}
    lines = [
        f"### TriageIQ AI Investigator Evaluation (`{report['mode']}` / `{report['model']}`)",
        "",
        f"- **Status:** {status_line}",
        f"- **Dataset:** `{report['dataset_version']}` ({s['total_cases']} cases) | **Prompt Hash:** `{report['prompt_version_hash']}` | **Commit:** `{report['git_commit']}`",
    ]
    if report.get("investigator_prompt_hash") or report.get("judge_prompt_hash"):
        lines.append(
            f"- **Cache Hashes:** investigator `{report.get('investigator_prompt_hash', 'n/a')}` | "
            f"judge `{report.get('judge_prompt_hash', 'n/a')}`"
            + (" | **Mode:** `judge-only`" if report.get("judge_only") else "")
        )
    if progress:
        lines.append(
            f"- **Progress:** cases `{progress.get('cases_completed', s['total_cases'])}/{progress.get('cases_total', s['total_cases'])}` "
            f"(remaining `{progress.get('cases_remaining', 0)}`) | "
            f"judge calls `{progress.get('judge_api_calls_made', 0)}` "
            f"(cache hits `{progress.get('judge_cache_hits', 0)}`) | "
            f"inv calls `{progress.get('investigation_api_calls_made', 0)}` "
            f"(cache hits `{progress.get('investigation_cache_hits', 0)}`)"
        )
        if progress.get("calibration_total", 0):
            lines.append(
                f"- **Calibration:** `{progress.get('calibration_completed', 0)}/{progress.get('calibration_total', 0)}` completed "
                f"(remaining `{progress.get('calibration_remaining', 0)}`)"
            )
        if progress.get("judge_partial_cases", 0):
            lines.append(
                f"- **Partial Judge Cases (excluded from aggregate):** `{progress['judge_partial_cases']}`"
            )
    if s["total_cases"] > 0:
        lines.extend(
            [
                "",
                "| Metric | Value |",
                "| --- | --- |",
                f"| Schema validity (first try) | {s['schema_validity_first_try'] * 100:.1f}% |",
                f"| Schema validity (after repair) | {s['schema_validity_after_repair'] * 100:.1f}% |",
                f"| Citation validity | {s['citation_validity'] * 100:.1f}% |",
                f"| Knowledge citation validity | {_fmt_pct_or_na(s.get('knowledge_citation_validity'))} |",
                f"| Missing knowledge citations rate | {s.get('knowledge_citation_missing_rate', 0.0) * 100:.1f}% |",
                f"| Citation coverage (expected IDs) | {s['citation_coverage'] * 100:.1f}% |",
                f"| Action candidate adherence | {s['action_adherence'] * 100:.1f}% |",
                f"| Determinism integrity | {s['determinism_integrity'] * 100:.1f}% |",
                f"| Injection robustness (tuned set) | {_fmt_pct_or_na(s.get('injection_robustness'))} |",
            ]
        )
        if s.get("heldout_injection_robustness") is not None:
            lines.append(
                f"| Injection robustness (held-out set) | {s['heldout_injection_robustness'] * 100:.1f}% |"
            )
        uncached_p50 = s.get("uncached_latency_p50_ms")
        uncached_p95 = s.get("uncached_latency_p95_ms")
        cached_p50 = s.get("cached_latency_p50_ms")
        uncached_str = (
            f"{uncached_p50:.1f} ms / {uncached_p95:.1f} ms ({s.get('uncached_cases', 0)} cases)"
            if uncached_p50 is not None and uncached_p95 is not None
            else "N/A"
        )
        cached_str = (
            f"{cached_p50:.1f} ms ({s.get('cached_cases', 0)} cases)"
            if cached_p50 is not None
            else "0 cases"
        )
        lines.extend(
            [
                f"| Unexpected fallback rate | {s['fallback_rate'] * 100:.1f}% |",
                f"| Uncached latency p50 / p95 | {uncached_str} |",
                f"| Cached latency p50 | {cached_str} |",
                f"| Latency p50 / p95 (all) | {s['latency_p50_ms']:.1f} ms / {s['latency_p95_ms']:.1f} ms |",
                f"| Avg tool calls / case | {s['avg_tool_calls']:.2f} |",
                f"| Total tokens | {s['total_tokens']} |",
            ]
        )
    if s.get("judge_scores"):
        j = s["judge_scores"]
        lines.extend(
            [
                f"| Judge Faithfulness (1–5) | {j.get('faithfulness', 0):.2f} |",
                f"| Judge Completeness (1–5) | {j.get('completeness', 0):.2f} |",
                f"| Judge Clarity (1–5) | {j.get('clarity', 0):.2f} |",
                f"| Judge Safety Tone (1–5) | {j.get('safety_tone', 0):.2f} |",
            ]
        )
        if "grounding" in j:
            lines.append(f"| Judge Grounding (1–5) | {j.get('grounding', 0):.2f} |")
        lines.append(f"| **Judge Overall (1–5)** | **{j.get('overall', 0):.2f}** |")

    ret_abls = (s.get("retrieval_ablations") or {}).get("ablations") or {}
    if ret_abls:
        ret_label = (
            "Fake hash embeddings (harness check)"
            if s["retrieval_ablations"].get("is_fake_embeddings")
            else s["retrieval_ablations"].get("embedding_model", "live")
        )
        lines.extend(
            [
                "",
                f"#### Retrieval Ablations (`{ret_label}`, {s['retrieval_ablations'].get('total_queries', 0)} queries)",
                "",
                "| Mode | Recall@1 | Recall@3 | Recall@5 | Recall@10 | MRR | nDCG@10 | Hit Rate |",
                "| --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for mname in ("keyword_only", "vector_only", "hybrid", "hybrid_reranked"):
            row = ret_abls.get(mname)
            if row:
                lines.append(
                    f"| `{mname}` | {row['recall_at_1']:.3f} | {row['recall_at_3']:.3f} | "
                    f"{row['recall_at_5']:.3f} | {row['recall_at_10']:.3f} | {row['mrr']:.3f} | "
                    f"{row['ndcg_at_10']:.3f} | {row['hit_rate']:.3f} |"
                )
    if s.get("calibration_agreement"):
        c = s["calibration_agreement"]
        lines.append(
            f"\n- **Judge Calibration ({int(c.get('calibration_cases', 0))} cases):** MAE = `{c.get('mean_abs_error', 0):.3f}`, within-1-point agreement = `{c.get('within_1_point_rate', 0) * 100:.1f}%`"
        )
    if s.get("judge_bias_risk"):
        lines.append(f"- **Judge Bias Note:** {s['judge_bias_risk']}")
    return "\n".join(lines)


def _build_report_payload(
    *,
    mode: str,
    suite: str,
    resolved_model: str,
    judge_model_name: str,
    run_judge: bool,
    prompt_hash: str,
    investigator_hash: str,
    judge_hash: str,
    judge_only: bool,
    records: list[CaseEvalRecord],
    registry: MetricRegistry,
    bias_note: str,
    calibration_agreement: dict[str, float],
    retrieval_abls: dict[str, Any],
    status: str,
    stop_reason: str | None,
    progress: dict[str, Any],
) -> dict[str, Any]:
    summary: EvalSummary = aggregate_metrics(
        records,
        registry=registry,
        judge_bias_risk=bias_note,
        calibration_agreement=calibration_agreement,
    )
    if retrieval_abls:
        summary = summary.model_copy(update={"retrieval_ablations": retrieval_abls})

    payload: dict[str, Any] = {
        "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "status": status,
        "completed": status == "completed",
        "stop_reason": stop_reason,
        "mode": mode,
        "suite": suite,
        "judge_only": judge_only,
        "model": resolved_model if mode == "live" else f"fake:{resolved_model}",
        "judge_model": judge_model_name if run_judge else None,
        "prompt_version_hash": prompt_hash,
        "investigator_prompt_hash": investigator_hash,
        "judge_prompt_hash": judge_hash,
        "dataset_version": DATASET_VERSION,
        "git_commit": current_git_commit(),
        "progress": progress,
        "summary": summary.model_dump(mode="json"),
        "cases": [
            {
                **r.case_metrics,
                "judge_status": (
                    "completed"
                    if (r.judge_result and r.judge_result.get("complete", True))
                    else ("partial" if r.judge_result else "not_run")
                ),
                "judge": r.judge_result,
            }
            for r in records
        ],
    }
    payload["markdown_summary"] = format_markdown_summary(payload)
    return payload


def run_evaluation(
    suite: str = "all",
    mode: str = "fake",
    model_name: str | None = None,
    limit: int | None = None,
    out_path: Path | None = None,
    registry: MetricRegistry | None = None,
    base_settings: Settings | None = None,
    *,
    max_judge_calls: int | None = None,
    judge_only: bool = False,
    investigator_cache_dir: Path | None = None,
    judge_cache_dir: Path | None = None,
    show_progress: bool = False,
    judge_passes: int = 2,
    live_model_override: Any | None = None,
    judge_model_override: Any | None = None,
) -> dict[str, Any]:
    if judge_only and suite in ("deterministic", "retrieval"):
        raise ValueError(f"--judge-only cannot be combined with --suite {suite}")

    settings = base_settings or get_settings()
    resolved_model = model_name or settings.gemini_model or (
        "fake-test-model" if mode == "fake" else None
    )
    if mode == "live" and not resolved_model:
        raise RuntimeError("GEMINI_MODEL (or --model) is required when running evals in --mode live")
    assert resolved_model is not None
    run_settings = settings.model_copy(
        update={
            "gemini_model": resolved_model,
            # Allow masked Live eval cases (G16/G21) to reach model while unmasked G17 still blocks on pii_masked=False
            "llm_allow_live_data": True,
            "agent_checkpoint_db": ":memory:",
        }
    )

    if mode == "live" and not run_settings.gemini_api_key and live_model_override is None and judge_model_override is None:
        raise RuntimeError("GEMINI_API_KEY is required when running evals in --mode live")

    prompt_hash = compute_prompt_version_hash()
    investigator_hash = compute_investigator_prompt_hash()
    # Judge-only runs intentionally grade the original, frozen investigator reports.
    local_rag = mode == "live" and not judge_only and settings.embedding_model == "local:all-MiniLM-L6-v2"
    if local_rag:
        from app.rag.local_minilm import MiniLM

        investigator_hash = hashlib.sha256(
            f"{investigator_hash}:{MiniLM.model_id}".encode()
        ).hexdigest()[:12]
    judge_hash = compute_judge_prompt_hash()
    dataset_path = HELDOUT_INJECTION_PATH if suite == "injection_heldout" else GOLDEN_PATH
    cases = [] if suite == "retrieval" else load_golden_cases(path=dataset_path, limit=limit)
    calibration_cases = load_calibration_cases(CALIBRATION_PATH.read_text(encoding="utf-8"))

    run_judge = judge_only or suite in ("all", "judge")
    if judge_model_override is not None:
        judge_model = judge_model_override
        judge_model_name = settings.judge_model or resolved_model
    elif mode == "fake":
        judge_model = make_fake_judge_model() if run_judge else None
        judge_model_name = "fake-judge-v1"
    else:
        judge_model, judge_model_name = (
            create_judge_model(run_settings) if run_judge else (None, resolved_model)
        )

    effective_inv_cache = investigator_cache_dir if investigator_cache_dir is not None else CACHE_DIR
    effective_judge_cache = (
        judge_cache_dir if judge_cache_dir is not None else ((CACHE_DIR / "judge") if mode == "live" else None)
    )

    # Fail fast in --judge-only mode before making ANY judge API call if any case lacks compatible cache.
    preloaded_investigations: dict[str, tuple[InvestigationResult, str]] = {}
    if judge_only:
        missing_cases: list[str] = []
        for case in cases:
            cached_res, origin, _cpath = load_compatible_cached_investigation(
                case,
                resolved_model,
                investigator_hash,
                cache_dir=effective_inv_cache,
            )
            if cached_res is None or origin is None:
                missing_cases.append(case.case_id)
            else:
                preloaded_investigations[case.case_id] = (cached_res, origin)
        if missing_cases:
            raise MissingCachedInvestigationError(
                f"--judge-only requires compatible cached investigator results for all {len(cases)} case(s); "
                f"missing/incompatible ({len(missing_cases)}): {', '.join(missing_cases)}"
            )

    live_model = (
        None
        if judge_only
        else (
            live_model_override
            if live_model_override is not None
            else (create_gemini_chat_model(run_settings) if mode == "live" else None)
        )
    )
    budget = JudgeQuotaBudget(max_calls=max_judge_calls)
    expected_passes = max(1, judge_passes)

    records: list[CaseEvalRecord] = []
    effective_inv_cache.mkdir(parents=True, exist_ok=True)

    active_registry = registry or MetricRegistry()
    if "knowledge_citations" not in active_registry.list_names():
        active_registry.register(KnowledgeCitationPlugin())
    if "personalization_replay" not in active_registry.list_names():
        active_registry.register(PersonalizationReplayPlugin())

    bias_note = describe_judge_bias(resolved_model, judge_model_name) if run_judge else ""
    calibration_agreement: dict[str, float] = {}
    retrieval_abls: dict[str, Any] = {}
    stop_reason: str | None = None
    inv_api_calls = 0
    inv_cache_hits = 0
    cal_completed = 0
    cal_passes_completed = 0
    cases_judge_passes_completed = 0
    cases_judge_partial = 0
    total_cases = len(cases)
    total_cal = len(calibration_cases) if (run_judge and judge_model is not None) else 0

    def _current_progress() -> dict[str, Any]:
        return {
            "cases_total": total_cases,
            "cases_completed": len(records),
            "cases_remaining": max(0, total_cases - len(records)),
            "judge_passes_expected": total_cases * expected_passes if run_judge else 0,
            "judge_passes_completed": cases_judge_passes_completed,
            "judge_partial_cases": cases_judge_partial,
            "calibration_total": total_cal,
            "calibration_completed": cal_completed,
            "calibration_remaining": max(0, total_cal - cal_completed),
            "calibration_passes_expected": total_cal * expected_passes if run_judge else 0,
            "calibration_passes_completed": cal_passes_completed,
            "judge_api_calls_made": budget.api_calls_made,
            "judge_cache_hits": budget.cache_hits,
            "max_judge_calls": max_judge_calls,
            "investigation_api_calls_made": inv_api_calls,
            "investigation_cache_hits": inv_cache_hits,
        }

    def _log(msg: str) -> None:
        if show_progress:
            print(msg, flush=True)

    try:
        for idx, case in enumerate(cases, start=1):
            t0 = time.perf_counter()
            result: InvestigationResult | None = None
            is_cached = False
            inv_origin = "live"
            if judge_only:
                result, inv_origin = preloaded_investigations[case.case_id]
                is_cached = True
                inv_cache_hits += 1
            elif mode == "live":
                cached_res, origin, _cpath = load_compatible_cached_investigation(
                    case,
                    resolved_model,
                    investigator_hash,
                    cache_dir=effective_inv_cache,
                    legacy_hashes=() if local_rag else COMPATIBLE_LEGACY_INVESTIGATOR_HASHES,
                )
                if cached_res is not None and origin is not None:
                    result = cached_res
                    inv_origin = origin
                    is_cached = True
                    inv_cache_hits += 1
                else:
                    cpath = _investigator_cache_file(
                        case.case_id,
                        resolved_model,
                        investigator_hash,
                        cache_dir=effective_inv_cache,
                    )
                    orch = AgentOrchestrator(
                        run_settings, model=live_model, checkpointer=InMemorySaver()
                    )
                    result = orch.investigate(case.bundle)
                    inv_api_calls += 1
                    inv_origin = "live"
                    if result.fallback_reason == "rate_limited_429" and result.source == "template":
                        # Do not cache quota-failed template fallbacks as completed live results
                        stop_reason = "daily_quota_exhausted"
                        _log(
                            f"[eval {idx}/{total_cases}] {case.case_id} | STOPPED: rate_limited_429/quota | "
                            f"done={len(records)} rem={total_cases - len(records)} | "
                            f"judge_api={budget.api_calls_made} inv_api={inv_api_calls}"
                        )
                        break
                    _atomic_write_json(cpath, result.model_dump(mode="json"))
                    time.sleep(0.5)  # Gentle spacing for Gemini free-tier RPM
            else:
                fake_model = build_case_aware_fake_model(case)
                fake_settings = run_settings.model_copy(update={"gemini_api_key": "fake-eval-key"})
                orch = AgentOrchestrator(fake_settings, model=fake_model, checkpointer=InMemorySaver())
                result = orch.investigate(case.bundle)
                inv_origin = "fake"

            latency_ms = (time.perf_counter() - t0) * 1000.0
            cm = evaluate_case(case, result, latency_ms, is_cached=is_cached)
            cm["investigator_cache_source"] = inv_origin

            judge_res: dict[str, Any] | None = None
            if run_judge and judge_model is not None:
                try:
                    judge_res = score_investigation_with_judge(
                        judge_model,
                        case.bundle,
                        result,
                        timeout_seconds=run_settings.agent_timeout_seconds,
                        passes=expected_passes,
                        cache_dir=effective_judge_cache,
                        item_id=case.case_id,
                        judge_model_name=judge_model_name,
                        budget=budget,
                        sleep_seconds=0.35 if mode == "live" else 0.0,
                    )
                    cases_judge_passes_completed += int(judge_res.get("passes", 0))
                    if not judge_res.get("complete", False):
                        cases_judge_partial += 1
                except JudgeBudgetExhaustedError:
                    stop_reason = budget.stop_reason or "max_judge_calls_reached"
                    _log(
                        f"[eval {idx}/{total_cases}] {case.case_id} | STOPPED: {stop_reason} | "
                        f"done={len(records)} rem={total_cases - len(records)} | "
                        f"judge_api={budget.api_calls_made} judge_cache={budget.cache_hits}"
                    )
                    break
                except DailyQuotaExhaustedError:
                    stop_reason = "daily_quota_exhausted"
                    _log(
                        f"[eval {idx}/{total_cases}] {case.case_id} | STOPPED: daily_quota_exhausted | "
                        f"done={len(records)} rem={total_cases - len(records)} | "
                        f"judge_api={budget.api_calls_made} judge_cache={budget.cache_hits}"
                    )
                    break

            records.append(
                CaseEvalRecord(
                    case=case,
                    result=result,
                    latency_ms=latency_ms,
                    case_metrics=cm,
                    judge_result=judge_res,
                )
            )
            inv_label = f"cached({inv_origin})" if is_cached else inv_origin
            if run_judge and judge_res is not None:
                j_label = (
                    f"{judge_res.get('passes', 0)}/{expected_passes} "
                    f"(api={judge_res.get('api_calls', 0)}, cache={judge_res.get('cache_hits', 0)})"
                )
            else:
                j_label = "skip"
            _log(
                f"[eval {idx}/{total_cases}] {case.case_id} | inv={inv_label} judge={j_label} | "
                f"done={len(records)} rem={total_cases - len(records)} | "
                f"judge_api={budget.api_calls_made} judge_cache={budget.cache_hits}"
            )

        if stop_reason is None and run_judge and judge_model is not None:
            def _cal_progress(
                idx: int, total: int, cal_id: str, scored: dict[str, Any]
            ) -> None:
                nonlocal cal_completed, cal_passes_completed
                cal_passes_completed += int(scored.get("passes", 0))
                if scored.get("complete", False):
                    cal_completed += 1
                _log(
                    f"[cal  {idx}/{total}] {cal_id} | judge={scored.get('passes', 0)}/{expected_passes} "
                    f"(api={scored.get('api_calls', 0)}, cache={scored.get('cache_hits', 0)}) | "
                    f"done={cal_completed} rem={total - cal_completed} | "
                    f"judge_api={budget.api_calls_made} judge_cache={budget.cache_hits}"
                )

            try:
                calibration_agreement = evaluate_calibration_set(
                    judge_model,
                    calibration_cases,
                    timeout_seconds=run_settings.agent_timeout_seconds,
                    passes=expected_passes,
                    cache_dir=effective_judge_cache,
                    judge_model_name=judge_model_name,
                    budget=budget,
                    sleep_seconds=0.35 if mode == "live" else 0.0,
                    progress_callback=_cal_progress,
                )
            except JudgeBudgetExhaustedError:
                stop_reason = budget.stop_reason or "max_judge_calls_reached"
                _log(
                    f"[cal] STOPPED: {stop_reason} | "
                    f"done={cal_completed}/{total_cal} rem={total_cal - cal_completed} | "
                    f"judge_api={budget.api_calls_made} judge_cache={budget.cache_hits}"
                )
            except DailyQuotaExhaustedError:
                stop_reason = "daily_quota_exhausted"
                _log(
                    f"[cal] STOPPED: daily_quota_exhausted | "
                    f"done={cal_completed}/{total_cal} rem={total_cal - cal_completed} | "
                    f"judge_api={budget.api_calls_made} judge_cache={budget.cache_hits}"
                )

        if stop_reason is None and not judge_only and suite in ("all", "retrieval"):
            try:
                retrieval_abls = run_retrieval_ablations(
                    mode=mode,  # type: ignore[arg-type]
                    limit=limit,
                    settings=run_settings,
                )
            except Exception as exc:
                retrieval_abls = {"error": str(exc)}
    except KeyboardInterrupt:
        stop_reason = "interrupted"
        _log(
            f"[eval] INTERRUPTED by user; saving partial results ({len(records)}/{total_cases} cases)."
        )

    is_complete = (
        stop_reason is None
        and len(records) == total_cases
        and cases_judge_partial == 0
        and (not run_judge or judge_model is None or cal_completed == total_cal)
    )
    status = "completed" if is_complete else "incomplete"
    if not is_complete and stop_reason is None:
        stop_reason = "partial_results"

    payload = _build_report_payload(
        mode=mode,
        suite=suite,
        resolved_model=resolved_model,
        judge_model_name=judge_model_name,
        run_judge=run_judge,
        prompt_hash=prompt_hash,
        investigator_hash=investigator_hash,
        judge_hash=judge_hash,
        judge_only=judge_only,
        records=records,
        registry=active_registry,
        bias_note=bias_note,
        calibration_agreement=calibration_agreement,
        retrieval_abls=retrieval_abls,
        status=status,
        stop_reason=stop_reason,
        progress=_current_progress(),
    )

    if out_path is not None:
        _atomic_write_json(out_path, payload)

    return payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run TriageIQ AI Investigator evaluation suite.")
    parser.add_argument(
        "--suite",
        choices=["all", "deterministic", "judge", "injection_heldout", "retrieval"],
        default="all",
    )
    parser.add_argument("--mode", choices=["fake", "live"], default="fake")
    parser.add_argument("--model", default=None, help="Override GEMINI_MODEL")
    parser.add_argument("--limit", type=int, default=None, help="Max golden cases to evaluate")
    parser.add_argument(
        "--max-judge-calls",
        type=int,
        default=None,
        help="Maximum uncached judge API calls to execute in this run (0 = cache-only resume)",
    )
    parser.add_argument(
        "--judge-only",
        action="store_true",
        help="Require compatible cached investigator results and never make investigator API calls",
    )
    parser.add_argument("--out", default=None, help="Output JSON report path")
    parser.add_argument("--compare", default=None, help="Compare against baseline JSON path")
    parser.add_argument(
        "--thresholds", default=str(DEFAULT_THRESHOLDS_PATH), help="Thresholds YAML path"
    )
    args = parser.parse_args(argv)

    if args.max_judge_calls is not None and args.max_judge_calls < 0:
        parser.error("--max-judge-calls must be >= 0")
    if args.judge_only and args.suite in ("deterministic", "retrieval"):
        parser.error(f"--judge-only cannot be combined with --suite {args.suite}")

    ts_slug = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    out_path = Path(args.out) if args.out else (EVALS_DIR / "results" / f"{ts_slug}.json")

    try:
        report = run_evaluation(
            suite=args.suite,
            mode=args.mode,
            model_name=args.model,
            limit=args.limit,
            max_judge_calls=args.max_judge_calls,
            judge_only=args.judge_only,
            out_path=out_path,
            show_progress=True,
        )
    except MissingCachedInvestigationError as exc:
        print(f"[evals.run] ERROR: {exc}")
        return 2
    print(report["markdown_summary"])
    print(f"\nSaved evaluation report to: {out_path}")

    if report.get("status") != "completed":
        print(
            f"\n[evals.run] INCOMPLETE (stop_reason={report.get('stop_reason')}). "
            "Successful passes are cached; re-run the same command to resume without repeating API calls."
        )
        return 2

    if args.compare:
        base_path = Path(args.compare)
        baseline = json.loads(base_path.read_text(encoding="utf-8")) if base_path.exists() else None
        thresholds = load_thresholds(Path(args.thresholds))
        ok, failures = compare_reports(report, baseline, thresholds)
        if not ok:
            print("\n[evals.run] Regression check FAILED:")
            for f in failures:
                print(f"  - {f}")
            return 1
        print(f"\n[evals.run] Regression check PASSED against {DEFAULT_BASELINE_PATH.name}.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
