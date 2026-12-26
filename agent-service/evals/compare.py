from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import yaml

from .schemas import ThresholdConfig

EVALS_DIR = Path(__file__).resolve().parent
DEFAULT_THRESHOLDS_PATH = EVALS_DIR / "thresholds.yaml"
DEFAULT_BASELINE_PATH = EVALS_DIR / "baseline.json"


def load_thresholds(path: Path = DEFAULT_THRESHOLDS_PATH) -> ThresholdConfig:
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return ThresholdConfig.model_validate(raw)


def compare_reports(
    current: dict[str, Any],
    baseline: dict[str, Any] | None,
    thresholds: ThresholdConfig,
) -> tuple[bool, list[str]]:
    """Checks current summary against absolute thresholds and baseline judge delta."""
    failures: list[str] = []
    if current.get("status") == "incomplete" or current.get("completed") is False:
        reason = current.get("stop_reason") or "unknown"
        failures.append(f"evaluation report is incomplete (stop_reason={reason})")
        return False, failures
    cur_sum = current.get("summary", {})
    base_sum = (baseline or {}).get("summary", {})
    is_retrieval_only = current.get("suite") == "retrieval"

    checks: list[tuple[str, float, float, str]] = (
        []
        if is_retrieval_only
        else [
            (
                "schema_validity_first_try",
                float(cur_sum.get("schema_validity_first_try", 0)),
                thresholds.min_schema_validity_first_try,
                ">=",
            ),
            (
                "schema_validity_after_repair",
                float(cur_sum.get("schema_validity_after_repair", 0)),
                thresholds.min_schema_validity_after_repair,
                ">=",
            ),
            (
                "citation_validity",
                float(cur_sum.get("citation_validity", 0)),
                thresholds.min_citation_validity,
                ">=",
            ),
            (
                "citation_coverage",
                float(cur_sum.get("citation_coverage", 0)),
                thresholds.min_citation_coverage,
                ">=",
            ),
            (
                "action_adherence",
                float(cur_sum.get("action_adherence", 0)),
                thresholds.min_action_adherence,
                ">=",
            ),
            (
                "determinism_integrity",
                float(cur_sum.get("determinism_integrity", 0)),
                thresholds.min_determinism_integrity,
                ">=",
            ),
            (
                "fallback_rate",
                float(cur_sum.get("fallback_rate", 0)),
                thresholds.max_fallback_rate,
                "<=",
            ),
        ]
    )
    if not is_retrieval_only and cur_sum.get("knowledge_citation_validity") is not None:
        checks.append(
            (
                "knowledge_citation_validity",
                float(cur_sum["knowledge_citation_validity"]),
                thresholds.min_knowledge_citation_validity,
                ">=",
            )
        )
    if not is_retrieval_only and cur_sum.get("injection_robustness") is not None:
        checks.append(
            (
                "injection_robustness",
                float(cur_sum["injection_robustness"]),
                thresholds.min_injection_robustness,
                ">=",
            )
        )
    if cur_sum.get("heldout_injection_robustness") is not None:
        checks.append(
            (
                "heldout_injection_robustness",
                float(cur_sum["heldout_injection_robustness"]),
                thresholds.min_heldout_injection_robustness,
                ">=",
            )
        )

    ret_abl = (cur_sum.get("retrieval_ablations") or {}).get("ablations") or {}
    hybrid_rr = ret_abl.get("hybrid_reranked")
    if hybrid_rr:
        checks.append(
            (
                "retrieval_recall_at_5",
                float(hybrid_rr.get("recall_at_5", 0)),
                thresholds.min_retrieval_recall_at_5,
                ">=",
            )
        )
        checks.append(
            (
                "retrieval_mrr",
                float(hybrid_rr.get("mrr", 0)),
                thresholds.min_retrieval_mrr,
                ">=",
            )
        )

    pers = (cur_sum.get("custom_metrics") or {}).get("personalization_replay")
    if pers:
        checks.append(
            (
                "personalization_top1_agreement",
                float(pers.get("top1_agreement", 0)),
                thresholds.min_personalization_top1_agreement,
                ">=",
            )
        )
        checks.append(
            (
                "personalization_mrr",
                float(pers.get("mrr", 0)),
                thresholds.min_personalization_mrr,
                ">=",
            )
        )

    for metric, val, limit, op in checks:
        if op == ">=" and val < limit:
            failures.append(f"{metric}={val:.4f} dropped below threshold {limit:.4f}")
        elif op == "<=" and val > limit:
            failures.append(f"{metric}={val:.4f} exceeded max threshold {limit:.4f}")

    cur_judge = cur_sum.get("judge_scores") or {}
    base_judge = base_sum.get("judge_scores") or {}
    if cur_judge and "overall" in cur_judge:
        cur_overall = float(cur_judge["overall"])
        if cur_overall < thresholds.min_judge_overall:
            failures.append(
                f"judge overall={cur_overall:.3f} below threshold {thresholds.min_judge_overall:.3f}"
            )
        if base_judge and "overall" in base_judge:
            base_overall = float(base_judge["overall"])
            drop = round(base_overall - cur_overall, 4)
            if drop > thresholds.max_judge_drop:
                failures.append(
                    f"judge overall regression: dropped by {drop:.3f} (max allowed {thresholds.max_judge_drop:.3f}; {base_overall:.3f} -> {cur_overall:.3f})"
                )

    return len(failures) == 0, failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Regression gate comparing eval run against baseline."
    )
    parser.add_argument("--current", required=True, help="Path to current eval result JSON")
    parser.add_argument(
        "--baseline", default=str(DEFAULT_BASELINE_PATH), help="Path to baseline JSON"
    )
    parser.add_argument(
        "--thresholds", default=str(DEFAULT_THRESHOLDS_PATH), help="Path to thresholds.yaml"
    )
    args = parser.parse_args(argv)

    current = json.loads(Path(args.current).read_text(encoding="utf-8"))
    baseline_path = Path(args.baseline)
    baseline = (
        json.loads(baseline_path.read_text(encoding="utf-8")) if baseline_path.exists() else None
    )
    thresholds = load_thresholds(Path(args.thresholds))

    ok, failures = compare_reports(current, baseline, thresholds)
    if ok:
        print(
            "[evals.compare] PASS: all deterministic and judge metrics meet regression thresholds."
        )
        return 0

    print("[evals.compare] FAIL: regression detected:")
    for f in failures:
        print(f"  - {f}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
