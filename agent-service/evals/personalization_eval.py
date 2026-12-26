from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from evals.metrics import CaseEvalRecord

SMOOTHING_ALPHA = 2.0


@dataclass(frozen=True)
class ReplayEpisode:
    episode_id: str
    rule_signature: str
    candidates: list[str]
    chosen_action: str


def rank_candidates_python(
    candidates: list[str],
    rule_signature: str,
    history: list[tuple[str, str, str]],
) -> list[str]:
    """Laplace-smoothed Bayesian candidate ranker matching lib/personalization.ts."""
    if not candidates:
        return []
    matching = [h for h in history if h[0] == rule_signature]
    pool = matching if matching else history

    scored: list[tuple[float, int, str]] = []
    for idx, cand in enumerate(candidates):
        rel = [h for h in pool if h[1] == cand]
        approvals = sum(1 for h in rel if h[2] == "Approved")
        total = len(rel)
        prior_rate = max(0.32, 0.62 - idx * 0.04)
        smoothed = (approvals + SMOOTHING_ALPHA * prior_rate) / (total + SMOOTHING_ALPHA)
        scored.append((round(smoothed, 6), -idx, cand))

    scored.sort(key=lambda item: (item[0], item[1]), reverse=True)
    return [item[2] for item in scored]


def build_synthetic_replay_episodes() -> list[ReplayEpisode]:
    """Synthetic offline replay sequence (label: Synthetic decision-history replay)."""
    base: list[ReplayEpisode] = []
    # Pattern A: R1+R2+R3+R4 -> analyst team consistently prefers block_ip over revoke_session
    for i in range(1, 9):
        base.append(
            ReplayEpisode(
                episode_id=f"REP-AUTH-{i:02d}",
                rule_signature="R1+R2+R3+R4",
                candidates=["revoke_session", "block_ip", "force_password_reset"],
                chosen_action="block_ip",
            )
        )
    # Pattern B: R6 persistence -> disable_account consistently approved over revoke_session
    for i in range(1, 7):
        base.append(
            ReplayEpisode(
                episode_id=f"REP-PERSIST-{i:02d}",
                rule_signature="R1+R6",
                candidates=["revoke_session", "disable_account", "force_password_reset"],
                chosen_action="disable_account",
            )
        )
    # Pattern C: G4 secret leak -> rotate_credential
    for i in range(1, 6):
        base.append(
            ReplayEpisode(
                episode_id=f"REP-GH-SEC-{i:02d}",
                rule_signature="G4",
                candidates=["revoke_github_access", "rotate_credential", "make_repo_private"],
                chosen_action="rotate_credential",
            )
        )
    # Pattern D: G1 force push -> revert_force_push (baseline top1 already matches)
    for i in range(1, 6):
        base.append(
            ReplayEpisode(
                episode_id=f"REP-GH-FP-{i:02d}",
                rule_signature="G1",
                candidates=["revert_force_push", "revoke_github_access"],
                chosen_action="revert_force_push",
            )
        )
    return base


def evaluate_personalization_replay(
    episodes: list[ReplayEpisode] | None = None,
) -> dict[str, Any]:
    eps = episodes if episodes is not None else build_synthetic_replay_episodes()
    history: list[tuple[str, str, str]] = []

    top1_hits = 0
    mrr_sum = 0.0
    base_top1_hits = 0
    base_mrr_sum = 0.0

    for ep in eps:
        ranked = rank_candidates_python(ep.candidates, ep.rule_signature, history)
        rank_idx = ranked.index(ep.chosen_action) if ep.chosen_action in ranked else -1
        if rank_idx == 0:
            top1_hits += 1
        if rank_idx >= 0:
            mrr_sum += 1.0 / (rank_idx + 1)

        base_idx = ep.candidates.index(ep.chosen_action) if ep.chosen_action in ep.candidates else -1
        if base_idx == 0:
            base_top1_hits += 1
        if base_idx >= 0:
            base_mrr_sum += 1.0 / (base_idx + 1)

        # Online prequential replay: record chosen action as Approved and runner-up default as Rejected
        history.append((ep.rule_signature, ep.chosen_action, "Approved"))
        if ep.candidates and ep.candidates[0] != ep.chosen_action:
            history.append((ep.rule_signature, ep.candidates[0], "Rejected"))

    total = len(eps)
    return {
        "label": "Synthetic decision-history replay",
        "is_synthetic": True,
        "total_episodes": total,
        "top1_agreement": round(top1_hits / total, 4) if total else 0.0,
        "mrr": round(mrr_sum / total, 4) if total else 0.0,
        "baseline_top1_agreement": round(base_top1_hits / total, 4) if total else 0.0,
        "baseline_mrr": round(base_mrr_sum / total, 4) if total else 0.0,
    }


class PersonalizationReplayPlugin:
    """MetricRegistry plugin reporting cold-start-safe candidate ranking replay metrics."""

    name = "personalization_replay"

    def evaluate(self, records: list[CaseEvalRecord]) -> dict[str, Any]:
        del records
        return evaluate_personalization_replay()
