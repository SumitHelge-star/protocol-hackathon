import type { Alert, ResponseActionType, Severity } from "./types"

export interface CandidateActionInput {
  action_type: ResponseActionType
  target: string
  title: string
  rationale: string
  evidence_event_ids: string[]
}

export interface DecisionOutcomeRecord {
  ruleSignature: string
  severity: Severity
  actionType: ResponseActionType
  decision: "Approved" | "Rejected"
}

export interface OrgPreferenceConfig {
  preferredActionOrder: ResponseActionType[]
  liveMaskDefault: boolean
}

export interface RankedCandidate extends CandidateActionInput {
  rankScore: number
  approvals: number
  rejections: number
  totalSimilar: number
  personalizationReason: string
}

const SMOOTHING_ALPHA = 2.0

export function ruleSignatureFromAlerts(alerts: Pick<Alert, "ruleId">[]): string {
  const uniq = [...new Set(alerts.map((a) => a.ruleId))].sort()
  return uniq.join("+") || "NONE"
}

/**
 * Cold-start-safe Bayesian/Laplace smoothed candidate ranker.
 * Reorders ONLY within the provided deterministic candidates; never adds actions,
 * never alters targets, and never bypasses human approval.
 */
export function rankActionCandidates(
  candidates: CandidateActionInput[],
  ruleSignature: string,
  outcomes: DecisionOutcomeRecord[],
  preferences?: Partial<OrgPreferenceConfig> | null,
): RankedCandidate[] {
  if (candidates.length === 0) return []

  const prefOrder = preferences?.preferredActionOrder ?? []
  const matching = outcomes.filter((o) => o.ruleSignature === ruleSignature)
  const fallbackAll = matching.length > 0 ? matching : outcomes

  const scored = candidates.map((cand, idx) => {
    const relevant = fallbackAll.filter((o) => o.actionType === cand.action_type)
    const approvals = relevant.filter((o) => o.decision === "Approved").length
    const rejections = relevant.filter((o) => o.decision === "Rejected").length
    const total = approvals + rejections

    // Prior preserves deterministic candidate order on cold start or symmetric ties
    const priorRate = Math.max(0.32, 0.62 - idx * 0.04)
    const smoothed = (approvals + SMOOTHING_ALPHA * priorRate) / (total + SMOOTHING_ALPHA)

    const prefIdx = prefOrder.indexOf(cand.action_type)
    const prefBoost = prefIdx >= 0 ? Math.max(0.005, 0.025 - prefIdx * 0.005) : 0
    const score = Number((smoothed + prefBoost).toFixed(6))

    let reason = "deterministic baseline order (cold start)"
    if (total > 0) {
      reason = `approved ${approvals} of ${total} similar times`
    } else if (prefIdx >= 0) {
      reason = "ordered by org preference"
    }

    return {
      ...cand,
      rankScore: score,
      approvals,
      rejections,
      totalSimilar: total,
      personalizationReason: reason,
      _origIdx: idx,
    }
  })

  scored.sort((a, b) => b.rankScore - a.rankScore || a._origIdx - b._origIdx)
  return scored.map(({ _origIdx, ...rest }) => {
    void _origIdx
    return rest
  })
}

export interface ReplayDecisionEpisode {
  episodeId: string
  ruleSignature: string
  candidates: CandidateActionInput[]
  chosenAction: ResponseActionType
}

export interface ReplayEvalMetrics {
  label: string
  episodes: number
  rankerTop1Agreement: number
  baselineTop1Agreement: number
  rankerMrr: number
  baselineMrr: number
}

/**
 * Evaluates personalized candidate ordering on a sequential replay dataset against
 * the unpersonalized deterministic baseline order.
 */
export function evaluatePersonalizationReplay(
  episodes: ReplayDecisionEpisode[],
): ReplayEvalMetrics {
  if (episodes.length === 0) {
    return {
      label: "Synthetic decision-history replay",
      episodes: 0,
      rankerTop1Agreement: 0,
      baselineTop1Agreement: 0,
      rankerMrr: 0,
      baselineMrr: 0,
    }
  }

  const history: DecisionOutcomeRecord[] = []
  let rTop1 = 0
  let bTop1 = 0
  let rMrr = 0
  let bMrr = 0

  for (const ep of episodes) {
    const ranked = rankActionCandidates(ep.candidates, ep.ruleSignature, history)
    const rPos = ranked.findIndex((c) => c.action_type === ep.chosenAction)
    const bPos = ep.candidates.findIndex((c) => c.action_type === ep.chosenAction)

    if (rPos === 0) rTop1++
    if (bPos === 0) bTop1++
    if (rPos >= 0) rMrr += 1 / (rPos + 1)
    if (bPos >= 0) bMrr += 1 / (bPos + 1)

    for (const c of ep.candidates) {
      history.push({
        ruleSignature: ep.ruleSignature,
        severity: "High",
        actionType: c.action_type,
        decision: c.action_type === ep.chosenAction ? "Approved" : "Rejected",
      })
    }
  }

  const n = episodes.length
  return {
    label: "Synthetic decision-history replay",
    episodes: n,
    rankerTop1Agreement: Number((rTop1 / n).toFixed(4)),
    baselineTop1Agreement: Number((bTop1 / n).toFixed(4)),
    rankerMrr: Number((rMrr / n).toFixed(4)),
    baselineMrr: Number((bMrr / n).toFixed(4)),
  }
}
