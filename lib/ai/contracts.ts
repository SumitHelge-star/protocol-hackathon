import { z } from "zod"
import { BASELINES } from "@/lib/data"
import type { AgentMemoryItem } from "@/lib/db/memory"
import {
  rankActionCandidates,
  ruleSignatureFromAlerts,
  type DecisionOutcomeRecord,
  type OrgPreferenceConfig,
} from "@/lib/personalization"
import { buildFindings, collectActors, generateSummary, maskActor, maskText, recommendAction } from "@/lib/report"
import type { Alert, FollowUpScenario, Incident, LogEvent, ResponseActionType, Severity } from "@/lib/types"

export const aiActionTypeSchema = z.enum([
  "revoke_session",
  "disable_account",
  "block_ip",
  "force_password_reset",
  "revoke_github_access",
  "revert_force_push",
  "rotate_credential",
  "make_repo_private",
])

export const aiSeveritySchema = z.enum(["Critical", "High", "Medium", "Low"])

export const eventRefSchema = z.object({
  id: z.string().min(1),
  ts: z.string().min(1),
  type: z.string().min(1),
  user: z.string().min(1),
  ip: z.string().nullable().optional(),
  device: z.string().nullable().optional(),
  resource: z.string().nullable().optional(),
  country: z.string().nullable().optional(),
  status: z.string().nullable().optional(),
})

export const alertRefSchema = z.object({
  id: z.string().min(1),
  rule_id: z.string().min(1),
  rule_name: z.string().min(1),
  severity: aiSeveritySchema,
  confidence: z.number().int().min(0).max(100),
  mitre_id: z.string().min(1),
  mitre_name: z.string().min(1),
  user: z.string().min(1),
  ip: z.string().nullable().optional(),
  device: z.string().nullable().optional(),
  repo: z.string().nullable().optional(),
  ts: z.string().min(1),
  evidence_event_ids: z.array(z.string()),
})

export const actionCandidateSchema = z.object({
  action_type: aiActionTypeSchema,
  target: z.string().min(1),
  title: z.string().min(1),
  rationale: z.string().min(1),
  evidence_event_ids: z.array(z.string()),
})

export const followUpContextSchema = z.object({
  verdict: z.enum(["Resolved", "Reopened"]),
  rule_id: z.string().nullable().optional(),
  offending_event_ids: z.array(z.string()).default([]),
  follow_up_event_ids: z.array(z.string()).default([]),
})

export const analystMemoryRefSchema = z.object({
  id: z.string().min(1),
  scope: z.enum(["user", "ip", "rule", "org"]),
  key: z.string().min(1),
  value: z.string().min(1).max(500),
  created_at: z.string().min(1),
})

export const incidentBundleSchema = z.object({
  session_org: z.string().min(1),
  mode: z.enum(["demo", "live"]),
  pii_masked: z.boolean(),
  incident: z.object({
    id: z.string().min(1),
    title: z.string().min(1),
    severity: aiSeveritySchema,
    confidence: z.number().int().min(0).max(100),
    status: z.string().min(1),
    user: z.string().min(1),
    ips: z.array(z.string()),
    devices: z.array(z.string()),
    repos: z.array(z.string()).default([]),
    started_at: z.string().min(1),
    updated_at: z.string().min(1),
  }),
  alerts: z.array(alertRefSchema),
  events: z.array(eventRefSchema),
  baselines: z.record(
    z.string(),
    z.object({
      ips: z.array(z.string()),
      countries: z.array(z.string()),
      devices: z.array(z.string()),
    }),
  ),
  action_candidates: z.array(actionCandidateSchema),
  follow_up: followUpContextSchema.nullable().optional(),
  analyst_notes: z.array(analystMemoryRefSchema).optional().default([]),
  memory_terms: z.array(z.string()).optional().default([]),
})

export type IncidentBundle = z.infer<typeof incidentBundleSchema>
export type FollowUpContext = z.infer<typeof followUpContextSchema>

export interface AiFinding {
  text: string
  confidence: number
  evidence_event_ids: string[]
  mitre_id: string
}

export type KBDocType = "attack_technique" | "playbook" | "past_incident"

export type RetrievalReasonCode =
  | "no_index"
  | "embedding_error"
  | "rerank_error"
  | "retrieval_disabled"

export interface KnowledgeCitation {
  doc_id: string
  chunk_id: string
  title: string
  doc_type: KBDocType
  section: string
  quote_span: string
  score: number
}

export interface RetrievedChunkSummary {
  doc_id: string
  chunk_id: string
  title: string
  doc_type: KBDocType
  section: string
  snippet: string
  url?: string | null
  bm25_score: number
  vector_score: number
  rrf_score: number
  rerank_score?: number | null
  tags: string[]
  mitre_ids: string[]
}

export interface RetrievalDebug {
  query: string
  mode: "hybrid_reranked" | "hybrid" | "keyword_only" | "vector_only" | "disabled"
  reranker_used: string
  fallback_reason?: RetrievalReasonCode | null
  embedding_cache_hit: boolean
  memory_boost_applied?: boolean
  memory_boost_value?: number
  latency_ms: number
  results: RetrievedChunkSummary[]
}

export interface AiReport {
  headline: string
  narrative: string
  findings: AiFinding[]
  attack_phases: string[]
  uncertainty_notes: string[]
  correlation_notes: string[]
  knowledge_citations?: KnowledgeCitation[]
}

export interface AiProposedAction {
  action_type: ResponseActionType
  target: string
  rationale: string
  evidence_event_ids: string[]
  risk_if_wrong: string
}

export interface AiVerifierExplanation {
  verdict_echo: "Resolved" | "Reopened"
  explanation: string
  evidence_event_ids: string[]
}

export type FallbackReason =
  | "no_service_url"
  | "service_unreachable"
  | "timeout"
  | "rate_limited_429"
  | "model_error"
  | "model_not_found"
  | "model_not_configured"
  | "invalid_output"
  | "circuit_open"
  | "llm_not_configured"
  | "privacy_block"

export interface AiInvestigationResult {
  id?: string
  source: "gemini" | "template"
  fallback_reason?: FallbackReason | null
  thread_id: string
  status: "awaiting_approval" | "completed" | "verified"
  report: AiReport
  proposed_action: AiProposedAction | null
  verifier_explanation?: AiVerifierExplanation | null
  knowledge_citations?: KnowledgeCitation[]
  retrieval_debug?: RetrievalDebug | null
  used_memory_ids?: string[]
  personalization_reasons?: Record<string, string>
  guardrail_notes: string[]
  timings: Record<string, number>
  cached: boolean
  created_at?: string
}

export function buildIncidentBundle(params: {
  org: string
  incident: Incident
  alerts: Alert[]
  events: LogEvent[]
  maskPii?: boolean
  followUp?: FollowUpContext | null
  memories?: AgentMemoryItem[]
  outcomes?: DecisionOutcomeRecord[]
  preferences?: Partial<OrgPreferenceConfig> | null
}): IncidentBundle {
  const {
    org,
    incident,
    alerts,
    events,
    maskPii = false,
    followUp = null,
    memories = [],
    outcomes = [],
    preferences = null,
  } = params
  const mode: "demo" | "live" = incident.id.startsWith("LIVE-") ? "live" : "demo"
  const shouldMask = maskPii

  const actors = collectActors(incident, alerts, events)
  for (const m of memories) {
    if (m.scope === "user" && m.key.trim()) actors.push(m.key.trim())
  }
  const sanitizeUser = (u: string) => (shouldMask ? maskActor(u, true) : u)
  const sanitizeText = (t: string) => (shouldMask ? maskText(t, actors, true) : t)
  const primaryUser = sanitizeUser(incident.user)

  const rec = recommendAction(incident, alerts, events)
  let candidates: z.infer<typeof actionCandidateSchema>[] = []
  if (rec) {
    const validStep = (s: ResponseActionType) => aiActionTypeSchema.parse(s)
    for (const step of rec.steps) {
      const actionType = validStep(step)
      const rawTarget =
        actionType === "block_ip" && incident.ips.length > 0
          ? incident.ips.find((ip) => alerts.some((a) => a.ip === ip)) ?? incident.ips[0]
          : incident.user
      const target = actionType === "block_ip" ? rawTarget : sanitizeUser(rawTarget)
      candidates.push({
        action_type: actionType,
        target,
        title: sanitizeText(rec.title),
        rationale: sanitizeText(rec.reasoning),
        evidence_event_ids: alerts.flatMap((a) => a.eventIds).slice(0, 12),
      })
    }
    if (outcomes.length > 0 || (preferences?.preferredActionOrder?.length ?? 0) > 0) {
      const ranked = rankActionCandidates(
        candidates,
        ruleSignatureFromAlerts(alerts),
        outcomes,
        preferences,
      )
      candidates = ranked.map((r) => ({
        action_type: r.action_type,
        target: r.target,
        title: r.title,
        rationale: `${r.rationale} (${r.personalizationReason})`,
        evidence_event_ids: r.evidence_event_ids,
      }))
    }
  }

  const baselines: IncidentBundle["baselines"] = {}
  const baselineUsers = new Set([incident.user, ...alerts.map((a) => a.user)])
  for (const rawUser of baselineUsers) {
    const base = BASELINES[rawUser]
    if (base) {
      baselines[sanitizeUser(rawUser)] = {
        ips: [...base.ips],
        countries: [...base.countries],
        devices: [...base.devices],
      }
    }
  }

  const actorTokens = new Set(
    shouldMask
      ? actors.flatMap((a) => a.toLowerCase().split(/[^a-z0-9_-]+/)).filter((t) => t.length >= 2)
      : [],
  )

  return {
    session_org: org,
    mode,
    pii_masked: shouldMask,
    incident: {
      id: incident.id,
      title: sanitizeText(incident.title),
      severity: incident.severity,
      confidence: incident.confidence,
      status: incident.status,
      user: primaryUser,
      ips: [...incident.ips],
      devices: incident.devices.map((d) => sanitizeText(d)),
      repos: [...(incident.repos ?? [])],
      started_at: incident.startedAt,
      updated_at: incident.updatedAt,
    },
    alerts: alerts.map((a) => ({
      id: a.id,
      rule_id: a.ruleId,
      rule_name: a.ruleName,
      severity: a.severity as Severity,
      confidence: a.confidence,
      mitre_id: a.mitre.id,
      mitre_name: a.mitre.name,
      user: sanitizeUser(a.user),
      ip: a.ip,
      device: a.device ? sanitizeText(a.device) : a.device,
      repo: a.repo ?? null,
      ts: a.timestamp,
      evidence_event_ids: [...a.eventIds],
    })),
    events: events.slice(0, 200).map((e) => ({
      id: e.id,
      ts: e.timestamp,
      type: e.eventType,
      user: sanitizeUser(e.user),
      ip: e.ip,
      device: e.device ? sanitizeText(e.device) : e.device,
      resource: e.resource ? sanitizeText(e.resource) : null,
      country: e.country,
      status: e.status,
    })),
    baselines,
    action_candidates: candidates,
    follow_up: followUp,
    analyst_notes: memories.slice(0, 5).map((m) => ({
      id: m.id,
      scope: m.scope,
      key: shouldMask && m.scope === "user" ? sanitizeUser(m.key) : sanitizeText(m.key),
      value: sanitizeText(m.value.slice(0, 500)),
      created_at: m.createdAt,
    })),
    memory_terms: memories
      .slice(0, 5)
      .flatMap((m) => sanitizeText(m.value).toLowerCase().split(/[^a-z0-9_-]+/))
      .filter((w) => w.length >= 4 && !w.includes("*") && !actorTokens.has(w))
      .slice(0, 16),
  }
}

export function buildTemplateFallbackResult(params: {
  org: string
  incident: Incident
  alerts: Alert[]
  events: LogEvent[]
  maskPii?: boolean
  followUp?: FollowUpContext | null
  reasonNote?: string
  fallbackReason?: FallbackReason | null
}): AiInvestigationResult {
  const { org, incident, alerts, events, maskPii = false, followUp = null, reasonNote, fallbackReason = null } = params
  const actors = collectActors(incident, alerts, events)
  const sanitizeText = (t: string) => (maskPii ? maskText(t, actors, true) : t)
  const summary = generateSummary({ incident, alerts, events })
  const findings = buildFindings(alerts, new Map(events.map((e) => [e.id, e])))
  const rec = recommendAction(incident, alerts, events)

  const aiFindings: AiFinding[] = findings.map((f) => {
    const matchedAlert = alerts.find((a) => a.ruleId === f.ruleId)
    return {
      text: sanitizeText(`${f.title}: ${f.description}`),
      confidence: f.confidence,
      evidence_event_ids: f.logEventIds,
      mitre_id: matchedAlert?.mitre.id ?? "T1078",
    }
  })

  const proposed: AiProposedAction | null = rec
    ? {
        action_type: rec.steps[0],
        target: maskPii ? maskActor(incident.user, true) : incident.user,
        rationale: sanitizeText(rec.reasoning),
        evidence_event_ids: alerts.flatMap((a) => a.eventIds).slice(0, 10),
        risk_if_wrong: "Deterministic recommendation only; analyst approval is always required.",
      }
    : null

  const verifier: AiVerifierExplanation | null = followUp
    ? {
        verdict_echo: followUp.verdict,
        explanation:
          followUp.verdict === "Reopened"
            ? `Deterministic verification rule ${followUp.rule_id ?? "R6"} matched post-containment events.`
            : "Deterministic verification observed no further malicious activity.",
        evidence_event_ids: followUp.offending_event_ids.length
          ? followUp.offending_event_ids
          : followUp.follow_up_event_ids,
      }
    : null

  const phases = [...new Set(alerts.map((a) => a.mitre.name))]
  return {
    source: "template",
    fallback_reason: fallbackReason,
    thread_id: `${org}:${incident.id}`,
    status: verifier ? "verified" : proposed ? "awaiting_approval" : "completed",
    report: {
      headline: sanitizeText(summary.headline),
      narrative: sanitizeText(summary.body),
      findings: aiFindings,
      attack_phases: phases.length ? phases : ["Detection Triage"],
      uncertainty_notes: [
        "Showing deterministic template report (external AI investigator unavailable or bypassed by privacy policy).",
      ],
      correlation_notes: [],
    },
    proposed_action: proposed,
    verifier_explanation: verifier,
    guardrail_notes: reasonNote ? [sanitizeText(reasonNote)] : [],
    timings: {},
    cached: false,
  }
}

export function buildFollowUpFromVerify(params: {
  scenario: FollowUpScenario
  outcome: "Resolved" | "Reopened"
  eventIds: string[]
  offendingEventIds: string[]
  ruleId?: string | null
}): FollowUpContext {
  return {
    verdict: params.outcome,
    rule_id: params.ruleId ?? (params.outcome === "Reopened" ? "R6" : null),
    offending_event_ids: params.offendingEventIds,
    follow_up_event_ids: params.eventIds,
  }
}
