import {
  buildTemplateFallbackResult,
  type AiInvestigationResult,
  type AiVerifierExplanation,
  type FallbackReason,
  type FollowUpContext,
  type IncidentBundle,
} from "./contracts"
import type { Alert, Incident, LogEvent } from "@/lib/types"

export interface AgentServiceEnv {
  url: string | null
  token: string | null
  timeoutMs: number
}

export function getAgentServiceEnv(): AgentServiceEnv {
  const url = process.env.AGENT_SERVICE_URL?.trim().replace(/\/+$/, "") || null
  const token = process.env.AGENT_SERVICE_TOKEN?.trim() || null
  const timeoutSec = Number(process.env.AGENT_TIMEOUT_SECONDS ?? "20")
  const timeoutMs = Number.isFinite(timeoutSec) && timeoutSec > 0 ? timeoutSec * 1000 : 20_000
  return { url, token, timeoutMs }
}

export async function extractUpstreamFallbackReason(res: Response): Promise<FallbackReason> {
  if (res.status === 429) return "rate_limited_429"
  try {
    const body = (await res.json()) as {
      detail?: { error_code?: string } | string
      error_code?: string
    }
    const code =
      body?.error_code ??
      (typeof body?.detail === "object" && body.detail ? body.detail.error_code : undefined)
    if (code === "model_not_configured" || code === "model_not_found" || code === "llm_not_configured") {
      return code
    }
  } catch {
    // Ignore non-JSON error payloads
  }
  return res.status >= 500 ? "service_unreachable" : "model_error"
}

export async function callAgentInvestigate(params: {
  bundle: IncidentBundle
  incident: Incident
  alerts: Alert[]
  events: LogEvent[]
}): Promise<AiInvestigationResult> {
  const env = getAgentServiceEnv()
  if (!env.url || !env.token) {
    return buildTemplateFallbackResult({
      org: params.bundle.session_org,
      incident: params.incident,
      alerts: params.alerts,
      events: params.events,
      maskPii: params.bundle.pii_masked,
      followUp: params.bundle.follow_up ?? null,
      fallbackReason: "no_service_url",
      reasonNote: "AI service is not configured on the server; using deterministic template.",
    })
  }

  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), env.timeoutMs)
  try {
    const res = await fetch(`${env.url}/investigate`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-agent-token": env.token,
      },
      body: JSON.stringify(params.bundle),
      signal: controller.signal,
      cache: "no-store",
    })
    if (!res.ok) {
      const fallbackReason = await extractUpstreamFallbackReason(res)
      const note =
        fallbackReason === "rate_limited_429"
          ? "AI busy (rate limited); showing deterministic template summary."
          : `AI fallback activated (${fallbackReason}); showing deterministic template summary.`
      return buildTemplateFallbackResult({
        org: params.bundle.session_org,
        incident: params.incident,
        alerts: params.alerts,
        events: params.events,
        maskPii: params.bundle.pii_masked,
        followUp: params.bundle.follow_up ?? null,
        fallbackReason,
        reasonNote: note,
      })
    }
    return (await res.json()) as AiInvestigationResult
  } catch (err) {
    const isTimeout = err instanceof Error && err.name === "AbortError"
    const fallbackReason: FallbackReason = isTimeout ? "timeout" : "service_unreachable"
    const msg = isTimeout ? "AI request timed out" : "AI service unreachable"
    return buildTemplateFallbackResult({
      org: params.bundle.session_org,
      incident: params.incident,
      alerts: params.alerts,
      events: params.events,
      maskPii: params.bundle.pii_masked,
      followUp: params.bundle.follow_up ?? null,
      fallbackReason,
      reasonNote: `${msg}; showing deterministic template summary.`,
    })
  } finally {
    clearTimeout(timer)
  }
}

export async function bestEffortResumeAgent(params: {
  org: string
  incidentId: string
  decision: "approve" | "reject"
  decidedBy: string
  followUp?: FollowUpContext | null
}): Promise<AiVerifierExplanation | null> {
  const env = getAgentServiceEnv()
  if (!env.url || !env.token) return null

  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), Math.min(env.timeoutMs, 8000))
  try {
    const res = await fetch(`${env.url}/resume`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-agent-token": env.token,
      },
      body: JSON.stringify({
        thread_id: `${params.org}:${params.incidentId}`,
        decision: params.decision,
        decided_by: params.decidedBy,
        follow_up: params.followUp ?? null,
      }),
      signal: controller.signal,
      cache: "no-store",
    })
    if (!res.ok) return null
    const data = (await res.json()) as { verifier_explanation?: AiVerifierExplanation | null }
    return data.verifier_explanation ?? null
  } catch {
    return null
  } finally {
    clearTimeout(timer)
  }
}
