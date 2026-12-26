import { NextRequest } from "next/server"
import { z } from "zod"
import { extractUpstreamFallbackReason, getAgentServiceEnv } from "@/lib/ai/client"
import {
  buildIncidentBundle,
  buildTemplateFallbackResult,
  type AiInvestigationResult,
  type FallbackReason,
  followUpContextSchema,
} from "@/lib/ai/contracts"
import { handleApiError, parseJsonBody, resolveSessionOrg } from "@/lib/api/http"
import { enforceDurableRateLimit } from "@/lib/api/security"
import { saveAiInvestigation } from "@/lib/db/ai"
import { getIncidentDetail } from "@/lib/db/incidents"
import {
  getOrgPreferences,
  listDecisionOutcomes,
  selectRelevantMemories,
} from "@/lib/db/memory"
import { rankActionCandidates, ruleSignatureFromAlerts } from "@/lib/personalization"
import { getSupabaseServerClient } from "@/lib/supabase/server"

const postSchema = z.object({
  incidentId: z.string().min(1),
  maskPii: z.boolean().optional().default(false),
  followUp: followUpContextSchema.nullable().optional(),
})

function formatSse(event: string, data: unknown): Uint8Array {
  const line = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`
  return new TextEncoder().encode(line)
}

export async function POST(request: NextRequest) {
  let org: string
  let body: z.infer<typeof postSchema>
  try {
    org = resolveSessionOrg(request)
    body = await parseJsonBody(request, postSchema)
  } catch (err) {
    return handleApiError(err)
  }

  const client = getSupabaseServerClient()
  if (!client) {
    return new Response(JSON.stringify({ error: "Supabase not configured", localMode: true }), {
      status: 503,
      headers: { "Content-Type": "application/json" },
    })
  }

  const limited = await enforceDurableRateLimit({
    client,
    routeGroup: "ai-stream",
    sessionOrg: org,
    request,
    maxRequests: 20,
    windowSeconds: 60,
    failMode: "closed",
  })
  if (limited) return limited

  let detail
  try {
    detail = await getIncidentDetail(client, org, body.incidentId)
  } catch (err) {
    return handleApiError(err)
  }
  if (!detail) {
    return new Response(JSON.stringify({ error: `Incident ${body.incidentId} not found` }), {
      status: 404,
      headers: { "Content-Type": "application/json" },
    })
  }

  const [memories, outcomes, preferences] = await Promise.all([
    selectRelevantMemories(client, org, detail.incident, detail.alerts).catch(() => []),
    listDecisionOutcomes(client, org, ruleSignatureFromAlerts(detail.alerts)).catch(() => []),
    getOrgPreferences(client, org).catch(() => null),
  ])

  const bundle = buildIncidentBundle({
    org,
    incident: detail.incident,
    alerts: detail.alerts,
    events: detail.events,
    maskPii: body.maskPii,
    followUp: body.followUp ?? null,
    memories,
    outcomes,
    preferences,
  })

  const rankedCandidates = rankActionCandidates(
    bundle.action_candidates,
    ruleSignatureFromAlerts(detail.alerts),
    outcomes,
    preferences,
  )
  const personalizationReasons = Object.fromEntries(
    rankedCandidates.map((r) => [r.action_type, r.personalizationReason]),
  )

  const env = getAgentServiceEnv()
  const persistResult = async (result: AiInvestigationResult): Promise<AiInvestigationResult> => {
    if (Object.keys(personalizationReasons).length > 0 && !result.personalization_reasons) {
      result.personalization_reasons = personalizationReasons
    }
    try {
      return await saveAiInvestigation(client, org, detail.incident.id, result)
    } catch {
      return result
    }
  }

  const stream = new ReadableStream<Uint8Array>({
    async start(controller) {
      const sendTemplate = async (reasonNote: string, fallbackReason: FallbackReason) => {
        controller.enqueue(
          formatSse("step_started", {
            node: "template_fallback",
            label: "Generating deterministic investigation report",
          }),
        )
        controller.enqueue(formatSse("guardrail_flag", { node: "fallback", note: reasonNote }))
        const fallback = await persistResult(
          buildTemplateFallbackResult({
            org,
            incident: detail.incident,
            alerts: detail.alerts,
            events: detail.events,
            maskPii: body.maskPii,
            followUp: body.followUp ?? null,
            fallbackReason,
            reasonNote,
          }),
        )
        controller.enqueue(formatSse("final_result", fallback))
        controller.close()
      }

      if (!env.url || !env.token) {
        await sendTemplate(
          "AI service is not configured on the server; using deterministic template.",
          "no_service_url",
        )
        return
      }

      const abortController = new AbortController()
      const timer = setTimeout(() => abortController.abort(), env.timeoutMs)

      try {
        const upstream = await fetch(`${env.url}/investigate/stream`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "x-agent-token": env.token,
          },
          body: JSON.stringify(bundle),
          signal: abortController.signal,
          cache: "no-store",
        })

        if (!upstream.ok || !upstream.body) {
          const fallbackReason = await extractUpstreamFallbackReason(upstream)
          const note =
            fallbackReason === "rate_limited_429"
              ? "AI busy (rate limited); showing deterministic template summary."
              : `AI fallback activated (${fallbackReason}); showing deterministic template summary.`
          await sendTemplate(note, fallbackReason)
          return
        }

        const reader = upstream.body.getReader()
        const decoder = new TextDecoder()
        let buffer = ""
        let gotFinal = false

        while (true) {
          const { value, done } = await reader.read()
          if (done) break
          buffer += decoder.decode(value, { stream: true })
          const blocks = buffer.split(/\r?\n\r?\n/)
          buffer = blocks.pop() ?? ""

          for (const block of blocks) {
            const lines = block.split(/\r?\n/)
            let evName = "message"
            const dataLines: string[] = []
            for (const line of lines) {
              if (line.startsWith("event:")) evName = line.slice(6).trim()
              else if (line.startsWith("data:")) dataLines.push(line.slice(5).trim())
            }
            const rawData = dataLines.join("\n")
            if (!rawData) continue
            let parsedData: unknown = rawData
            try {
              parsedData = JSON.parse(rawData)
            } catch {
              // Keep raw string
            }

            if (evName === "final_result" && parsedData && typeof parsedData === "object") {
              gotFinal = true
              const saved = await persistResult(parsedData as AiInvestigationResult)
              controller.enqueue(formatSse("final_result", saved))
            } else {
              controller.enqueue(formatSse(evName, parsedData))
            }
          }
        }

        if (!gotFinal) {
          await sendTemplate(
            "AI stream ended early; showing deterministic template summary.",
            "service_unreachable",
          )
          return
        }
        controller.close()
      } catch (err) {
        const isTimeout = err instanceof Error && err.name === "AbortError"
        const msg = isTimeout ? "AI request timed out" : "AI service unreachable"
        await sendTemplate(
          `${msg}; showing deterministic template summary.`,
          isTimeout ? "timeout" : "service_unreachable",
        )
      } finally {
        clearTimeout(timer)
      }
    },
  })

  return new Response(stream, {
    headers: {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
    },
  })
}
