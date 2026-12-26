import { readFileSync } from "node:fs"
import path from "node:path"
import { NextRequest } from "next/server"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { buildTemplateFallbackResult, incidentBundleSchema } from "@/lib/ai/contracts"
import { deriveKnowledgePanelState } from "@/lib/ai/knowledge-ui"
import { BASELINES, SEED_EVENTS } from "@/lib/data"
import { ensureSessionSeeded, seedTemplateData } from "@/lib/db/demo"
import { runCorrelationService, runDetectionService } from "@/lib/db/service"
import { InMemorySupabaseMock } from "./helpers/mock-supabase"

let mockInstance: InMemorySupabaseMock | null = null

vi.mock("@/lib/supabase/server", () => ({
  DEFAULT_ORG: "acme-corp",
  getSupabaseServerClient: () => mockInstance?.asClient() ?? null,
}))

import { GET as getAiInvestigation, POST as postAiInvestigate } from "@/app/api/ai/investigate/route"
import { POST as postAiInvestigateStream } from "@/app/api/ai/investigate/stream/route"

const SESSION = "demo-qa-ai0001"

describe("AI Investigator proxy routes, fallback, and shared contracts", () => {
  const originalEnv = { ...process.env }
  const originalFetch = globalThis.fetch

  beforeEach(async () => {
    mockInstance = new InMemorySupabaseMock()
    await seedTemplateData(mockInstance.asClient())
    await ensureSessionSeeded(mockInstance.asClient(), SESSION)
    delete process.env.AGENT_SERVICE_URL
    delete process.env.AGENT_SERVICE_TOKEN
  })

  afterEach(() => {
    process.env = { ...originalEnv }
    globalThis.fetch = originalFetch
  })

  it("validates shared /contracts JSON fixtures against TypeScript Zod schemas", () => {
    for (const file of ["incident_bundle.sample.json", "github_bundle.sample.json"]) {
      const raw = JSON.parse(
        readFileSync(path.join(process.cwd(), "contracts", file), "utf8"),
      ) as unknown
      const parsed = incidentBundleSchema.parse(raw)
      expect(parsed.incident.id).toBeTruthy()
      expect(parsed.events.length).toBeGreaterThan(0)
    }
  })

  it("falls back to deterministic template summary when AGENT_SERVICE_URL is unset and persists record", async () => {
    const client = mockInstance!.asClient()
    await runDetectionService(client, SESSION)
    const { incidents } = await runCorrelationService(client, SESSION)
    const priyaInc = incidents.find((i) => i.user === "priya.sharma")!
    expect(priyaInc).toBeDefined()

    const res = await postAiInvestigate(
      new NextRequest("http://localhost/api/ai/investigate", {
        method: "POST",
        headers: { "x-demo-session": SESSION, "content-type": "application/json" },
        body: JSON.stringify({ incidentId: priyaInc.id }),
      }),
    )
    expect(res.status).toBe(200)
    const body = await res.json()
    expect(body.source).toBe("template")
    expect(body.fallback_reason).toBe("no_service_url")
    expect(body.report.findings.length).toBeGreaterThan(0)
    expect(JSON.stringify(body)).not.toContain("AGENT_SERVICE_TOKEN")

    const getRes = await getAiInvestigation(
      new NextRequest(`http://localhost/api/ai/investigate?incidentId=${priyaInc.id}`, {
        headers: { "x-demo-session": SESSION },
      }),
    )
    expect(getRes.status).toBe(200)
    expect((await getRes.json()).investigation?.source).toBe("template")
  })

  it("sends x-agent-token server-side only and never exposes token in SSE or JSON output", async () => {
    const client = mockInstance!.asClient()
    await runDetectionService(client, SESSION)
    const { incidents } = await runCorrelationService(client, SESSION)
    const priyaInc = incidents.find((i) => i.user === "priya.sharma")!

    process.env.AGENT_SERVICE_URL = "http://agent-service.internal:8001"
    process.env.AGENT_SERVICE_TOKEN = "super-secret-agent-token-123"

    let observedToken: string | null = null
    globalThis.fetch = vi.fn(async (_url: string | URL | Request, init?: RequestInit) => {
      observedToken = new Headers(init?.headers).get("x-agent-token")
      const ssePayload = [
        `event: step_started\ndata: ${JSON.stringify({ node: "investigator", label: "Checking baseline for priya.sharma" })}\n\n`,
        `event: final_result\ndata: ${JSON.stringify({
          source: "gemini",
          thread_id: `${SESSION}:${priyaInc.id}`,
          status: "awaiting_approval",
          report: {
            headline: "Gemini verified compromise",
            narrative: "Confirmed brute-force sequence and unauthorized MFA registration.",
            findings: [
              {
                text: "Brute-force from Tor IP",
                confidence: 90,
                evidence_event_ids: [priyaInc.eventIds[0]],
                mitre_id: "T1110",
              },
            ],
            attack_phases: ["Credential Access"],
            uncertainty_notes: [],
            correlation_notes: [],
          },
          proposed_action: null,
          guardrail_notes: [],
          timings: { investigator_ms: 14.2 },
          cached: false,
        })}\n\n`,
      ].join("")

      return new Response(ssePayload, {
        status: 200,
        headers: { "Content-Type": "text/event-stream" },
      })
    }) as typeof fetch

    const sseRes = await postAiInvestigateStream(
      new NextRequest("http://localhost/api/ai/investigate/stream", {
        method: "POST",
        headers: { "x-demo-session": SESSION, "content-type": "application/json" },
        body: JSON.stringify({ incidentId: priyaInc.id }),
      }),
    )
    expect(sseRes.status).toBe(200)
    const streamText = await sseRes.text()
    expect(observedToken).toBe("super-secret-agent-token-123")
    expect(streamText).toContain("event: step_started")
    expect(streamText).toContain("event: final_result")
    expect(streamText).toContain("Gemini verified compromise")
    expect(streamText).not.toContain("super-secret-agent-token-123")
  })

  it("emits SSE fallback events when upstream agent fails or is unconfigured", async () => {
    const client = mockInstance!.asClient()
    await runDetectionService(client, SESSION)
    const { incidents } = await runCorrelationService(client, SESSION)
    const priyaInc = incidents.find((i) => i.user === "priya.sharma")!

    const sseRes = await postAiInvestigateStream(
      new NextRequest("http://localhost/api/ai/investigate/stream", {
        method: "POST",
        headers: { "x-demo-session": SESSION, "content-type": "application/json" },
        body: JSON.stringify({ incidentId: priyaInc.id }),
      }),
    )
    const text = await sseRes.text()
    expect(text).toContain("event: guardrail_flag")
    expect(text).toContain("event: final_result")
    expect(text).toContain('"source":"template"')

    const offlineTemplate = buildTemplateFallbackResult({
      org: SESSION,
      incident: priyaInc,
      alerts: [],
      events: SEED_EVENTS.slice(0, 5),
      reasonNote: "Template mode verified",
    })
    expect(offlineTemplate.source).toBe("template")
    expect(BASELINES["priya.sharma"]).toBeDefined()
  })

  it("maps upstream 429 and 503 model_not_configured onto explicit fallback_reason codes", async () => {
    const client = mockInstance!.asClient()
    await runDetectionService(client, SESSION)
    const { incidents } = await runCorrelationService(client, SESSION)
    const priyaInc = incidents.find((i) => i.user === "priya.sharma")!

    process.env.AGENT_SERVICE_URL = "http://agent-service.internal:8001"
    process.env.AGENT_SERVICE_TOKEN = "tok"

    globalThis.fetch = vi.fn(async () => new Response("rate limited", { status: 429 })) as typeof fetch
    const r429 = await postAiInvestigate(
      new NextRequest("http://localhost/api/ai/investigate", {
        method: "POST",
        headers: { "x-demo-session": SESSION, "content-type": "application/json" },
        body: JSON.stringify({ incidentId: priyaInc.id }),
      }),
    )
    expect((await r429.json()).fallback_reason).toBe("rate_limited_429")

    globalThis.fetch = vi.fn(
      async () =>
        new Response(JSON.stringify({ detail: { error_code: "model_not_configured" } }), {
          status: 503,
          headers: { "content-type": "application/json" },
        }),
    ) as typeof fetch
    const r503 = await postAiInvestigate(
      new NextRequest("http://localhost/api/ai/investigate", {
        method: "POST",
        headers: { "x-demo-session": SESSION, "content-type": "application/json" },
        body: JSON.stringify({ incidentId: priyaInc.id }),
      }),
    )
    expect((await r503.json()).fallback_reason).toBe("model_not_configured")
  })

  it("derives Knowledge used panel states cleanly (empty, keyword-only fallback badge, and ready)", async () => {
    expect(deriveKnowledgePanelState(null).status).toBe("empty")

    const client = mockInstance!.asClient()
    await runDetectionService(client, SESSION)
    const { incidents } = await runCorrelationService(client, SESSION)
    const priyaInc = incidents.find((i) => i.user === "priya.sharma")!

    process.env.AGENT_SERVICE_URL = "http://agent-service.internal:8001"
    process.env.AGENT_SERVICE_TOKEN = "tok"

    globalThis.fetch = vi.fn(async () =>
      new Response(
        JSON.stringify({
          source: "gemini",
          fallback_reason: null,
          thread_id: `${SESSION}:${priyaInc.id}`,
          status: "awaiting_approval",
          report: {
            headline: "RAG-backed investigation",
            narrative: "Grounded in PB-001 and PI-001.",
            findings: [
              {
                text: "Brute force confirmed",
                confidence: 90,
                evidence_event_ids: [priyaInc.eventIds[0]],
                mitre_id: "T1110",
              },
            ],
            attack_phases: ["Credential Access"],
            uncertainty_notes: [],
            correlation_notes: [],
            knowledge_citations: [
              {
                doc_id: "PB-001",
                chunk_id: "PB-001#triggers-and-scope",
                title: "Playbook PB-001",
                doc_type: "playbook",
                section: "Triggers and Scope",
                quote_span: "R1-R4 correlated alerts",
                score: 0.032,
              },
            ],
          },
          proposed_action: null,
          knowledge_citations: [
            {
              doc_id: "PB-001",
              chunk_id: "PB-001#triggers-and-scope",
              title: "Playbook PB-001",
              doc_type: "playbook",
              section: "Triggers and Scope",
              quote_span: "R1-R4 correlated alerts",
              score: 0.032,
            },
          ],
          retrieval_debug: {
            query: "R1 T1110",
            mode: "keyword_only",
            reranker_used: "deterministic",
            fallback_reason: "embedding_error",
            embedding_cache_hit: false,
            latency_ms: 4.2,
            results: [
              {
                doc_id: "PI-001",
                chunk_id: "PI-001#summary-and-outcome",
                title: "Past Incident PI-001",
                doc_type: "past_incident",
                section: "Summary and Outcome",
                snippet: "Outcome: Reopened once, then Resolved.",
                bm25_score: 5.1,
                vector_score: 0,
                rrf_score: 0.016,
                tags: ["tor"],
                mitre_ids: ["T1110"],
              },
            ],
          },
          guardrail_notes: [],
          timings: {},
          cached: false,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    ) as typeof fetch

    const res = await postAiInvestigate(
      new NextRequest("http://localhost/api/ai/investigate", {
        method: "POST",
        headers: { "x-demo-session": SESSION, "content-type": "application/json" },
        body: JSON.stringify({ incidentId: priyaInc.id }),
      }),
    )
    expect(res.status).toBe(200)
    const body = await res.json()
    const uiState = deriveKnowledgePanelState(body)
    expect(uiState.status).toBe("ready")
    expect(uiState.isKeywordOnly).toBe(true)
    expect(uiState.fallbackReason).toBe("embedding_error")
    expect(uiState.playbooksAndTechniques.length).toBe(1)
    expect(uiState.pastIncidents.length).toBe(1)
  })
})
