"use client"

import { useEffect, useState } from "react"
import {
  BookOpen,
  Bot,
  Brain,
  CheckCircle2,
  ExternalLink,
  History,
  Loader2,
  ShieldAlert,
  Sparkles,
  Terminal,
  ThumbsDown,
  ThumbsUp,
  Trash2,
} from "lucide-react"
import { Button } from "@/components/ui/button"
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { buildTemplateFallbackResult, type AiInvestigationResult } from "@/lib/ai/contracts"
import { deriveKnowledgePanelState, type KnowledgeDrawerItem } from "@/lib/ai/knowledge-ui"
import type { AgentMemoryItem, FeedbackVerdict, MemoryScope } from "@/lib/db/memory"
import { getDemoSessionHeaders, getDemoSessionId } from "@/lib/demo-session"
import { ACTION_LABEL, collectActors, maskActor, maskText } from "@/lib/report"
import { resolveEffectiveMaskPii, useDemo } from "@/lib/store"
import type { Alert, Incident, LogEvent } from "@/lib/types"

interface StreamStep {
  id: string
  kind: "step" | "tool" | "guardrail" | "error"
  text: string
}

export function AiInvestigatorPanel({
  incident,
  alerts,
  events,
  onHighlightEvidence,
  maskPiiOverride,
}: {
  incident: Incident
  alerts: Alert[]
  events: LogEvent[]
  onHighlightEvidence: (ids: string[]) => void
  maskPiiOverride?: boolean
}) {
  const backendMode = useDemo((s) => s.backendMode)
  const hydrated = useDemo((s) => s.hydrated)
  const appMode = useDemo((s) => s.appMode)
  const maskPii = useDemo((s) => s.maskPii)
  const maskPiiByMode = useDemo((s) => s.maskPiiByMode)
  const isLiveIncident =
    incident.id.startsWith("LIVE-") ||
    events.some((e) => e.sourceKind === "github" || e.sourceKind === "upload")
  const effectiveMaskPii =
    maskPiiOverride ??
    resolveEffectiveMaskPii({ appMode, maskPii, hydrated, maskPiiByMode }, isLiveIncident)
  const [loading, setLoading] = useState(false)
  const [steps, setSteps] = useState<StreamStep[]>([])
  const [result, setResult] = useState<AiInvestigationResult | null>(null)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [selectedChunk, setSelectedChunk] = useState<KnowledgeDrawerItem | null>(null)
  const [memories, setMemories] = useState<AgentMemoryItem[]>([])
  const [memoryDrawerOpen, setMemoryDrawerOpen] = useState(false)
  const [fbHelpful, setFbHelpful] = useState<boolean | null>(null)
  const [fbVerdict, setFbVerdict] = useState<FeedbackVerdict>("true_positive")
  const [fbScope, setFbScope] = useState<MemoryScope>("user")
  const [fbNote, setFbNote] = useState("")
  const [fbBusy, setFbBusy] = useState(false)
  const [fbSavedMsg, setFbSavedMsg] = useState<string | null>(null)
  const knowledgePanel = deriveKnowledgePanelState(result)
  const actors = [
    ...new Set([
      ...collectActors(incident, alerts, events),
      ...memories.filter((m) => m.scope === "user" && m.key.trim()).map((m) => m.key.trim()),
    ]),
  ]
  const displayText = (text: string) => maskText(text, actors, effectiveMaskPii)
  const displayActor = (val: string) => maskActor(val, effectiveMaskPii)

  const refreshMemories = async () => {
    if (backendMode !== "supabase") return
    try {
      const res = await fetch("/api/memories", { headers: getDemoSessionHeaders() })
      if (res.ok) {
        const data = (await res.json()) as { memories?: AgentMemoryItem[] }
        setMemories(data.memories ?? [])
      }
    } catch {
      // Ignore transient memory fetch failures
    }
  }

  useEffect(() => {
    if (backendMode !== "supabase") return
    let cancelled = false
    fetch(`/api/ai/investigate?incidentId=${encodeURIComponent(incident.id)}`, {
      headers: getDemoSessionHeaders(),
    })
      .then((res) => (res.ok ? (res.json() as Promise<{ investigation: AiInvestigationResult | null }>) : null))
      .then((data) => {
        if (!cancelled && data?.investigation) {
          setResult(data.investigation)
        }
      })
      .catch(() => {})
    fetch("/api/memories", { headers: getDemoSessionHeaders() })
      .then((res) => (res.ok ? (res.json() as Promise<{ memories?: AgentMemoryItem[] }>) : null))
      .then((data) => {
        if (!cancelled && data?.memories) {
          setMemories(data.memories)
        }
      })
      .catch(() => {})
    return () => {
      cancelled = true
    }
  }, [backendMode, incident.id])

  const submitFeedbackForm = async () => {
    if (backendMode !== "supabase" || fbBusy) return
    setFbBusy(true)
    setFbSavedMsg(null)
    try {
      const keyByScope =
        fbScope === "user"
          ? incident.user
          : fbScope === "ip"
            ? incident.ips[0] ?? incident.user
            : fbScope === "rule"
              ? alerts[0]?.ruleId ?? "org"
              : getDemoSessionId()
      const res = await fetch("/api/ai/feedback", {
        method: "POST",
        headers: getDemoSessionHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          incidentId: incident.id,
          aiInvestigationId: result?.id ?? null,
          helpful: fbHelpful,
          verdict: fbVerdict,
          note: fbNote,
          scope: fbScope,
          key: keyByScope,
          actionType: result?.proposed_action?.action_type ?? null,
          ruleIds: alerts.map((a) => a.ruleId),
        }),
      })
      if (res.ok) {
        const saved = (await res.json()) as { memory?: AgentMemoryItem | null }
        setFbNote("")
        setFbSavedMsg(
          saved.memory
            ? `Saved feedback & stored session memory (${saved.memory.scope}: ${
                saved.memory.scope === "user" ? displayActor(saved.memory.key) : displayText(saved.memory.key)
              }).`
            : "Saved feedback.",
        )
        await refreshMemories()
      }
    } finally {
      setFbBusy(false)
    }
  }

  const removeOneMemory = async (id: string) => {
    const res = await fetch(`/api/memories/${encodeURIComponent(id)}`, {
      method: "DELETE",
      headers: getDemoSessionHeaders(),
    })
    if (res.ok) {
      setMemories((prev) => prev.filter((m) => m.id !== id))
    }
  }

  const removeAllMemories = async () => {
    const res = await fetch("/api/memories", {
      method: "DELETE",
      headers: getDemoSessionHeaders(),
    })
    if (res.ok) {
      setMemories([])
    }
  }

  const appendStep = (kind: StreamStep["kind"], text: string) => {
    setSteps((prev) => [...prev.slice(-24), { id: `${Date.now()}-${prev.length}`, kind, text }])
  }

  const runInvestigation = async () => {
    setLoading(true)
    setErrorMsg(null)
    setSteps([])

    if (backendMode !== "supabase") {
      appendStep("step", "Local mode active: running deterministic template fallback.")
      setResult(
        buildTemplateFallbackResult({
          org: getDemoSessionId(),
          incident,
          alerts,
          events,
          maskPii: effectiveMaskPii,
          fallbackReason: "service_unreachable",
          reasonNote: "Supabase disconnected; showing deterministic template investigation.",
        }),
      )
      setLoading(false)
      return
    }

    try {
      const res = await fetch("/api/ai/investigate/stream", {
        method: "POST",
        headers: getDemoSessionHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({
          incidentId: incident.id,
          maskPii: effectiveMaskPii,
        }),
      })

      if (!res.ok || !res.body) {
        throw new Error(`Investigation failed (${res.status})`)
      }

      const reader = res.body.getReader()
      const decoder = new TextDecoder()
      let buffer = ""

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
          const raw = dataLines.join("\n")
          if (!raw) continue

          let payload: Record<string, unknown> = {}
          try {
            payload = JSON.parse(raw) as Record<string, unknown>
          } catch {
            continue
          }

          if (evName === "step_started") {
            const label = String(payload.label ?? payload.node ?? "Working...")
            appendStep("step", label)
          } else if (evName === "tool_called") {
            const tool = String(payload.tool ?? "tool")
            const args = payload.args ? JSON.stringify(payload.args) : ""
            appendStep("tool", `Tool ${tool}${args && args !== "{}" ? `(${args})` : ""}`)
          } else if (evName === "guardrail_flag") {
            appendStep("guardrail", String(payload.note ?? "Guardrail applied"))
          } else if (evName === "error") {
            const msg = String(payload.message ?? "AI error")
            appendStep("error", msg)
            setErrorMsg(msg)
          } else if (evName === "final_result") {
            setResult(payload as unknown as AiInvestigationResult)
          }
        }
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : "AI investigation failed"
      setErrorMsg(msg)
      setResult(
        buildTemplateFallbackResult({
          org: getDemoSessionId(),
          incident,
          alerts,
          events,
          maskPii: effectiveMaskPii,
          fallbackReason: "service_unreachable",
          reasonNote: `${msg}; fell back cleanly to deterministic template.`,
        }),
      )
    } finally {
      setLoading(false)
    }
  }

  return (
    <Card className="gap-3 border-primary/30">
      <CardHeader>
        <div className="flex flex-wrap items-center gap-2">
          <CardTitle className="flex items-center gap-2 text-sm">
            <Bot className="size-4 text-primary" aria-hidden="true" />
            AI Investigator
          </CardTitle>
          {result ? (
            result.source === "template" ? (
              <span className="inline-flex items-center gap-1.5 rounded border border-sev-medium/40 bg-sev-medium/10 px-1.5 py-0.5 font-mono text-[11px] text-sev-medium">
                <span>Template mode</span>
                {result.fallback_reason ? (
                  <code className="rounded bg-background/60 px-1 text-[10px] text-foreground/80">
                    {result.fallback_reason}
                  </code>
                ) : null}
              </span>
            ) : (
              <span className="rounded border border-sev-low/40 bg-sev-low/10 px-1.5 py-0.5 font-mono text-[11px] text-sev-low">
                Gemini AI {result.cached ? "(cached)" : ""}
              </span>
            )
          ) : null}
          {result?.used_memory_ids && result.used_memory_ids.length > 0 ? (
            <span className="rounded border border-primary/40 bg-primary/10 px-1.5 py-0.5 font-mono text-[11px] text-primary">
              Used {result.used_memory_ids.length} analyst note{result.used_memory_ids.length === 1 ? "" : "s"}
            </span>
          ) : null}
          {result?.retrieval_debug?.memory_boost_applied ? (
            <span className="rounded border border-border bg-background px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
              Memory RAG boost (+{(result.retrieval_debug.memory_boost_value ?? 0.004).toFixed(4)})
            </span>
          ) : null}
        </div>
        <CardDescription>
          AI-generated, deterministic severity and confidence are unchanged
        </CardDescription>
        <CardAction className="flex items-center gap-2">
          {backendMode === "supabase" ? (
            <Button
              size="sm"
              variant="outline"
              onClick={() => {
                void refreshMemories()
                setMemoryDrawerOpen(true)
              }}
            >
              <Brain className="size-3.5" data-icon="inline-start" aria-hidden="true" />
              Memory ({memories.length})
            </Button>
          ) : null}
          <Button size="sm" variant={result ? "outline" : "default"} disabled={loading} onClick={() => void runInvestigation()}>
            {loading ? (
              <Loader2 className="animate-spin" data-icon="inline-start" aria-hidden="true" />
            ) : (
              <Sparkles data-icon="inline-start" aria-hidden="true" />
            )}
            {loading ? "Investigating..." : result ? "Re-run AI investigation" : "Run AI investigation"}
          </Button>
        </CardAction>
      </CardHeader>

      <CardContent className="flex flex-col gap-3">
        {steps.length > 0 ? (
          <div
            aria-live="polite"
            className="flex flex-col gap-1 rounded-md border border-border bg-background/80 p-2.5 font-mono text-[11px]"
          >
            {steps.map((s) => (
              <div key={s.id} className="flex items-start gap-1.5 text-muted-foreground">
                <Terminal className="mt-0.5 size-3 shrink-0 text-primary" aria-hidden="true" />
                <span className={s.kind === "guardrail" ? "text-sev-medium" : s.kind === "error" ? "text-sev-critical" : "text-foreground/85"}>
                  {displayText(s.text)}
                </span>
              </div>
            ))}
          </div>
        ) : null}

        {errorMsg ? (
          <p className="text-xs text-sev-medium">{errorMsg}</p>
        ) : null}

        {result ? (
          <div className="flex flex-col gap-3">
            <div className="flex flex-col gap-1">
              <p className="text-sm font-medium text-pretty">{displayText(result.report.headline)}</p>
              <p className="text-sm leading-relaxed text-foreground/85 text-pretty">{displayText(result.report.narrative)}</p>
            </div>

            {result.report.attack_phases.length > 0 ? (
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-xs text-muted-foreground">Attack phases:</span>
                {result.report.attack_phases.map((p) => (
                  <span key={p} className="rounded border border-border bg-background px-1.5 py-0.5 font-mono text-[11px]">
                    {p}
                  </span>
                ))}
              </div>
            ) : null}

            {result.report.findings.length > 0 ? (
              <ul className="flex flex-col gap-2">
                {result.report.findings.map((f, idx) => (
                  <li key={`${f.mitre_id}-${idx}`} className="flex flex-col gap-1.5 rounded-md border border-border bg-background p-2.5 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[11px] text-muted-foreground">{f.mitre_id}</span>
                      <span className="font-mono text-[11px] text-muted-foreground">{f.confidence}% confidence</span>
                    </div>
                    <p className="text-sm leading-relaxed text-pretty">{displayText(f.text)}</p>
                    <div className="flex flex-wrap items-center gap-1">
                      <span className="text-[11px] text-muted-foreground">Evidence:</span>
                      {f.evidence_event_ids.map((eid) => (
                        <button
                          key={eid}
                          type="button"
                          onClick={() => onHighlightEvidence([eid])}
                          className="rounded border border-border bg-card px-1.5 py-0.5 font-mono text-[11px] text-primary hover:border-primary/60"
                        >
                          {eid}
                        </button>
                      ))}
                    </div>
                  </li>
                ))}
              </ul>
            ) : null}

            {result.proposed_action ? (
              <div className="flex flex-col gap-1 rounded-md border border-primary/30 bg-primary/5 p-2.5 text-xs">
                <div className="flex items-center gap-1.5 font-medium text-foreground">
                  <CheckCircle2 className="size-3.5 text-primary" aria-hidden="true" />
                  <span>
                    Suggested remediation: {ACTION_LABEL[result.proposed_action.action_type]} on{" "}
                    <code className="font-mono">{displayText(result.proposed_action.target)}</code>
                  </span>
                </div>
                <p className="text-muted-foreground">{displayText(result.proposed_action.rationale)}</p>
                {result.personalization_reasons?.[result.proposed_action.action_type] ? (
                  <p className="font-mono text-[11px] text-primary">
                    Recommendation ranking: {result.personalization_reasons[result.proposed_action.action_type]}
                  </p>
                ) : null}
                <p className="text-[11px] text-muted-foreground">
                  Risk if wrong: {result.proposed_action.risk_if_wrong} · Maps to the Approve/Reject panel (human approval required).
                </p>
              </div>
            ) : null}

            {result.guardrail_notes.length > 0 ? (
              <div className="flex flex-col gap-1 rounded-md border border-sev-medium/40 bg-sev-medium/5 p-2.5 text-xs">
                <span className="flex items-center gap-1.5 font-medium text-sev-medium">
                  <ShieldAlert className="size-3.5" aria-hidden="true" />
                  Guardrail notes
                </span>
                <ul className="list-disc pl-4 text-muted-foreground">
                  {result.guardrail_notes.map((n) => (
                    <li key={n}>{displayText(n)}</li>
                  ))}
                </ul>
              </div>
            ) : null}

            <div className="flex flex-col gap-2 rounded-md border border-border bg-background/80 p-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="flex items-center gap-1.5 font-medium text-foreground">
                  <BookOpen className="size-3.5 text-primary" aria-hidden="true" />
                  Knowledge used
                </span>
                <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10px]">
                  {knowledgePanel.isKeywordOnly ? (
                    <span className="rounded border border-sev-medium/40 bg-sev-medium/10 px-1.5 py-0.5 text-sev-medium">
                      Keyword-only retrieval
                      {knowledgePanel.fallbackReason ? ` (${knowledgePanel.fallbackReason})` : ""}
                    </span>
                  ) : knowledgePanel.retrievalMode !== "none" ? (
                    <span className="rounded border border-primary/30 bg-primary/10 px-1.5 py-0.5 text-primary">
                      {knowledgePanel.retrievalMode}
                    </span>
                  ) : null}
                </div>
              </div>

              {knowledgePanel.status === "empty" ? (
                <p className="text-muted-foreground">
                  No KB references retrieved for this investigation
                  {knowledgePanel.fallbackReason ? ` (${knowledgePanel.fallbackReason})` : ""}.
                </p>
              ) : (
                <div className="flex flex-col gap-2.5">
                  {knowledgePanel.playbooksAndTechniques.length > 0 ? (
                    <div className="grid gap-2 md:grid-cols-2">
                      {knowledgePanel.playbooksAndTechniques.map((item) => (
                        <button
                          key={item.chunk_id}
                          type="button"
                          onClick={() => setSelectedChunk(item)}
                          className="flex flex-col items-start gap-1 rounded border border-border bg-card p-2 text-left transition-colors hover:border-primary/60"
                        >
                          <div className="flex w-full items-center justify-between gap-2">
                            <span className="font-mono text-[10px] text-primary">
                              {item.chunk_id}
                            </span>
                            <span className="rounded border border-border px-1 font-mono text-[10px] text-muted-foreground">
                              {item.doc_type === "playbook" ? "playbook" : "ATT&CK"}
                            </span>
                          </div>
                          <span className="font-medium text-foreground">{item.title}</span>
                          <span className="line-clamp-2 text-[11px] text-muted-foreground">
                            {item.snippet}
                          </span>
                        </button>
                      ))}
                    </div>
                  ) : null}

                  {knowledgePanel.pastIncidents.length > 0 ? (
                    <div className="flex flex-col gap-1.5">
                      <span className="flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground">
                        <History className="size-3.5" aria-hidden="true" />
                        Similar past incidents
                      </span>
                      <div className="grid gap-2 md:grid-cols-2">
                        {knowledgePanel.pastIncidents.map((item) => (
                          <button
                            key={item.chunk_id}
                            type="button"
                            onClick={() => setSelectedChunk(item)}
                            className="flex flex-col items-start gap-1 rounded border border-border bg-card p-2 text-left transition-colors hover:border-primary/60"
                          >
                            <span className="font-mono text-[10px] text-primary">
                              {item.chunk_id}
                            </span>
                            <span className="font-medium text-foreground">{item.title}</span>
                            <span className="line-clamp-2 text-[11px] text-muted-foreground">
                              {item.snippet}
                            </span>
                          </button>
                        ))}
                      </div>
                    </div>
                  ) : null}
                </div>
              )}
            </div>

            {backendMode === "supabase" ? (
              <div className="flex flex-col gap-2 rounded-md border border-border bg-background/60 p-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-medium text-foreground">Analyst feedback &amp; session memory</span>
                  <div className="flex items-center gap-1.5">
                    <Button
                      type="button"
                      size="xs"
                      variant={fbHelpful === true ? "default" : "outline"}
                      onClick={() => setFbHelpful(fbHelpful === true ? null : true)}
                    >
                      <ThumbsUp className="size-3" data-icon="inline-start" aria-hidden="true" />
                      Helpful
                    </Button>
                    <Button
                      type="button"
                      size="xs"
                      variant={fbHelpful === false ? "destructive" : "outline"}
                      onClick={() => setFbHelpful(fbHelpful === false ? null : false)}
                    >
                      <ThumbsDown className="size-3" data-icon="inline-start" aria-hidden="true" />
                      Not helpful
                    </Button>
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    aria-label="Analyst verdict"
                    value={fbVerdict}
                    onChange={(e) => setFbVerdict(e.target.value as FeedbackVerdict)}
                    className="rounded border border-border bg-card px-2 py-1 text-xs text-foreground"
                  >
                    <option value="true_positive">True positive</option>
                    <option value="false_positive">False positive</option>
                    <option value="unclear">Unclear</option>
                  </select>
                  <select
                    aria-label="Memory scope"
                    value={fbScope}
                    onChange={(e) => setFbScope(e.target.value as MemoryScope)}
                    className="rounded border border-border bg-card px-2 py-1 text-xs text-foreground"
                  >
                    <option value="user">Scope: user ({displayActor(incident.user)})</option>
                    <option value="ip">Scope: IP ({incident.ips[0] ?? "none"})</option>
                    <option value="rule">Scope: rule ({alerts[0]?.ruleId ?? "none"})</option>
                    <option value="org">Scope: session org</option>
                  </select>
                </div>
                <div className="flex flex-col gap-2 sm:flex-row">
                  <input
                    type="text"
                    maxLength={500}
                    value={fbNote}
                    onChange={(e) => setFbNote(e.target.value)}
                    placeholder="Optional note (stored untrusted in session memory for 30d, max 500 chars)..."
                    className="flex-1 rounded border border-border bg-card px-2.5 py-1.5 text-xs text-foreground placeholder:text-muted-foreground"
                  />
                  <Button size="sm" variant="secondary" disabled={fbBusy} onClick={() => void submitFeedbackForm()}>
                    {fbBusy ? "Saving..." : "Save feedback"}
                  </Button>
                </div>
                {fbSavedMsg ? <p className="text-[11px] text-sev-low">{fbSavedMsg}</p> : null}
              </div>
            ) : null}
          </div>
        ) : (
          <p className="text-xs text-muted-foreground">
            Click <strong>Run AI investigation</strong> for a tool-backed LangGraph correlation review, cited findings, and remediation rationale. Automatically falls back to deterministic templates when offline or rate-limited.
          </p>
        )}
      </CardContent>

      <Sheet open={Boolean(selectedChunk)} onOpenChange={(open) => !open && setSelectedChunk(null)}>
        <SheetContent className="w-full sm:max-w-lg">
          <SheetHeader>
            <SheetTitle className="font-mono text-sm">
              {selectedChunk?.chunk_id ?? "Knowledge Chunk"}
            </SheetTitle>
            <SheetDescription>
              {selectedChunk?.title} · section: {selectedChunk?.section}
            </SheetDescription>
          </SheetHeader>
          {selectedChunk ? (
            <div className="mt-4 flex flex-col gap-3 px-4 pb-6 text-xs">
              <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                <span className="rounded border border-border bg-card px-1.5 py-0.5">
                  doc_id: {selectedChunk.doc_id}
                </span>
                <span className="rounded border border-border bg-card px-1.5 py-0.5">
                  type: {selectedChunk.doc_type}
                </span>
                {selectedChunk.mitre_ids.map((m) => (
                  <span key={m} className="rounded border border-primary/40 bg-primary/10 px-1.5 py-0.5 text-primary">
                    {m}
                  </span>
                ))}
              </div>
              <div className="rounded-md border border-border bg-background p-3 leading-relaxed text-foreground/90">
                {selectedChunk.snippet}
              </div>
              {selectedChunk.rrf_score !== undefined ? (
                <div className="flex flex-wrap gap-2 font-mono text-[10px] text-muted-foreground">
                  <span>BM25: {selectedChunk.bm25_score?.toFixed(3) ?? "—"}</span>
                  <span>Vector: {selectedChunk.vector_score?.toFixed(3) ?? "—"}</span>
                  <span>RRF: {selectedChunk.rrf_score.toFixed(4)}</span>
                  {selectedChunk.rerank_score !== null && selectedChunk.rerank_score !== undefined ? (
                    <span>Rerank: {selectedChunk.rerank_score.toFixed(4)}</span>
                  ) : null}
                </div>
              ) : null}
              {selectedChunk.url ? (
                <a
                  href={selectedChunk.url}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 text-primary hover:underline"
                >
                  Open official MITRE ATT&amp;CK® reference
                  <ExternalLink className="size-3.5" aria-hidden="true" />
                </a>
              ) : null}
            </div>
          ) : null}
        </SheetContent>
      </Sheet>

      <Sheet open={memoryDrawerOpen} onOpenChange={setMemoryDrawerOpen}>
        <SheetContent className="w-full sm:max-w-lg">
          <SheetHeader>
            <SheetTitle className="flex items-center gap-2 text-sm">
              <Brain className="size-4 text-primary" aria-hidden="true" />
              Session Analyst Memories ({memories.length})
            </SheetTitle>
            <SheetDescription>
              Untrusted context notes scoped to this browser session only (30-day expiry). Never changes severity, confidence, or allowed actions.
            </SheetDescription>
          </SheetHeader>
          <div className="mt-4 flex flex-col gap-3 px-4 pb-6 text-xs">
            <div className="flex items-center justify-between gap-2">
              <span className="text-muted-foreground">{memories.length} active note(s)</span>
              {memories.length > 0 ? (
                <Button size="xs" variant="destructive" onClick={() => void removeAllMemories()}>
                  Clear all
                </Button>
              ) : null}
            </div>
            {memories.length === 0 ? (
              <p className="rounded-md border border-border bg-background p-3 text-muted-foreground">
                No active memories for this session. Submit feedback with a note after running an investigation to store context.
              </p>
            ) : (
              <ul className="flex flex-col gap-2">
                {memories.map((mem) => (
                  <li key={mem.id} className="flex flex-col gap-1.5 rounded-md border border-border bg-background p-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[11px] text-primary">
                        {mem.scope}: {mem.scope === "user" ? displayActor(mem.key) : displayText(mem.key)}
                      </span>
                      <Button
                        size="icon-xs"
                        variant="ghost"
                        aria-label={`Delete memory ${mem.id}`}
                        onClick={() => void removeOneMemory(mem.id)}
                      >
                        <Trash2 className="size-3.5 text-muted-foreground" />
                      </Button>
                    </div>
                    <p className="text-foreground/90">{displayText(mem.value)}</p>
                    <span className="font-mono text-[10px] text-muted-foreground">
                      Expires {new Date(mem.expiresAt).toLocaleDateString()}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </SheetContent>
      </Sheet>
    </Card>
  )
}
