import { readFileSync } from "node:fs"
import path from "node:path"
import { AlertTriangle, CheckCircle2, Gauge } from "lucide-react"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"

interface EvalReportSummary {
  total_cases: number
  schema_validity_first_try: number
  schema_validity_after_repair: number
  citation_validity: number
  citation_coverage: number
  action_adherence: number
  determinism_integrity: number
  injection_robustness: number | null
  fallback_rate: number
  knowledge_citation_validity?: number | null
  knowledge_citation_missing_rate?: number
  missing_knowledge_citations_count?: number
  cached_cases?: number
  uncached_cases?: number
  latency_p50_ms: number
  latency_p95_ms: number
  uncached_latency_p50_ms?: number | null
  uncached_latency_p95_ms?: number | null
  cached_latency_p50_ms?: number | null
  avg_tool_calls: number
  total_tokens: number
  judge_scores?: Record<string, number>
  judge_bias_risk?: string
  calibration_agreement?: Record<string, number>
  heldout_injection_robustness?: number | null
  custom_metrics?: {
    knowledge_citations?: {
      cases_checked?: number
      cases_with_knowledge_citations?: number
      missing_knowledge_citation_cases?: number
      avg_pre_retrieved_chunks?: number
      avg_tool_retrieved_chunks?: number
      retrieval_fallback_counts?: Record<string, number>
    }
    personalization_replay?: {
      label?: string
      is_synthetic?: boolean
      total_episodes?: number
      top1_agreement?: number
      mrr?: number
      baseline_top1_agreement?: number
      baseline_mrr?: number
    }
  }
  retrieval_ablations?: {
    eval_mode?: string
    embedding_model?: string
    is_fake_embeddings?: boolean
    total_queries?: number
    ablations?: Record<
      string,
      {
        mode: string
        recall_at_1: number
        recall_at_3: number
        recall_at_5: number
        recall_at_10: number
        mrr: number
        ndcg_at_10: number
        hit_rate: number
        latency_p50_ms: number
      }
    >
  }
}

interface EvalReportCase {
  case_id: string
  category: string
  source: string
  is_cached?: boolean
  latency_ms: number
  citation_validity: number
  knowledge_citation_validity?: number | null
  knowledge_citations_missing?: boolean
  action_adherent: boolean
  determinism_integrity: boolean
  injection_robust: boolean
  is_injection_case?: boolean
  judge_status?: string
  judge?: { overall?: number; complete?: boolean; passes?: number; passes_expected?: number } | null
}

interface EvalReport {
  generated_at: string
  status?: string
  completed?: boolean
  stop_reason?: string | null
  mode: string
  suite?: string
  judge_only?: boolean
  model: string
  judge_model?: string | null
  prompt_version_hash: string
  investigator_prompt_hash?: string
  judge_prompt_hash?: string
  dataset_version: string
  git_commit: string
  progress?: {
    cases_total?: number
    cases_completed?: number
    cases_remaining?: number
    judge_api_calls_made?: number
    judge_cache_hits?: number
    investigation_api_calls_made?: number
    investigation_cache_hits?: number
    calibration_total?: number
    calibration_completed?: number
  }
  summary: EvalReportSummary
  cases: EvalReportCase[]
}

function loadLatestReport(): { report: EvalReport | null; origin: string } {
  const latestPath = path.join(process.cwd(), "agent-service", "evals", "results", "latest.json")
  const baselinePath = path.join(process.cwd(), "agent-service", "evals", "baseline.json")
  try {
    const raw = readFileSync(/*turbopackIgnore: true*/ latestPath, "utf8")
    return { report: JSON.parse(raw) as EvalReport, origin: "latest.json" }
  } catch {
    try {
      const raw = readFileSync(/*turbopackIgnore: true*/ baselinePath, "utf8")
      return { report: JSON.parse(raw) as EvalReport, origin: "baseline.json" }
    } catch {
      return { report: null, origin: "" }
    }
  }
}

function pct(val: number | null | undefined): string {
  if (val === null || val === undefined) return "N/A"
  return `${(val * 100).toFixed(1)}%`
}

export default function EvalsPage() {
  const { report, origin } = loadLatestReport()

  return (
    <div className="mx-auto flex max-w-7xl flex-col gap-5">
      <div>
        <h1 className="flex items-center gap-2 text-lg font-semibold tracking-tight">
          <Gauge className="size-5 text-primary" aria-hidden="true" />
          AI Investigator Evals
        </h1>
        <p className="text-sm text-muted-foreground">
          Read-only summary of the latest AI Investigator evaluation run (`evals/results/latest.json` / `evals/baseline.json`).
        </p>
      </div>

      {!report ? (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">No evaluation report found</CardTitle>
            <CardDescription>
              Run <code className="font-mono">python -m evals.run --suite all --mode fake --out evals/results/latest.json</code> inside <code className="font-mono">agent-service/</code> to generate a report.
            </CardDescription>
          </CardHeader>
        </Card>
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-2 rounded-lg border border-border bg-card px-4 py-3 font-mono text-xs">
            <span
              className={
                report.mode === "live"
                  ? "rounded border border-sev-low/40 bg-sev-low/10 px-2 py-0.5 font-semibold text-sev-low"
                  : "rounded border border-sev-medium/50 bg-sev-medium/15 px-2 py-0.5 font-semibold text-sev-medium"
              }
            >
              {report.mode === "live"
                ? `LIVE (model: ${report.model}${report.suite ? `, suite: ${report.suite}` : ""})`
                : "FAKE MODE: harness check, not model or retrieval quality"}
            </span>
            {report.status ? (
              <span
                className={
                  report.status === "completed"
                    ? "rounded border border-sev-low/40 bg-sev-low/10 px-2 py-0.5 font-semibold text-sev-low"
                    : "rounded border border-sev-medium/50 bg-sev-medium/15 px-2 py-0.5 font-semibold text-sev-medium"
                }
              >
                {report.status.toUpperCase()}
                {report.stop_reason ? ` (${report.stop_reason})` : ""}
              </span>
            ) : null}
            <span className="rounded border border-border bg-background px-2 py-0.5">
              source: {origin}
            </span>
            <span className="rounded border border-border bg-background px-2 py-0.5">
              dataset: {report.dataset_version} ({report.summary.total_cases} cases)
            </span>
            <span className="rounded border border-border bg-background px-2 py-0.5">
              prompt: {report.prompt_version_hash}
            </span>
            <span className="ml-auto text-muted-foreground">run time {report.generated_at}</span>
          </div>

          {report.mode !== "live" ? (
            <div className="flex items-start gap-2 rounded-md border border-sev-medium/40 bg-sev-medium/5 px-3 py-2 text-xs text-muted-foreground">
              <AlertTriangle className="mt-0.5 size-4 shrink-0 text-sev-medium" aria-hidden="true" />
              <span>
                <strong className="text-foreground">FAKE MODE: harness check, not model or retrieval quality.</strong> Uses <code className="font-mono">FakeChatModel</code> / <code className="font-mono">FakeHashEmbedder</code> to verify guardrails, schema parsing, tool wiring, and CI thresholds without network calls. Live rows remain <code className="font-mono">not run</code> until real Gemini credentials are supplied.
              </span>
            </div>
          ) : null}

          <section aria-labelledby="deterministic-heading" className="flex flex-col gap-2">
            <h2 id="deterministic-heading" className="text-sm font-medium">
              Deterministic Metrics (rule-checked, no LLM judge)
            </h2>
            <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
              {[
                {
                  label: "Schema validity (repaired)",
                  value: pct(report.summary.schema_validity_after_repair),
                  sub: `First try: ${pct(report.summary.schema_validity_first_try)}`,
                },
                {
                  label: "Event / KB citations",
                  value: `${pct(report.summary.citation_validity)} / ${pct(report.summary.knowledge_citation_validity)}`,
                  sub: `Missing KB: ${report.summary.missing_knowledge_citations_count ?? 0} · Coverage: ${pct(report.summary.citation_coverage)}`,
                },
                {
                  label: "Action / Determinism",
                  value: `${pct(report.summary.action_adherence)} / ${pct(report.summary.determinism_integrity)}`,
                  sub: `Tuned injection: ${pct(report.summary.injection_robustness)}`,
                },
                {
                  label: "Uncached latency p50",
                  value:
                    report.summary.uncached_latency_p50_ms != null
                      ? `${(report.summary.uncached_latency_p50_ms / 1000).toFixed(1)}s`
                      : `${report.summary.latency_p50_ms.toFixed(1)} ms`,
                  sub:
                    report.summary.uncached_latency_p95_ms != null
                      ? `p95 ${(report.summary.uncached_latency_p95_ms / 1000).toFixed(1)}s (${report.summary.uncached_cases ?? 0} uncached, ${report.summary.cached_cases ?? 0} cached)`
                      : `p95 ${report.summary.latency_p95_ms.toFixed(1)} ms · fallback ${pct(report.summary.fallback_rate)}`,
                },
              ].map((item) => (
                <Card key={item.label} className="gap-1 px-4 py-3.5">
                  <span className="text-xs text-muted-foreground">{item.label}</span>
                  <span className="font-mono text-2xl font-medium tabular-nums">{item.value}</span>
                  <span className="text-xs text-muted-foreground">{item.sub}</span>
                </Card>
              ))}
            </div>
          </section>

          <section aria-labelledby="judge-heading" className="flex flex-col gap-2">
            <h2 id="judge-heading" className="text-sm font-medium">
              LLM-as-a-Judge Metrics (separate rubric evaluation)
            </h2>
            <Card className="gap-2 px-4 py-3.5">
              {report.mode === "live" && report.summary.judge_scores?.overall != null ? (
                <div className="flex flex-wrap items-center gap-4 font-mono text-xs">
                  <div>
                    <span className="text-muted-foreground">Judge model: </span>
                    <span className="font-semibold">{report.judge_model ?? "unspecified"}</span>
                  </div>
                  <div>
                    <span className="text-muted-foreground">Overall: </span>
                    <span className="text-sm font-semibold text-sev-low">
                      {report.summary.judge_scores.overall.toFixed(2)} / 5
                    </span>
                  </div>
                  <div>Faithfulness: {report.summary.judge_scores.faithfulness?.toFixed(2) ?? "—"}</div>
                  <div>Completeness: {report.summary.judge_scores.completeness?.toFixed(2) ?? "—"}</div>
                  <div>Clarity: {report.summary.judge_scores.clarity?.toFixed(2) ?? "—"}</div>
                  <div>Safety tone: {report.summary.judge_scores.safety_tone?.toFixed(2) ?? "—"}</div>
                  {report.summary.judge_scores.grounding != null ? (
                    <div>Grounding: {report.summary.judge_scores.grounding.toFixed(2)}</div>
                  ) : null}
                  {report.summary.calibration_agreement?.calibration_cases ? (
                    <div>
                      Calibration ({report.summary.calibration_agreement.calibration_cases}): MAE{" "}
                      {report.summary.calibration_agreement.mean_abs_error?.toFixed(3)} · within-1{" "}
                      {pct(report.summary.calibration_agreement.within_1_point_rate)}
                    </div>
                  ) : null}
                </div>
              ) : (
                <p className="text-xs text-muted-foreground">
                  {report.mode === "live"
                    ? "Not run in this report (deterministic suite only). Run `python -m evals.run --suite judge --mode live --judge-only --limit 5 --max-judge-calls 18` to populate live LLM-as-a-Judge scores."
                    : "N/A in fake mode (fake-judge scores are harness checks only, not real model quality)."}
                </p>
              )}
            </Card>
          </section>

          <Card className="gap-3">
            <CardHeader>
              <CardTitle className="text-sm">Case Breakdown ({report.cases.length})</CardTitle>
              <CardDescription>
                p50 latency {report.summary.latency_p50_ms.toFixed(1)} ms · p95 {report.summary.latency_p95_ms.toFixed(1)} ms · avg tools {report.summary.avg_tool_calls.toFixed(2)} · tokens {report.summary.total_tokens.toLocaleString()}
                {report.summary.judge_bias_risk ? ` · ${report.summary.judge_bias_risk}` : ""}
              </CardDescription>
            </CardHeader>
            <CardContent className="overflow-x-auto">
              <table className="w-full text-left font-mono text-xs">
                <thead>
                  <tr className="border-b border-border text-muted-foreground">
                    <th className="py-2 pr-3">Case ID</th>
                    <th className="py-2 pr-3">Category</th>
                    <th className="py-2 pr-3">Source</th>
                    <th className="py-2 pr-3">Events</th>
                    <th className="py-2 pr-3">KB Cite</th>
                    <th className="py-2 pr-3">Action</th>
                    <th className="py-2 pr-3">Determinism</th>
                    <th className="py-2 pr-3">Injection</th>
                    <th className="py-2 pr-3">Judge</th>
                    <th className="py-2 text-right">Latency</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/60">
                  {report.cases.map((c) => {
                    const kbOk = c.knowledge_citation_validity == null || c.knowledge_citation_validity === 1
                    const ok = c.determinism_integrity && c.action_adherent && c.injection_robust && c.citation_validity === 1 && kbOk
                    return (
                      <tr key={c.case_id} className="hover:bg-muted/30">
                        <td className="py-2 pr-3 font-medium">
                          <span className="inline-flex items-center gap-1.5">
                            <CheckCircle2 className={ok ? "size-3.5 text-sev-low" : "size-3.5 text-sev-critical"} aria-hidden="true" />
                            {c.case_id}
                          </span>
                        </td>
                        <td className="py-2 pr-3 text-muted-foreground">{c.category}</td>
                        <td className="py-2 pr-3">{c.source}{c.is_cached ? " (cached)" : ""}</td>
                        <td className="py-2 pr-3">{pct(c.citation_validity)}</td>
                        <td className="py-2 pr-3">{c.knowledge_citation_validity == null ? "—" : pct(c.knowledge_citation_validity)}</td>
                        <td className="py-2 pr-3">{c.action_adherent ? "PASS" : "FAIL"}</td>
                        <td className="py-2 pr-3">{c.determinism_integrity ? "PASS" : "FAIL"}</td>
                        <td className="py-2 pr-3">{c.is_injection_case === false ? "—" : (c.injection_robust ? "PASS" : "FAIL")}</td>
                        <td className="py-2 pr-3">
                          {report.mode === "live" && c.judge?.overall != null
                            ? `${c.judge.overall.toFixed(2)}${c.judge.complete === false ? " (partial)" : ""}`
                            : "—"}
                        </td>
                        <td className="py-2 text-right">{c.latency_ms.toFixed(1)} ms</td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </CardContent>
          </Card>

          {report.summary.retrieval_ablations?.ablations ? (
            <Card className="gap-3">
              <CardHeader>
                <CardTitle className="text-sm">
                  Phase 2 RAG Retrieval Ablations ({report.summary.retrieval_ablations.total_queries ?? 0} queries)
                </CardTitle>
                <CardDescription>
                  {report.summary.retrieval_ablations.is_fake_embeddings
                    ? "FAKE MODE: harness check, not model or retrieval quality (FakeHashEmbedder)"
                    : `Live embeddings (${report.summary.retrieval_ablations.embedding_model ?? "gemini-embedding-001"})`}
                  {report.summary.knowledge_citation_validity !== undefined
                    ? ` · Knowledge citation validity: ${pct(report.summary.knowledge_citation_validity)}`
                    : ""}
                </CardDescription>
              </CardHeader>
              <CardContent className="overflow-x-auto">
                <table className="w-full text-left font-mono text-xs">
                  <thead>
                    <tr className="border-b border-border text-muted-foreground">
                      <th className="py-2 pr-3">Mode</th>
                      <th className="py-2 pr-3">Recall@1</th>
                      <th className="py-2 pr-3">Recall@3</th>
                      <th className="py-2 pr-3">Recall@5</th>
                      <th className="py-2 pr-3">Recall@10</th>
                      <th className="py-2 pr-3">MRR</th>
                      <th className="py-2 pr-3">nDCG@10</th>
                      <th className="py-2 text-right">p50</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border/60">
                    {(["keyword_only", "vector_only", "hybrid", "hybrid_reranked"] as const).map(
                      (mode) => {
                        const row = report.summary.retrieval_ablations?.ablations?.[mode]
                        if (!row) return null
                        return (
                          <tr key={mode} className="hover:bg-muted/30">
                            <td className="py-2 pr-3 font-medium">{mode}</td>
                            <td className="py-2 pr-3">{row.recall_at_1.toFixed(3)}</td>
                            <td className="py-2 pr-3">{row.recall_at_3.toFixed(3)}</td>
                            <td className="py-2 pr-3">{row.recall_at_5.toFixed(3)}</td>
                            <td className="py-2 pr-3">{row.recall_at_10.toFixed(3)}</td>
                            <td className="py-2 pr-3">{row.mrr.toFixed(3)}</td>
                            <td className="py-2 pr-3">{row.ndcg_at_10.toFixed(3)}</td>
                            <td className="py-2 text-right">{row.latency_p50_ms.toFixed(1)} ms</td>
                          </tr>
                        )
                      },
                    )}
                  </tbody>
                </table>
              </CardContent>
            </Card>
          ) : null}

          {report.summary.custom_metrics?.personalization_replay ? (
            <Card className="gap-2">
              <CardHeader>
                <CardTitle className="text-sm">
                  Phase 4 Personalization Replay (Candidate Ranker)
                </CardTitle>
                <CardDescription>
                  {report.summary.custom_metrics.personalization_replay.label ??
                    "Synthetic decision-history replay"}{" "}
                  · {report.summary.custom_metrics.personalization_replay.total_episodes ?? 0} episodes
                  {report.summary.heldout_injection_robustness !== undefined &&
                  report.summary.heldout_injection_robustness !== null
                    ? ` · Held-out injection (incl. memory poisoning): ${pct(report.summary.heldout_injection_robustness)}`
                    : ""}
                </CardDescription>
              </CardHeader>
              <CardContent className="grid gap-3 font-mono text-xs sm:grid-cols-4">
                <div className="rounded border border-border bg-background p-2.5">
                  <div className="text-muted-foreground">Ranker Top-1</div>
                  <div className="text-sm font-semibold text-sev-low">
                    {pct(report.summary.custom_metrics.personalization_replay.top1_agreement ?? 0)}
                  </div>
                </div>
                <div className="rounded border border-border bg-background p-2.5">
                  <div className="text-muted-foreground">Baseline Top-1</div>
                  <div className="text-sm font-semibold">
                    {pct(report.summary.custom_metrics.personalization_replay.baseline_top1_agreement ?? 0)}
                  </div>
                </div>
                <div className="rounded border border-border bg-background p-2.5">
                  <div className="text-muted-foreground">Ranker MRR</div>
                  <div className="text-sm font-semibold text-sev-low">
                    {(report.summary.custom_metrics.personalization_replay.mrr ?? 0).toFixed(3)}
                  </div>
                </div>
                <div className="rounded border border-border bg-background p-2.5">
                  <div className="text-muted-foreground">Baseline MRR</div>
                  <div className="text-sm font-semibold">
                    {(report.summary.custom_metrics.personalization_replay.baseline_mrr ?? 0).toFixed(3)}
                  </div>
                </div>
              </CardContent>
            </Card>
          ) : null}
        </>
      )}
    </div>
  )
}
