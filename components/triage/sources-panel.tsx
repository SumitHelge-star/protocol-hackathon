"use client"

import Link from "next/link"
import { useRef, useState } from "react"
import useSWR from "swr"
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Download,
  FileUp,
  GitBranch,
  Loader2,
  RefreshCw,
  ShieldAlert,
  Webhook,
} from "lucide-react"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { getDemoSessionHeaders } from "@/lib/demo-session"
import { MAX_UPLOAD_BYTES, parseUploadLogs, SAMPLE_UPLOAD_CSV, SAMPLE_UPLOAD_JSON } from "@/lib/ingest/upload"
import { useDemo } from "@/lib/store"
import { cn } from "@/lib/utils"
import { formatDateTime } from "./badges"

interface SourceSummary {
  id: string
  kind: "github" | "upload"
  label: string
  config: Record<string, unknown>
  lastPolledAt: string | null
  lastEtag: string | null
  status: string
}

interface SourcesApiResponse {
  supabaseConnected: boolean
  githubConfigured: boolean
  webhookConfigured: boolean
  allowedRepos: string[]
  sources: SourceSummary[]
  caveats: {
    eventsApiMaxEvents: number
    eventsApiMaxDays: number
    lagNotice: string
  }
}

interface UploadResultSummary {
  filename: string
  accepted: number
  duplicate: number
  rejectedCount: number
  rejected: Array<{ index: number; reason: string }>
}

interface PollResultSummary {
  polledRepos: string[]
  accepted: number
  duplicate: number
  notModifiedRepos: string[]
  warnings: string[]
}

async function fetchSources(url: string): Promise<SourcesApiResponse> {
  const res = await fetch(url, { headers: getDemoSessionHeaders() })
  if (!res.ok) throw new Error(`Failed to load sources (${res.status})`)
  return res.json() as Promise<SourcesApiResponse>
}

function downloadTemplate(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime })
  const url = URL.createObjectURL(blob)
  const a = document.createElement("a")
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
}

export function SourcesPanel() {
  const appMode = useDemo((s) => s.appMode)
  const backendMode = useDemo((s) => s.backendMode)
  const setAppMode = useDemo((s) => s.setAppMode)
  const addLiveLocalEvents = useDemo((s) => s.addLiveLocalEvents)
  const detectLive = useDemo((s) => s.detectLive)

  const fileInputRef = useRef<HTMLInputElement>(null)
  const [dragActive, setDragActive] = useState(false)
  const [uploading, setUploading] = useState(false)
  const [uploadError, setUploadError] = useState<string | null>(null)
  const [uploadResult, setUploadResult] = useState<UploadResultSummary | null>(null)

  const [polling, setPolling] = useState(false)
  const [pollError, setPollError] = useState<string | null>(null)
  const [pollResult, setPollResult] = useState<PollResultSummary | null>(null)

  const { data: sourceInfo, mutate: refreshSources } = useSWR<SourcesApiResponse>(
    "/api/ingest/sources",
    fetchSources,
    { revalidateOnFocus: true },
  )

  const origin = typeof window !== "undefined" ? window.location.origin : "https://your-app.vercel.app"
  const webhookUrl = `${origin}/api/ingest/github/webhook`

  const handleFile = async (file: File) => {
    setUploadError(null)
    setUploadResult(null)
    if (file.size === 0) {
      setUploadError("Selected file is empty.")
      return
    }
    if (file.size > MAX_UPLOAD_BYTES) {
      setUploadError("File exceeds the 5 MB limit.")
      return
    }

    setUploading(true)
    try {
      if (backendMode !== "supabase") {
        const text = await file.text()
        const parsed = parseUploadLogs(text, file.name)
        addLiveLocalEvents(parsed.events)
        setUploadResult({
          filename: file.name,
          accepted: parsed.events.length,
          duplicate: 0,
          rejectedCount: parsed.rejected.length,
          rejected: parsed.rejected.slice(0, 10),
        })
        return
      }

      const form = new FormData()
      form.append("file", file)
      const res = await fetch("/api/ingest/upload", {
        method: "POST",
        headers: getDemoSessionHeaders(),
        body: form,
      })
      const payload = (await res.json().catch(() => ({}))) as Partial<UploadResultSummary> & {
        error?: string
        localMode?: boolean
      }
      if (!res.ok) {
        if (payload.localMode || res.status >= 500) {
          const text = await file.text()
          const parsed = parseUploadLogs(text, file.name)
          addLiveLocalEvents(parsed.events)
          setUploadResult({
            filename: file.name,
            accepted: parsed.events.length,
            duplicate: 0,
            rejectedCount: parsed.rejected.length,
            rejected: parsed.rejected.slice(0, 10),
          })
          return
        }
        throw new Error(payload.error ?? `Upload failed (${res.status})`)
      }

      if (appMode !== "live") setAppMode("live")
      setUploadResult({
        filename: payload.filename ?? file.name,
        accepted: payload.accepted ?? 0,
        duplicate: payload.duplicate ?? 0,
        rejectedCount: payload.rejectedCount ?? 0,
        rejected: payload.rejected ?? [],
      })
      await Promise.all([detectLive(), refreshSources()])
    } catch (err) {
      setUploadError(err instanceof Error ? err.message : "Upload failed")
    } finally {
      setUploading(false)
    }
  }

  const handlePollGitHub = async () => {
    setPollError(null)
    setPollResult(null)
    setPolling(true)
    try {
      const res = await fetch("/api/ingest/github/poll", {
        method: "POST",
        headers: getDemoSessionHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify({}),
      })
      const payload = (await res.json().catch(() => ({}))) as Partial<PollResultSummary> & {
        error?: string
        liveModeUnavailable?: boolean
      }
      if (!res.ok) {
        throw new Error(payload.error ?? `GitHub poll failed (${res.status})`)
      }
      if (appMode !== "live") setAppMode("live")
      setPollResult({
        polledRepos: payload.polledRepos ?? [],
        accepted: payload.accepted ?? 0,
        duplicate: payload.duplicate ?? 0,
        notModifiedRepos: payload.notModifiedRepos ?? [],
        warnings: payload.warnings ?? [],
      })
      await Promise.all([detectLive(), refreshSources()])
    } catch (err) {
      setPollError(err instanceof Error ? err.message : "GitHub poll failed")
    } finally {
      setPolling(false)
    }
  }

  const githubSources = (sourceInfo?.sources ?? []).filter((s) => s.kind === "github")
  const pollDisabled =
    polling || backendMode !== "supabase" || !sourceInfo?.githubConfigured || (sourceInfo?.allowedRepos.length ?? 0) === 0

  return (
    <div className="flex flex-col gap-5">
      {appMode !== "live" ? (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-card px-4 py-3">
          <div className="flex flex-col gap-0.5">
            <span className="text-sm font-medium">Currently in Demo mode (synthetic data)</span>
            <span className="text-xs text-muted-foreground">
              Demo mode stays isolated for the hackathon showcase. Switching or ingesting here activates opt-in Live mode.
            </span>
          </div>
          <Button size="sm" variant="outline" onClick={() => setAppMode("live")}>
            Switch to Live mode
            <ArrowRight data-icon="inline-end" aria-hidden="true" />
          </Button>
        </div>
      ) : null}

      <div className="grid gap-5 lg:grid-cols-2">
        <Card className="gap-4">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <FileUp className="size-4 text-primary" aria-hidden="true" />
              Upload Log File (JSON / NDJSON / CSV)
            </CardTitle>
            <CardDescription>
              Up to 5 MB and 10,000 rows per upload. Auth logs trigger rules R1–R7; malformed rows are quarantined without failing valid events.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div
              onDragOver={(e) => {
                e.preventDefault()
                setDragActive(true)
              }}
              onDragLeave={() => setDragActive(false)}
              onDrop={(e) => {
                e.preventDefault()
                setDragActive(false)
                const file = e.dataTransfer.files?.[0]
                if (file) void handleFile(file)
              }}
              className={cn(
                "flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed p-6 text-center transition-colors",
                dragActive ? "border-primary bg-primary/5" : "border-border bg-background/60",
              )}
            >
              <FileUp className="size-6 text-muted-foreground" aria-hidden="true" />
              <p className="text-sm font-medium">Drag and drop a `.csv`, `.ndjson`, or `.json` file</p>
              <p className="text-xs text-muted-foreground">
                Columns: timestamp, user, ip, country, device, event_type, resource, status
              </p>
              <input
                ref={fileInputRef}
                type="file"
                accept=".csv,.json,.ndjson,.jsonl,.txt"
                className="sr-only"
                onChange={(e) => {
                  const file = e.target.files?.[0]
                  if (file) void handleFile(file)
                  e.target.value = ""
                }}
              />
              <div className="mt-1 flex flex-wrap justify-center gap-2">
                <Button size="sm" disabled={uploading} onClick={() => fileInputRef.current?.click()}>
                  {uploading ? <Loader2 className="animate-spin" data-icon="inline-start" aria-hidden="true" /> : null}
                  {uploading ? "Uploading..." : "Select file"}
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => downloadTemplate("triageiq-sample.csv", SAMPLE_UPLOAD_CSV, "text/csv")}
                >
                  <Download data-icon="inline-start" aria-hidden="true" />
                  Sample CSV
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => downloadTemplate("triageiq-sample.json", SAMPLE_UPLOAD_JSON, "application/json")}
                >
                  <Download data-icon="inline-start" aria-hidden="true" />
                  Sample JSON
                </Button>
              </div>
            </div>

            {uploadError ? (
              <div role="alert" className="rounded-md border border-sev-critical/40 bg-sev-critical/10 px-3 py-2 text-xs text-sev-critical">
                {uploadError}
              </div>
            ) : null}

            {uploadResult ? (
              <div className="flex flex-col gap-2 rounded-md border border-sev-low/40 bg-sev-low/5 p-3 text-xs">
                <div className="flex items-center gap-2 font-medium text-sev-low">
                  <CheckCircle2 className="size-4" aria-hidden="true" />
                  <span>Imported {uploadResult.filename}</span>
                </div>
                <div className="grid grid-cols-3 gap-2 font-mono">
                  <div>accepted: {uploadResult.accepted}</div>
                  <div>duplicate: {uploadResult.duplicate}</div>
                  <div>rejected: {uploadResult.rejectedCount}</div>
                </div>
                {uploadResult.rejected.length > 0 ? (
                  <ul className="flex flex-col gap-1 border-t border-border/60 pt-2 font-mono text-[11px] text-muted-foreground">
                    {uploadResult.rejected.slice(0, 5).map((r) => (
                      <li key={`${r.index}-${r.reason}`}>
                        Row {r.index}: {r.reason}
                      </li>
                    ))}
                  </ul>
                ) : null}
                <div className="pt-1">
                  <Button nativeButton={false} size="sm" variant="outline" render={<Link href="/incidents" />}>
                    View incidents
                    <ArrowRight data-icon="inline-end" aria-hidden="true" />
                  </Button>
                </div>
              </div>
            ) : null}
          </CardContent>
        </Card>

        <Card className="gap-4">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <GitBranch className="size-4 text-primary" aria-hidden="true" />
              GitHub Repository Monitor (Read-only)
            </CardTitle>
            <CardDescription>
              Ingests sandbox repository events via read-only Events API polling or HMAC-verified webhooks and runs rules G1–G6.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex flex-col gap-2 rounded-md border border-border bg-background p-3 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-medium text-foreground">Allowlisted repositories</span>
                <span className="font-mono text-muted-foreground">
                  {sourceInfo?.githubConfigured ? "Token configured" : "GITHUB_TOKEN not set"}
                </span>
              </div>
              {sourceInfo?.allowedRepos.length ? (
                <ul className="flex flex-col gap-1.5">
                  {sourceInfo.allowedRepos.map((repo) => {
                    const meta = githubSources.find((s) => s.label === repo)
                    return (
                      <li key={repo} className="flex flex-wrap items-center justify-between gap-2 font-mono">
                        <span>{repo}</span>
                        <span className="text-muted-foreground">
                          {meta?.lastPolledAt ? `polled ${formatDateTime(meta.lastPolledAt)}` : "never polled"} ({meta?.status ?? "idle"})
                        </span>
                      </li>
                    )
                  })}
                </ul>
              ) : (
                <p className="text-muted-foreground">
                  No repos allowlisted. Set <code className="font-mono">GITHUB_TOKEN</code> and{" "}
                  <code className="font-mono">GITHUB_ALLOWED_REPOS=&quot;owner/sandbox-repo&quot;</code> on the server.
                </p>
              )}
              <div className="pt-1">
                <Button size="sm" disabled={pollDisabled} onClick={() => void handlePollGitHub()}>
                  {polling ? (
                    <Loader2 className="animate-spin" data-icon="inline-start" aria-hidden="true" />
                  ) : (
                    <RefreshCw data-icon="inline-start" aria-hidden="true" />
                  )}
                  Poll now
                </Button>
              </div>
            </div>

            {pollError ? (
              <div role="alert" className="rounded-md border border-sev-critical/40 bg-sev-critical/10 px-3 py-2 text-xs text-sev-critical">
                {pollError}
              </div>
            ) : null}

            {pollResult ? (
              <div className="flex flex-col gap-1.5 rounded-md border border-sev-low/40 bg-sev-low/5 p-3 text-xs">
                <span className="font-medium text-sev-low">
                  Polled {pollResult.polledRepos.join(", ")}
                </span>
                <span className="font-mono">
                  accepted: {pollResult.accepted} · duplicate: {pollResult.duplicate}
                  {pollResult.notModifiedRepos.length ? ` · 304 not modified: ${pollResult.notModifiedRepos.join(", ")}` : ""}
                </span>
                {pollResult.warnings.map((w) => (
                  <span key={w} className="text-sev-medium">
                    {w}
                  </span>
                ))}
              </div>
            ) : null}

            <div className="flex flex-col gap-1.5 rounded-md border border-border bg-background p-3 text-xs">
              <div className="flex items-center justify-between">
                <span className="flex items-center gap-1.5 font-medium">
                  <Webhook className="size-3.5 text-primary" aria-hidden="true" />
                  Webhook receiver
                </span>
                <span className="font-mono text-muted-foreground">
                  {sourceInfo?.webhookConfigured ? "HMAC active" : "GITHUB_WEBHOOK_SECRET unset"}
                </span>
              </div>
              <code className="rounded bg-muted/60 px-2 py-1 font-mono text-[11px] break-all">{webhookUrl}</code>
              <p className="leading-relaxed text-muted-foreground">
                Verify <code className="font-mono">X-Hub-Signature-256</code> (application/json). Subscribe to push, branch/tag create/delete, member, and public events on a dedicated sandbox repo only.
              </p>
            </div>

            <div className="flex items-start gap-2 rounded-md border border-sev-medium/40 bg-sev-medium/5 p-3 text-xs text-muted-foreground">
              <AlertTriangle className="mt-0.5 size-4 shrink-0 text-sev-medium" aria-hidden="true" />
              <div className="flex flex-col gap-1">
                <span className="font-medium text-foreground">GitHub Events API caveats</span>
                <span>
                  {sourceInfo?.caveats.lagNotice ??
                    "GitHub's Events API returns at most 300 events from the last 90 days and can lag 1-5 minutes. GitHub does not expose IP address, country, or device fields."}
                </span>
                <span className="flex items-center gap-1 text-foreground/80">
                  <ShieldAlert className="size-3.5 text-primary" aria-hidden="true" />
                  Use only a fine-grained single-repo read-only token (Metadata + Contents read). Matched secrets in commits are redacted before storage.
                </span>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  )
}
