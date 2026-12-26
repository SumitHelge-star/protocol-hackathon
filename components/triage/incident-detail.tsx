"use client"

import Link from "next/link"
import { useEffect, useMemo, useState } from "react"
import useSWR from "swr"
import { ArrowLeft, Sparkles } from "lucide-react"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { getDemoSessionHeaders } from "@/lib/demo-session"
import {
  attackPhase,
  buildFindings,
  collectActors,
  generateSummary,
  getIncidentUsers,
  maskActor,
  maskText,
  type Finding,
} from "@/lib/report"
import { resolveEffectiveMaskPii, useDemo } from "@/lib/store"
import type { Alert, Incident, LogEvent, ResponseAction, VerifyResult } from "@/lib/types"
import { cn } from "@/lib/utils"
import { AiInvestigatorPanel } from "./ai-investigator-panel"
import { useLiveModeEnabled } from "./app-shell"
import { ConfidenceBadge, formatDateTime, formatTime, MitreTag, SeverityBadge, SeverityDot, StatusBadge } from "./badges"
import { EVENT_TYPE_STYLE } from "./live-log-feed"
import { PipelineStrip, pipelineStage } from "./pipeline-strip"
import { ResponsePanel } from "./response-panel"

interface RemoteIncidentDetail {
  incident: Incident
  alerts: Alert[]
  findings: Finding[]
  events: LogEvent[]
  actions: ResponseAction[]
  verificationRuns: VerifyResult[]
}

async function fetchDetail(url: string): Promise<RemoteIncidentDetail | null> {
  const res = await fetch(url, {
    headers: getDemoSessionHeaders(),
  })
  if (res.status === 404) return null
  if (!res.ok) throw new Error(`Failed to fetch incident (${res.status})`)
  return res.json() as Promise<RemoteIncidentDetail>
}

export function IncidentDetail({ id }: { id: string }) {
  const storeIncident = useDemo((s) => s.incidents.find((i) => i.id === id))
  const alertById = useDemo((s) => s.alertById)
  const eventById = useDemo((s) => s.eventById)
  const eventSeverity = useDemo((s) => s.eventSeverity)
  const storeActions = useDemo((s) => s.actions)
  const eventCount = useDemo((s) => s.events.length)
  const selectEvent = useDemo((s) => s.selectEvent)
  const hydrated = useDemo((s) => s.hydrated)
  const backendMode = useDemo((s) => s.backendMode)
  const appMode = useDemo((s) => s.appMode)
  const maskPii = useDemo((s) => s.maskPii)
  const maskPiiByMode = useDemo((s) => s.maskPiiByMode)
  const setAppMode = useDemo((s) => s.setAppMode)
  const liveModeEnabled = useLiveModeEnabled()
  const recordVerifyResult = useDemo((s) => s.recordVerifyResult)
  const [highlight, setHighlight] = useState<{ ids: Set<string>; key: number }>({ ids: new Set(), key: 0 })

  const { data: remoteDetail, isLoading: remoteLoading } = useSWR<RemoteIncidentDetail | null>(
    hydrated && backendMode === "supabase" ? `/api/incidents/${id}` : null,
    fetchDetail,
    { revalidateOnFocus: true },
  )

  useEffect(() => {
    if (!remoteDetail?.verificationRuns?.length) return
    for (const run of remoteDetail.verificationRuns) recordVerifyResult(run)
  }, [remoteDetail, recordVerifyResult])

  const incident = remoteDetail?.incident ?? storeIncident
  const actions = remoteDetail?.actions ?? storeActions
  const alerts = useMemo(
    () =>
      remoteDetail?.alerts ??
      (incident ? incident.alertIds.map((a) => alertById[a]).filter(Boolean) : []),
    [remoteDetail, incident, alertById],
  )
  const events = useMemo(
    () =>
      remoteDetail?.events ??
      (incident ? incident.eventIds.map((e) => eventById[e]).filter((e): e is LogEvent => Boolean(e)) : []),
    [remoteDetail, incident, eventById],
  )
  const findings = useMemo(
    () => remoteDetail?.findings ?? buildFindings(alerts, new Map(Object.entries(eventById))),
    [remoteDetail, alerts, eventById],
  )
  const summary = useMemo(() => (incident ? generateSummary({ incident, alerts, events }) : null), [incident, alerts, events])
  const isLiveIncident =
    id.startsWith("LIVE-") ||
    Boolean(incident?.id.startsWith("LIVE-")) ||
    events.some((e) => e.sourceKind === "github" || e.sourceKind === "upload")
  const effectiveMaskPii = resolveEffectiveMaskPii(
    { appMode, maskPii, hydrated, maskPiiByMode },
    isLiveIncident,
  )

  useEffect(() => {
    if (!hydrated || !isLiveIncident || appMode === "live" || !liveModeEnabled) return
    setAppMode("live")
  }, [hydrated, isLiveIncident, appMode, liveModeEnabled, setAppMode])

  if (!hydrated || (backendMode === "supabase" && remoteLoading && !incident)) {
    return <div className="mx-auto h-40 max-w-7xl animate-pulse rounded-lg bg-muted/40" aria-busy="true" aria-label="Loading incident" />
  }

  if (!incident || !summary) {
    return (
      <div className="mx-auto flex max-w-xl flex-col items-center gap-3 rounded-lg border border-dashed border-border p-10 text-center">
        <p className="font-medium">Incident {id} is not available</p>
        <p className="text-sm text-muted-foreground">It may not have been detected yet, or the demo was reset.</p>
        <Link href="/incidents" className="text-sm text-primary underline-offset-4 hover:underline">
          Back to incidents
        </Link>
      </div>
    )
  }

  const flagged = new Set(alerts.flatMap((a) => a.eventIds))
  const files = [...new Set(events.filter((e) => e.resource && flagged.has(e.id)).map((e) => e.resource as string))]
  const usersInfo = getIncidentUsers(incident, alerts)
  const primaryUser = usersInfo.users[0] ?? incident.user
  const allActors = collectActors(incident, alerts, events)
  const maskedUsers = usersInfo.users.map((u) => maskActor(u, effectiveMaskPii))
  const maskedHeaderLabel =
    usersInfo.extraCount > 0 ? `${maskActor(primaryUser, effectiveMaskPii)} +${usersInfo.extraCount}` : maskActor(primaryUser, effectiveMaskPii)
  const maskedFiles = files.map((f) => maskText(f, allActors, effectiveMaskPii))
  const maskedDevices = incident.devices.map((d) => maskText(d, allActors, effectiveMaskPii))

  const showEvidence = (ids: string[]) => {
    setHighlight((h) => ({ ids: new Set(ids), key: h.key + 1 }))
    document.getElementById(`tl-${ids[0]}`)?.scrollIntoView({ behavior: "smooth", block: "center" })
  }

  return (
    <div className="mx-auto flex max-w-7xl flex-col gap-5">
      <div className="flex flex-col gap-3">
        <Link href="/incidents" className="flex w-fit items-center gap-1.5 text-sm text-muted-foreground hover:text-foreground">
          <ArrowLeft className="size-4" aria-hidden="true" />
          Incidents
        </Link>
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-mono text-xs text-muted-foreground">{incident.id}</span>
          <SeverityBadge severity={incident.severity} />
          <StatusBadge status={incident.status} />
          <ConfidenceBadge value={incident.confidence} />
          {usersInfo.extraCount > 0 ? (
            <span className="rounded border border-border bg-background px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground">
              {maskedHeaderLabel}
            </span>
          ) : null}
          {isLiveIncident && appMode !== "live" ? (
            <span className="rounded border border-sev-high/45 bg-sev-high/10 px-1.5 py-0.5 font-mono text-[11px] text-sev-high">
              Live incident · PII masking enforced
            </span>
          ) : null}
        </div>
        <h1 className="text-xl font-semibold tracking-tight text-balance">
          {maskText(incident.title, allActors, effectiveMaskPii)}
        </h1>
        <p className="text-sm text-muted-foreground">
          {formatDateTime(incident.startedAt)} to {formatDateTime(incident.updatedAt)}
        </p>
        <PipelineStrip stage={pipelineStage(incident, actions, eventCount)} reopened={incident.status === "Reopened"} />
      </div>

      <div className="grid gap-5 lg:grid-cols-[1fr_24rem]">
        <div className="flex min-w-0 flex-col gap-5">
          <Card className="gap-3">
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-sm">
                <Sparkles className="size-4 text-primary" aria-hidden="true" />
                Summary
              </CardTitle>
              <CardDescription>Generated from the correlated alerts ({summary.source})</CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-2">
              <p className="font-medium text-pretty">{maskText(summary.headline, allActors, effectiveMaskPii)}</p>
              <p className="text-sm leading-relaxed text-pretty text-foreground/85">{maskText(summary.body, allActors, effectiveMaskPii)}</p>
            </CardContent>
          </Card>

          <AiInvestigatorPanel
            incident={incident}
            alerts={alerts}
            events={events}
            onHighlightEvidence={showEvidence}
            maskPiiOverride={effectiveMaskPii}
          />

          <section aria-labelledby="findings-heading" className="flex flex-col gap-3">
            <h2 id="findings-heading" className="text-sm font-medium">
              Findings and evidence
            </h2>
            <ul className="flex flex-col gap-2">
              {findings.map((f) => {
                const alert = alerts.find((a) => a.ruleId === f.ruleId && f.logEventIds[0] === a.eventIds[0])
                return (
                  <li key={f.findingId} className="flex flex-col gap-2 rounded-lg border border-border bg-card p-3.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={f.severity} />
                      <span className="text-sm font-medium">
                        <span className="font-mono text-muted-foreground">{f.ruleId}</span> {f.title}
                      </span>
                      <ConfidenceBadge value={f.confidence} className="ml-auto" />
                    </div>
                    <p className="text-sm leading-relaxed text-foreground/85 text-pretty">{maskText(f.description, allActors, effectiveMaskPii)}</p>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {alert ? <MitreTag id={alert.mitre.id} name={alert.mitre.name} /> : null}
                      <span className="text-xs text-muted-foreground">Evidence:</span>
                      {f.logEventIds.map((eid) => (
                        <button
                          key={eid}
                          type="button"
                          onClick={() => showEvidence([eid])}
                          className="rounded border border-border bg-background px-1.5 py-0.5 font-mono text-[11px] text-primary hover:border-primary/60"
                        >
                          {eid}
                        </button>
                      ))}
                      {f.logEventIds.length > 1 ? (
                        <button
                          type="button"
                          onClick={() => showEvidence(f.logEventIds)}
                          className="text-xs text-muted-foreground underline-offset-4 hover:text-foreground hover:underline"
                        >
                          highlight all
                        </button>
                      ) : null}
                    </div>
                  </li>
                )
              })}
            </ul>
          </section>

          <section aria-labelledby="timeline-heading" className="flex flex-col gap-3">
            <h2 id="timeline-heading" className="text-sm font-medium">
              Timeline
            </h2>
            <ol className="flex flex-col rounded-lg border border-border bg-card py-1">
              {events.map((e) => {
                const isFlagged = flagged.has(e.id)
                const sev = eventSeverity[e.id]
                const style = EVENT_TYPE_STYLE[e.eventType]
                const lit = highlight.ids.has(e.id)
                return (
                  <li key={lit ? `${e.id}-${highlight.key}` : e.id} id={`tl-${e.id}`} className={cn(lit && "evidence-flash")}>
                    <button
                      type="button"
                      onClick={() => selectEvent(e.id)}
                      className="grid w-full grid-cols-[0.75rem_4.25rem_7.5rem_1fr] items-center gap-2 px-3 py-1.5 text-left font-mono text-xs hover:bg-muted/50"
                    >
                      {sev ? <SeverityDot severity={sev} /> : <span aria-hidden="true" />}
                      <span className="text-muted-foreground tabular-nums">{formatTime(e.timestamp)}</span>
                      <span className={cn("truncate font-sans", isFlagged || e.eventType === "session_revoked" ? "text-foreground" : "text-muted-foreground")}>
                        {attackPhase(e, isFlagged)}
                      </span>
                      <span className="truncate">
                        <span className={cn("font-medium", style.className)}>{style.label}</span>{" "}
                        <span className="text-muted-foreground">{e.id}</span>{" "}
                        <span className="text-muted-foreground">[{e.sourceKind ?? "synthetic"}]</span>{" "}
                        {e.ip ?? "no-ip"} {e.device ? maskText(e.device, allActors, effectiveMaskPii) : ""}
                        {e.resource ? ` ${maskText(e.resource, allActors, effectiveMaskPii)}` : ""}
                      </span>
                    </button>
                  </li>
                )
              })}
            </ol>
          </section>
        </div>

        <div className="flex flex-col gap-5">
          <ResponsePanel incident={incident} remoteActions={remoteDetail?.actions} maskPiiOverride={effectiveMaskPii} />
          <Card className="gap-3">
            <CardHeader>
              <CardTitle className="text-sm">Entities</CardTitle>
            </CardHeader>
            <CardContent>
              <dl className="flex flex-col gap-3 text-sm">
                {[
                  ["User", maskedUsers],
                  ["IPs", incident.ips.length ? incident.ips : ["none (not provided)"]],
                  ["Devices", maskedDevices.length ? maskedDevices : ["none (not provided)"]],
                  ["Files / resources", maskedFiles.length ? maskedFiles : ["none"]],
                ].map(([label, values]) => (
                  <div key={label as string} className="flex flex-col gap-1">
                    <dt className="text-xs text-muted-foreground">{label as string}</dt>
                    <dd className="flex flex-wrap gap-1">
                      {(values as string[]).map((v) => (
                        <span key={v} className="rounded border border-border bg-background px-1.5 py-0.5 font-mono text-xs break-all">
                          {v}
                        </span>
                      ))}
                    </dd>
                  </div>
                ))}
              </dl>
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  )
}
