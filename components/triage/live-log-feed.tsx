"use client"

import Link from "next/link"
import { useEffect, useRef, useState } from "react"
import { FastForward, Pause, Play, Radio, ShieldAlert } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Card, CardAction, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { maskActor, maskText } from "@/lib/report"
import { cn } from "@/lib/utils"
import { resolveEffectiveMaskPii, TOTAL_SEED_EVENTS, useDemo } from "@/lib/store"
import type { EventType } from "@/lib/types"
import { formatTime, SeverityDot } from "./badges"

export const EVENT_TYPE_STYLE: Record<EventType, { label: string; className: string }> = {
  login_failed: { label: "AUTH FAIL", className: "text-sev-high" },
  login_success: { label: "AUTH OK", className: "text-primary" },
  file_access: { label: "FILE READ", className: "text-muted-foreground" },
  mfa_device_registered: { label: "MFA NEW", className: "text-sev-medium" },
  session_revoked: { label: "REVOKED", className: "text-sev-low" },
  git_push: { label: "GIT PUSH", className: "text-primary" },
  git_ref_deleted: { label: "REF DEL", className: "text-sev-high" },
  git_ref_created: { label: "REF NEW", className: "text-muted-foreground" },
  collaborator_added: { label: "COLLAB+", className: "text-sev-medium" },
  repo_made_public: { label: "PUBLIC", className: "text-sev-critical" },
  github_other: { label: "GH OTHER", className: "text-muted-foreground" },
}

export function LiveLogFeed() {
  const mode = useDemo((s) => s.appMode)
  const empty = useDemo((s) => !s.events.length)
  return <LogFeedCard key={mode + (empty ? "-empty" : "")} />
}

function LogFeedCard() {
  const events = useDemo((s) => s.events)
  const eventSeverity = useDemo((s) => s.eventSeverity)
  const streaming = useDemo((s) => s.streaming)
  const speed = useDemo((s) => s.speed)
  const streamedCount = useDemo((s) => s.streamedCount)
  const remoteSeedCount = useDemo((s) => s.remoteSeedEvents.length)
  const backendMode = useDemo((s) => s.backendMode)
  const syncingRemote = useDemo((s) => s.syncingRemote)
  const hydrated = useDemo((s) => s.hydrated)
  const appMode = useDemo((s) => s.appMode)
  const maskPii = useDemo((s) => s.maskPii)
  const maskPiiByMode = useDemo((s) => s.maskPiiByMode)
  const seedTotal = backendMode === "supabase" && remoteSeedCount > 0 ? remoteSeedCount : TOTAL_SEED_EVENTS
  const { startStream, pauseStream, setSpeed, ingestAll, detectLive, selectEvent } = useDemo.getState()
  const scrollRef = useRef<HTMLDivElement>(null)
  const [scan, setScan] = useState<"idle" | "running" | "error" | { events: number; alerts: number }>("idle")
  const running = scan === "running"

  async function runScan() {
    if (running || syncingRemote) return
    setScan("running")
    try {
      const counts = await detectLive()
      setScan(counts ?? "error")
    } catch {
      setScan("error")
    }
  }

  useEffect(() => {
    const el = scrollRef.current
    if (el) el.scrollTo({ top: el.scrollHeight, behavior: "smooth" })
  }, [events.length])

  const done = streamedCount >= seedTotal

  return (
    <Card className="gap-0 py-0">
      <CardHeader className="border-b border-border py-3">
        <CardTitle className="text-sm">{appMode === "live" ? "Live ingested feed" : "Live log feed"}</CardTitle>
        <CardDescription className="font-mono text-xs">
          {appMode === "live" ? (
            `${events.length} live event(s) ingested`
          ) : (
            <>
              {streamedCount}/{seedTotal} seed events ingested
              {events.length > streamedCount ? ` + ${events.length - streamedCount} response/follow-up` : ""}
              {syncingRemote ? " · syncing detections…" : ""}
            </>
          )}
        </CardDescription>
        <CardAction className="flex items-center gap-1.5">
          {appMode === "live" ? (
            <>
              <Button nativeButton={false} size="sm" variant="outline" render={<Link href="/sources" />}>
                <Radio data-icon="inline-start" aria-hidden="true" />
                Ingest sources
              </Button>
              <Button size="sm" onClick={runScan} disabled={!events.length || running || syncingRemote} aria-busy={running}>
                <ShieldAlert data-icon="inline-start" aria-hidden="true" />
                {running ? "Scanning…" : "Run detection"}
              </Button>
            </>
          ) : (
            <>
              <Button
                size="sm"
                variant={streaming ? "outline" : "default"}
                onClick={streaming ? pauseStream : startStream}
                disabled={done && !streaming}
              >
                {streaming ? <Pause data-icon="inline-start" aria-hidden="true" /> : <Play data-icon="inline-start" aria-hidden="true" />}
                {streaming ? "Pause" : streamedCount ? "Resume stream" : "Start stream"}
              </Button>
              <Button
                size="sm"
                variant="outline"
                onClick={() => setSpeed(speed === 1 ? 3 : 1)}
                aria-label={`Stream speed ${speed}x, click to toggle`}
                className="font-mono"
              >
                {speed}x
              </Button>
              <Button size="sm" variant="ghost" onClick={ingestAll} disabled={done}>
                <FastForward data-icon="inline-start" aria-hidden="true" />
                Ingest all
              </Button>
            </>
          )}
        </CardAction>
        {appMode === "live" && events.length > 0 && (
          <div role="status" aria-atomic="true" className={cn(
            "col-span-full text-sm empty:hidden",
            scan === "error" ? "text-destructive" : "text-primary",
          )}>
            {running && "Running detection…"}
            {scan === "error" && "Couldn’t confirm scan results. Check your connection and try again."}
            {typeof scan === "object" && (
              <>Last scan complete. {scan.events} {scan.events === 1 ? "event" : "events"} scanned, {scan.alerts} {scan.alerts === 1 ? "alert" : "alerts"} found.</>
            )}
          </div>
        )}
      </CardHeader>
      <div ref={scrollRef} className="h-80 overflow-y-auto" role="log" aria-live="polite" aria-label="Log events">
        {events.length === 0 ? (
          <div className="flex h-full flex-col items-center justify-center gap-2 p-6 text-center">
            <p className="text-sm font-medium">No events yet</p>
            <p className="text-sm text-muted-foreground">
              {appMode === "live" ? (
                <>
                  Visit{" "}
                  <Link href="/sources" className="text-primary underline underline-offset-4 hover:text-primary/80">
                    Sources
                  </Link>{" "}
                  to upload a log file or poll an allowlisted GitHub repository.
                </>
              ) : (
                "Start the stream to ingest synthetic logs one by one."
              )}
            </p>
          </div>
        ) : (
          <ul className="flex flex-col py-1">
            {events.map((e) => {
              const sev = eventSeverity[e.id]
              const style = EVENT_TYPE_STYLE[e.eventType]
              const srcKind = e.sourceKind ?? "synthetic"
              const isLiveEvent =
                e.id.startsWith("LIVE-") || srcKind === "github" || srcKind === "upload"
              const effectiveMask = resolveEffectiveMaskPii(
                { appMode, maskPii, hydrated, maskPiiByMode },
                isLiveEvent,
              )
              const actorLabel = maskActor(e.user, effectiveMask)
              return (
                <li key={e.id} className="log-in">
                  <button
                    type="button"
                    onClick={() => selectEvent(e.id)}
                    className={cn(
                      "grid w-full grid-cols-[0.75rem_4.25rem_5.25rem_4.25rem_1fr] items-center gap-2 px-3 py-1 text-left font-mono text-xs hover:bg-muted/60 focus-visible:bg-muted focus-visible:outline-none",
                      sev && "bg-sev-high/5",
                    )}
                  >
                    {sev ? <SeverityDot severity={sev} /> : <span aria-hidden="true" />}
                    <span className="text-muted-foreground tabular-nums">{formatTime(e.timestamp)}</span>
                    <span className={cn("font-medium", style.className)}>{style.label}</span>
                    <span className="rounded border border-border px-1 text-center text-[10px] text-muted-foreground">
                      {srcKind}
                    </span>
                    <span className="truncate text-foreground/85">
                      <span className="text-foreground">{actorLabel}</span>{" "}
                      {e.ip ? (
                        <>
                          <span className="text-muted-foreground">src=</span>
                          {e.ip}{" "}
                        </>
                      ) : null}
                      {e.country ? (
                        <>
                          <span className="text-muted-foreground">geo=</span>
                          {e.country}{" "}
                        </>
                      ) : null}
                      {e.device ? (
                        <>
                          <span className="text-muted-foreground">dev=</span>
                          {maskText(e.device, [e.user], effectiveMask)}
                        </>
                      ) : null}
                      {e.resource ? (
                        <>
                          {" "}
                          <span className="text-muted-foreground">res=</span>
                          {maskText(e.resource, [e.user], effectiveMask)}
                        </>
                      ) : null}
                    </span>
                  </button>
                </li>
              )
            })}
          </ul>
        )}
      </div>
    </Card>
  )
}
