"use client"

import { useEffect, useRef } from "react"
import { FastForward, Pause, Play } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Card, CardAction, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { cn } from "@/lib/utils"
import { TOTAL_SEED_EVENTS, useDemo } from "@/lib/store"
import type { EventType } from "@/lib/types"
import { formatTime, SeverityDot } from "./badges"

export const EVENT_TYPE_STYLE: Record<EventType, { label: string; className: string }> = {
  login_failed: { label: "AUTH FAIL", className: "text-sev-high" },
  login_success: { label: "AUTH OK", className: "text-primary" },
  file_access: { label: "FILE READ", className: "text-muted-foreground" },
  mfa_device_registered: { label: "MFA NEW", className: "text-sev-medium" },
  session_revoked: { label: "REVOKED", className: "text-sev-low" },
}

export function LiveLogFeed() {
  const events = useDemo((s) => s.events)
  const eventSeverity = useDemo((s) => s.eventSeverity)
  const streaming = useDemo((s) => s.streaming)
  const speed = useDemo((s) => s.speed)
  const streamedCount = useDemo((s) => s.streamedCount)
  const remoteSeedCount = useDemo((s) => s.remoteSeedEvents.length)
  const backendMode = useDemo((s) => s.backendMode)
  const seedTotal = backendMode === "supabase" && remoteSeedCount > 0 ? remoteSeedCount : TOTAL_SEED_EVENTS
  const { startStream, pauseStream, setSpeed, ingestAll, selectEvent } = useDemo.getState()
  const scrollRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const el = scrollRef.current
    if (el) el.scrollTo({ top: el.scrollHeight, behavior: "smooth" })
  }, [events.length])

  const done = streamedCount >= seedTotal

  return (
    <Card className="gap-0 py-0">
      <CardHeader className="border-b border-border py-3">
        <CardTitle className="text-sm">Live log feed</CardTitle>
        <CardDescription className="font-mono text-xs">
          {streamedCount}/{seedTotal} seed events ingested
          {events.length > streamedCount ? ` + ${events.length - streamedCount} response/follow-up` : ""}
        </CardDescription>
        <CardAction className="flex items-center gap-1.5">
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
        </CardAction>
      </CardHeader>
      <div ref={scrollRef} className="h-80 overflow-y-auto" role="log" aria-live="polite" aria-label="Log events">
        {events.length === 0 ? (
          <div className="flex h-full flex-col items-center justify-center gap-1 p-6 text-center">
            <p className="text-sm font-medium">No events yet</p>
            <p className="text-sm text-muted-foreground">Start the stream to ingest synthetic logs one by one.</p>
          </div>
        ) : (
          <ul className="flex flex-col py-1">
            {events.map((e) => {
              const sev = eventSeverity[e.id]
              const style = EVENT_TYPE_STYLE[e.eventType]
              return (
                <li key={e.id} className="log-in">
                  <button
                    type="button"
                    onClick={() => selectEvent(e.id)}
                    className={cn(
                      "grid w-full grid-cols-[0.75rem_4.25rem_5rem_1fr] items-center gap-2 px-3 py-1 text-left font-mono text-xs hover:bg-muted/60 focus-visible:bg-muted focus-visible:outline-none",
                      sev && "bg-sev-high/5",
                    )}
                  >
                    {sev ? <SeverityDot severity={sev} /> : <span aria-hidden="true" />}
                    <span className="text-muted-foreground tabular-nums">{formatTime(e.timestamp)}</span>
                    <span className={cn("font-medium", style.className)}>{style.label}</span>
                    <span className="truncate text-foreground/85">
                      <span className="text-foreground">{e.user}</span>{" "}
                      <span className="text-muted-foreground">src=</span>
                      {e.ip} <span className="text-muted-foreground">geo=</span>
                      {e.country} <span className="text-muted-foreground">dev=</span>
                      {e.device}
                      {e.resource ? (
                        <>
                          {" "}
                          <span className="text-muted-foreground">res=</span>
                          {e.resource}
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
