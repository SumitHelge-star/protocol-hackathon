"use client"

import Link from "next/link"
import { ArrowRight } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { SEVERITY_RANK } from "@/lib/correlation"
import { RULES } from "@/lib/detection"
import { getIncidentUsers, maskActor, maskText } from "@/lib/report"
import { resolveEffectiveMaskPii, useDemo } from "@/lib/store"
import type { Incident, RuleId } from "@/lib/types"
import { cn } from "@/lib/utils"
import { ConfidenceBadge, formatDateTime, SeverityBadge, StatusBadge } from "./badges"
import { PipelineStrip, pipelineStage } from "./pipeline-strip"

function priority(i: Incident) {
  const statusWeight = i.status === "Resolved" ? 0 : 10
  return statusWeight + SEVERITY_RANK[i.severity] + i.confidence / 100
}

export function IncidentSpotlight() {
  const incidents = useDemo((s) => s.incidents)
  const actions = useDemo((s) => s.actions)
  const alertById = useDemo((s) => s.alertById)
  const eventCount = useDemo((s) => s.events.length)
  const hydrated = useDemo((s) => s.hydrated)
  const appMode = useDemo((s) => s.appMode)
  const maskPii = useDemo((s) => s.maskPii)
  const maskPiiByMode = useDemo((s) => s.maskPiiByMode)
  const top = [...incidents].sort((a, b) => priority(b) - priority(a))[0]
  const effectiveMask = resolveEffectiveMaskPii(
    { appMode, maskPii, hydrated, maskPiiByMode },
    Boolean(top?.id.startsWith("LIVE-")),
  )
  const stage = pipelineStage(top, actions, eventCount)
  const topUsers = top ? getIncidentUsers(top, top.alertIds.map((id) => alertById[id])) : null
  const topPrimary = top ? topUsers?.users[0] ?? top.user : ""
  const maskedTopLabel =
    topUsers && topUsers.extraCount > 0
      ? `${maskActor(topPrimary, effectiveMask)} +${topUsers.extraCount}`
      : topUsers
        ? maskActor(topPrimary, effectiveMask)
        : ""

  return (
    <Card className={cn("gap-4 px-5 py-4", top?.severity === "Critical" && "border-sev-critical/50")}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        {top ? (
          <div className="flex min-w-0 flex-col gap-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-xs text-muted-foreground">{top.id}</span>
              <SeverityBadge severity={top.severity} />
              <StatusBadge status={top.status} />
              <ConfidenceBadge value={top.confidence} />
              {topUsers && topUsers.extraCount > 0 ? (
                <span className="rounded border border-border bg-background px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground">
                  {maskedTopLabel}
                </span>
              ) : null}
            </div>
            <h2 className="text-lg font-semibold text-balance">
              {topUsers ? maskText(top.title, topUsers.users, effectiveMask) : top.title}
            </h2>
            <p className="text-sm text-muted-foreground">
              {top.alertIds.length} alerts, {top.eventIds.length} linked events. Last activity {formatDateTime(top.updatedAt)}
            </p>
          </div>
        ) : (
          <div className="flex flex-col gap-1.5">
            <span className="text-xs text-muted-foreground uppercase tracking-wide">Top incident</span>
            <h2 className="text-lg font-semibold">No incidents yet</h2>
            <p className="text-sm text-muted-foreground">
              {eventCount
                ? "Detection rules are watching the stream."
                : appMode === "live"
                  ? "Ingest logs from Sources to analyze live data."
                  : "Start the log stream to begin the demo."}
            </p>
          </div>
        )}
        {top ? (
          <Button nativeButton={false} render={<Link href={`/incidents/${top.id}`} />}>
            Investigate
            <ArrowRight data-icon="inline-end" aria-hidden="true" />
          </Button>
        ) : null}
      </div>
      <PipelineStrip stage={stage} reopened={top?.status === "Reopened"} />
    </Card>
  )
}

export function RulesPanel() {
  const alerts = useDemo((s) => s.alerts)
  const appMode = useDemo((s) => s.appMode)
  const visibleRules = (Object.keys(RULES) as RuleId[]).filter((id) =>
    appMode === "demo" ? id.startsWith("R") : true,
  )
  return (
    <section className="flex flex-col gap-3" aria-labelledby="rules-heading">
      <h2 id="rules-heading" className="text-sm font-medium">
        Detection rules
      </h2>
      <ul className="flex flex-col divide-y divide-border rounded-lg border border-border bg-card">
        {visibleRules.map((id) => {
          const rule = RULES[id]
          const fired = alerts.filter((a) => a.ruleId === id).length
          return (
            <li key={id} className="flex items-start gap-3 px-3 py-2.5">
              <span className="mt-0.5 font-mono text-xs text-muted-foreground">{id}</span>
              <div className="flex min-w-0 flex-1 flex-col gap-0.5">
                <span className="text-sm">{rule.name}</span>
                <span className="text-xs leading-relaxed text-muted-foreground">{rule.logic}</span>
              </div>
              <span
                className={cn(
                  "font-mono text-xs tabular-nums",
                  fired ? "text-primary" : "text-muted-foreground",
                )}
                aria-label={`${fired} alerts fired`}
              >
                {fired}
              </span>
            </li>
          )
        })}
      </ul>
    </section>
  )
}
