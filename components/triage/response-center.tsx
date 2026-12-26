"use client"

import Link from "next/link"
import { useState } from "react"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { collectActors, maskText } from "@/lib/report"
import { resolveEffectiveMaskPii, useDemo } from "@/lib/store"
import type { ResponseActionStatus } from "@/lib/types"
import { cn } from "@/lib/utils"
import { formatDateTime, SeverityBadge } from "./badges"
import { ActionCard } from "./response-panel"

const ACTION_TABS: Array<"All" | ResponseActionStatus> = ["All", "Pending", "Approved", "Rejected", "Executed"]

export function ResponseCenter() {
  const actions = useDemo((s) => s.actions)
  const incidents = useDemo((s) => s.incidents)
  const alertById = useDemo((s) => s.alertById)
  const eventById = useDemo((s) => s.eventById)
  const audit = useDemo((s) => s.audit)
  const hydrated = useDemo((s) => s.hydrated)
  const appMode = useDemo((s) => s.appMode)
  const maskPii = useDemo((s) => s.maskPii)
  const maskPiiByMode = useDemo((s) => s.maskPiiByMode)
  const [statusTab, setStatusTab] = useState<"All" | ResponseActionStatus>("All")
  const maskForId = (id: string) =>
    resolveEffectiveMaskPii({ appMode, maskPii, hydrated, maskPiiByMode }, id.startsWith("LIVE-"))

  const allActors = collectActors(
    null,
    Object.values(alertById),
    Object.values(eventById),
  )
  for (const inc of incidents) {
    if (inc.user && !allActors.includes(inc.user)) allActors.push(inc.user)
  }

  const filtered = statusTab === "All" ? actions : actions.filter((a) => a.status === statusTab)
  const pending = filtered.filter((a) => a.status === "Pending" || a.status === "Approved")
  const decided = filtered.filter((a) => a.status === "Rejected" || a.status === "Executed").reverse()

  const incidentLink = (id: string) => {
    const inc = incidents.find((i) => i.id === id)
    return (
      <Link href={`/incidents/${id}`} className="flex items-center gap-2 text-sm hover:underline underline-offset-4">
        <span className="font-mono text-xs text-muted-foreground">{id}</span>
        {inc ? <SeverityBadge severity={inc.severity} /> : null}
        <span className="truncate">
          {inc ? maskText(inc.title, allActors, maskForId(id)) : ""}
        </span>
      </Link>
    )
  }

  return (
    <div className="flex flex-col gap-5">
      <Tabs value={statusTab} onValueChange={(v) => setStatusTab(v as "All" | ResponseActionStatus)}>
        <TabsList aria-label="Filter response actions by status" className="flex-wrap">
          {ACTION_TABS.map((tab) => {
            const count = tab === "All" ? actions.length : actions.filter((a) => a.status === tab).length
            return (
              <TabsTrigger key={tab} value={tab}>
                {tab} <span className="font-mono text-[11px] text-muted-foreground">({count})</span>
              </TabsTrigger>
            )
          })}
        </TabsList>
      </Tabs>

      <div className="grid gap-5 lg:grid-cols-[1fr_26rem]">
        <div className="flex min-w-0 flex-col gap-5">
          <section aria-labelledby="queue-heading" className="flex flex-col gap-3">
            <h2 id="queue-heading" className="text-sm font-medium">
              Approval queue <span className="font-mono text-muted-foreground">({pending.length})</span>
            </h2>
            {pending.length === 0 ? (
              <p className="rounded-lg border border-dashed border-border p-6 text-center text-sm text-muted-foreground">
                Nothing awaiting approval.
              </p>
            ) : (
              pending.map((a) => (
                <div key={a.id} className="flex flex-col gap-2 rounded-lg border border-primary/40 bg-card p-3">
                  {incidentLink(a.incidentId)}
                  <ActionCard action={a} />
                </div>
              ))
            )}
          </section>
          <section aria-labelledby="decided-heading" className="flex flex-col gap-3">
            <h2 id="decided-heading" className="text-sm font-medium">
              Decided actions
            </h2>
            {decided.length === 0 ? (
              <p className="text-sm text-muted-foreground">No decisions match this filter.</p>
            ) : (
              decided.map((a) => (
                <div key={a.id} className="flex flex-col gap-2 rounded-lg border border-border bg-card p-3">
                  {incidentLink(a.incidentId)}
                  <ActionCard action={a} compact />
                </div>
              ))
            )}
          </section>
        </div>
        <section aria-labelledby="audit-heading" className="flex flex-col gap-3">
          <h2 id="audit-heading" className="text-sm font-medium">
            Audit log
          </h2>
          <ol className="flex flex-col rounded-lg border border-border bg-card">
            {audit.length === 0 ? (
              <li className="p-4 text-sm text-muted-foreground">Audit entries appear as incidents are created and decided.</li>
            ) : (
              [...audit].reverse().map((e) => (
                <li key={e.id} className="flex flex-col gap-1 border-b border-border px-3 py-2.5 last:border-b-0">
                  <div className="flex items-center gap-2 font-mono text-[11px] text-muted-foreground">
                    <span>{formatDateTime(e.at)}</span>
                    <span className={cn(e.actor === "analyst.oncall" ? "text-primary" : "text-muted-foreground")}>
                      {maskText(e.actor, allActors, maskForId(e.incidentId))}
                    </span>
                    <span className="ml-auto">{e.incidentId}</span>
                  </div>
                  <p className="text-sm leading-relaxed text-pretty">{maskText(e.what, allActors, maskForId(e.incidentId))}</p>
                </li>
              ))
            )}
          </ol>
        </section>
      </div>
    </div>
  )
}
