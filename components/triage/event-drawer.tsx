"use client"

import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { useDemo } from "@/lib/store"
import { MitreTag, SeverityBadge } from "./badges"

export function EventDrawer() {
  const selectedId = useDemo((s) => s.selectedEventId)
  const event = useDemo((s) => (s.selectedEventId ? s.eventById[s.selectedEventId] : undefined))
  const alerts = useDemo((s) => s.alerts)
  const selectEvent = useDemo((s) => s.selectEvent)
  const related = event ? alerts.filter((a) => a.eventIds.includes(event.id)) : []

  const fields = event
    ? ([
        ["Event ID", event.id],
        ["Timestamp", event.timestamp],
        ["Source", event.source],
        ["Event type", event.eventType],
        ["User", event.user],
        ["IP", event.ip],
        ["Country", event.country],
        ["Device", event.device],
        ["Resource", event.resource ?? "-"],
        ["Status", event.status],
      ] as const)
    : []

  return (
    <Sheet open={Boolean(selectedId && event)} onOpenChange={(open) => !open && selectEvent(null)}>
      <SheetContent className="w-full gap-0 sm:max-w-md">
        <SheetHeader className="border-b border-border">
          <SheetTitle className="font-mono">{event?.id}</SheetTitle>
          <SheetDescription>Synthetic log event details</SheetDescription>
        </SheetHeader>
        {event ? (
          <div className="flex flex-col gap-5 overflow-y-auto p-4">
            <pre className="rounded-md border border-border bg-background p-3 font-mono text-xs leading-relaxed break-all whitespace-pre-wrap text-foreground">
              {event.rawLine}
            </pre>
            <dl className="grid grid-cols-[7rem_1fr] gap-x-3 gap-y-2 text-sm">
              {fields.map(([label, value]) => (
                <div key={label} className="contents">
                  <dt className="text-muted-foreground">{label}</dt>
                  <dd className="font-mono text-xs leading-5 break-all">{value}</dd>
                </div>
              ))}
            </dl>
            <section aria-labelledby="related-alerts" className="flex flex-col gap-2">
              <h3 id="related-alerts" className="text-xs font-medium tracking-wide text-muted-foreground uppercase">
                Alerts referencing this event
              </h3>
              {related.length === 0 ? (
                <p className="text-sm text-muted-foreground">None. This event matched no detection rule.</p>
              ) : (
                related.map((a) => (
                  <div key={a.id} className="flex flex-col gap-1.5 rounded-md border border-border p-2.5">
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={a.severity} />
                      <span className="text-sm font-medium">
                        {a.ruleId} {a.ruleName}
                      </span>
                    </div>
                    <MitreTag id={a.mitre.id} name={a.mitre.name} />
                  </div>
                ))
              )}
            </section>
          </div>
        ) : null}
      </SheetContent>
    </Sheet>
  )
}
