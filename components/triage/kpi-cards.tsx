"use client"

import { Activity, BellRing, CheckCircle2, Siren } from "lucide-react"
import { Card } from "@/components/ui/card"
import { useDemo } from "@/lib/store"

export function KpiCards() {
  const events = useDemo((s) => s.events)
  const alerts = useDemo((s) => s.alerts)
  const incidents = useDemo((s) => s.incidents)

  const activeIncidentIds = new Set(incidents.filter((i) => i.status !== "Resolved").map((i) => i.id))
  const activeAlerts = incidents.filter((i) => activeIncidentIds.has(i.id)).reduce((n, i) => n + i.alertIds.length, 0)
  const failed = events.filter((e) => e.eventType === "login_failed").length
  const resolved = incidents.filter((i) => i.status === "Resolved").length
  const reopened = incidents.filter((i) => i.status === "Reopened").length

  const items = [
    { label: "Total events", value: String(events.length), sub: `${failed} failed logins`, icon: Activity },
    { label: "Active alerts", value: String(activeAlerts), sub: `${alerts.length} fired in total`, icon: BellRing },
    { label: "Open incidents", value: String(activeIncidentIds.size), sub: `${incidents.length} correlated`, icon: Siren },
    { label: "Resolved / Reopened", value: `${resolved} / ${reopened}`, sub: "after verification", icon: CheckCircle2 },
  ]

  return (
    <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
      {items.map(({ label, value, sub, icon: Icon }) => (
        <Card key={label} className="gap-1 px-4 py-3.5">
          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <span>{label}</span>
            <Icon className="size-4" aria-hidden="true" />
          </div>
          <span className="font-mono text-2xl font-medium tabular-nums">{value}</span>
          <span className="text-xs text-muted-foreground">{sub}</span>
        </Card>
      ))}
    </div>
  )
}
