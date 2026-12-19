import { SEVERITY_ORDER } from "@/lib/correlation"
import type { TypedSupabaseClient } from "@/lib/supabase/server"
import type { Severity } from "@/lib/types"
import { listAlerts } from "./alerts"
import { listActiveEvents } from "./events"
import { listIncidentsWithRelations } from "./incidents"

export interface DashboardStats {
  totalEvents: number
  failedLogins: number
  activeAlerts: number
  totalAlerts: number
  openIncidents: number
  totalIncidents: number
  resolvedCount: number
  reopenedCount: number
  severityBreakdown: Record<Severity, number>
  buckets5m: Array<{ time: string; other: number; failed: number }>
}

const BUCKET_MS = 5 * 60 * 1000

export async function getDashboardStats(client: TypedSupabaseClient, org: string): Promise<DashboardStats> {
  const [{ events }, alerts, incidents] = await Promise.all([
    listActiveEvents(client, org, { limit: 1000 }),
    listAlerts(client, org),
    listIncidentsWithRelations(client, org),
  ])

  const activeIncidentIds = new Set(incidents.filter((i) => i.status !== "Resolved").map((i) => i.id))
  const activeAlerts = incidents
    .filter((i) => activeIncidentIds.has(i.id))
    .reduce((n, i) => n + i.alertIds.length, 0)

  const severityBreakdown: Record<Severity, number> = {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
  }
  for (const sev of SEVERITY_ORDER) {
    severityBreakdown[sev] = alerts.filter((a) => a.severity === sev).length
  }

  const start = new Date("2026-12-19T08:00:00Z").getTime()
  const end = Math.max(
    new Date("2026-12-19T10:00:00Z").getTime(),
    ...events.map((e) => new Date(e.timestamp).getTime()),
  )
  const buckets = new Map<number, { other: number; failed: number }>()
  for (let t = start; t < end; t += BUCKET_MS) {
    buckets.set(t, { other: 0, failed: 0 })
  }
  for (const e of events) {
    const t = new Date(e.timestamp).getTime()
    const key = start + Math.floor((t - start) / BUCKET_MS) * BUCKET_MS
    const b = buckets.get(key) ?? { other: 0, failed: 0 }
    if (e.eventType === "login_failed") b.failed++
    else b.other++
    buckets.set(key, b)
  }

  return {
    totalEvents: events.length,
    failedLogins: events.filter((e) => e.eventType === "login_failed").length,
    activeAlerts,
    totalAlerts: alerts.length,
    openIncidents: activeIncidentIds.size,
    totalIncidents: incidents.length,
    resolvedCount: incidents.filter((i) => i.status === "Resolved").length,
    reopenedCount: incidents.filter((i) => i.status === "Reopened").length,
    severityBreakdown,
    buckets5m: [...buckets.entries()].map(([t, v]) => ({
      time: new Date(t).toISOString().slice(11, 16),
      ...v,
    })),
  }
}
