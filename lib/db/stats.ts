import { SEVERITY_ORDER } from "@/lib/correlation"
import type { TypedSupabaseClient } from "@/lib/supabase/server"
import type { AppMode, Severity } from "@/lib/types"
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

export async function getDashboardStats(
  client: TypedSupabaseClient,
  org: string,
  mode: AppMode = "demo",
): Promise<DashboardStats> {
  // Prefer Postgres server-side aggregation RPC (`date_bin` + filtered counts) when available
  if (typeof client.rpc === "function") {
    try {
      const { data, error } = await client.rpc("get_dashboard_stats", {
        p_org: org,
        p_mode: mode,
      })
      if (!error && data && typeof data === "object" && !Array.isArray(data)) {
        const d = data as Partial<DashboardStats> & {
          buckets5m?: Array<{ time: string; other: number; failed: number }>
        }
        if (typeof d.totalEvents === "number" && Array.isArray(d.buckets5m)) {
          return {
            totalEvents: d.totalEvents,
            failedLogins: d.failedLogins ?? 0,
            activeAlerts: d.activeAlerts ?? 0,
            totalAlerts: d.totalAlerts ?? 0,
            openIncidents: d.openIncidents ?? 0,
            totalIncidents: d.totalIncidents ?? 0,
            resolvedCount: d.resolvedCount ?? 0,
            reopenedCount: d.reopenedCount ?? 0,
            severityBreakdown: d.severityBreakdown ?? { Critical: 0, High: 0, Medium: 0, Low: 0 },
            buckets5m: d.buckets5m,
          }
        }
      }
    } catch {
      // Fallback to JS aggregation when RPC is unavailable (e.g. unit test mock)
    }
  }

  const [{ events }, alerts, incidents] = await Promise.all([
    listActiveEvents(client, org, { limit: 1000, mode }),
    listAlerts(client, org, mode),
    listIncidentsWithRelations(client, org, mode),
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

  const buckets = new Map<number, { other: number; failed: number }>()
  if (mode === "demo") {
    const start = new Date("2026-12-19T08:00:00Z").getTime()
    const end = Math.max(
      new Date("2026-12-19T10:00:00Z").getTime(),
      ...events.map((e) => new Date(e.timestamp).getTime()),
    )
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
  } else if (events.length > 0) {
    const times = events.map((e) => new Date(e.timestamp).getTime()).filter((t) => Number.isFinite(t))
    const maxTs = Math.max(...times)
    const minTs = Math.min(...times)
    const span = maxTs - minTs
    const bucketSize = span > 4 * 3600 * 1000 ? Math.max(BUCKET_MS, Math.ceil(span / 24)) : BUCKET_MS
    const anchor = Math.floor(minTs / bucketSize) * bucketSize
    for (let t = anchor; t <= maxTs; t += bucketSize) {
      buckets.set(t, { other: 0, failed: 0 })
    }
    for (const e of events) {
      const t = new Date(e.timestamp).getTime()
      if (!Number.isFinite(t)) continue
      const key = anchor + Math.floor((t - anchor) / bucketSize) * bucketSize
      const b = buckets.get(key) ?? { other: 0, failed: 0 }
      if (e.eventType === "login_failed") b.failed++
      else b.other++
      buckets.set(key, b)
    }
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
