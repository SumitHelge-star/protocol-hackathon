import type { Alert, Incident, LogEvent, Severity } from "./types"

export const SEVERITY_RANK: Record<Severity, number> = { Low: 1, Medium: 2, High: 3, Critical: 4 }
export const SEVERITY_ORDER: Severity[] = ["Critical", "High", "Medium", "Low"]

const SIXTY_MIN = 60 * 60 * 1000
const ts = (iso: string) => new Date(iso).getTime()

export function maxSeverity(severities: Severity[]): Severity {
  return severities.reduce<Severity>((max, s) => (SEVERITY_RANK[s] > SEVERITY_RANK[max] ? s : max), "Low")
}

/** Severity-weighted average of alert confidence, +10 when 3+ distinct rules fire. Capped at 99. */
export function incidentConfidence(alerts: Alert[]): number {
  if (alerts.length === 0) return 0
  const totalWeight = alerts.reduce((sum, a) => sum + SEVERITY_RANK[a.severity], 0)
  const weighted = alerts.reduce((sum, a) => sum + a.confidence * SEVERITY_RANK[a.severity], 0) / totalWeight
  const distinctRules = new Set(alerts.map((a) => a.ruleId)).size
  return Math.min(99, Math.round(weighted + (distinctRules >= 3 ? 10 : 0)))
}

export function incidentTitle(alerts: Alert[]): string {
  const rules = new Set(alerts.map((a) => a.ruleId))
  const user = alerts[0].user
  if (rules.has("R1") || rules.has("R3") || rules.has("R4") || rules.has("R6")) {
    return `Suspected Account Compromise: ${user}`
  }
  if (rules.has("R5")) return `Password Spraying from ${alerts[0].ip}`
  if (rules.has("R2")) return `Unusual Login Location: ${user}`
  return `Repeated Failed Logins: ${user}`
}

interface AlertGroup {
  alerts: Alert[]
  users: Set<string>
  ips: Set<string>
  devices: Set<string>
  lastAt: number
}

function sharesEntity(group: AlertGroup, alert: Alert): boolean {
  return group.users.has(alert.user) || group.ips.has(alert.ip) || group.devices.has(alert.device)
}

/**
 * Groups alerts that share a user, IP or device and fall within 60 minutes of
 * the group's most recent alert. Pure function; status is applied by the caller.
 */
export function correlateAlerts(alerts: Alert[], events: LogEvent[]): Incident[] {
  const eventTime = new Map(events.map((e) => [e.id, e.timestamp]))
  const sorted = [...alerts].sort((a, b) => a.timestamp.localeCompare(b.timestamp) || a.ruleId.localeCompare(b.ruleId))
  const groups: AlertGroup[] = []

  for (const alert of sorted) {
    const t = ts(alert.timestamp)
    const group = groups.find((g) => sharesEntity(g, alert) && Math.abs(t - g.lastAt) <= SIXTY_MIN)
    if (group) {
      group.alerts.push(alert)
      group.users.add(alert.user)
      group.ips.add(alert.ip)
      group.devices.add(alert.device)
      group.lastAt = Math.max(group.lastAt, t)
    } else {
      groups.push({
        alerts: [alert],
        users: new Set([alert.user]),
        ips: new Set([alert.ip]),
        devices: new Set([alert.device]),
        lastAt: t,
      })
    }
  }

  return groups.map((g) => {
    const eventIds = [...new Set(g.alerts.flatMap((a) => a.eventIds))].sort((a, b) =>
      (eventTime.get(a) ?? "").localeCompare(eventTime.get(b) ?? ""),
    )
    const times = eventIds.map((id) => eventTime.get(id) ?? "").filter(Boolean)
    const first = g.alerts[0]
    return {
      id: `INC-${first.eventIds[0].replace("EVT-", "")}`,
      title: incidentTitle(g.alerts),
      severity: maxSeverity(g.alerts.map((a) => a.severity)),
      confidence: incidentConfidence(g.alerts),
      status: "Open",
      alertIds: g.alerts.map((a) => a.id),
      eventIds,
      user: first.user,
      ips: [...g.ips],
      devices: [...g.devices],
      startedAt: times[0] ?? first.timestamp,
      updatedAt: times[times.length - 1] ?? first.timestamp,
    }
  })
}
