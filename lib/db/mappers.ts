import type {
  Alert,
  AuditEntry,
  EventType,
  GitHubEventMetadata,
  Incident,
  IncidentStatus,
  LogEvent,
  LogSource,
  ResponseAction,
  ResponseActionStatus,
  ResponseActionType,
  RuleId,
  Severity,
  SourceKind,
} from "@/lib/types"
import type { Tables } from "@/types/database"

export type LogEventRow = Tables<"log_events">
export type AlertRow = Tables<"alerts">
export type IncidentRow = Tables<"incidents">
export type FindingRow = Tables<"findings">
export type ResponseActionRow = Tables<"response_actions">
export type AuditLogRow = Tables<"audit_log">
export type VerificationRunRow = Tables<"verification_runs">
export type IngestSourceRow = Tables<"ingest_sources">

export function mapLogEventRow(row: LogEventRow): LogEvent {
  const rawPayload =
    row.raw_payload && typeof row.raw_payload === "object" && !Array.isArray(row.raw_payload)
      ? (row.raw_payload as Record<string, unknown>)
      : null

  const metadata: GitHubEventMetadata | undefined =
    row.source_kind === "github" && rawPayload
      ? {
          repo: typeof rawPayload.repo === "string" ? rawPayload.repo : undefined,
          ref: typeof rawPayload.ref === "string" ? rawPayload.ref : undefined,
          defaultBranch: typeof rawPayload.defaultBranch === "string" ? rawPayload.defaultBranch : undefined,
          forced: typeof rawPayload.forced === "boolean" ? rawPayload.forced : undefined,
          commitCount: typeof rawPayload.commitCount === "number" ? rawPayload.commitCount : undefined,
          targetActor: typeof rawPayload.targetActor === "string" ? rawPayload.targetActor : undefined,
          secretFindings: Array.isArray(rawPayload.secretFindings)
            ? (rawPayload.secretFindings as GitHubEventMetadata["secretFindings"])
            : undefined,
        }
      : undefined

  return {
    id: row.id,
    timestamp: new Date(row.ts).toISOString().replace(".000Z", "Z"),
    source: row.source as LogSource,
    sourceKind: row.source_kind as SourceKind,
    externalId: row.external_id,
    eventType: row.event_type as EventType,
    user: row.username,
    ip: row.ip,
    country: row.country,
    device: row.device,
    resource: row.resource ?? undefined,
    status: row.status,
    rawLine: row.raw_line,
    rawPayload,
    ingestedAt: row.ingested_at ? new Date(row.ingested_at).toISOString().replace(".000Z", "Z") : undefined,
    ...(metadata ? { metadata } : {}),
  }
}

export function mapAlertRow(row: AlertRow, eventIds: string[], repo?: string): Alert {
  return {
    id: row.id,
    ruleId: row.rule_id as RuleId,
    ruleName: row.rule_name,
    severity: row.severity as Severity,
    confidence: row.confidence,
    mitre: { id: row.mitre_id, name: row.mitre_name },
    eventIds,
    user: row.username,
    ip: row.ip,
    device: row.device,
    ...(repo ? { repo } : {}),
    timestamp: new Date(row.ts).toISOString().replace(".000Z", "Z"),
  }
}

export function mapIncidentRow(
  row: IncidentRow,
  alertIds: string[],
  eventIds: string[],
  repos?: string[],
): Incident {
  return {
    id: row.id,
    title: row.title,
    severity: row.severity as Severity,
    confidence: row.confidence,
    status: row.status as IncidentStatus,
    alertIds,
    eventIds,
    user: row.username,
    ips: row.ips,
    devices: row.devices,
    ...(repos?.length ? { repos } : {}),
    startedAt: new Date(row.started_at).toISOString().replace(".000Z", "Z"),
    updatedAt: new Date(row.updated_at).toISOString().replace(".000Z", "Z"),
  }
}

export function mapResponseActionRow(row: ResponseActionRow): ResponseAction {
  const steps = (row.steps.length ? row.steps : [row.type]) as ResponseActionType[]
  return {
    id: row.id,
    incidentId: row.incident_id,
    type: row.type as ResponseActionType,
    steps,
    title: row.title,
    reasoning: row.reason,
    status: row.status as ResponseActionStatus,
    decidedBy: row.decided_by,
    decidedAt: row.decided_at ? new Date(row.decided_at).toISOString().replace(".000Z", "Z") : null,
    createdAt: new Date(row.requested_at).toISOString().replace(".000Z", "Z"),
  }
}

export function mapAuditRow(row: AuditLogRow): AuditEntry {
  const details =
    row.details && typeof row.details === "object" && !Array.isArray(row.details)
      ? (row.details as Record<string, unknown>)
      : {}
  const what = typeof details.what === "string" ? details.what : `${row.action}: ${row.entity_type} ${row.entity_id}`
  return {
    id: `AUD-${row.id}`,
    at: new Date(row.ts).toISOString().replace(".000Z", "Z"),
    actor: row.actor,
    incidentId: row.incident_id ?? row.entity_id,
    actionId: row.action_id ?? undefined,
    what,
  }
}
