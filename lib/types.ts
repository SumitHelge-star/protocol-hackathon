export type LogSource = "auth" | "vpn" | "fileserver" | "mfa"

export type EventType =
  | "login_failed"
  | "login_success"
  | "file_access"
  | "mfa_device_registered"
  | "session_revoked"

export interface LogEvent {
  id: string
  timestamp: string
  source: LogSource
  eventType: EventType
  user: string
  ip: string
  country: string
  device: string
  resource?: string
  status: string
  rawLine: string
}

export type Severity = "Critical" | "High" | "Medium" | "Low"

export type RuleId = "R1" | "R2" | "R3" | "R4" | "R5" | "R6" | "R7"

export interface MitreTechnique {
  id: string
  name: string
}

export interface Alert {
  id: string
  ruleId: RuleId
  ruleName: string
  severity: Severity
  confidence: number
  mitre: MitreTechnique
  eventIds: string[]
  user: string
  ip: string
  device: string
  timestamp: string
}

export type IncidentStatus =
  | "Open"
  | "Awaiting Approval"
  | "Contained"
  | "Resolved"
  | "Reopened"

export interface Incident {
  id: string
  title: string
  severity: Severity
  confidence: number
  status: IncidentStatus
  alertIds: string[]
  eventIds: string[]
  user: string
  ips: string[]
  devices: string[]
  startedAt: string
  updatedAt: string
}

export interface Evidence {
  findingId: string
  description: string
  logEventIds: string[]
}

export type ResponseActionType =
  | "revoke_session"
  | "disable_account"
  | "block_ip"
  | "force_password_reset"

export type ResponseActionStatus = "Pending" | "Approved" | "Rejected" | "Executed"

export interface ResponseAction {
  id: string
  incidentId: string
  type: ResponseActionType
  /** Every step bundled into this action; `type` is the primary step. */
  steps: ResponseActionType[]
  title: string
  reasoning: string
  status: ResponseActionStatus
  decidedBy: string | null
  decidedAt: string | null
  createdAt: string
}

export interface AuditEntry {
  id: string
  at: string
  actor: string
  incidentId: string
  actionId?: string
  what: string
}

export interface Containment {
  incidentId: string
  user: string
  ips: string[]
  devices: string[]
  containedAt: string
}

export interface UserBaseline {
  ips: string[]
  countries: string[]
  devices: string[]
  workingHoursUtc: [number, number]
}

export type FollowUpScenario = "clean" | "persistent"

export interface VerifyResult {
  incidentId: string
  scenario: FollowUpScenario
  outcome: "Resolved" | "Reopened"
  eventIds: string[]
  offendingEventIds: string[]
  at: string
}
