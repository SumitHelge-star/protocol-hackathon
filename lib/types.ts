export type AppMode = "demo" | "live"

export type SourceKind = "synthetic" | "github" | "upload"

export type LogSource = "auth" | "vpn" | "fileserver" | "mfa" | "github" | "upload"

export type EventType =
  | "login_failed"
  | "login_success"
  | "file_access"
  | "mfa_device_registered"
  | "session_revoked"
  | "git_push"
  | "git_ref_deleted"
  | "git_ref_created"
  | "collaborator_added"
  | "repo_made_public"
  | "github_other"

export interface SecretMatchPreview {
  patternName: string
  redactedPreview: string
  filePath?: string
}

export interface GitHubEventMetadata {
  repo?: string
  ref?: string
  defaultBranch?: string
  forced?: boolean
  commitCount?: number
  targetActor?: string
  secretFindings?: SecretMatchPreview[]
}

export interface LogEvent {
  id: string
  timestamp: string
  source: LogSource
  sourceKind?: SourceKind
  externalId?: string | null
  eventType: EventType
  user: string
  ip: string | null
  country: string | null
  device: string | null
  resource?: string
  status: string
  rawLine: string
  rawPayload?: Record<string, unknown> | null
  ingestedAt?: string
  metadata?: GitHubEventMetadata
}

export type Severity = "Critical" | "High" | "Medium" | "Low"

export type RuleId = "R1" | "R2" | "R3" | "R4" | "R5" | "R6" | "R7" | "G1" | "G2" | "G3" | "G4" | "G5" | "G6"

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
  ip: string | null
  device: string | null
  repo?: string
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
  repos?: string[]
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
  | "revoke_github_access"
  | "revert_force_push"
  | "rotate_credential"
  | "make_repo_private"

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
  repos?: string[]
  actors?: string[]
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
  aiExplanation?: string
}
