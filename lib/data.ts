import type { EventType, LogEvent, LogSource, UserBaseline } from "./types"

/** All data in this file is synthetic. No real users, systems or IPs are referenced. */

export const ATTACKER_IP = "185.220.101.47"
export const ATTACKER_DEVICE = "unknown-linux"
export const ATTACKER_MFA_DEVICE = "pixel-unknown"
export const SOAR_IP = "10.10.0.2"
export const SOAR_DEVICE = "triageiq-soar"

const DAY = "2026-12-19"

const COUNTRY_CODE: Record<string, string> = {
  India: "IN",
  Romania: "RO",
  Internal: "--",
}

export const BASELINES: Record<string, UserBaseline> = {
  "priya.sharma": {
    ips: ["103.21.58.12"],
    countries: ["India"],
    devices: ["laptop-priya"],
    workingHoursUtc: [3, 13],
  },
  "amit.k": { ips: ["49.36.112.8"], countries: ["India"], devices: ["laptop-amit"], workingHoursUtc: [3, 13] },
  "rahul.verma": { ips: ["103.21.58.20"], countries: ["India"], devices: ["laptop-rahul"], workingHoursUtc: [3, 13] },
  "ananya.iyer": { ips: ["103.21.58.31"], countries: ["India"], devices: ["mac-ananya"], workingHoursUtc: [3, 13] },
  "vikram.rao": { ips: ["117.201.44.9"], countries: ["India"], devices: ["laptop-vikram"], workingHoursUtc: [3, 13] },
  "neha.gupta": { ips: ["103.21.58.44"], countries: ["India"], devices: ["laptop-neha"], workingHoursUtc: [3, 13] },
  "arjun.menon": { ips: ["59.92.18.73"], countries: ["India"], devices: ["ws-arjun"], workingHoursUtc: [3, 13] },
  "sneha.pillai": { ips: ["103.21.58.57"], countries: ["India"], devices: ["mac-sneha"], workingHoursUtc: [3, 13] },
}

const SOURCE_FOR: Record<EventType, LogSource> = {
  login_failed: "auth",
  login_success: "auth",
  file_access: "fileserver",
  mfa_device_registered: "mfa",
  session_revoked: "auth",
  git_push: "github",
  git_ref_deleted: "github",
  git_ref_created: "github",
  collaborator_added: "github",
  repo_made_public: "github",
  github_other: "github",
}

export function formatRawLine(e: Omit<LogEvent, "rawLine">): string {
  const geo = e.country ? (COUNTRY_CODE[e.country] ?? e.country.slice(0, 2).toUpperCase()) : "--"
  const base = `user=${e.user} src=${e.ip ?? "none"} geo=${geo} dev=${e.device ?? "none"}`
  switch (e.eventType) {
    case "login_failed":
      return `${e.timestamp} ${e.source}[sso]: FAILED login ${base} reason=${e.status}`
    case "login_success":
      return `${e.timestamp} ${e.source}[sso]: ACCEPTED login ${base} method=password`
    case "file_access":
      return `${e.timestamp} ${e.source}[smb]: READ ${e.resource} ${base} bytes=${e.status}`
    case "mfa_device_registered":
      return `${e.timestamp} ${e.source}[authn]: NEW_DEVICE registered ${base} factor=push`
    case "session_revoked":
      return `${e.timestamp} ${e.source}[soar]: SESSION_REVOKED target=${e.user} actor=${e.device ?? "triageiq-soar"} scope=${e.status} (SIMULATED)`
    case "git_push":
      return `${e.timestamp} github[push]: PUSH actor=${e.user} res=${e.resource ?? "-"} status=${e.status}`
    case "git_ref_deleted":
      return `${e.timestamp} github[delete]: REF_DELETED actor=${e.user} res=${e.resource ?? "-"} status=${e.status}`
    case "git_ref_created":
      return `${e.timestamp} github[create]: REF_CREATED actor=${e.user} res=${e.resource ?? "-"} status=${e.status}`
    case "collaborator_added":
      return `${e.timestamp} github[member]: COLLABORATOR_ADDED actor=${e.user} res=${e.resource ?? "-"} status=${e.status}`
    case "repo_made_public":
      return `${e.timestamp} github[repo]: REPO_PUBLICIZED actor=${e.user} res=${e.resource ?? "-"} status=${e.status}`
    case "github_other":
      return `${e.timestamp} github[event]: OTHER actor=${e.user} res=${e.resource ?? "-"} status=${e.status}`
  }
}

interface MakeEventInput {
  id: string
  timestamp: string
  eventType: EventType
  user: string
  ip: string | null
  country: string | null
  device: string | null
  resource?: string
  status?: string
  source?: LogSource
}

export function makeEvent(input: MakeEventInput): LogEvent {
  const defaults: Record<EventType, string> = {
    login_failed: "bad_password",
    login_success: "ok",
    file_access: "ok",
    mfa_device_registered: "registered",
    session_revoked: "all_sessions",
    git_push: "ok",
    git_ref_deleted: "deleted",
    git_ref_created: "created",
    collaborator_added: "added",
    repo_made_public: "publicized",
    github_other: "ok",
  }
  const event: Omit<LogEvent, "rawLine"> = {
    id: input.id,
    timestamp: input.timestamp,
    source: input.source ?? SOURCE_FOR[input.eventType],
    eventType: input.eventType,
    user: input.user,
    ip: input.ip,
    country: input.country,
    device: input.device,
    resource: input.resource,
    status: input.status ?? defaults[input.eventType],
  }
  return { ...event, rawLine: formatRawLine(event) }
}

function at(hh: number, mm: number, ss = 0): string {
  const p = (n: number) => String(n).padStart(2, "0")
  return `${DAY}T${p(hh)}:${p(mm)}:${p(ss)}Z`
}

function addSeconds(iso: string, seconds: number): string {
  return new Date(new Date(iso).getTime() + seconds * 1000).toISOString().replace(".000Z", "Z")
}

type Draft = Omit<MakeEventInput, "id">

const NOISE_USERS = ["rahul.verma", "ananya.iyer", "vikram.rao", "neha.gupta", "arjun.menon", "sneha.pillai"]

const NOISE_RESOURCES: Record<string, string[]> = {
  "rahul.verma": ["/engineering/api_spec.yaml", "/engineering/release_notes.md"],
  "ananya.iyer": ["/marketing/q4_campaign.pptx", "/marketing/brand_guide.pdf"],
  "vikram.rao": ["/ops/runbook_oncall.md", "/ops/vendor_list.xlsx"],
  "neha.gupta": ["/people/onboarding_checklist.docx", "/people/holiday_calendar.pdf"],
  "arjun.menon": ["/engineering/infra_diagram.png", "/engineering/terraform_notes.md"],
  "sneha.pillai": ["/sales/pipeline_q4.xlsx", "/sales/pricing_sheet.pdf"],
}

function noiseDrafts(): Draft[] {
  const drafts: Draft[] = []
  const start = new Date(at(8, 0, 30)).getTime()
  for (let i = 0; i < 42; i++) {
    const user = NOISE_USERS[i % NOISE_USERS.length]
    const baseline = BASELINES[user]
    const offsetSec = i * 168 + ((i * 37) % 50)
    const timestamp = new Date(start + offsetSec * 1000).toISOString().replace(".000Z", "Z")
    const isLogin = i < 6 || i % 3 === 0
    const resources = NOISE_RESOURCES[user]
    drafts.push({
      timestamp,
      eventType: isLogin ? "login_success" : "file_access",
      user,
      ip: baseline.ips[0],
      country: "India",
      device: baseline.devices[0],
      resource: isLogin ? undefined : resources[i % resources.length],
      status: isLogin ? undefined : String(12000 + ((i * 7919) % 880000)),
    })
  }
  return drafts
}

function priyaBaselineDrafts(): Draft[] {
  const p = { user: "priya.sharma", ip: "103.21.58.12", country: "India", device: "laptop-priya" }
  return [
    { ...p, timestamp: at(8, 2, 14), eventType: "login_success" },
    { ...p, timestamp: at(8, 15, 40), eventType: "file_access", resource: "/engineering/sprint_plan.md", status: "48211" },
    { ...p, timestamp: at(8, 51, 3), eventType: "file_access", resource: "/engineering/design_doc.md", status: "120934" },
  ]
}

function amitDistractorDrafts(): Draft[] {
  const a = { user: "amit.k", ip: "49.36.112.8", country: "India", device: "laptop-amit" }
  return [
    { ...a, timestamp: at(8, 41, 5), eventType: "login_failed" },
    { ...a, timestamp: at(8, 41, 48), eventType: "login_failed" },
    { ...a, timestamp: at(8, 42, 20), eventType: "login_success" },
  ]
}

function attackDrafts(): Draft[] {
  const atk = { user: "priya.sharma", ip: ATTACKER_IP, country: "Romania", device: ATTACKER_DEVICE }
  const firstFail = at(9, 14, 0)
  const drafts: Draft[] = []
  for (let i = 0; i < 7; i++) {
    drafts.push({ ...atk, timestamp: addSeconds(firstFail, i * 20), eventType: "login_failed" })
  }
  drafts.push({ ...atk, timestamp: at(9, 16, 25), eventType: "login_success" })
  drafts.push({ ...atk, timestamp: at(9, 19, 10), eventType: "mfa_device_registered", device: ATTACKER_MFA_DEVICE })
  drafts.push({ ...atk, timestamp: at(9, 24, 2), eventType: "file_access", resource: "/finance/payroll_2026.xlsx", status: "2841190" })
  drafts.push({ ...atk, timestamp: at(9, 29, 37), eventType: "file_access", resource: "/hr/employee_records.csv", status: "5120448" })
  drafts.push({ ...atk, timestamp: at(9, 36, 51), eventType: "file_access", resource: "/legal/contracts_q4.zip", status: "18874368" })
  return drafts
}

function buildSeed(): LogEvent[] {
  const drafts = [...noiseDrafts(), ...priyaBaselineDrafts(), ...amitDistractorDrafts(), ...attackDrafts()]
  drafts.sort((a, b) => a.timestamp.localeCompare(b.timestamp))
  return drafts.map((d, i) => makeEvent({ ...d, id: `EVT-${String(i + 1).padStart(4, "0")}` }))
}

export const SEED_EVENTS: LogEvent[] = buildSeed()

export function buildRevocationEvent(id: string, user: string, timestamp: string, scope: string): LogEvent {
  return makeEvent({
    id,
    timestamp,
    eventType: "session_revoked",
    user,
    ip: SOAR_IP,
    country: "Internal",
    device: SOAR_DEVICE,
    status: scope,
  })
}

/**
 * Follow-up batches are generated relative to the containment time so they
 * always land after the simulated response action.
 */
export function buildFollowUpBatch(
  scenario: "clean" | "persistent",
  run: number,
  startIso: string,
): LogEvent[] {
  const priya = { user: "priya.sharma", ip: "103.21.58.12", country: "India", device: "laptop-priya" }
  const drafts: Draft[] =
    scenario === "clean"
      ? [
          { ...priya, timestamp: addSeconds(startIso, 60), eventType: "login_success" },
          { user: "rahul.verma", ip: "103.21.58.20", country: "India", device: "laptop-rahul", timestamp: addSeconds(startIso, 150), eventType: "file_access", resource: "/engineering/api_spec.yaml", status: "66210" },
          { ...priya, timestamp: addSeconds(startIso, 240), eventType: "file_access", resource: "/engineering/sprint_plan.md", status: "48211" },
          { user: "sneha.pillai", ip: "103.21.58.57", country: "India", device: "mac-sneha", timestamp: addSeconds(startIso, 330), eventType: "login_success" },
        ]
      : [
          { ...priya, timestamp: addSeconds(startIso, 60), eventType: "login_success" },
          { user: "priya.sharma", ip: ATTACKER_IP, country: "Romania", device: ATTACKER_DEVICE, timestamp: addSeconds(startIso, 140), eventType: "login_success", status: "token_replay" },
          { user: "priya.sharma", ip: ATTACKER_IP, country: "Romania", device: ATTACKER_MFA_DEVICE, timestamp: addSeconds(startIso, 215), eventType: "file_access", resource: "/finance/payroll_2026.xlsx", status: "2841190" },
          { user: "vikram.rao", ip: "117.201.44.9", country: "India", device: "laptop-vikram", timestamp: addSeconds(startIso, 300), eventType: "login_success" },
        ]
  return drafts.map((d, i) => makeEvent({ ...d, id: `EVT-F${run}${String(i + 1).padStart(2, "0")}` }))
}

export { addSeconds }
