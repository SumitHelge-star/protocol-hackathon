import { extractGitHubContext } from "./detection"
import type { Alert, EventType, Evidence, Incident, LogEvent, ResponseActionType, Severity } from "./types"

export type AttackPhase =
  | "Credential Access"
  | "Initial Access"
  | "Persistence"
  | "Collection"
  | "Supply Chain"
  | "Impact / Evasion"
  | "Response"
  | "Baseline"

export function attackPhase(event: LogEvent, flagged: boolean): AttackPhase {
  if (!flagged) return event.eventType === "session_revoked" ? "Response" : "Baseline"
  const map: Record<EventType, AttackPhase> = {
    login_failed: "Credential Access",
    login_success: "Initial Access",
    mfa_device_registered: "Persistence",
    file_access: "Collection",
    session_revoked: "Response",
    git_push: "Supply Chain",
    git_ref_deleted: "Impact / Evasion",
    git_ref_created: "Supply Chain",
    collaborator_added: "Persistence",
    repo_made_public: "Collection",
    github_other: "Baseline",
  }
  return map[event.eventType]
}

export interface Finding extends Evidence {
  title: string
  severity: Severity
  confidence: number
  ruleId: string
}

function parseUtcMs(iso: string): number {
  const ms = Date.parse(iso)
  return Number.isNaN(ms) ? 0 : ms
}

function utcDateKey(iso: string): string {
  const ms = Date.parse(iso)
  if (Number.isNaN(ms)) return iso.slice(0, 10)
  return new Date(ms).toISOString().slice(0, 10)
}

function timeOf(iso: string, includeDate = false): string {
  const ms = Date.parse(iso)
  const normalized = Number.isNaN(ms) ? iso : new Date(ms).toISOString()
  const time = `${normalized.slice(11, 19)} UTC`
  return includeDate ? `${normalized.slice(0, 10)} ${time}` : time
}

function sortEventsChronologically(events: readonly LogEvent[]): LogEvent[] {
  return [...events].sort((a, b) => {
    const diff = parseUtcMs(a.timestamp) - parseUtcMs(b.timestamp)
    if (diff !== 0) return diff
    const isoDiff = a.timestamp.localeCompare(b.timestamp)
    if (isoDiff !== 0) return isoDiff
    return a.id.localeCompare(b.id)
  })
}

function spansMultipleUtcDates(events: readonly LogEvent[]): boolean {
  if (events.length < 2) return false
  const firstDate = utcDateKey(events[0].timestamp)
  return events.some((e) => utcDateKey(e.timestamp) !== firstDate)
}

export function displayNullable(value: string | null | undefined, fallback = "—"): string {
  return value && value.trim().length > 0 ? value : fallback
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
}

const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g

export function maskActor(value: string, enabled: boolean): string {
  if (!enabled || !value) return value
  const maskToken = (token: string) => {
    if (token.length <= 2) return `${token[0] ?? "*"}*`
    return `${token[0]}${"*".repeat(Math.min(4, token.length - 2))}${token[token.length - 1]}`
  }
  if (value.includes("@")) {
    const [local, domain] = value.split("@")
    const [domName, ...tld] = (domain ?? "").split(".")
    return `${maskToken(local)}@${maskToken(domName)}${tld.length ? `.${tld.join(".")}` : ""}`
  }
  return value
    .split(".")
    .map((part) => maskToken(part))
    .join(".")
}

export function collectActors(
  incident?: Pick<Incident, "user"> | null,
  alerts: Array<Pick<Alert, "user"> | undefined> = [],
  events: Array<Pick<LogEvent, "user"> | undefined> = [],
): string[] {
  const seen = new Set<string>()
  if (incident?.user) seen.add(incident.user)
  for (const a of alerts) {
    if (a?.user) seen.add(a.user)
  }
  for (const e of events) {
    if (e?.user) seen.add(e.user)
  }
  return [...seen].filter((v) => v.trim().length > 0)
}

/**
 * Masks all known actor identifiers and inline email addresses within free text
 * in a single regex pass (longest actor first) without altering internal IDs.
 */
export function maskText(text: string, actors: readonly string[], enabled: boolean): string {
  if (!enabled || !text) return text
  const uniqueActors = [...new Set(actors.map((a) => a.trim()).filter((a) => a.length >= 2))]
    .sort((a, b) => b.length - a.length)

  const parts: string[] = [EMAIL_RE.source]
  for (const actor of uniqueActors) {
    parts.push(`(?<![A-Za-z0-9_@]|[A-Za-z0-9_]\\.)${escapeRegExp(actor)}(?![A-Za-z0-9_@]|\\.[A-Za-z0-9_])`)
  }
  const pattern = new RegExp(parts.join("|"), "gi")
  return text.replace(pattern, (match) => maskActor(match, true))
}

/** Masks known actors, emails, and key=value actor tokens inside a raw log line. */
export function maskRawLine(rawLine: string, actors: readonly string[], enabled: boolean): string {
  if (!enabled || !rawLine) return rawLine
  const kvMasked = rawLine.replace(/\b(user|actor|email)=([^\s,;]+)/gi, (_, key: string, val: string) => {
    return `${key}=${maskActor(val, true)}`
  })
  return maskText(kvMasked, actors, true)
}

function formatTimeWindow(events: LogEvent[], includeDate?: boolean): string | null {
  if (events.length === 0) return null
  const sorted = sortEventsChronologically(events)
  const first = sorted[0].timestamp
  const last = sorted[sorted.length - 1].timestamp
  const showDate = includeDate ?? spansMultipleUtcDates(sorted)
  if (parseUtcMs(first) === parseUtcMs(last)) return `at ${timeOf(first, showDate)}`
  return `between ${timeOf(first, showDate)} and ${timeOf(last, showDate)}`
}

function formatCountByUser(events: LogEvent[]): string {
  const counts = new Map<string, number>()
  for (const e of events) {
    counts.set(e.user, (counts.get(e.user) ?? 0) + 1)
  }
  return [...counts.entries()].map(([user, count]) => `${user}: ${count}`).join(", ")
}

export function buildFindings(alerts: Alert[], events: Map<string, LogEvent>): Finding[] {
  return alerts.map((a) => {
    const evs = sortEventsChronologically(
      a.eventIds.map((id) => events.get(id)).filter((e): e is LogEvent => Boolean(e)),
    )
    const first = evs[0]
    const crossDate = spansMultipleUtcDates(evs)
    const ctx = first ? extractGitHubContext(first) : { repo: a.repo ?? "", ref: undefined, forced: false, secretCount: 0 }
    let description: string
    switch (a.ruleId) {
      case "R1": {
        const failEvs = evs.filter((e) => e.eventType === "login_failed")
        const successEvs = evs.filter((e) => e.eventType === "login_success")
        const successEv = successEvs[successEvs.length - 1]
        const failWindow = formatTimeWindow(failEvs, crossDate)
        const successAt = successEv ? ` at ${timeOf(successEv.timestamp, crossDate)}` : ""
        const country = failEvs.find((e) => e.country)?.country ?? first?.country
        const ip = displayNullable(a.ip ?? failEvs[0]?.ip ?? successEv?.ip)
        const failText = `${failEvs.length} failed login${failEvs.length === 1 ? "" : "s"} for ${a.user} from ${ip} (${displayNullable(country)})${failWindow ? ` ${failWindow}` : ""}`
        description = successEv
          ? `${failText}, followed by a successful login${successAt} from the same IP.`
          : `${failText}, immediately followed by a successful login from the same IP.`
        break
      }
      case "R2": {
        const atText = first ? ` at ${timeOf(first.timestamp, crossDate)}` : ""
        description = `Successful login for ${a.user} from ${displayNullable(a.ip)} (${displayNullable(first?.country)}, device ${displayNullable(a.device)})${atText}, which is outside the user's baseline of known IPs and countries.`
        break
      }
      case "R3": {
        const resources = [...new Set(evs.map((e) => e.resource).filter((r): r is string => Boolean(r)))]
        const resText = resources.length ? `: ${resources.join(", ")}` : ""
        description = `${evs.length} sensitive file access event${evs.length === 1 ? "" : "s"} recorded shortly after a suspicious login${resText}.`
        break
      }
      case "R4":
        description = `A new MFA device "${displayNullable(a.device)}" was registered from flagged IP ${displayNullable(a.ip)}, giving the actor a durable second factor.`
        break
      case "R5": {
        const failEvs = evs.filter((e) => e.eventType === "login_failed")
        const scoped = failEvs.length ? failEvs : evs
        const users = [...new Set(scoped.map((e) => e.user))]
        const windowText = formatTimeWindow(scoped, crossDate)
        description = `IP ${displayNullable(a.ip)} recorded ${scoped.length} failed login${scoped.length === 1 ? "" : "s"} across ${users.length} distinct user${users.length === 1 ? "" : "s"} (${users.join(", ")})${windowText ? ` ${windowText}` : ""} within 10 minutes.`
        break
      }
      case "R6": {
        const hasMfaDevice = evs.some((e) => e.eventType === "mfa_device_registered")
        const sources = [...new Set(evs.map((e) => `${displayNullable(e.ip)}/${displayNullable(e.device)}`))]
        description = `${evs.length} event(s) from attacker infrastructure after containment: activity from ${sources.join(", ")}. ${
          hasMfaDevice ? "The revoked session or registered device is still in use." : "Activity continued from the flagged IP/device after containment."
        }`
        break
      }
      case "G1":
        description = `Actor ${a.user} performed a force push to default branch ${ctx.ref ?? "main"} in ${ctx.repo || "repository"}, rewriting protected commit history.`
        break
      case "G2":
        description = `Actor ${a.user} deleted ${evs.length} branches or tags within 10 minutes in ${ctx.repo || "repository"}.`
        break
      case "G3": {
        const trigger = evs[0]
        const actionDesc = trigger?.eventType === "repo_made_public" ? "Repository visibility changed to public" : "A collaborator was added"
        description = `${actionDesc} in ${ctx.repo || "repository"}, followed within 30 minutes by ${evs.length - 1} push(es) (${a.user}).`
        break
      }
      case "G4": {
        const secretFindings =
          first?.metadata?.secretFindings ??
          (Array.isArray(first?.rawPayload?.secretFindings)
            ? (first.rawPayload.secretFindings as Array<{ patternName?: string; redactedPreview?: string }>)
            : [])
        const summary = secretFindings
          .map((s) => `${s.patternName ?? "Secret pattern"} (${s.redactedPreview ?? "[REDACTED]"})`)
          .join(", ")
        description = `Secret-like pattern detected in commit diff pushed by ${a.user} to ${ctx.repo || "repository"}: ${summary || "redacted match"}.`
        break
      }
      case "G5":
        description = `Actor ${a.user} pushed directly to ${ctx.ref ?? "the default branch"} in ${ctx.repo || "repository"} outside established actor/time baselines.`
        break
      case "G6":
        description = `${evs.length} repository event(s) from contained actor ${a.user} in ${ctx.repo || "repository"} after containment.`
        break
      default: {
        const failEvs = evs.filter((e) => e.eventType === "login_failed")
        const successEvs = evs.filter((e) => e.eventType === "login_success")
        const successEv = successEvs[successEvs.length - 1]
        const fails = failEvs.length || Math.max(0, evs.length - 1)
        const failWindow = formatTimeWindow(failEvs.length ? failEvs : evs, crossDate)
        const successAt = successEv ? ` at ${timeOf(successEv.timestamp, crossDate)}` : ""
        description = `${fails} failed login${fails === 1 ? "" : "s"} for ${a.user} from ${displayNullable(a.ip)}${failWindow ? ` ${failWindow}` : ""}, then a successful login${successAt}. Consistent with a mistyped password.`
      }
    }
    return {
      findingId: `F-${a.id.replace("ALR-", "")}`,
      title: a.ruleName,
      description,
      logEventIds: a.eventIds,
      severity: a.severity,
      confidence: a.confidence,
      ruleId: a.ruleId,
    }
  })
}

export interface SummaryInput {
  incident: Incident
  alerts: Alert[]
  events: LogEvent[]
}

export interface Summary {
  headline: string
  body: string
  source: "template" | "llm"
}

export function generateSummary({ incident, alerts, events }: SummaryInput): Summary {
  const rules = new Set(alerts.map((a) => a.ruleId))
  const isGitHub = alerts.some((a) => a.ruleId.startsWith("G"))

  if (isGitHub) {
    const repo = incident.repos?.[0] ?? alerts.find((a) => a.repo)?.repo ?? "repository"
    const parts: string[] = []
    if (rules.has("G4")) parts.push(`A commit pushed by ${incident.user} to ${repo} matched a conservative credential pattern (stored redacted).`)
    if (rules.has("G1")) parts.push(`${incident.user} force-pushed directly to the default branch of ${repo}.`)
    if (rules.has("G3")) parts.push(`A repository access or visibility change was followed shortly by a push in ${repo}.`)
    if (rules.has("G2")) parts.push(`Multiple branch/tag deletions occurred in rapid succession.`)
    if (rules.has("G5")) parts.push(`${incident.user} pushed to the default branch outside the repo's observed baseline.`)
    if (rules.has("G6")) parts.push(`After simulated containment, ${incident.user} remained active on ${repo}.`)
    parts.push(`${alerts.length} correlated GitHub alert(s) across ${rules.size} rule(s) at ${incident.confidence}% confidence.`)

    return {
      headline: rules.has("G4")
        ? `Exposed credential in ${repo}`
        : rules.has("G6")
          ? `Actor persisted after containment on ${repo}`
          : `Suspicious GitHub activity in ${repo}`,
      body: parts.join(" "),
      source: "template",
    }
  }

  const sortedEvents = sortEventsChronologically(events)
  const eventById = new Map(sortedEvents.map((e) => [e.id, e]))
  const alertEventsFor = (ruleId: string): LogEvent[] => {
    const ids = new Set(alerts.filter((a) => a.ruleId === ruleId).flatMap((a) => a.eventIds))
    return sortEventsChronologically(
      [...ids].map((id) => eventById.get(id)).filter((e): e is LogEvent => Boolean(e)),
    )
  }

  const incidentFails = sortedEvents.filter((e) => e.eventType === "login_failed")
  const totalIncidentFails = incidentFails.length
  const failsByUser = new Map<string, number>()
  for (const e of incidentFails) {
    failsByUser.set(e.user, (failsByUser.get(e.user) ?? 0) + 1)
  }

  const r1Events = alertEventsFor("R1")
  const r2Events = alertEventsFor("R2")
  const r3Events = alertEventsFor("R3").filter((e) => e.eventType === "file_access")
  const r4Events = alertEventsFor("R4")
  const r5Events = alertEventsFor("R5").filter((e) => e.eventType === "login_failed")
  const r6Events = alertEventsFor("R6")

  const r3Resources = [...new Set(r3Events.map((e) => e.resource).filter((r): r is string => Boolean(r)))]
  const r5Users = [...new Set(r5Events.map((e) => e.user))]
  const r5Ips = [...new Set([
    ...r5Events.map((e) => e.ip),
    ...alerts.filter((a) => a.ruleId === "R5").map((a) => a.ip),
  ].filter((ip): ip is string => Boolean(ip)))]
  const foreign = r2Events.find((e) => e.eventType === "login_success")

  const crossDate = spansMultipleUtcDates(sortedEvents)
  const windowPhrase = formatTimeWindow(sortedEvents, crossDate)

  // Standalone low-signal noise (e.g., R7 only)
  if (!rules.has("R1") && !rules.has("R2") && !rules.has("R3") && !rules.has("R4") && !rules.has("R5") && !rules.has("R6")) {
    const primaryFails = failsByUser.get(incident.user) ?? totalIncidentFails
    const ips = incident.ips.length ? incident.ips.join(", ") : "unknown IP"
    const deviceText = incident.devices.length ? ` on ${incident.devices.join(", ")}` : ""
    const countScope =
      totalIncidentFails > primaryFails
        ? `${primaryFails} failed login(s) for ${incident.user} (${totalIncidentFails} total across the incident)`
        : `${primaryFails} failed login(s)`
    return {
      headline: `Low-risk login noise for ${incident.user}`,
      body: `${incident.user} had ${countScope} from ${ips}${deviceText}${windowPhrase ? ` ${windowPhrase}` : ""}, followed by a successful login. This pattern is below the brute-force threshold and consistent with a mistyped password. No containment is recommended; it is kept as a separate incident for record.`,
      source: "template",
    }
  }

  // Standalone password spraying (R5 without R1/R3/R4/R6)
  if (!rules.has("R1") && !rules.has("R3") && !rules.has("R4") && !rules.has("R6") && rules.has("R5")) {
    const sprayCount = r5Events.length || totalIncidentFails
    const ipText = r5Ips.length ? r5Ips.join(", ") : incident.ips.join(", ") || "unknown IP"
    const userList = r5Users.length ? r5Users.join(", ") : incident.user
    const breakdown = r5Events.length ? formatCountByUser(r5Events) : formatCountByUser(incidentFails)
    const parts = [
      `Password spraying detected from ${ipText}${windowPhrase ? ` ${windowPhrase}` : ""}: ${totalIncidentFails || sprayCount} total failed login(s) across the incident (${sprayCount} linked to R5) targeting ${r5Users.length || 1} distinct user(s): ${userList}${breakdown ? ` (${breakdown})` : ""}.`,
    ]
    if (foreign) {
      parts.push(`An unusual successful login was also observed for ${foreign.user} from ${displayNullable(foreign.ip)} (${displayNullable(foreign.country)}) at ${timeOf(foreign.timestamp, crossDate)}.`)
    } else {
      parts.push(`No successful login, MFA device change, or file access was linked to this incident.`)
    }
    parts.push(`${alerts.length} correlated alert${alerts.length === 1 ? "" : "s"} across ${rules.size} rule${rules.size === 1 ? "" : "s"} at ${incident.confidence}% confidence.`)
    return {
      headline: `Password spraying from ${ipText} (${r5Users.length || 1} users)`,
      body: parts.join(" "),
      source: "template",
    }
  }

  // Standalone unusual login location (R2 without R1/R3/R4/R5/R6)
  if (!rules.has("R1") && !rules.has("R3") && !rules.has("R4") && !rules.has("R5") && !rules.has("R6") && rules.has("R2")) {
    const loginIp = displayNullable(foreign?.ip ?? incident.ips[0])
    const loginCountry = foreign?.country ? ` (${foreign.country})` : ""
    const loginDevice = foreign?.device ? ` using ${foreign.device}` : ""
    const atText = foreign ? ` at ${timeOf(foreign.timestamp, crossDate)}` : windowPhrase ? ` ${windowPhrase}` : ""
    return {
      headline: `Unusual login location for ${incident.user}`,
      body: `${incident.user} signed in from ${loginIp}${loginCountry}${loginDevice}${atText}, which is outside the user's observed baseline. No brute-force sequence, MFA registration, or file access was linked to this incident. ${alerts.length} alert${alerts.length === 1 ? "" : "s"} at ${incident.confidence}% confidence.`,
      source: "template",
    }
  }

  const parts: string[] = []
  if (rules.has("R1")) {
    const r1Alert = alerts.find((a) => a.ruleId === "R1")
    const r1User = r1Alert?.user ?? incident.user
    const r1Fails = r1Events.filter((e) => e.eventType === "login_failed")
    const r1Successes = r1Events.filter((e) => e.eventType === "login_success")
    const r1Success = r1Successes[r1Successes.length - 1]
    const r1UserFailCount = r1Fails.length || (failsByUser.get(r1User) ?? 0)
    const r1Ips = [...new Set([
      ...r1Fails.map((e) => e.ip),
      ...(r1Alert?.ip ? [r1Alert.ip] : []),
    ].filter((ip): ip is string => Boolean(ip)))]
    const r1Country = r1Fails.find((e) => e.country)?.country ?? foreign?.country
    const r1FailWindow = formatTimeWindow(r1Fails.length ? r1Fails : r1Events, crossDate)
    const r1SuccessAt = r1Success ? ` at ${timeOf(r1Success.timestamp, crossDate)}` : ""
    const totalScopeNote =
      totalIncidentFails > r1UserFailCount
        ? ` (${totalIncidentFails} total failed logins across the incident)`
        : ""
    parts.push(
      `An actor at ${r1Ips.join(", ") || incident.ips.join(", ") || "unknown IP"}${r1Country ? ` (${r1Country})` : ""} made ${r1UserFailCount} failed login attempt${r1UserFailCount === 1 ? "" : "s"} against ${r1User}${totalScopeNote}${r1FailWindow ? ` ${r1FailWindow}` : ""} and then logged in successfully${r1SuccessAt}.`,
    )
  } else if (foreign) {
    parts.push(
      `${foreign.user} logged in from an unfamiliar location (${displayNullable(foreign.country)}, ${displayNullable(foreign.ip)})${foreign.device ? ` on ${foreign.device}` : ""} at ${timeOf(foreign.timestamp, crossDate)}.`,
    )
  }

  if (rules.has("R5")) {
    const breakdown = r5Events.length ? formatCountByUser(r5Events) : ""
    parts.push(
      `Password spraying from ${r5Ips.join(", ") || "flagged IP"} also generated ${r5Events.length} failed login(s) across ${r5Users.length} distinct user(s)${breakdown ? ` (${breakdown})` : ""}.`,
    )
  }

  if (rules.has("R4")) {
    const mfaDevices = [...new Set(r4Events.map((e) => e.device).filter((d): d is string => Boolean(d)))]
    const mfaIps = [...new Set(r4Events.map((e) => e.ip).filter((ip): ip is string => Boolean(ip)))]
    const devText = mfaDevices.length ? ` ("${mfaDevices.join(", ")}")` : ""
    const ipText = mfaIps.length ? ` from ${mfaIps.join(", ")}` : " from the same flagged IP"
    parts.push(`A new MFA device${devText} was registered${ipText}, a common persistence technique.`)
  }

  if (rules.has("R3") || r3Events.length > 0) {
    const count = r3Events.length || r3Resources.length
    if (r3Resources.length === 1) {
      parts.push(`The session then accessed 1 file: ${r3Resources[0]}.`)
    } else if (r3Resources.length > 1 && r3Resources.length <= 4) {
      parts.push(`The session then accessed ${count} file(s): ${r3Resources.join(", ")}.`)
    } else if (r3Resources.length > 4) {
      parts.push(
        `The session then accessed ${count} file(s), including ${r3Resources.slice(0, 4).join(", ")} and ${r3Resources.length - 4} more.`,
      )
    } else {
      parts.push(`The session then recorded ${count} sensitive file access event(s).`)
    }
  }

  if (rules.has("R6")) {
    const r6Ips = [...new Set(r6Events.map((e) => e.ip).filter((ip): ip is string => Boolean(ip)))]
    const r6Window = formatTimeWindow(r6Events, crossDate)
    parts.push(
      `After containment, ${r6Events.length || "additional"} post-containment event(s) appeared${r6Ips.length ? ` from ${r6Ips.join(", ")}` : ""}${r6Window ? ` ${r6Window}` : ""}, so the original response did not hold.`,
    )
  }

  parts.push(
    `Taken together, ${alerts.length} correlated alert${alerts.length === 1 ? "" : "s"} across ${rules.size} rule${rules.size === 1 ? "" : "s"} point to a compromised account with ${incident.confidence}% confidence.`,
  )

  return {
    headline: rules.has("R6")
      ? `Attacker persisted after containment on ${incident.user}`
      : `Likely account takeover of ${incident.user}`,
    body: parts.join(" "),
    source: "template",
  }
}

export interface Recommendation {
  steps: ResponseActionType[]
  title: string
  reasoning: string
}

export const ACTION_LABEL: Record<ResponseActionType, string> = {
  revoke_session: "Revoke sessions",
  disable_account: "Disable account",
  block_ip: "Block IP",
  force_password_reset: "Force password reset",
  revoke_github_access: "Revoke actor's access (simulated)",
  revert_force_push: "Revert force push (simulated)",
  rotate_credential: "Rotate exposed credential (simulated)",
  make_repo_private: "Make repo private (simulated)",
}

export function recommendAction(incident: Incident, alerts: Alert[], events: LogEvent[] = []): Recommendation | null {
  const rules = new Set(alerts.map((a) => a.ruleId))
  const repo = incident.repos?.[0] ?? alerts.find((a) => a.repo)?.repo ?? "repository"

  if (rules.has("G4")) {
    return {
      steps: ["rotate_credential", "revoke_github_access"],
      title: `Rotate the exposed credential (simulated) and revoke ${incident.user}'s access (simulated)`,
      reasoning: `G4 matched a secret-like pattern in a commit pushed by ${incident.user} to ${repo}. Rotating the exposed credential and revoking repository access (both simulated) prevents reuse.`,
    }
  }
  if (rules.has("G6")) {
    return {
      steps: ["revoke_github_access", "rotate_credential"],
      title: `Revoke ${incident.user}'s access (simulated) and rotate credentials (simulated) on ${repo}`,
      reasoning: `G6 observed continued GitHub activity from ${incident.user} on ${repo} after initial containment.`,
    }
  }
  if (rules.has("G1")) {
    return {
      steps: ["revert_force_push", "revoke_github_access"],
      title: `Revert the force push (simulated) on ${repo} and revoke ${incident.user}'s access (simulated)`,
      reasoning: `G1 detected a force push to the default branch of ${repo}, threatening commit history integrity.`,
    }
  }
  if (rules.has("G3")) {
    const madePublic = events.some((e) => e.eventType === "repo_made_public")
    return {
      steps: madePublic ? ["make_repo_private", "revoke_github_access"] : ["revoke_github_access"],
      title: madePublic
        ? `Make ${repo} private (simulated) and revoke ${incident.user}'s access (simulated)`
        : `Revoke ${incident.user}'s access (simulated) on ${repo}`,
      reasoning: `G3 observed privileged access or visibility changes followed by a push within 30 minutes on ${repo}.`,
    }
  }
  if (rules.has("G2")) {
    return {
      steps: ["revoke_github_access"],
      title: `Revoke ${incident.user}'s access (simulated) on ${repo}`,
      reasoning: `G2 detected a burst of branch/tag deletions by ${incident.user} on ${repo}.`,
    }
  }

  const attackerIps = incident.ips.filter((ip) =>
    alerts.some((a) => (a.ruleId === "R1" || a.ruleId === "R2" || a.ruleId === "R6") && a.ip === ip),
  )
  const ipClause = attackerIps.length ? ` from ${attackerIps.join(", ")}` : ""
  if (rules.has("R6")) {
    const r4Devices = new Set(alerts.filter((a) => a.ruleId === "R4" && a.device).map((a) => a.device as string))
    const r6EventIds = new Set(alerts.filter((a) => a.ruleId === "R6").flatMap((a) => a.eventIds))
    const usedRegisteredMfa =
      events.some((e) => r6EventIds.has(e.id) && (e.eventType === "mfa_device_registered" || (e.device && r4Devices.has(e.device)))) ||
      alerts.some((a) => a.ruleId === "R6" && Boolean(a.device) && r4Devices.has(a.device!))
    return {
      steps: ["disable_account", "force_password_reset"],
      title: `Disable account ${incident.user} and force a password reset`,
      reasoning: `Session revocation did not stop the actor: R6 saw activity${ipClause || " from attacker infrastructure"} after containment${
        usedRegisteredMfa ? ", including use of the registered MFA device" : ""
      }. Disabling the account removes every remaining foothold, and a forced reset invalidates the compromised credential.`,
    }
  }
  if (rules.has("R1") || rules.has("R4") || rules.has("R3")) {
    const evidenceClauses: string[] = []
    if (rules.has("R1")) evidenceClauses.push(`the credential was brute-forced${ipClause}`)
    if (rules.has("R4")) evidenceClauses.push("a new MFA device was registered")
    if (rules.has("R3")) evidenceClauses.push("the session accessed sensitive files")
    const joinedEvidence = evidenceClauses.length > 0 ? evidenceClauses.join(", and ") : `suspicious activity was observed${ipClause}`
    const titleIpSuffix = attackerIps.length ? ` and block IP ${attackerIps.join(", ")}` : ""
    return {
      steps: ["revoke_session", "block_ip"],
      title: `Revoke active sessions for ${incident.user}${titleIpSuffix}`,
      reasoning: `${joinedEvidence.charAt(0).toUpperCase()}${joinedEvidence.slice(1)}. Revoking sessions cuts off the live foothold with minimal disruption to the real user${
        attackerIps.length ? ", and blocking the IP stops immediate re-entry while the investigation continues." : " while the investigation continues."
      }`,
    }
  }
  return null
}

/** Collects all distinct users referenced by an incident's alerts, formatted as `primary +N` when >1. */
export function getIncidentUsers(incident: Incident, alerts: Array<Alert | undefined>) {
  const users = [incident.user]
  for (const a of alerts) {
    if (a?.user && !users.includes(a.user)) users.push(a.user)
  }
  const extraCount = Math.max(0, users.length - 1)
  return {
    users,
    extraCount,
    label: extraCount > 0 ? `${incident.user} +${extraCount}` : incident.user,
  }
}
