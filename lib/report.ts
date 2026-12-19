import type { Alert, EventType, Evidence, Incident, LogEvent, ResponseActionType, Severity } from "./types"

export type AttackPhase = "Credential Access" | "Initial Access" | "Persistence" | "Collection" | "Response" | "Baseline"

export function attackPhase(event: LogEvent, flagged: boolean): AttackPhase {
  if (!flagged) return event.eventType === "session_revoked" ? "Response" : "Baseline"
  const map: Record<EventType, AttackPhase> = {
    login_failed: "Credential Access",
    login_success: "Initial Access",
    mfa_device_registered: "Persistence",
    file_access: "Collection",
    session_revoked: "Response",
  }
  return map[event.eventType]
}

export interface Finding extends Evidence {
  title: string
  severity: Severity
  confidence: number
  ruleId: string
}

function timeOf(iso: string) {
  return `${iso.slice(11, 19)} UTC`
}

export function buildFindings(alerts: Alert[], events: Map<string, LogEvent>): Finding[] {
  return alerts.map((a) => {
    const evs = a.eventIds.map((id) => events.get(id)).filter((e): e is LogEvent => Boolean(e))
    const first = evs[0]
    const last = evs[evs.length - 1]
    let description: string
    switch (a.ruleId) {
      case "R1": {
        const fails = evs.filter((e) => e.eventType === "login_failed").length
        description = `${fails} failed logins for ${a.user} from ${a.ip} (${first?.country}) between ${timeOf(first.timestamp)} and ${timeOf(last.timestamp)}, immediately followed by a successful login from the same IP.`
        break
      }
      case "R2":
        description = `Successful login for ${a.user} from ${a.ip} (${first?.country}, device ${a.device}), which is outside the user's baseline of known IPs and countries.`
        break
      case "R3":
        description = `${evs.length} sensitive file(s) read shortly after a suspicious login: ${evs.map((e) => e.resource).join(", ")}.`
        break
      case "R4":
        description = `A new MFA device "${a.device}" was registered from flagged IP ${a.ip}, giving the actor a durable second factor.`
        break
      case "R5":
        description = `IP ${a.ip} failed logins across ${new Set(evs.map((e) => e.user)).size} distinct users within 10 minutes.`
        break
      case "R6":
        description = `${evs.length} event(s) from attacker infrastructure after containment: activity from ${[...new Set(evs.map((e) => `${e.ip}/${e.device}`))].join(", ")}. The revoked session or registered device is still in use.`
        break
      default:
        description = `${evs.length - 1} failed logins for ${a.user} from their usual IP ${a.ip}, then a successful login. Consistent with a mistyped password.`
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

/**
 * Templated summary generator. Swap the body for an LLM call later, for example
 * a server action using the AI SDK, while keeping the same input and output shape.
 */
export function generateSummary({ incident, alerts, events }: SummaryInput): Summary {
  const rules = new Set(alerts.map((a) => a.ruleId))
  const fails = events.filter((e) => e.eventType === "login_failed").length
  const files = events.filter((e) => e.eventType === "file_access" && alerts.some((a) => a.ruleId === "R3" && a.eventIds.includes(e.id)))
  const foreign = events.find((e) => e.eventType === "login_success" && alerts.some((a) => a.ruleId === "R2" && a.eventIds.includes(e.id)))

  if (!rules.has("R1") && !rules.has("R3") && !rules.has("R4") && !rules.has("R6")) {
    return {
      headline: `Low-risk login noise for ${incident.user}`,
      body: `${incident.user} had ${fails} failed login(s) followed by a success from a known IP and device. This pattern matches a mistyped password rather than an attack. No containment is recommended; it is kept as a separate incident for record.`,
      source: "template",
    }
  }

  const parts: string[] = []
  if (rules.has("R1")) {
    parts.push(`An actor at ${incident.ips.filter((ip) => !ip.startsWith("10.")).join(", ")}${foreign ? ` (${foreign.country})` : ""} made ${fails} rapid password attempts against ${incident.user} and then logged in successfully.`)
  } else if (foreign) {
    parts.push(`${incident.user} logged in from an unfamiliar location (${foreign.country}, ${foreign.ip}).`)
  }
  if (rules.has("R4")) parts.push(`Minutes later a new MFA device was registered from the same IP, a common persistence technique.`)
  if (files.length) parts.push(`The session then read ${files.length} sensitive file(s) across finance, HR and legal shares.`)
  if (rules.has("R6")) parts.push(`After containment, the attacker infrastructure was seen again, so the original response did not hold.`)
  parts.push(`Taken together, ${alerts.length} correlated alerts from ${rules.size} rules point to a compromised account with ${incident.confidence}% confidence.`)

  return {
    headline: rules.has("R6") ? `Attacker persisted after containment on ${incident.user}` : `Likely account takeover of ${incident.user}`,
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
}

export function recommendAction(incident: Incident, alerts: Alert[]): Recommendation | null {
  const rules = new Set(alerts.map((a) => a.ruleId))
  const attackerIps = incident.ips.filter((ip) => alerts.some((a) => (a.ruleId === "R1" || a.ruleId === "R2" || a.ruleId === "R6") && a.ip === ip))
  if (rules.has("R6")) {
    return {
      steps: ["disable_account", "force_password_reset"],
      title: `Disable account ${incident.user} and force a password reset`,
      reasoning: `Session revocation did not stop the actor: R6 saw activity from ${attackerIps.join(", ") || "attacker infrastructure"} after containment, including use of the attacker-registered MFA device. Disabling the account removes every remaining foothold, and a forced reset invalidates the compromised credential.`,
    }
  }
  if (rules.has("R1") || rules.has("R4") || rules.has("R3")) {
    return {
      steps: ["revoke_session", "block_ip"],
      title: `Revoke active sessions for ${incident.user} and block IP ${attackerIps.join(", ")}`,
      reasoning: `The credential was brute-forced and used from ${attackerIps.join(", ")}, and the session already touched sensitive data. Revoking sessions cuts off the live foothold with minimal disruption to the real user, and blocking the IP stops immediate re-entry while the investigation continues.`,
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
