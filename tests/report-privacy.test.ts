import { describe, expect, it } from "vitest"
import { buildIncidentBundle, buildTemplateFallbackResult } from "@/lib/ai/contracts"
import { correlateAlerts } from "@/lib/correlation"
import { BASELINES, makeEvent, SEED_EVENTS } from "@/lib/data"
import { getIncidentDetail } from "@/lib/db/incidents"
import { runDetection } from "@/lib/detection"
import {
  buildFindings,
  collectActors,
  generateSummary,
  maskActor,
  maskRawLine,
  maskText,
  recommendAction,
} from "@/lib/report"
import type { TypedSupabaseClient } from "@/lib/supabase/server"
import type { Alert, UserBaseline } from "@/lib/types"

const UNSEEN_BASELINES: Record<string, UserBaseline> = {
  "maya.lin": { ips: ["10.20.1.10"], countries: ["Canada"], devices: ["macbook-maya"], workingHoursUtc: [8, 18] },
  "dev.patel": { ips: ["10.20.1.11"], countries: ["India"], devices: ["linux-dev"], workingHoursUtc: [4, 14] },
  "tara.nair": { ips: ["10.20.1.12"], countries: ["India"], devices: ["laptop-tara"], workingHoursUtc: [4, 14] },
  "omar.hassan": { ips: ["10.20.1.13"], countries: ["UAE"], devices: ["mac-omar"], workingHoursUtc: [5, 15] },
  "elena.costa": { ips: ["10.20.1.14"], countries: ["Brazil"], devices: ["win-elena"], workingHoursUtc: [11, 21] },
}

describe("dynamic incident reporting (Live Mode generalization)", () => {
  it("reports standalone multi-user password spraying (R5) accurately without noise or file claims", () => {
    const sprayIp = "203.0.113.55"
    const events = [
      makeEvent({ id: "EVT-SP1", timestamp: "2026-12-20T11:00:00Z", eventType: "login_failed", user: "dev.patel", ip: sprayIp, country: "Unknown", device: "spray-host" }),
      makeEvent({ id: "EVT-SP2", timestamp: "2026-12-20T11:01:00Z", eventType: "login_failed", user: "tara.nair", ip: sprayIp, country: "Unknown", device: "spray-host" }),
      makeEvent({ id: "EVT-SP3", timestamp: "2026-12-20T11:02:00Z", eventType: "login_failed", user: "omar.hassan", ip: sprayIp, country: "Unknown", device: "spray-host" }),
      makeEvent({ id: "EVT-SP4", timestamp: "2026-12-20T11:03:00Z", eventType: "login_failed", user: "dev.patel", ip: sprayIp, country: "Unknown", device: "spray-host" }),
    ]

    const alerts = runDetection(events, UNSEEN_BASELINES, [])
    const incidents = correlateAlerts(alerts, events)
    expect(incidents).toHaveLength(1)

    const inc = incidents[0]
    const incAlerts = alerts.filter((a) => inc.alertIds.includes(a.id))
    const summary = generateSummary({ incident: inc, alerts: incAlerts, events })
    const findings = buildFindings(incAlerts, new Map(events.map((e) => [e.id, e])))

    expect(summary.headline).toContain("Password spraying")
    expect(summary.headline).not.toMatch(/Low-risk login noise/i)
    expect(summary.body).toContain("4 total failed login(s)")
    expect(summary.body).toContain("3 distinct user(s)")
    expect(summary.body).toContain("dev.patel: 2")
    expect(summary.body).toContain("tara.nair: 1")
    expect(summary.body).toContain("omar.hassan: 1")
    expect(summary.body).not.toMatch(/\bfinance\b|\bhr\b|\blegal\b/i)
    expect(findings[0].description).toContain("4 failed logins")
    expect(findings[0].description).toContain("3 distinct users")
    expect(findings[0].description).toContain("11:00:00 UTC")
  })

  it("distinguishes incident-wide failed login counts from individual user counts when R1 and R5 co-occur", () => {
    const sharedIp = "198.51.100.88"
    const events = [
      makeEvent({ id: "EVT-C1", timestamp: "2026-12-20T12:00:00Z", eventType: "login_failed", user: "maya.lin", ip: sharedIp, country: "Netherlands", device: "bot-node" }),
      makeEvent({ id: "EVT-C2", timestamp: "2026-12-20T12:00:30Z", eventType: "login_failed", user: "maya.lin", ip: sharedIp, country: "Netherlands", device: "bot-node" }),
      makeEvent({ id: "EVT-C3", timestamp: "2026-12-20T12:01:00Z", eventType: "login_failed", user: "maya.lin", ip: sharedIp, country: "Netherlands", device: "bot-node" }),
      makeEvent({ id: "EVT-C4", timestamp: "2026-12-20T12:01:30Z", eventType: "login_failed", user: "maya.lin", ip: sharedIp, country: "Netherlands", device: "bot-node" }),
      makeEvent({ id: "EVT-C5", timestamp: "2026-12-20T12:02:00Z", eventType: "login_failed", user: "maya.lin", ip: sharedIp, country: "Netherlands", device: "bot-node" }),
      makeEvent({ id: "EVT-C6", timestamp: "2026-12-20T12:02:15Z", eventType: "login_success", user: "maya.lin", ip: sharedIp, country: "Netherlands", device: "bot-node" }),
      makeEvent({ id: "EVT-C7", timestamp: "2026-12-20T12:03:00Z", eventType: "login_failed", user: "dev.patel", ip: sharedIp, country: "Netherlands", device: "bot-node" }),
      makeEvent({ id: "EVT-C8", timestamp: "2026-12-20T12:03:30Z", eventType: "login_failed", user: "tara.nair", ip: sharedIp, country: "Netherlands", device: "bot-node" }),
    ]

    const alerts = runDetection(events, UNSEEN_BASELINES, [])
    const incidents = correlateAlerts(alerts, events)
    expect(incidents).toHaveLength(1)

    const inc = incidents[0]
    const incAlerts = alerts.filter((a) => inc.alertIds.includes(a.id))
    const summary = generateSummary({ incident: inc, alerts: incAlerts, events })

    expect(summary.body).toContain("5 failed login attempts against maya.lin")
    expect(summary.body).toContain("7 total failed logins across the incident")
    expect(summary.body).toContain("Password spraying")
    expect(summary.body).not.toMatch(/\bfinance\b|\bhr\b|\blegal\b/i)
  })

  it("cites only the actual file path on single-file R3 access without claiming unrelated shares", () => {
    const ip = "198.51.100.42"
    const singleFile = "/corp/payroll_export_2027.csv"
    const events = [
      makeEvent({ id: "EVT-F1", timestamp: "2026-12-20T14:00:00Z", eventType: "login_failed", user: "elena.costa", ip, country: "Germany", device: "edge-x" }),
      makeEvent({ id: "EVT-F2", timestamp: "2026-12-20T14:00:20Z", eventType: "login_failed", user: "elena.costa", ip, country: "Germany", device: "edge-x" }),
      makeEvent({ id: "EVT-F3", timestamp: "2026-12-20T14:00:40Z", eventType: "login_failed", user: "elena.costa", ip, country: "Germany", device: "edge-x" }),
      makeEvent({ id: "EVT-F4", timestamp: "2026-12-20T14:01:00Z", eventType: "login_failed", user: "elena.costa", ip, country: "Germany", device: "edge-x" }),
      makeEvent({ id: "EVT-F5", timestamp: "2026-12-20T14:01:20Z", eventType: "login_failed", user: "elena.costa", ip, country: "Germany", device: "edge-x" }),
      makeEvent({ id: "EVT-F6", timestamp: "2026-12-20T14:02:00Z", eventType: "login_success", user: "elena.costa", ip, country: "Germany", device: "edge-x" }),
      makeEvent({ id: "EVT-F7", timestamp: "2026-12-20T14:05:00Z", eventType: "file_access", user: "elena.costa", ip, country: "Germany", device: "edge-x", resource: singleFile }),
    ]

    const alerts = runDetection(events, UNSEEN_BASELINES, [])
    const incidents = correlateAlerts(alerts, events)
    const inc = incidents[0]
    const incAlerts = alerts.filter((a) => inc.alertIds.includes(a.id))
    const summary = generateSummary({ incident: inc, alerts: incAlerts, events })

    expect(summary.body).toContain(`accessed 1 file: ${singleFile}`)
    expect(summary.body).not.toMatch(/\bfinance\b/i)
    expect(summary.body).not.toMatch(/\bhr\b/i)
    expect(summary.body).not.toMatch(/\blegal\b/i)
    expect(summary.body).not.toMatch(/MFA device/i)
  })

  it("does not claim data access or MFA registration on isolated authentication failures", () => {
    const ip = "203.0.113.90"
    const r1Events = [
      makeEvent({ id: "EVT-A1", timestamp: "2026-12-20T16:00:00Z", eventType: "login_failed", user: "maya.lin", ip, country: "Poland", device: "unknown-win" }),
      makeEvent({ id: "EVT-A2", timestamp: "2026-12-20T16:00:15Z", eventType: "login_failed", user: "maya.lin", ip, country: "Poland", device: "unknown-win" }),
      makeEvent({ id: "EVT-A3", timestamp: "2026-12-20T16:00:30Z", eventType: "login_failed", user: "maya.lin", ip, country: "Poland", device: "unknown-win" }),
      makeEvent({ id: "EVT-A4", timestamp: "2026-12-20T16:00:45Z", eventType: "login_failed", user: "maya.lin", ip, country: "Poland", device: "unknown-win" }),
      makeEvent({ id: "EVT-A5", timestamp: "2026-12-20T16:01:00Z", eventType: "login_failed", user: "maya.lin", ip, country: "Poland", device: "unknown-win" }),
      makeEvent({ id: "EVT-A6", timestamp: "2026-12-20T16:01:20Z", eventType: "login_success", user: "maya.lin", ip, country: "Poland", device: "unknown-win" }),
    ]

    const alerts = runDetection(r1Events, UNSEEN_BASELINES, [])
    const inc = correlateAlerts(alerts, r1Events)[0]
    const incAlerts = alerts.filter((a) => inc.alertIds.includes(a.id))
    const summary = generateSummary({ incident: inc, alerts: incAlerts, events: r1Events })
    const rec = recommendAction(inc, incAlerts, r1Events)

    expect(summary.body).not.toMatch(/\bfinance\b|\bhr\b|\blegal\b|sensitive file|MFA device/i)
    expect(rec?.reasoning).not.toMatch(/sensitive data|sensitive files|MFA device/i)
    expect(rec?.reasoning).toContain("brute-forced")

    // R6 without any MFA registration event must not claim attacker-registered MFA device
    const persistEv = makeEvent({
      id: "EVT-A7",
      timestamp: "2026-12-20T16:30:00Z",
      eventType: "login_success",
      user: "maya.lin",
      ip,
      country: "Poland",
      device: "unknown-win",
    })
    const persistEvents = [...r1Events, persistEv]
    const persistAlerts = runDetection(persistEvents, UNSEEN_BASELINES, [
      { incidentId: inc.id, user: "maya.lin", ips: [ip], devices: ["unknown-win"], containedAt: "2026-12-20T16:10:00Z" },
    ])
    const persistInc = correlateAlerts(persistAlerts, persistEvents)[0]
    const persistRec = recommendAction(persistInc, persistAlerts, persistEvents)
    expect(persistRec?.steps).toEqual(["disable_account", "force_password_reset"])
    expect(persistRec?.reasoning).not.toMatch(/MFA device/i)
    const r6Finding = buildFindings(persistAlerts.filter((a) => a.ruleId === "R6"), new Map(persistEvents.map((e) => [e.id, e])))[0]
    expect(r6Finding.description).not.toMatch(/registered device/i)
  })

  it("handles isolated R7 login noise accurately with no containment recommendation", () => {
    const events = [
      makeEvent({ id: "EVT-N1", timestamp: "2026-12-20T08:00:00Z", eventType: "login_failed", user: "omar.hassan", ip: "10.20.1.13", country: "UAE", device: "mac-omar" }),
      makeEvent({ id: "EVT-N2", timestamp: "2026-12-20T08:01:00Z", eventType: "login_failed", user: "omar.hassan", ip: "10.20.1.13", country: "UAE", device: "mac-omar" }),
      makeEvent({ id: "EVT-N3", timestamp: "2026-12-20T08:02:00Z", eventType: "login_success", user: "omar.hassan", ip: "10.20.1.13", country: "UAE", device: "mac-omar" }),
    ]
    const alerts = runDetection(events, UNSEEN_BASELINES, [])
    const inc = correlateAlerts(alerts, events)[0]
    const summary = generateSummary({ incident: inc, alerts, events })

    expect(inc.severity).toBe("Low")
    expect(summary.headline).toContain("Low-risk login noise")
    expect(summary.body).toContain("2 failed login(s)")
    expect(summary.body).toContain("08:00:00 UTC")
    expect(summary.body).not.toMatch(/\bfinance\b|\bhr\b|\blegal\b/i)
    expect(recommendAction(inc, alerts, events)).toBeNull()
  })

  it("preserves demo SEED_EVENTS summary accuracy using actual accessed paths", () => {
    const alerts = runDetection(SEED_EVENTS, BASELINES, [])
    const incidents = correlateAlerts(alerts, SEED_EVENTS)
    const priyaInc = incidents.find((i) => i.user === "priya.sharma")!
    const priyaAlerts = alerts.filter((a) => priyaInc.alertIds.includes(a.id))
    const priyaEvents = SEED_EVENTS.filter((e) => priyaInc.eventIds.includes(e.id))
    const summary = generateSummary({ incident: priyaInc, alerts: priyaAlerts, events: priyaEvents })

    expect(summary.body).toContain("/finance/payroll_2026.xlsx")
    expect(summary.body).toContain("/hr/employee_records.csv")
    expect(summary.body).toContain("/legal/contracts_q4.zip")
  })
})

describe("consistent PII masking across boundaries", () => {
  it("masks primary/secondary users, emails, and raw log lines without corrupting internal IDs", () => {
    const actors = ["maya.lin", "dev.patel"]
    const sample =
      "EVT-0042 INC-0042: maya.lin and dev.patel contacted secops@acme-corp.example about /home/maya.lin/report.csv"

    const masked = maskText(sample, actors, true)
    expect(masked).toContain("EVT-0042")
    expect(masked).toContain("INC-0042")
    expect(masked).not.toContain("maya.lin")
    expect(masked).not.toContain("dev.patel")
    expect(masked).not.toContain("secops@acme-corp.example")
    expect(masked).toContain(maskActor("maya.lin", true))
    expect(masked).toContain(maskActor("dev.patel", true))

    // Unmasked when disabled (Demo mode)
    expect(maskText(sample, actors, false)).toBe(sample)

    const rawLine = "ts=2026-12-20T12:00:00Z user=unknown.person email=hi@example.org res=/docs/maya.lin/plan.md"
    const maskedRaw = maskRawLine(rawLine, actors, true)
    expect(maskedRaw).not.toContain("unknown.person")
    expect(maskedRaw).not.toContain("hi@example.org")
    expect(maskedRaw).not.toContain("maya.lin")
    expect(maskedRaw).toContain("ts=2026-12-20T12:00:00Z")
  })

  it("masks AI payloads, memories, and template fallback outputs while preserving internal IDs", () => {
    const ip = "198.51.100.71"
    const events = [
      makeEvent({ id: "EVT-M1", timestamp: "2026-12-20T15:00:00Z", eventType: "login_failed", user: "maya.lin", ip, country: "Romania", device: "maya.lin-phone", resource: "/users/maya.lin/payroll_notes.txt" }),
      makeEvent({ id: "EVT-M2", timestamp: "2026-12-20T15:00:10Z", eventType: "login_failed", user: "maya.lin", ip, country: "Romania", device: "maya.lin-phone" }),
      makeEvent({ id: "EVT-M3", timestamp: "2026-12-20T15:00:20Z", eventType: "login_failed", user: "maya.lin", ip, country: "Romania", device: "maya.lin-phone" }),
      makeEvent({ id: "EVT-M4", timestamp: "2026-12-20T15:00:30Z", eventType: "login_failed", user: "maya.lin", ip, country: "Romania", device: "maya.lin-phone" }),
      makeEvent({ id: "EVT-M5", timestamp: "2026-12-20T15:00:40Z", eventType: "login_failed", user: "maya.lin", ip, country: "Romania", device: "maya.lin-phone" }),
      makeEvent({ id: "EVT-M6", timestamp: "2026-12-20T15:01:00Z", eventType: "login_success", user: "maya.lin", ip, country: "Romania", device: "maya.lin-phone" }),
      makeEvent({ id: "EVT-M7", timestamp: "2026-12-20T15:02:00Z", eventType: "file_access", user: "maya.lin", ip, country: "Romania", device: "maya.lin-phone", resource: "/users/maya.lin/payroll_notes.txt" }),
      makeEvent({ id: "EVT-M8", timestamp: "2026-12-20T15:03:00Z", eventType: "login_failed", user: "dev.patel", ip, country: "Romania", device: "dev.patel-pc" }),
    ]

    const alerts = runDetection(events, UNSEEN_BASELINES, [])
    const inc = correlateAlerts(alerts, events)[0]
    const incAlerts = alerts.filter((a) => inc.alertIds.includes(a.id))
    const actors = collectActors(inc, incAlerts, events)
    expect(actors).toEqual(expect.arrayContaining(["maya.lin", "dev.patel"]))

    const bundle = buildIncidentBundle({
      org: "demo-test-mask",
      incident: inc,
      alerts: incAlerts,
      events,
      maskPii: true,
      memories: [
        {
          id: "MEM-1",
          org: "demo-test-mask",
          scope: "user",
          key: "maya.lin",
          value: "Follow up with maya.lin or admin@example.org after review",
          sourceFeedbackId: "FB-1",
          createdAt: "2026-12-20T15:10:00Z",
          expiresAt: "2027-01-20T15:10:00Z",
          active: true,
        },
      ],
    })

    // External AI bundle must not leak raw actor names or email addresses anywhere
    const serialized = JSON.stringify(bundle)
    expect(serialized).not.toContain("maya.lin")
    expect(serialized).not.toContain("dev.patel")
    expect(serialized).not.toContain("admin@example.org")
    expect(bundle.pii_masked).toBe(true)
    expect(bundle.incident.id).toBe(inc.id)
    expect(bundle.events.map((e) => e.id)).toContain("EVT-M7")

    // block_ip candidate keeps raw IP while user-targeted candidates mask username
    const blockIpCandidate = bundle.action_candidates.find((c) => c.action_type === "block_ip")
    const revokeCandidate = bundle.action_candidates.find((c) => c.action_type === "revoke_session")
    expect(blockIpCandidate?.target).toBe(ip)
    expect(revokeCandidate?.target).toBe(maskActor("maya.lin", true))

    // Template fallback must also honor maskPii while keeping internal IDs intact
    const fallback = buildTemplateFallbackResult({
      org: "demo-test-mask",
      incident: inc,
      alerts: incAlerts,
      events,
      maskPii: true,
    })
    const fbSerialized = JSON.stringify(fallback)
    expect(fbSerialized).not.toContain("maya.lin")
    expect(fbSerialized).not.toContain("dev.patel")
    expect(fallback.report.findings.flatMap((f) => f.evidence_event_ids)).toContain("EVT-M7")
  })
})

describe("chronological evidence ordering in findings and summaries", () => {
  it("handles shuffled R1 evidence IDs and separates failed-login window from success timestamp", () => {
    const ip = "198.51.100.19"
    const events = [
      makeEvent({ id: "EVT-O1", timestamp: "2026-12-26T08:00:00Z", eventType: "login_failed", user: "maya.lin", ip, country: "Romania", device: "lin-box" }),
      makeEvent({ id: "EVT-O2", timestamp: "2026-12-26T08:01:00Z", eventType: "login_failed", user: "maya.lin", ip, country: "Romania", device: "lin-box" }),
      makeEvent({ id: "EVT-O3", timestamp: "2026-12-26T08:02:00Z", eventType: "login_failed", user: "maya.lin", ip, country: "Romania", device: "lin-box" }),
      makeEvent({ id: "EVT-O4", timestamp: "2026-12-26T08:03:00Z", eventType: "login_failed", user: "maya.lin", ip, country: "Romania", device: "lin-box" }),
      makeEvent({ id: "EVT-O5", timestamp: "2026-12-26T08:04:00Z", eventType: "login_failed", user: "maya.lin", ip, country: "Romania", device: "lin-box" }),
      makeEvent({ id: "EVT-O6", timestamp: "2026-12-26T08:05:00Z", eventType: "login_success", user: "maya.lin", ip, country: "Romania", device: "lin-box" }),
    ]

    // Reproduce exact Postgres unordered join scenario: success (08:05) first, last failure (08:04) last
    const shuffledIds = ["EVT-O6", "EVT-O3", "EVT-O1", "EVT-O4", "EVT-O2", "EVT-O5"]
    const alert: Alert = {
      id: "ALR-R1-O1",
      ruleId: "R1",
      ruleName: "Brute Force Success",
      severity: "High",
      confidence: 90,
      mitre: { id: "T1110", name: "Brute Force" },
      eventIds: shuffledIds,
      user: "maya.lin",
      ip,
      device: "lin-box",
      timestamp: "2026-12-26T08:05:00Z",
    }

    const [finding] = buildFindings([alert], new Map(events.map((e) => [e.id, e])))
    expect(finding.description).toContain("between 08:00:00 UTC and 08:04:00 UTC")
    expect(finding.description).toContain("followed by a successful login at 08:05:00 UTC")
    expect(finding.description).not.toContain("between 08:05:00 UTC and 08:04:00 UTC")
    expect(finding.logEventIds).toEqual(shuffledIds)
  })

  it("orders non-chronological events across R3, R5, R7, G3, and summaries", () => {
    const ip = "203.0.113.44"
    const shuffledEvents = [
      makeEvent({ id: "EVT-R5-3", timestamp: "2026-12-26T10:04:00Z", eventType: "login_failed", user: "omar.hassan", ip, country: "Unknown", device: "spray" }),
      makeEvent({ id: "EVT-R5-1", timestamp: "2026-12-26T10:00:00Z", eventType: "login_failed", user: "dev.patel", ip, country: "Unknown", device: "spray" }),
      makeEvent({ id: "EVT-R5-2", timestamp: "2026-12-26T10:02:00Z", eventType: "login_failed", user: "tara.nair", ip, country: "Unknown", device: "spray" }),
    ]
    const r5Alert: Alert = {
      id: "ALR-R5-1",
      ruleId: "R5",
      ruleName: "Password Spraying",
      severity: "Medium",
      confidence: 75,
      mitre: { id: "T1110.003", name: "Password Spraying" },
      eventIds: shuffledEvents.map((e) => e.id),
      user: "omar.hassan",
      ip,
      device: "spray",
      timestamp: "2026-12-26T10:04:00Z",
    }
    const [r5Finding] = buildFindings([r5Alert], new Map(shuffledEvents.map((e) => [e.id, e])))
    expect(r5Finding.description).toContain("between 10:00:00 UTC and 10:04:00 UTC")
    expect(r5Finding.description).toContain("(dev.patel, tara.nair, omar.hassan)")

    const r3Events = [
      makeEvent({ id: "EVT-R3-2", timestamp: "2026-12-26T10:12:00Z", eventType: "file_access", user: "maya.lin", ip, country: "Romania", device: "box", resource: "/legal/second.pdf" }),
      makeEvent({ id: "EVT-R3-1", timestamp: "2026-12-26T10:10:00Z", eventType: "file_access", user: "maya.lin", ip, country: "Romania", device: "box", resource: "/corp/payroll_first.csv" }),
    ]
    const r3Alert: Alert = {
      id: "ALR-R3-1",
      ruleId: "R3",
      ruleName: "Sensitive File Access After Suspicious Login",
      severity: "High",
      confidence: 80,
      mitre: { id: "T1005", name: "Data from Local System" },
      eventIds: ["EVT-R3-2", "EVT-R3-1"],
      user: "maya.lin",
      ip,
      device: "box",
      timestamp: "2026-12-26T10:12:00Z",
    }
    const [r3Finding] = buildFindings([r3Alert], new Map(r3Events.map((e) => [e.id, e])))
    expect(r3Finding.description).toContain(": /corp/payroll_first.csv, /legal/second.pdf.")

    const r7Events = [
      makeEvent({ id: "EVT-R7-3", timestamp: "2026-12-26T09:05:00Z", eventType: "login_success", user: "omar.hassan", ip: "10.20.1.13", country: "UAE", device: "mac-omar" }),
      makeEvent({ id: "EVT-R7-2", timestamp: "2026-12-26T09:02:00Z", eventType: "login_failed", user: "omar.hassan", ip: "10.20.1.13", country: "UAE", device: "mac-omar" }),
      makeEvent({ id: "EVT-R7-1", timestamp: "2026-12-26T09:01:00Z", eventType: "login_failed", user: "omar.hassan", ip: "10.20.1.13", country: "UAE", device: "mac-omar" }),
    ]
    const r7Alert: Alert = {
      id: "ALR-R7-1",
      ruleId: "R7",
      ruleName: "Repeated Failed Logins (Below Threshold)",
      severity: "Low",
      confidence: 40,
      mitre: { id: "T1110.001", name: "Password Guessing" },
      eventIds: ["EVT-R7-3", "EVT-R7-2", "EVT-R7-1"],
      user: "omar.hassan",
      ip: "10.20.1.13",
      device: "mac-omar",
      timestamp: "2026-12-26T09:05:00Z",
    }
    const [r7Finding] = buildFindings([r7Alert], new Map(r7Events.map((e) => [e.id, e])))
    expect(r7Finding.description).toContain("between 09:01:00 UTC and 09:02:00 UTC")
    expect(r7Finding.description).toContain("then a successful login at 09:05:00 UTC")

    const g3Events = [
      makeEvent({ id: "EVT-G3-2", timestamp: "2026-12-26T11:10:00Z", source: "github", eventType: "git_push", user: "maya.lin", ip: null, country: null, device: null, resource: "acme/app@main" }),
      makeEvent({ id: "EVT-G3-1", timestamp: "2026-12-26T11:00:00Z", source: "github", eventType: "collaborator_added", user: "maya.lin", ip: null, country: null, device: null, resource: "acme/app" }),
    ]
    const g3Alert: Alert = {
      id: "ALR-G3-1",
      ruleId: "G3",
      ruleName: "Privileged Repo Change Followed by Push",
      severity: "High",
      confidence: 85,
      mitre: { id: "T1098", name: "Account Manipulation" },
      eventIds: ["EVT-G3-2", "EVT-G3-1"],
      user: "maya.lin",
      ip: null,
      device: null,
      repo: "acme/app",
      timestamp: "2026-12-26T11:10:00Z",
    }
    const [g3Finding] = buildFindings([g3Alert], new Map(g3Events.map((e) => [e.id, e])))
    expect(g3Finding.description).toContain("A collaborator was added")
  })

  it("includes UTC dates for cross-date timestamps and handles timezone offsets", () => {
    const ip = "198.51.100.66"
    const events = [
      makeEvent({ id: "EVT-X6", timestamp: "2026-12-26T00:01:00Z", eventType: "login_success", user: "elena.costa", ip, country: "Germany", device: "edge" }),
      makeEvent({ id: "EVT-X5", timestamp: "2026-12-25T23:59:00Z", eventType: "login_failed", user: "elena.costa", ip, country: "Germany", device: "edge" }),
      makeEvent({ id: "EVT-X2", timestamp: "2026-12-26T05:26:00+05:30", eventType: "login_failed", user: "elena.costa", ip, country: "Germany", device: "edge" }), // 2026-12-25T23:56:00Z
      makeEvent({ id: "EVT-X1", timestamp: "2026-12-25T23:55:00Z", eventType: "login_failed", user: "elena.costa", ip, country: "Germany", device: "edge" }),
      makeEvent({ id: "EVT-X4", timestamp: "2026-12-25T23:58:00Z", eventType: "login_failed", user: "elena.costa", ip, country: "Germany", device: "edge" }),
      makeEvent({ id: "EVT-X3", timestamp: "2026-12-25T23:57:00Z", eventType: "login_failed", user: "elena.costa", ip, country: "Germany", device: "edge" }),
    ]
    const alert: Alert = {
      id: "ALR-R1-X1",
      ruleId: "R1",
      ruleName: "Brute Force Success",
      severity: "High",
      confidence: 90,
      mitre: { id: "T1110", name: "Brute Force" },
      eventIds: events.map((e) => e.id),
      user: "elena.costa",
      ip,
      device: "edge",
      timestamp: "2026-12-26T00:01:00Z",
    }

    const [finding] = buildFindings([alert], new Map(events.map((e) => [e.id, e])))
    expect(finding.description).toContain("between 2026-12-25 23:55:00 UTC and 2026-12-25 23:59:00 UTC")
    expect(finding.description).toContain("followed by a successful login at 2026-12-26 00:01:00 UTC")

    const summary = generateSummary({
      incident: {
        id: "INC-X1",
        title: "Suspected Account Compromise: elena.costa",
        severity: "High",
        confidence: 90,
        status: "Open",
        alertIds: [alert.id],
        eventIds: events.map((e) => e.id),
        user: "elena.costa",
        ips: [ip],
        devices: ["edge"],
        startedAt: "2026-12-25T23:55:00Z",
        updatedAt: "2026-12-26T00:01:00Z",
      },
      alerts: [alert],
      events,
    })
    expect(summary.body).toContain("between 2026-12-25 23:55:00 UTC and 2026-12-25 23:59:00 UTC")
    expect(summary.body).toContain("logged in successfully at 2026-12-26 00:01:00 UTC")
  })

  it("refreshes stale Supabase-stored R1 finding descriptions on read without mutating DB or IDs", async () => {
    const ip = "198.51.100.19"
    const mutations: string[] = []
    const tables: Record<string, Array<Record<string, unknown>>> = {
      incidents: [
        {
          id: "LIVE-INC-O1",
          org: "demo-test-order",
          mode: "live",
          title: "Suspected Account Compromise: maya.lin",
          severity: "High",
          confidence: 90,
          status: "Open",
          username: "maya.lin",
          ips: [ip],
          devices: ["lin-box"],
          started_at: "2026-12-26T08:00:00Z",
          updated_at: "2026-12-26T08:05:00Z",
          contained_at: null,
          reopened_count: 0,
        },
      ],
      incident_alerts: [{ org: "demo-test-order", incident_id: "LIVE-INC-O1", alert_id: "LIVE-ALR-R1-O1" }],
      alerts: [
        {
          id: "LIVE-ALR-R1-O1",
          org: "demo-test-order",
          mode: "live",
          rule_id: "R1",
          rule_name: "Brute Force Success",
          severity: "High",
          confidence: 90,
          mitre_id: "T1110",
          mitre_name: "Brute Force",
          username: "maya.lin",
          ip,
          device: "lin-box",
          ts: "2026-12-26T08:05:00Z",
        },
      ],
      alert_events: [
        { org: "demo-test-order", alert_id: "LIVE-ALR-R1-O1", event_id: "EVT-O6" },
        { org: "demo-test-order", alert_id: "LIVE-ALR-R1-O1", event_id: "EVT-O1" },
        { org: "demo-test-order", alert_id: "LIVE-ALR-R1-O1", event_id: "EVT-O5" },
      ],
      findings: [
        {
          id: "F-LIVE-R1-O1",
          org: "demo-test-order",
          incident_id: "LIVE-INC-O1",
          rule_id: "R1",
          title: "Brute Force Success",
          description: "2 failed logins for maya.lin from 198.51.100.19 (Romania) between 08:05:00 UTC and 08:04:00 UTC, immediately followed by a successful login from the same IP.",
          severity: "High",
          confidence: 90,
          created_at: "2026-12-26T08:06:00Z",
        },
      ],
      finding_events: [
        { org: "demo-test-order", finding_id: "F-LIVE-R1-O1", event_id: "EVT-O6" },
        { org: "demo-test-order", finding_id: "F-LIVE-R1-O1", event_id: "EVT-O1" },
        { org: "demo-test-order", finding_id: "F-LIVE-R1-O1", event_id: "EVT-O5" },
      ],
      log_events: [
        {
          id: "EVT-O6",
          org: "demo-test-order",
          ts: "2026-12-26T08:05:00Z",
          source: "auth",
          source_kind: "upload",
          external_id: null,
          event_type: "login_success",
          username: "maya.lin",
          ip,
          country: "Romania",
          device: "lin-box",
          resource: null,
          status: "success",
          raw_line: "ok",
          raw_payload: null,
          ingested_at: "2026-12-26T08:05:01Z",
          is_active: true,
        },
        {
          id: "EVT-O1",
          org: "demo-test-order",
          ts: "2026-12-26T08:00:00Z",
          source: "auth",
          source_kind: "upload",
          external_id: null,
          event_type: "login_failed",
          username: "maya.lin",
          ip,
          country: "Romania",
          device: "lin-box",
          resource: null,
          status: "failed",
          raw_line: "fail1",
          raw_payload: null,
          ingested_at: "2026-12-26T08:05:01Z",
          is_active: true,
        },
        {
          id: "EVT-O5",
          org: "demo-test-order",
          ts: "2026-12-26T08:04:00Z",
          source: "auth",
          source_kind: "upload",
          external_id: null,
          event_type: "login_failed",
          username: "maya.lin",
          ip,
          country: "Romania",
          device: "lin-box",
          resource: null,
          status: "failed",
          raw_line: "fail5",
          raw_payload: null,
          ingested_at: "2026-12-26T08:05:01Z",
          is_active: true,
        },
      ],
      response_actions: [],
      audit_log: [],
      verification_runs: [],
    }

    const fakeClient = {
      from(table: string) {
        let rows = [...(tables[table] ?? [])]
        const builder = {
          select: () => builder,
          eq(col: string, val: unknown) {
            rows = rows.filter((r) => r[col] === val)
            return builder
          },
          in(col: string, vals: unknown[]) {
            rows = rows.filter((r) => vals.includes(r[col]))
            return builder
          },
          order: () => builder,
          update() {
            mutations.push(`update:${table}`)
            return builder
          },
          delete() {
            mutations.push(`delete:${table}`)
            return builder
          },
          insert() {
            mutations.push(`insert:${table}`)
            return builder
          },
          maybeSingle: async () => ({ data: rows[0] ?? null, error: null }),
          then(resolve: (v: { data: unknown[]; error: null }) => unknown) {
            return Promise.resolve({ data: rows, error: null }).then(resolve)
          },
        }
        return builder
      },
    } as unknown as TypedSupabaseClient

    const detail = await getIncidentDetail(fakeClient, "demo-test-order", "LIVE-INC-O1")
    expect(detail).not.toBeNull()
    expect(mutations).toEqual([])
    expect(detail!.findings).toHaveLength(1)
    expect(detail!.findings[0].findingId).toBe("F-LIVE-R1-O1")
    expect(detail!.findings[0].logEventIds).toEqual(["EVT-O6", "EVT-O1", "EVT-O5"])
    expect(detail!.findings[0].description).toContain("between 08:00:00 UTC and 08:04:00 UTC")
    expect(detail!.findings[0].description).toContain("followed by a successful login at 08:05:00 UTC")
    expect(detail!.findings[0].description).not.toContain("between 08:05:00 UTC and 08:04:00 UTC")
  })
})
