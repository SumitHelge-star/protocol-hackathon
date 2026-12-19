import { describe, expect, it } from "vitest"
import { correlateAlerts } from "@/lib/correlation"
import { ATTACKER_IP, BASELINES, makeEvent, SEED_EVENTS } from "@/lib/data"
import { runDetection } from "@/lib/detection"
import { buildFindings, getIncidentUsers, recommendAction } from "@/lib/report"

describe("detection rules R1-R6 and correlation", () => {
  it("detects R1-R4 for priya.sharma and keeps amit.k R7 separate", () => {
    const alerts = runDetection(SEED_EVENTS, BASELINES, [])
    const incidents = correlateAlerts(alerts, SEED_EVENTS)

    expect(incidents).toHaveLength(2)

    const mainIncident = incidents.find((i) => i.user === "priya.sharma")
    expect(mainIncident).toBeDefined()
    expect(mainIncident?.title).toBe("Suspected Account Compromise: priya.sharma")
    expect(mainIncident?.severity).toBe("High")

    const priyaRules = mainIncident?.alertIds
      .map((id) => alerts.find((a) => a.id === id)?.ruleId)
      .sort()
    expect(priyaRules).toEqual(["R1", "R2", "R3", "R4"])

    const amitIncident = incidents.find((i) => i.user === "amit.k")
    expect(amitIncident).toBeDefined()
    expect(amitIncident?.severity).toBe("Low")
    expect(amitIncident?.title).toBe("Repeated Failed Logins: amit.k")

    const priyaAlerts = alerts.filter((a) => mainIncident?.alertIds.includes(a.id))
    const findings = buildFindings(priyaAlerts, new Map(SEED_EVENTS.map((e) => [e.id, e])))
    expect(findings).toHaveLength(4)
    for (const f of findings) {
      expect(f.logEventIds.length).toBeGreaterThan(0)
    }

    const rec = recommendAction(mainIncident!, priyaAlerts)
    expect(rec?.steps).toEqual(["revoke_session", "block_ip"])
    expect(recommendAction(amitIncident!, alerts.filter((a) => amitIncident?.alertIds.includes(a.id)))).toBeNull()
  })

  it("detects R5 password spraying across >= 3 users from one IP within 10 minutes", () => {
    const sprayEvents = [
      makeEvent({
        id: "EVT-S1",
        timestamp: "2026-12-19T10:00:00Z",
        eventType: "login_failed",
        user: "rahul.verma",
        ip: "198.51.100.77",
        country: "Romania",
        device: "spray-box",
      }),
      makeEvent({
        id: "EVT-S2",
        timestamp: "2026-12-19T10:02:00Z",
        eventType: "login_failed",
        user: "ananya.iyer",
        ip: "198.51.100.77",
        country: "Romania",
        device: "spray-box",
      }),
      makeEvent({
        id: "EVT-S3",
        timestamp: "2026-12-19T10:04:00Z",
        eventType: "login_failed",
        user: "vikram.rao",
        ip: "198.51.100.77",
        country: "Romania",
        device: "spray-box",
      }),
    ]

    const alerts = runDetection(sprayEvents, BASELINES, [])
    const r5 = alerts.filter((a) => a.ruleId === "R5")
    expect(r5).toHaveLength(1)
    expect(r5[0].eventIds).toEqual(["EVT-S1", "EVT-S2", "EVT-S3"])
  })

  it("detects R6 persistence after containment and recommends stronger action", () => {
    const followUp = makeEvent({
      id: "EVT-PERSIST",
      timestamp: "2026-12-19T09:45:00Z",
      eventType: "login_success",
      user: "priya.sharma",
      ip: ATTACKER_IP,
      country: "Romania",
      device: "unknown-linux",
      status: "token_replay",
    })
    const events = [...SEED_EVENTS, followUp]
    const alerts = runDetection(events, BASELINES, [
      {
        incidentId: "INC-0046",
        user: "priya.sharma",
        ips: [ATTACKER_IP],
        devices: ["unknown-linux", "pixel-unknown"],
        containedAt: "2026-12-19T09:40:00Z",
      },
    ])

    const r6 = alerts.filter((a) => a.ruleId === "R6")
    expect(r6).toHaveLength(1)
    expect(r6[0].severity).toBe("Critical")
    expect(r6[0].eventIds).toEqual(["EVT-PERSIST"])

    const incidents = correlateAlerts(alerts, events)
    const priyaInc = incidents.find((i) => i.user === "priya.sharma")!
    const rec = recommendAction(priyaInc, alerts.filter((a) => priyaInc.alertIds.includes(a.id)))
    expect(rec?.steps).toEqual(["disable_account", "force_password_reset"])
  })

  it("formats multi-user label as primary +N when alerts merge on shared IP", () => {
    const sharedEvent = makeEvent({
      id: "EVT-SHARED",
      timestamp: "2026-12-19T09:20:00Z",
      eventType: "login_success",
      user: "rahul.verma",
      ip: ATTACKER_IP,
      country: "Romania",
      device: "rahul-temp",
    })
    const events = [...SEED_EVENTS, sharedEvent]
    const alerts = runDetection(events, BASELINES, [])
    const incidents = correlateAlerts(alerts, events)
    const priyaInc = incidents.find((i) => i.user === "priya.sharma")!
    const incAlerts = priyaInc.alertIds.map((id) => alerts.find((a) => a.id === id))
    const info = getIncidentUsers(priyaInc, incAlerts)
    expect(info.users).toEqual(["priya.sharma", "rahul.verma"])
    expect(info.extraCount).toBe(1)
    expect(info.label).toBe("priya.sharma +1")
  })
})
