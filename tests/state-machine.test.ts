import { beforeEach, describe, expect, it } from "vitest"
import { listAuditEntries } from "@/lib/db/audit"
import { resetDemoData, seedDemoData } from "@/lib/db/demo"
import { getIncidentDetail } from "@/lib/db/incidents"
import {
  approveActionService,
  proposeActionService,
  rejectActionService,
  runCorrelationService,
  runDetectionService,
  ServiceError,
  verifyIncidentService,
} from "@/lib/db/service"
import { InMemorySupabaseMock } from "./helpers/mock-supabase"

const ORG = "acme-corp"

describe("state machine and persistence lifecycle", () => {
  let mock: InMemorySupabaseMock

  beforeEach(async () => {
    mock = new InMemorySupabaseMock()
    await seedDemoData(mock.asClient(), ORG)
  })

  async function bootstrapDetectedIncident() {
    const client = mock.asClient()
    const det1 = await runDetectionService(client, ORG)
    // Idempotency: running detection again does not duplicate alerts
    const det2 = await runDetectionService(client, ORG)
    expect(det2.alerts.length).toBe(det1.alerts.length)

    const corr = await runCorrelationService(client, ORG)
    const priya = corr.incidents.find((i) => i.user === "priya.sharma")!
    const pending = corr.actions.find((a) => a.incidentId === priya.id && a.status === "Pending")!
    return { client, priya, pending }
  }

  it("rejects invalid transitions and executes approve -> Contained -> verify clean -> Resolved", async () => {
    const { client, priya, pending } = await bootstrapDetectedIncident()
    expect(priya.status).toBe("Awaiting Approval")

    // Cannot verify before containment
    await expect(verifyIncidentService(client, ORG, priya.id, "clean")).rejects.toMatchObject({
      status: 409,
    })

    // Reject moves incident to Open; re-approving a Rejected action fails with 409
    const rejected = await rejectActionService(client, ORG, pending.id, "analyst.oncall")
    expect(rejected.action.status).toBe("Rejected")
    expect(rejected.incident.status).toBe("Open")

    await expect(approveActionService(client, ORG, pending.id, "analyst.oncall")).rejects.toBeInstanceOf(ServiceError)
    await expect(approveActionService(client, ORG, pending.id, "analyst.oncall")).rejects.toMatchObject({ status: 409 })

    // Re-propose creates a fresh Pending action -> Awaiting Approval
    const proposed = await proposeActionService(client, ORG, priya.id, "analyst.oncall")
    expect(proposed.action.status).toBe("Pending")
    expect(proposed.incident.status).toBe("Awaiting Approval")

    // Approve -> Executed + session_revoked + Contained
    const approved = await approveActionService(client, ORG, proposed.action.id, "analyst.oncall")
    expect(approved.action.status).toBe("Executed")
    expect(approved.incident.status).toBe("Contained")
    expect(approved.revocationEvent.eventType).toBe("session_revoked")

    // Re-approving an Executed action fails with 409
    await expect(approveActionService(client, ORG, proposed.action.id, "analyst.oncall")).rejects.toMatchObject({
      status: 409,
    })

    // Verify clean -> Resolved
    const verified = await verifyIncidentService(client, ORG, priya.id, "clean")
    expect(verified.verificationRun.outcome).toBe("Resolved")
    expect(verified.verificationRun.offendingEventIds).toEqual([])
    expect(verified.incident.status).toBe("Resolved")

    const audit = await listAuditEntries(client, ORG)
    expect(audit.length).toBeGreaterThanOrEqual(4)
  })

  it("handles verify persistent -> Reopened (Critical) -> stronger action -> re-approve -> verify clean -> Resolved", async () => {
    const { client, priya, pending } = await bootstrapDetectedIncident()

    await approveActionService(client, ORG, pending.id, "analyst.oncall")

    const persistentRun = await verifyIncidentService(client, ORG, priya.id, "persistent")
    expect(persistentRun.verificationRun.outcome).toBe("Reopened")
    expect(persistentRun.verificationRun.offendingEventIds.length).toBeGreaterThan(0)
    expect(persistentRun.incident.status).toBe("Reopened")
    expect(persistentRun.incident.severity).toBe("Critical")
    expect(persistentRun.newAction).not.toBeNull()
    expect(persistentRun.newAction?.steps).toEqual(["disable_account", "force_password_reset"])

    const detailAfterReopen = await getIncidentDetail(client, ORG, priya.id)
    expect(detailAfterReopen?.reopenedCount).toBe(1)
    expect(detailAfterReopen?.alerts.some((a) => a.ruleId === "R6")).toBe(true)

    // Re-approve stronger action -> Contained -> re-verify clean -> Resolved
    const reApproved = await approveActionService(client, ORG, persistentRun.newAction!.id, "analyst.oncall")
    expect(reApproved.incident.status).toBe("Contained")
    expect(reApproved.revocationEvent.status).toBe("account_disabled+password_reset")

    const cleanRun = await verifyIncidentService(client, ORG, priya.id, "clean")
    expect(cleanRun.verificationRun.outcome).toBe("Resolved")
    expect(cleanRun.incident.status).toBe("Resolved")

    // Reset demo clears derived tables scoped to org and leaves only initial active events
    const reset = await resetDemoData(client, ORG)
    expect(reset.initialCount).toBe(60)
    const afterResetDetail = await getIncidentDetail(client, ORG, priya.id)
    expect(afterResetDetail).toBeNull()
  })

  it("isolates two demo sessions across detection, approvals, and resets", async () => {
    const client = mock.asClient()
    const SESSION_A = "demo-qa-alpha0001"
    const SESSION_B = "demo-qa-bravo0002"

    await seedDemoData(client, SESSION_A)
    await seedDemoData(client, SESSION_B)

    await runDetectionService(client, SESSION_A)
    const corrA = await runCorrelationService(client, SESSION_A)
    const priyaA = corrA.incidents.find((i) => i.user === "priya.sharma")!
    const actA = corrA.actions.find((a) => a.incidentId === priyaA.id)!

    // Session B has not detected/correlated yet and sees zero incidents
    const beforeB = await getIncidentDetail(client, SESSION_B, priyaA.id)
    expect(beforeB).toBeNull()

    // Detect & correlate in Session B, then approve in Session A only
    await runDetectionService(client, SESSION_B)
    const corrB = await runCorrelationService(client, SESSION_B)
    const priyaB = corrB.incidents.find((i) => i.user === "priya.sharma")!

    await approveActionService(client, SESSION_A, actA.id, "analyst.a")
    const detailA = await getIncidentDetail(client, SESSION_A, priyaA.id)
    const detailB = await getIncidentDetail(client, SESSION_B, priyaB.id)
    expect(detailA?.incident.status).toBe("Contained")
    expect(detailB?.incident.status).toBe("Awaiting Approval")

    // Resetting Session A leaves Session B and template rows untouched
    await resetDemoData(client, SESSION_A)
    expect(await getIncidentDetail(client, SESSION_A, priyaA.id)).toBeNull()
    expect((await getIncidentDetail(client, SESSION_B, priyaB.id))?.incident.status).toBe("Awaiting Approval")
  })
})
