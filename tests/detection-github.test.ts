import { describe, expect, it } from "vitest"
import { correlateAlerts } from "@/lib/correlation"
import { makeEvent } from "@/lib/data"
import { G5_MIN_HISTORY_PUSHES, runDetection } from "@/lib/detection"
import { buildFindings, displayNullable, maskActor, recommendAction } from "@/lib/report"
import type { GitHubEventMetadata, LogEvent } from "@/lib/types"

function ghEvent(
  id: string,
  timestamp: string,
  eventType: LogEvent["eventType"],
  user: string,
  repo: string,
  meta: Partial<GitHubEventMetadata> = {},
): LogEvent {
  return {
    ...makeEvent({
      id,
      timestamp,
      eventType,
      user,
      ip: null,
      country: null,
      device: null,
      resource: meta.ref ? `${repo}:${meta.ref}` : repo,
      status: meta.forced ? "forced" : "success",
      source: "github",
    }),
    sourceKind: "github",
    metadata: { repo, defaultBranch: "main", ...meta },
  }
}

describe("GitHub detection rules G1-G6, correlation, and helpers", () => {
  it("G1 detects force push only to the default branch", () => {
    const evs = [
      ghEvent("GH-1", "2026-12-19T12:00:00Z", "git_push", "alice", "org/repo", {
        ref: "refs/heads/feature",
        defaultBranch: "main",
        forced: true,
      }),
      ghEvent("GH-2", "2026-12-19T12:05:00Z", "git_push", "alice", "org/repo", {
        ref: "refs/heads/main",
        defaultBranch: "main",
        forced: true,
      }),
    ]
    const alerts = runDetection(evs, {})
    const g1 = alerts.filter((a) => a.ruleId === "G1")
    expect(g1).toHaveLength(1)
    expect(g1[0].severity).toBe("High")
    expect(g1[0].eventIds).toEqual(["GH-2"])
  })

  it("G2 detects >= 3 ref deletions within 10 minutes and ignores spread-out deletions", () => {
    const burst = [
      ghEvent("GH-D1", "2026-12-19T12:00:00Z", "git_ref_deleted", "bob", "org/repo", { ref: "b1" }),
      ghEvent("GH-D2", "2026-12-19T12:03:00Z", "git_ref_deleted", "bob", "org/repo", { ref: "b2" }),
      ghEvent("GH-D3", "2026-12-19T12:09:00Z", "git_ref_deleted", "bob", "org/repo", { ref: "b3" }),
    ]
    expect(runDetection(burst.slice(0, 2), {}).filter((a) => a.ruleId === "G2")).toHaveLength(0)
    const fired = runDetection(burst, {}).filter((a) => a.ruleId === "G2")
    expect(fired).toHaveLength(1)
    expect(fired[0].eventIds).toEqual(["GH-D1", "GH-D2", "GH-D3"])

    const spread = [
      ghEvent("GH-S1", "2026-12-19T12:00:00Z", "git_ref_deleted", "bob", "org/repo", { ref: "b1" }),
      ghEvent("GH-S2", "2026-12-19T12:06:00Z", "git_ref_deleted", "bob", "org/repo", { ref: "b2" }),
      ghEvent("GH-S3", "2026-12-19T12:15:00Z", "git_ref_deleted", "bob", "org/repo", { ref: "b3" }),
    ]
    expect(runDetection(spread, {}).filter((a) => a.ruleId === "G2")).toHaveLength(0)
  })

  it("G3 detects push within 30m of collaborator add or repo publicized", () => {
    const evs = [
      ghEvent("GH-M1", "2026-12-19T12:00:00Z", "collaborator_added", "admin", "org/repo", {
        targetActor: "contractor",
      }),
      ghEvent("GH-P1", "2026-12-19T12:15:00Z", "git_push", "contractor", "org/repo", {
        ref: "refs/heads/dev",
      }),
      ghEvent("GH-P2", "2026-12-19T13:10:00Z", "git_push", "contractor", "org/repo", {
        ref: "refs/heads/dev",
      }),
    ]
    const g3 = runDetection(evs, {}).filter((a) => a.ruleId === "G3")
    expect(g3).toHaveLength(1)
    expect(g3[0].eventIds).toEqual(["GH-M1", "GH-P1"])
  })

  it("G4 detects redacted secret exposure with Critical severity and no raw secret leak", () => {
    const evs = [
      ghEvent("GH-SEC1", "2026-12-19T12:20:00Z", "git_push", "alice", "org/repo", {
        ref: "refs/heads/main",
        secretFindings: [{ patternName: "GitHub Token", redactedPreview: "ghp_...8901", filePath: "config.ts" }],
      }),
    ]
    const alerts = runDetection(evs, {})
    const g4 = alerts.filter((a) => a.ruleId === "G4")
    expect(g4).toHaveLength(1)
    expect(g4[0].severity).toBe("Critical")

    const findings = buildFindings(alerts, new Map(evs.map((e) => [e.id, e])))
    const g4Finding = findings.find((f) => f.ruleId === "G4")!
    expect(g4Finding.description).toContain("GitHub Token")
  })

  it("G5 requires minimum baseline history before alerting on first-time default-branch pushes", () => {
    const tooFew = [
      ghEvent("GH-B1", "2026-12-19T10:00:00Z", "git_push", "core-dev", "org/repo", { ref: "refs/heads/main" }),
      ghEvent("GH-B2", "2026-12-19T11:00:00Z", "git_push", "core-dev", "org/repo", { ref: "refs/heads/main" }),
      ghEvent("GH-NEW", "2026-12-19T14:00:00Z", "git_push", "new-dev", "org/repo", { ref: "refs/heads/main" }),
    ]
    expect(G5_MIN_HISTORY_PUSHES).toBe(3)
    expect(runDetection(tooFew, {}).filter((a) => a.ruleId === "G5")).toHaveLength(0)

    const withBaseline = [
      ...tooFew.slice(0, 2),
      ghEvent("GH-B3", "2026-12-19T12:00:00Z", "git_push", "core-dev", "org/repo", { ref: "refs/heads/main" }),
      tooFew[2],
    ]
    const g5 = runDetection(withBaseline, {}).filter((a) => a.ruleId === "G5")
    expect(g5).toHaveLength(1)
    expect(g5[0].eventIds).toEqual(["GH-NEW"])
  })

  it("G6 fires on post-containment GitHub push and correlates GitHub alerts by actor + repo", () => {
    const evs = [
      ghEvent("GH-1", "2026-12-19T12:00:00Z", "git_push", "eve", "org/app", {
        ref: "refs/heads/main",
        forced: true,
      }),
      ghEvent("GH-2", "2026-12-19T12:05:00Z", "repo_made_public", "eve", "org/app"),
      ghEvent("GH-3", "2026-12-19T12:06:00Z", "git_push", "eve", "org/app", { ref: "refs/heads/dev" }),
      ghEvent("GH-4", "2026-12-19T12:30:00Z", "git_push", "eve", "org/app", { ref: "refs/heads/main" }),
    ]
    const preAlerts = runDetection(evs.slice(0, 3), {})
    const preIncidents = correlateAlerts(preAlerts, evs.slice(0, 3))
    expect(preIncidents).toHaveLength(1)
    const preRec = recommendAction(preIncidents[0], preAlerts, evs.slice(0, 3))
    expect(preRec?.steps).toEqual(expect.arrayContaining(["revert_force_push", "revoke_github_access"]))

    const g3Alerts = runDetection(evs.slice(1, 3), {})
    const g3Incidents = correlateAlerts(g3Alerts, evs.slice(1, 3))
    const g3Rec = recommendAction(g3Incidents[0], g3Alerts, evs.slice(1, 3))
    expect(g3Rec?.steps).toEqual(expect.arrayContaining(["make_repo_private", "revoke_github_access"]))

    const alerts = runDetection(evs, {}, [
      { incidentId: "LIVE-INC-0001", user: "eve", ips: [], devices: [], containedAt: "2026-12-19T12:15:00Z" },
    ])
    expect(alerts.some((a) => a.ruleId === "G6")).toBe(true)

    const incidents = correlateAlerts(alerts, evs)
    expect(incidents).toHaveLength(1)
    expect(incidents[0].ips).toEqual([])
    expect(incidents[0].devices).toEqual([])

    const rec = recommendAction(incidents[0], alerts)
    expect(rec?.steps).toEqual(expect.arrayContaining(["revoke_github_access", "rotate_credential"]))
  })

  it("masks usernames/emails and renders null fields safely", () => {
    expect(displayNullable(null, "not provided")).toBe("not provided")
    expect(displayNullable("1.2.3.4", "not provided")).toBe("1.2.3.4")
    expect(maskActor("priya.sharma", true)).toBe("p***a.s****a")
    expect(maskActor("alice@acme-corp.com", true)).toBe("a***e@a****p.com")
    expect(maskActor("priya.sharma", false)).toBe("priya.sharma")
  })
})
