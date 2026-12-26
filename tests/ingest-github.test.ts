import crypto from "node:crypto"
import { readFileSync } from "node:fs"
import path from "node:path"
import { describe, expect, it } from "vitest"
import { upsertLiveEvents } from "@/lib/db/events"
import {
  parseGitHubApiEvents,
  parseGitHubWebhook,
  verifyGitHubWebhookSignature,
} from "@/lib/ingest/github"
import { redactSecretsInText, scanTextForSecrets } from "@/lib/ingest/secrets"
import { InMemorySupabaseMock } from "./helpers/mock-supabase"

function loadFixture<T>(name: string): T {
  const fullPath = path.join(process.cwd(), "tests", "fixtures", "github", name)
  return JSON.parse(readFileSync(fullPath, "utf8")) as T
}

describe("GitHub ingestion adapter & secret redaction", () => {
  it("normalizes GitHub Events API payloads and quarantines malformed entries", () => {
    const sample = loadFixture<unknown[]>("events-api-sample.json")
    const parsed = parseGitHubApiEvents({
      events: sample,
      defaultBranchByRepo: { "acme-sandbox/demo-app": "main" },
    })

    expect(parsed.rejected).toHaveLength(1)
    expect(parsed.events).toHaveLength(8)

    const types = parsed.events.map((e) => e.eventType)
    expect(types).toEqual([
      "git_ref_created",
      "collaborator_added",
      "git_push",
      "git_ref_deleted",
      "git_ref_deleted",
      "git_ref_deleted",
      "repo_made_public",
      "github_other",
    ])

    const push = parsed.events[2]
    expect(push.user).toBe("outside-contractor")
    expect(push.ip).toBeNull()
    expect(push.country).toBeNull()
    expect(push.device).toBeNull()
    expect(push.metadata?.forced).toBe(true)
    expect(push.metadata?.defaultBranch).toBe("main")
    expect(push.sourceKind).toBe("github")
  })

  it("normalizes GitHub push, member, and public webhook payloads", () => {
    const pushPayload = loadFixture<Record<string, unknown>>("webhook-push-forced.json")
    const mpPayload = loadFixture<{ member: Record<string, unknown>; public: Record<string, unknown> }>(
      "webhook-member-public.json",
    )

    const pushRes = parseGitHubWebhook({
      event: "push",
      deliveryId: "deliv-push-1",
      payload: pushPayload,
    })
    expect(pushRes.rejected).toHaveLength(0)
    expect(pushRes.events).toHaveLength(1)
    expect(pushRes.events[0].eventType).toBe("git_push")
    expect(pushRes.events[0].externalId).toBe("github:delivery:deliv-push-1")
    expect(pushRes.events[0].metadata?.forced).toBe(true)

    const memberRes = parseGitHubWebhook({
      event: "member",
      deliveryId: "deliv-member-1",
      payload: mpPayload.member,
    })
    expect(memberRes.events[0].eventType).toBe("collaborator_added")
    expect(memberRes.events[0].metadata?.targetActor).toBe("new-collaborator")

    const publicRes = parseGitHubWebhook({
      event: "public",
      deliveryId: "deliv-public-1",
      payload: mpPayload.public,
    })
    expect(publicRes.events[0].eventType).toBe("repo_made_public")
  })

  it("verifies HMAC-SHA256 webhook signatures cleanly", () => {
    const body = JSON.stringify({ ref: "refs/heads/main" })
    const secret = "unit-test-webhook-secret"
    const sig = `sha256=${crypto.createHmac("sha256", secret).update(body, "utf8").digest("hex")}`

    expect(verifyGitHubWebhookSignature(body, sig, secret)).toBe(true)
    expect(verifyGitHubWebhookSignature(body, `${sig.slice(0, -4)}0000`, secret)).toBe(false)
    expect(verifyGitHubWebhookSignature(body, null, secret)).toBe(false)
    expect(verifyGitHubWebhookSignature(body, "md5=1234", secret)).toBe(false)
    expect(verifyGitHubWebhookSignature(body, sig, "")).toBe(false)
  })

  it("redacts matched secret patterns before storage", () => {
    const fakeAws = ["AKIA", "Z9X8C7V6B5N4M3L2"].join("")
    const fakeGh = ["ghp_", "TestAlphaBeta123456789012345678901234"].join("")
    const fakePem = ["-----BEGIN RSA", " PRIVATE KEY-----"].join("")
    const diff = `+ AWS_ACCESS_KEY_ID=${fakeAws}\n+ TOKEN=${fakeGh}\n+ ${fakePem}`

    const findings = scanTextForSecrets(diff, ".env.example")
    expect(findings.map((f) => f.patternName)).toEqual(
      expect.arrayContaining(["AWS Access Key ID", "GitHub Token", "Private Key Header"]),
    )

    for (const f of findings) {
      expect(f.redactedPreview).not.toContain(fakeAws)
      expect(f.redactedPreview).not.toContain(fakeGh)
    }

    const sanitized = redactSecretsInText(diff)
    expect(sanitized).not.toContain(fakeAws)
    expect(sanitized).not.toContain(fakeGh)
    expect(sanitized).toContain("[REDACTED:AWS Access Key ID]")
    expect(sanitized).toContain("[REDACTED:GitHub Token]")
    expect(sanitized).toContain("[REDACTED:Private Key Header]")
  })

  it("deduplicates re-ingested GitHub events by external_id per org", async () => {
    const db = new InMemorySupabaseMock()
    const client = db.asClient()
    const sample = loadFixture<unknown[]>("events-api-sample.json")
    const parsed = parseGitHubApiEvents({ events: sample })

    const first = await upsertLiveEvents(client, "demo-gh-idemp", parsed.events, "github", "live")
    expect(first.accepted).toBe(parsed.events.length)
    expect(first.duplicate).toBe(0)

    const second = await upsertLiveEvents(client, "demo-gh-idemp", parsed.events, "github", "live")
    expect(second.accepted).toBe(0)
    expect(second.duplicate).toBe(parsed.events.length)
  })
})
