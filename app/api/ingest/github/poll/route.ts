import { NextRequest, NextResponse } from "next/server"
import { z } from "zod"
import { handleApiError, parseJsonBody, requireSupabase } from "@/lib/api/http"
import { checkLiveGate, enforceDurableRateLimit } from "@/lib/api/security"
import { insertAuditEntry } from "@/lib/db/audit"
import { upsertLiveEvents } from "@/lib/db/events"
import { getGitHubEnvConfig, getIngestSource, upsertIngestSource } from "@/lib/db/sources"
import { parseGitHubApiEvents } from "@/lib/ingest/github"
import { scanTextForSecrets } from "@/lib/ingest/secrets"
import { GITHUB_CAVEATS } from "@/lib/ingest/types"
import type { SecretMatchPreview } from "@/lib/types"

const MAX_COMMIT_SCAN_PER_POLL = 5

const bodySchema = z
  .object({
    repo: z
      .string()
      .regex(/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/)
      .optional(),
  })
  .optional()

async function scanPushCommitsForRepo(
  repo: string,
  rawEvents: unknown[],
  token: string,
): Promise<Record<string, SecretMatchPreview[]>> {
  const result: Record<string, SecretMatchPreview[]> = {}
  let scannedCommits = 0

  for (const item of rawEvents) {
    if (scannedCommits >= MAX_COMMIT_SCAN_PER_POLL) break
    if (!item || typeof item !== "object") continue
    const ev = item as {
      id?: string | number
      type?: string
      payload?: { head?: string; commits?: Array<{ sha?: string }> }
    }
    if (ev.type !== "PushEvent" || ev.id === undefined) continue

    const shas = new Set<string>()
    if (typeof ev.payload?.head === "string" && ev.payload.head) {
      shas.add(ev.payload.head)
    }
    if (Array.isArray(ev.payload?.commits)) {
      for (const c of ev.payload.commits) {
        if (typeof c?.sha === "string" && c.sha) shas.add(c.sha)
      }
    }

    const findings: SecretMatchPreview[] = []
    for (const sha of shas) {
      if (scannedCommits >= MAX_COMMIT_SCAN_PER_POLL) break
      scannedCommits++
      try {
        const res = await fetch(`https://api.github.com/repos/${repo}/commits/${sha}`, {
          method: "GET",
          headers: {
            Authorization: `Bearer ${token}`,
            Accept: "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "TriageIQ-SOC-Ingestor",
          },
          cache: "no-store",
        })
        if (!res.ok) continue
        const data = (await res.json()) as {
          files?: Array<{ filename?: string; patch?: string }>
        }
        for (const file of data.files ?? []) {
          if (typeof file.patch === "string" && file.patch.length > 0) {
            findings.push(...scanTextForSecrets(file.patch, file.filename))
          }
        }
      } catch {
        // Skip unreachable commit diffs without failing the poll
      }
    }

    if (findings.length > 0) {
      result[String(ev.id)] = findings
    }
  }

  return result
}

export async function POST(request: NextRequest) {
  try {
    const gate = checkLiveGate(request)
    if (gate) return gate

    const { client, org } = requireSupabase(request, { requiredSession: true })

    const limited = await enforceDurableRateLimit({
      client,
      routeGroup: "gh-poll",
      sessionOrg: org,
      request,
      maxRequests: 20,
      windowSeconds: 60,
      failMode: "closed",
    })
    if (limited) return limited

    const gh = getGitHubEnvConfig()
    if (!gh.configured || !gh.token) {
      return NextResponse.json(
        {
          liveModeUnavailable: true,
          error: "GitHub polling unavailable: configure GITHUB_TOKEN and GITHUB_ALLOWED_REPOS",
        },
        { status: 503 },
      )
    }

    const parsedBody = await parseJsonBody(request, bodySchema, { allowEmpty: true })
    if (parsedBody?.repo && !gh.allowedRepos.includes(parsedBody.repo)) {
      return NextResponse.json(
        { error: `Repository ${parsedBody.repo} is not in GITHUB_ALLOWED_REPOS` },
        { status: 400 },
      )
    }

    const reposToPoll = parsedBody?.repo ? [parsedBody.repo] : gh.allowedRepos
    const nowIso = new Date().toISOString().replace(".000Z", "Z")

    let totalAccepted = 0
    let totalDuplicate = 0
    let totalRejected = 0
    const notModifiedRepos: string[] = []
    const warnings: string[] = []
    const repoSummaries: Array<{
      repo: string
      status: string
      accepted: number
      duplicate: number
      pollIntervalSec: number | null
    }> = []

    for (const repo of reposToPoll) {
      const sourceId = `SRC-GH-${repo.replace("/", "__")}`
      const existingSource = await getIngestSource(client, org, sourceId)

      const headers: Record<string, string> = {
        Authorization: `Bearer ${gh.token}`,
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "TriageIQ-SOC-Ingestor",
      }
      if (existingSource?.lastEtag) {
        headers["If-None-Match"] = existingSource.lastEtag
      }

      let res: Response
      try {
        res = await fetch(`https://api.github.com/repos/${repo}/events?per_page=100`, {
          method: "GET",
          headers,
          cache: "no-store",
        })
      } catch (fetchErr) {
        const msg = fetchErr instanceof Error ? fetchErr.message : "Network error polling GitHub"
        warnings.push(`${repo}: ${msg}`)
        await upsertIngestSource(client, org, {
          id: sourceId,
          kind: "github",
          label: repo,
          config: { repo, error: msg },
          lastPolledAt: nowIso,
          lastEtag: existingSource?.lastEtag ?? null,
          status: "error",
        })
        continue
      }

      const pollIntervalHeader = res.headers.get("x-poll-interval")
      const pollIntervalSec = pollIntervalHeader ? Number(pollIntervalHeader) : null
      const nextEtag = res.headers.get("etag") ?? existingSource?.lastEtag ?? null

      if (res.status === 304) {
        notModifiedRepos.push(repo)
        await upsertIngestSource(client, org, {
          id: sourceId,
          kind: "github",
          label: repo,
          config: { repo, pollIntervalSec },
          lastPolledAt: nowIso,
          lastEtag: nextEtag,
          status: "active",
        })
        repoSummaries.push({ repo, status: "304_not_modified", accepted: 0, duplicate: 0, pollIntervalSec })
        continue
      }

      if (res.status === 403 || res.status === 429) {
        const resetHeader = res.headers.get("x-ratelimit-reset")
        warnings.push(`${repo}: GitHub rate limit / permission (${res.status})`)
        await upsertIngestSource(client, org, {
          id: sourceId,
          kind: "github",
          label: repo,
          config: { repo, pollIntervalSec, rateLimitReset: resetHeader },
          lastPolledAt: nowIso,
          lastEtag: nextEtag,
          status: "rate_limited",
        })
        repoSummaries.push({ repo, status: `rate_limited_${res.status}`, accepted: 0, duplicate: 0, pollIntervalSec })
        continue
      }

      if (!res.ok) {
        warnings.push(`${repo}: GitHub API returned ${res.status}`)
        await upsertIngestSource(client, org, {
          id: sourceId,
          kind: "github",
          label: repo,
          config: { repo, httpStatus: res.status },
          lastPolledAt: nowIso,
          lastEtag: nextEtag,
          status: "error",
        })
        repoSummaries.push({ repo, status: `error_${res.status}`, accepted: 0, duplicate: 0, pollIntervalSec })
        continue
      }

      const rawEvents = (await res.json()) as unknown[]
      if (!Array.isArray(rawEvents)) {
        warnings.push(`${repo}: unexpected non-array response from GitHub Events API`)
        continue
      }

      // Fetch repo metadata (read-only) for accurate default_branch detection
      let defaultBranch = "main"
      try {
        const repoRes = await fetch(`https://api.github.com/repos/${repo}`, {
          method: "GET",
          headers: {
            Authorization: `Bearer ${gh.token}`,
            Accept: "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "TriageIQ-SOC-Ingestor",
          },
          cache: "no-store",
        })
        if (repoRes.ok) {
          const meta = (await repoRes.json()) as { default_branch?: string }
          if (meta.default_branch) defaultBranch = meta.default_branch
        }
      } catch {
        // Default to "main"
      }

      const secretFindingsByDelivery = await scanPushCommitsForRepo(repo, rawEvents, gh.token)
      const parsed = parseGitHubApiEvents({
        events: rawEvents,
        defaultBranchByRepo: { [repo]: defaultBranch },
        secretFindingsByDelivery,
      })

      const { accepted, duplicate } = await upsertLiveEvents(client, org, parsed.events, "github", "live")
      totalAccepted += accepted
      totalDuplicate += duplicate
      totalRejected += parsed.rejected.length

      await upsertIngestSource(client, org, {
        id: sourceId,
        kind: "github",
        label: repo,
        config: { repo, defaultBranch, pollIntervalSec },
        lastPolledAt: nowIso,
        lastEtag: nextEtag,
        status: "active",
      })
      repoSummaries.push({ repo, status: "ok", accepted, duplicate, pollIntervalSec })
    }

    await client
      .from("demo_sessions")
      .upsert({ org, last_seen_at: nowIso }, { onConflict: "org" })

    if (totalAccepted > 0) {
      await insertAuditEntry(client, org, {
        ts: nowIso,
        actor: "analyst",
        action: "live_github_polled",
        entityType: "ingest_source",
        entityId: reposToPoll[0] ?? "github",
        what: `Polled ${reposToPoll.length} GitHub repo(s): ${totalAccepted} new event(s), ${totalDuplicate} duplicate(s).`,
        extra: { accepted: totalAccepted, duplicate: totalDuplicate, repos: reposToPoll },
      })
    }

    return NextResponse.json({
      ok: true,
      polledRepos: reposToPoll,
      accepted: totalAccepted,
      duplicate: totalDuplicate,
      rejectedCount: totalRejected,
      notModifiedRepos,
      warnings,
      repoSummaries,
      caveats: GITHUB_CAVEATS,
    })
  } catch (err) {
    return handleApiError(err)
  }
}
