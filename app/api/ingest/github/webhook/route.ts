import { NextRequest, NextResponse } from "next/server"
import { handleApiError, resolveSessionOrg } from "@/lib/api/http"
import { insertAuditEntry } from "@/lib/db/audit"
import { upsertLiveEvents } from "@/lib/db/events"
import { getGitHubEnvConfig, upsertIngestSource } from "@/lib/db/sources"
import { parseGitHubWebhook, verifyGitHubWebhookSignature } from "@/lib/ingest/github"
import { checkIngestRateLimit } from "@/lib/ingest/rate-limit"
import { scanTextForSecrets } from "@/lib/ingest/secrets"
import { getSupabaseServerClient } from "@/lib/supabase/server"
import type { SecretMatchPreview } from "@/lib/types"

const MAX_WEBHOOK_BYTES = 5 * 1024 * 1024

export async function POST(request: NextRequest) {
  let org: string
  try {
    const querySession = request.nextUrl.searchParams.get("session")
    const syntheticReq =
      querySession && !request.headers.get("x-demo-session")
        ? new NextRequest(request.url, {
            headers: new Headers([
              ...request.headers.entries(),
              ["x-demo-session", querySession],
            ]),
          })
        : request
    org = resolveSessionOrg(syntheticReq)
  } catch (err) {
    return handleApiError(err)
  }

  const gh = getGitHubEnvConfig()
  if (!gh.webhookSecret) {
    return NextResponse.json(
      {
        liveModeUnavailable: true,
        error: "GitHub webhooks unavailable: GITHUB_WEBHOOK_SECRET is not configured",
      },
      { status: 503 },
    )
  }

  const rate = checkIngestRateLimit(`gh-webhook:${org}`, 60, 60_000)
  if (!rate.allowed) {
    return NextResponse.json(
      { error: `Webhook rate limit exceeded. Retry in ${rate.retryAfterSec}s.` },
      { status: 429, headers: { "Retry-After": String(rate.retryAfterSec) } },
    )
  }

  const contentLength = Number(request.headers.get("content-length") ?? "0")
  if (contentLength > MAX_WEBHOOK_BYTES) {
    return NextResponse.json({ error: "Webhook payload too large" }, { status: 413 })
  }

  const rawBody = await request.text()
  if (Buffer.byteLength(rawBody, "utf8") > MAX_WEBHOOK_BYTES) {
    return NextResponse.json({ error: "Webhook payload too large" }, { status: 413 })
  }

  const signature = request.headers.get("x-hub-signature-256")
  if (!verifyGitHubWebhookSignature(rawBody, signature, gh.webhookSecret)) {
    return NextResponse.json({ error: "Invalid or missing webhook signature" }, { status: 401 })
  }

  const eventName = request.headers.get("x-github-event")
  const deliveryId = request.headers.get("x-github-delivery")
  if (!eventName || !deliveryId) {
    return NextResponse.json({ error: "Missing X-GitHub-Event or X-GitHub-Delivery header" }, { status: 400 })
  }

  let payload: unknown
  try {
    payload = JSON.parse(rawBody)
  } catch {
    return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 })
  }

  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return NextResponse.json({ error: "Webhook payload must be a JSON object" }, { status: 400 })
  }

  const repoFullName = (payload as { repository?: { full_name?: string } }).repository?.full_name
  if (gh.allowedRepos.length > 0 && repoFullName && !gh.allowedRepos.includes(repoFullName)) {
    return NextResponse.json(
      { error: `Repository ${repoFullName} is not in GITHUB_ALLOWED_REPOS` },
      { status: 403 },
    )
  }

  const client = getSupabaseServerClient()
  if (!client) {
    return NextResponse.json({ localMode: true, error: "Supabase is not configured" }, { status: 503 })
  }

  try {
    const secretFindings: SecretMatchPreview[] = []
    if (eventName === "push" && gh.token && repoFullName) {
      const p = payload as { after?: string; commits?: Array<{ id?: string; sha?: string }> }
      const shas = new Set<string>()
      if (typeof p.after === "string" && p.after && !/^0+$/.test(p.after)) shas.add(p.after)
      for (const c of p.commits ?? []) {
        const sha = c.id ?? c.sha
        if (sha) shas.add(sha)
      }
      let checked = 0
      for (const sha of shas) {
        if (checked >= 2) break
        checked++
        try {
          const commitRes = await fetch(`https://api.github.com/repos/${repoFullName}/commits/${sha}`, {
            method: "GET",
            headers: {
              Authorization: `Bearer ${gh.token}`,
              Accept: "application/vnd.github+json",
              "X-GitHub-Api-Version": "2022-11-28",
              "User-Agent": "TriageIQ-SOC-Ingestor",
            },
            cache: "no-store",
          })
          if (!commitRes.ok) continue
          const commitData = (await commitRes.json()) as {
            files?: Array<{ filename?: string; patch?: string }>
          }
          for (const file of commitData.files ?? []) {
            if (file.patch) {
              secretFindings.push(...scanTextForSecrets(file.patch, file.filename))
            }
          }
        } catch {
          // Best-effort commit scan
        }
      }
    }

    const parsed = parseGitHubWebhook({
      event: eventName,
      deliveryId,
      payload,
      secretFindings,
    })

    if (parsed.events.length === 0) {
      return NextResponse.json(
        {
          ok: true,
          ignored: true,
          deliveryId,
          rejected: parsed.rejected,
        },
        { status: 202 },
      )
    }

    const { accepted, duplicate } = await upsertLiveEvents(client, org, parsed.events, "github", "live")
    const nowIso = new Date().toISOString().replace(".000Z", "Z")

    await client
      .from("demo_sessions")
      .upsert({ org, last_seen_at: nowIso }, { onConflict: "org" })

    if (repoFullName) {
      await upsertIngestSource(client, org, {
        id: `SRC-GH-${repoFullName.replace("/", "__")}`,
        kind: "github",
        label: repoFullName,
        config: { repo: repoFullName, lastWebhookEvent: eventName },
        lastPolledAt: nowIso,
        status: "active",
      })
    }

    if (accepted > 0) {
      await insertAuditEntry(client, org, {
        ts: nowIso,
        actor: "github-webhook",
        action: "live_github_webhook",
        entityType: "ingest_source",
        entityId: deliveryId,
        what: `Received GitHub ${eventName} webhook (${deliveryId}): ${accepted} event(s) stored.`,
        extra: { event: eventName, repo: repoFullName ?? null, accepted },
      })
    }

    return NextResponse.json({
      ok: true,
      deliveryId,
      accepted,
      duplicate,
      rejectedCount: parsed.rejected.length,
    })
  } catch (err) {
    return handleApiError(err)
  }
}
