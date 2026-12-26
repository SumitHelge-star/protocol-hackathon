import crypto from "node:crypto"
import { z } from "zod"
import { formatRawLine } from "@/lib/data"
import type { EventType, GitHubEventMetadata, LogEvent, SecretMatchPreview } from "@/lib/types"
import type { IngestParseResult, RejectedRow } from "./types"

const isoDateSchema = z.string().refine((s) => !Number.isNaN(Date.parse(s)), "Invalid timestamp")

const githubApiEventSchema = z.object({
  id: z.union([z.string(), z.number()]).transform(String),
  type: z.string().min(1),
  actor: z.object({ login: z.string().min(1) }),
  repo: z.object({ name: z.string().min(1) }),
  created_at: isoDateSchema,
  payload: z.record(z.string(), z.unknown()).default({}),
})

export type GitHubWebhookKind = "push" | "delete" | "create" | "member" | "public" | "repository" | string

export interface GitHubWebhookInput {
  event: GitHubWebhookKind
  deliveryId: string
  payload: unknown
  secretFindings?: SecretMatchPreview[]
}

export interface GitHubApiEventInput {
  events: unknown[]
  defaultBranchByRepo?: Record<string, string>
  secretFindingsByDelivery?: Record<string, SecretMatchPreview[]>
}

function toUtcIso(raw: string): string {
  return new Date(raw).toISOString().replace(".000Z", "Z")
}

function stableId(seed: string): string {
  const hash = crypto.createHash("sha256").update(seed).digest("hex").slice(0, 12).toUpperCase()
  return `EVT-GH-${hash}`
}

function buildSafePayload(
  rawKind: string,
  meta: GitHubEventMetadata,
  extra: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    kind: rawKind,
    repo: meta.repo ?? null,
    ref: meta.ref ?? null,
    defaultBranch: meta.defaultBranch ?? null,
    forced: meta.forced ?? false,
    commitCount: meta.commitCount ?? null,
    targetActor: meta.targetActor ?? null,
    secretFindings: meta.secretFindings ?? [],
    ...extra,
  }
}

function finalizeGitHubEvent(params: {
  externalId: string
  timestamp: string
  eventType: EventType
  user: string
  resource: string
  status: string
  meta: GitHubEventMetadata
  rawKind: string
}): LogEvent {
  const base: Omit<LogEvent, "rawLine"> = {
    id: stableId(params.externalId),
    timestamp: params.timestamp,
    source: "github",
    sourceKind: "github",
    externalId: params.externalId,
    eventType: params.eventType,
    user: params.user,
    ip: null,
    country: null,
    device: null,
    resource: params.resource,
    status: params.status,
    ingestedAt: new Date().toISOString().replace(".000Z", "Z"),
    metadata: params.meta,
    rawPayload: buildSafePayload(params.rawKind, params.meta),
  }
  return {
    ...base,
    rawLine: formatRawLine(base),
  }
}

export function parseGitHubApiEvents(input: GitHubApiEventInput): IngestParseResult {
  const events: LogEvent[] = []
  const rejected: RejectedRow[] = []

  input.events.forEach((item, index) => {
    const parsed = githubApiEventSchema.safeParse(item)
    if (!parsed.success) {
      rejected.push({
        index,
        reason: parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; "),
        rawPreview: JSON.stringify(item).slice(0, 140),
      })
      return
    }

    const ev = parsed.data
    const ts = toUtcIso(ev.created_at)
    const repo = ev.repo.name
    const actor = ev.actor.login
    const payload = ev.payload
    const defaultBranch = input.defaultBranchByRepo?.[repo]
    const externalId = `github:event:${ev.id}`
    const secretFindings = input.secretFindingsByDelivery?.[ev.id]

    switch (ev.type) {
      case "PushEvent": {
        const ref = typeof payload.ref === "string" ? payload.ref : "refs/heads/unknown"
        const commits = Array.isArray(payload.commits) ? payload.commits : []
        const commitCount = typeof payload.size === "number" ? payload.size : commits.length
        const forced = Boolean(payload.forced)
        const meta: GitHubEventMetadata = {
          repo,
          ref,
          defaultBranch,
          forced,
          commitCount,
          ...(secretFindings?.length ? { secretFindings } : {}),
        }
        events.push(
          finalizeGitHubEvent({
            externalId,
            timestamp: ts,
            eventType: "git_push",
            user: actor,
            resource: `${repo}@${ref}`,
            status: `commits=${commitCount} forced=${forced}`,
            meta,
            rawKind: ev.type,
          }),
        )
        break
      }
      case "DeleteEvent": {
        const ref = typeof payload.ref === "string" ? payload.ref : "unknown"
        const refType = typeof payload.ref_type === "string" ? payload.ref_type : "branch"
        events.push(
          finalizeGitHubEvent({
            externalId,
            timestamp: ts,
            eventType: "git_ref_deleted",
            user: actor,
            resource: `${repo}@${refType}:${ref}`,
            status: `deleted_${refType}`,
            meta: { repo, ref, defaultBranch },
            rawKind: ev.type,
          }),
        )
        break
      }
      case "CreateEvent": {
        const ref = typeof payload.ref === "string" ? payload.ref : "unknown"
        const refType = typeof payload.ref_type === "string" ? payload.ref_type : "branch"
        events.push(
          finalizeGitHubEvent({
            externalId,
            timestamp: ts,
            eventType: "git_ref_created",
            user: actor,
            resource: `${repo}@${refType}:${ref}`,
            status: `created_${refType}`,
            meta: { repo, ref, defaultBranch },
            rawKind: ev.type,
          }),
        )
        break
      }
      case "MemberEvent": {
        const memberObj = payload.member as { login?: unknown } | undefined
        const targetActor = typeof memberObj?.login === "string" ? memberObj.login : "unknown"
        const action = typeof payload.action === "string" ? payload.action : "added"
        events.push(
          finalizeGitHubEvent({
            externalId,
            timestamp: ts,
            eventType: action === "added" ? "collaborator_added" : "github_other",
            user: actor,
            resource: `${repo} (${targetActor})`,
            status: action,
            meta: { repo, targetActor },
            rawKind: ev.type,
          }),
        )
        break
      }
      case "PublicEvent": {
        events.push(
          finalizeGitHubEvent({
            externalId,
            timestamp: ts,
            eventType: "repo_made_public",
            user: actor,
            resource: repo,
            status: "publicized",
            meta: { repo },
            rawKind: ev.type,
          }),
        )
        break
      }
      default: {
        events.push(
          finalizeGitHubEvent({
            externalId,
            timestamp: ts,
            eventType: "github_other",
            user: actor,
            resource: repo,
            status: ev.type,
            meta: { repo },
            rawKind: ev.type,
          }),
        )
      }
    }
  })

  return { events, rejected }
}

const webhookBaseSchema = z.object({
  repository: z.object({
    full_name: z.string().min(1),
    default_branch: z.string().optional(),
  }),
  sender: z.object({
    login: z.string().min(1),
  }),
})

export function parseGitHubWebhook(input: GitHubWebhookInput): IngestParseResult {
  const baseParsed = webhookBaseSchema.safeParse(input.payload)
  if (!baseParsed.success) {
    return {
      events: [],
      rejected: [
        {
          index: 0,
          reason: baseParsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; "),
        },
      ],
    }
  }

  const p = input.payload as Record<string, unknown>
  const repo = baseParsed.data.repository.full_name
  const defaultBranch = baseParsed.data.repository.default_branch
  const actor = baseParsed.data.sender.login
  const externalId = `github:delivery:${input.deliveryId}`

  const headCommit = p.head_commit as { timestamp?: unknown } | undefined
  const rawTs =
    typeof headCommit?.timestamp === "string"
      ? headCommit.timestamp
      : typeof p.created_at === "string"
        ? p.created_at
        : new Date().toISOString()
  const timestamp = Number.isNaN(Date.parse(rawTs)) ? new Date().toISOString().replace(".000Z", "Z") : toUtcIso(rawTs)

  switch (input.event) {
    case "push": {
      const ref = typeof p.ref === "string" ? p.ref : "refs/heads/unknown"
      const commits = Array.isArray(p.commits) ? p.commits : []
      const forced = Boolean(p.forced)
      const commitCount = commits.length
      const meta: GitHubEventMetadata = {
        repo,
        ref,
        defaultBranch,
        forced,
        commitCount,
        ...(input.secretFindings?.length ? { secretFindings: input.secretFindings } : {}),
      }
      return {
        events: [
          finalizeGitHubEvent({
            externalId,
            timestamp,
            eventType: "git_push",
            user: actor,
            resource: `${repo}@${ref}`,
            status: `commits=${commitCount} forced=${forced}`,
            meta,
            rawKind: "webhook:push",
          }),
        ],
        rejected: [],
      }
    }
    case "delete": {
      const ref = typeof p.ref === "string" ? p.ref : "unknown"
      const refType = typeof p.ref_type === "string" ? p.ref_type : "branch"
      return {
        events: [
          finalizeGitHubEvent({
            externalId,
            timestamp,
            eventType: "git_ref_deleted",
            user: actor,
            resource: `${repo}@${refType}:${ref}`,
            status: `deleted_${refType}`,
            meta: { repo, ref, defaultBranch },
            rawKind: "webhook:delete",
          }),
        ],
        rejected: [],
      }
    }
    case "create": {
      const ref = typeof p.ref === "string" ? p.ref : "unknown"
      const refType = typeof p.ref_type === "string" ? p.ref_type : "branch"
      return {
        events: [
          finalizeGitHubEvent({
            externalId,
            timestamp,
            eventType: "git_ref_created",
            user: actor,
            resource: `${repo}@${refType}:${ref}`,
            status: `created_${refType}`,
            meta: { repo, ref, defaultBranch },
            rawKind: "webhook:create",
          }),
        ],
        rejected: [],
      }
    }
    case "member": {
      const memberObj = p.member as { login?: unknown } | undefined
      const targetActor = typeof memberObj?.login === "string" ? memberObj.login : "unknown"
      const action = typeof p.action === "string" ? p.action : "added"
      return {
        events: [
          finalizeGitHubEvent({
            externalId,
            timestamp,
            eventType: action === "added" ? "collaborator_added" : "github_other",
            user: actor,
            resource: `${repo} (${targetActor})`,
            status: action,
            meta: { repo, targetActor },
            rawKind: "webhook:member",
          }),
        ],
        rejected: [],
      }
    }
    case "public":
    case "repository": {
      const action = typeof p.action === "string" ? p.action : "publicized"
      const isPublicized = input.event === "public" || action === "publicized"
      return {
        events: [
          finalizeGitHubEvent({
            externalId,
            timestamp,
            eventType: isPublicized ? "repo_made_public" : "github_other",
            user: actor,
            resource: repo,
            status: action,
            meta: { repo },
            rawKind: `webhook:${input.event}`,
          }),
        ],
        rejected: [],
      }
    }
    default: {
      return {
        events: [
          finalizeGitHubEvent({
            externalId,
            timestamp,
            eventType: "github_other",
            user: actor,
            resource: repo,
            status: input.event,
            meta: { repo },
            rawKind: `webhook:${input.event}`,
          }),
        ],
        rejected: [],
      }
    }
  }
}

export function verifyGitHubWebhookSignature(
  rawBody: string,
  signatureHeader: string | null,
  secret: string,
): boolean {
  if (!signatureHeader || !secret) return false
  if (!signatureHeader.startsWith("sha256=")) return false
  const expected = `sha256=${crypto.createHmac("sha256", secret).update(rawBody, "utf8").digest("hex")}`
  const sigBuf = Buffer.from(signatureHeader, "utf8")
  const expBuf = Buffer.from(expected, "utf8")
  if (sigBuf.length !== expBuf.length) return false
  return crypto.timingSafeEqual(sigBuf, expBuf)
}
