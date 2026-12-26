import type { TypedSupabaseClient } from "@/lib/supabase/server"
import type { Json } from "@/types/database"

export interface GitHubEnvConfig {
  configured: boolean
  allowedRepos: string[]
  token: string | null
  webhookSecret: string | null
}

export interface IngestSourceSummary {
  id: string
  kind: "github" | "upload"
  label: string
  config: Record<string, unknown>
  lastPolledAt: string | null
  lastEtag: string | null
  status: string
  createdAt: string
}

export function getGitHubEnvConfig(): GitHubEnvConfig {
  const token = process.env.GITHUB_TOKEN?.trim() || null
  const webhookSecret = process.env.GITHUB_WEBHOOK_SECRET?.trim() || null
  const allowedRepos = (process.env.GITHUB_ALLOWED_REPOS ?? "")
    .split(",")
    .map((r) => r.trim())
    .filter((r) => /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(r))

  return {
    configured: Boolean(token && allowedRepos.length > 0),
    allowedRepos,
    token,
    webhookSecret,
  }
}

export async function listIngestSources(
  client: TypedSupabaseClient,
  org: string,
): Promise<IngestSourceSummary[]> {
  const { data, error } = await client
    .from("ingest_sources")
    .select("*")
    .eq("org", org)
    .order("created_at", { ascending: false })
  if (error) throw error
  return (data ?? []).map((row) => ({
    id: row.id,
    kind: row.kind as "github" | "upload",
    label: row.label,
    config:
      row.config && typeof row.config === "object" && !Array.isArray(row.config)
        ? (row.config as Record<string, unknown>)
        : {},
    lastPolledAt: row.last_polled_at,
    lastEtag: row.last_etag,
    status: row.status,
    createdAt: row.created_at,
  }))
}

export async function getIngestSource(
  client: TypedSupabaseClient,
  org: string,
  id: string,
): Promise<IngestSourceSummary | null> {
  const { data, error } = await client
    .from("ingest_sources")
    .select("*")
    .eq("org", org)
    .eq("id", id)
    .maybeSingle()
  if (error) throw error
  if (!data) return null
  return {
    id: data.id,
    kind: data.kind as "github" | "upload",
    label: data.label,
    config:
      data.config && typeof data.config === "object" && !Array.isArray(data.config)
        ? (data.config as Record<string, unknown>)
        : {},
    lastPolledAt: data.last_polled_at,
    lastEtag: data.last_etag,
    status: data.status,
    createdAt: data.created_at,
  }
}

export async function upsertIngestSource(
  client: TypedSupabaseClient,
  org: string,
  input: {
    id: string
    kind: "github" | "upload"
    label: string
    config?: Record<string, Json>
    lastPolledAt?: string | null
    lastEtag?: string | null
    status: "idle" | "active" | "rate_limited" | "error"
  },
): Promise<void> {
  const { error } = await client.from("ingest_sources").upsert(
    {
      id: input.id,
      org,
      kind: input.kind,
      label: input.label,
      config: input.config ?? {},
      last_polled_at: input.lastPolledAt ?? null,
      last_etag: input.lastEtag ?? null,
      status: input.status,
    },
    { onConflict: "org,id" },
  )
  if (error) throw error
}
