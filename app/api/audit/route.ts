import { NextRequest, NextResponse } from "next/server"
import { z } from "zod"
import { handleApiError, parseJsonBody, requireSupabase } from "@/lib/api/http"
import { insertAuditEntry, listAuditEntries } from "@/lib/db/audit"
import { ensureSessionSeeded } from "@/lib/db/demo"

const querySchema = z.object({
  limit: z.coerce.number().int().min(1).max(500).default(200),
  mode: z.enum(["demo", "live"]).default("demo"),
})

const postSchema = z.object({
  actor: z.literal("mcp-client").default("mcp-client"),
  action: z.string().regex(/^mcp_[a-z0-9_]+$/),
  entityType: z.string().min(1).max(64).default("mcp_tool"),
  entityId: z.string().min(1).max(128).default("session"),
  incidentId: z.string().max(128).nullable().optional(),
  what: z.string().min(1).max(500),
  ts: z.string().optional(),
  extra: z.record(z.string(), z.unknown()).optional(),
})

export async function GET(request: NextRequest) {
  try {
    const { client, org } = requireSupabase(request)
    const { limit, mode } = querySchema.parse(Object.fromEntries(request.nextUrl.searchParams.entries()))
    if (mode === "demo") {
      await ensureSessionSeeded(client, org)
    }
    const audit = await listAuditEntries(client, org, limit, mode)
    return NextResponse.json({ audit })
  } catch (err) {
    return handleApiError(err)
  }
}

export async function POST(request: NextRequest) {
  try {
    const { client, org } = requireSupabase(request)
    const body = await parseJsonBody(request, postSchema)
    await ensureSessionSeeded(client, org)
    const entry = await insertAuditEntry(client, org, {
      ts: body.ts ?? new Date().toISOString().replace(".000Z", "Z"),
      actor: body.actor,
      action: body.action,
      entityType: body.entityType,
      entityId: body.entityId,
      incidentId: body.incidentId ?? null,
      what: body.what,
      extra: (body.extra ?? {}) as Record<string, string | number | boolean | null>,
    })
    return NextResponse.json({ entry }, { status: 201 })
  } catch (err) {
    return handleApiError(err)
  }
}
