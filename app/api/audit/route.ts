import { NextRequest, NextResponse } from "next/server"
import { z } from "zod"
import { handleApiError, requireSupabase } from "@/lib/api/http"
import { listAuditEntries } from "@/lib/db/audit"
import { ensureSessionSeeded } from "@/lib/db/demo"

const querySchema = z.object({
  limit: z.coerce.number().int().min(1).max(500).default(200),
})

export async function GET(request: NextRequest) {
  try {
    const { client, org } = requireSupabase(request)
    await ensureSessionSeeded(client, org)
    const { limit } = querySchema.parse(Object.fromEntries(request.nextUrl.searchParams.entries()))
    const audit = await listAuditEntries(client, org, limit)
    return NextResponse.json({ audit })
  } catch (err) {
    return handleApiError(err)
  }
}
