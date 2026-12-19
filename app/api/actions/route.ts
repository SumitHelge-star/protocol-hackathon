import { NextRequest, NextResponse } from "next/server"
import { z } from "zod"
import { handleApiError, requireSupabase } from "@/lib/api/http"
import { listActions } from "@/lib/db/actions"
import { ensureSessionSeeded } from "@/lib/db/demo"

const querySchema = z.object({
  status: z.enum(["Pending", "Approved", "Rejected", "Executed"]).optional(),
})

export async function GET(request: NextRequest) {
  try {
    const { client, org } = requireSupabase(request)
    await ensureSessionSeeded(client, org)
    const { status } = querySchema.parse(Object.fromEntries(request.nextUrl.searchParams.entries()))
    const actions = await listActions(client, org, status)
    return NextResponse.json({ actions })
  } catch (err) {
    return handleApiError(err)
  }
}
