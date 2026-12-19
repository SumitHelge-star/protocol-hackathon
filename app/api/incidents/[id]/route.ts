import { NextRequest, NextResponse } from "next/server"
import { handleApiError, requireSupabase } from "@/lib/api/http"
import { ensureSessionSeeded } from "@/lib/db/demo"
import { getIncidentDetail } from "@/lib/db/incidents"

export async function GET(
  request: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
  try {
    const { client, org } = requireSupabase(request)
    await ensureSessionSeeded(client, org)
    const { id } = await context.params
    const detail = await getIncidentDetail(client, org, id)
    if (!detail) {
      return NextResponse.json({ error: `Incident ${id} not found` }, { status: 404 })
    }
    return NextResponse.json(detail)
  } catch (err) {
    return handleApiError(err)
  }
}
