import { NextRequest, NextResponse } from "next/server"
import { handleApiError, requireSupabase } from "@/lib/api/http"
import { listAlerts } from "@/lib/db/alerts"
import { listActions } from "@/lib/db/actions"
import { ensureSessionSeeded } from "@/lib/db/demo"
import { listIncidentsWithRelations } from "@/lib/db/incidents"

export async function GET(request: NextRequest) {
  try {
    const { client, org } = requireSupabase(request)
    await ensureSessionSeeded(client, org)
    const [incidents, alerts, actions] = await Promise.all([
      listIncidentsWithRelations(client, org),
      listAlerts(client, org),
      listActions(client, org),
    ])
    return NextResponse.json({ incidents, alerts, actions })
  } catch (err) {
    return handleApiError(err)
  }
}
