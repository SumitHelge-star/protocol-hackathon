import { NextRequest, NextResponse } from "next/server"
import { z } from "zod"
import { handleApiError, requireSupabase } from "@/lib/api/http"
import { listAlerts } from "@/lib/db/alerts"
import { listActions } from "@/lib/db/actions"
import { ensureSessionSeeded } from "@/lib/db/demo"
import { listIncidentsWithRelations } from "@/lib/db/incidents"

const querySchema = z.object({
  mode: z.enum(["demo", "live"]).default("demo"),
})

export async function GET(request: NextRequest) {
  try {
    const { client, org } = requireSupabase(request)
    const { mode } = querySchema.parse(Object.fromEntries(request.nextUrl.searchParams.entries()))
    if (mode === "demo") {
      await ensureSessionSeeded(client, org)
    }
    const [incidents, alerts, actions] = await Promise.all([
      listIncidentsWithRelations(client, org, mode),
      listAlerts(client, org, mode),
      listActions(client, org, undefined, mode),
    ])
    return NextResponse.json({ incidents, alerts, actions })
  } catch (err) {
    return handleApiError(err)
  }
}
