import { NextRequest, NextResponse } from "next/server"
import { z } from "zod"
import { handleApiError, parseJsonBody, requireSupabase } from "@/lib/api/http"
import { verifyIncidentService } from "@/lib/db/service"

const bodySchema = z.object({
  scenario: z.enum(["clean", "persistent"]),
})

export async function POST(
  request: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
  try {
    const { client, org } = requireSupabase(request)
    const { id } = await context.params
    const body = await parseJsonBody(request, bodySchema)
    const result = await verifyIncidentService(client, org, id, body.scenario)
    return NextResponse.json(result)
  } catch (err) {
    return handleApiError(err)
  }
}
