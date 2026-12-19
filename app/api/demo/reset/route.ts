import { NextRequest, NextResponse } from "next/server"
import { handleApiError, requireSupabase } from "@/lib/api/http"
import { resetDemoData } from "@/lib/db/demo"

export async function POST(request: NextRequest) {
  try {
    const { client, org } = requireSupabase(request, { requiredSession: true })
    const seeded = await resetDemoData(client, org)
    return NextResponse.json({ ok: true, org, ...seeded })
  } catch (err) {
    return handleApiError(err)
  }
}
