import { NextRequest, NextResponse } from "next/server"
import { handleApiError, requireSupabase } from "@/lib/api/http"
import { ensureSessionSeeded } from "@/lib/db/demo"
import { clearAllMemories, listActiveMemories } from "@/lib/db/memory"

export async function GET(request: NextRequest) {
  try {
    const { client, org } = requireSupabase(request)
    await ensureSessionSeeded(client, org)
    const memories = await listActiveMemories(client, org)
    return NextResponse.json({ memories })
  } catch (err) {
    return handleApiError(err)
  }
}

export async function DELETE(request: NextRequest) {
  try {
    const { client, org } = requireSupabase(request)
    await ensureSessionSeeded(client, org)
    const deactivated = await clearAllMemories(client, org)
    return NextResponse.json({ ok: true, cleared: deactivated })
  } catch (err) {
    return handleApiError(err)
  }
}
