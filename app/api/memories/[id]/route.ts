import { NextRequest, NextResponse } from "next/server"
import { handleApiError, requireSupabase } from "@/lib/api/http"
import { ensureSessionSeeded } from "@/lib/db/demo"
import { deleteMemory } from "@/lib/db/memory"

export async function DELETE(
  request: NextRequest,
  context: { params: Promise<{ id: string }> },
) {
  try {
    const { client, org } = requireSupabase(request)
    await ensureSessionSeeded(client, org)
    const { id } = await context.params
    const deleted = await deleteMemory(client, org, id)
    if (!deleted) {
      return NextResponse.json({ error: `Memory ${id} not found` }, { status: 404 })
    }
    return NextResponse.json({ ok: true, id })
  } catch (err) {
    return handleApiError(err)
  }
}
