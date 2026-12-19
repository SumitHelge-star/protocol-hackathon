import { NextRequest, NextResponse } from "next/server"
import { handleApiError, resolveSessionOrg } from "@/lib/api/http"
import { ensureSessionSeeded } from "@/lib/db/demo"
import { getDashboardStats } from "@/lib/db/stats"
import { getSupabaseServerClient } from "@/lib/supabase/server"

export async function GET(request: NextRequest) {
  let org: string
  try {
    org = resolveSessionOrg(request)
  } catch (err) {
    return handleApiError(err)
  }

  const client = getSupabaseServerClient()
  if (!client) {
    return NextResponse.json({ supabaseConnected: false, localMode: true, sessionOrg: org })
  }

  try {
    await ensureSessionSeeded(client, org)
    const stats = await getDashboardStats(client, org)
    return NextResponse.json({ supabaseConnected: true, localMode: false, sessionOrg: org, ...stats })
  } catch (err) {
    const message = err instanceof Error ? err.message : "Supabase query failed"
    return NextResponse.json({ supabaseConnected: false, localMode: true, sessionOrg: org, error: message })
  }
}
