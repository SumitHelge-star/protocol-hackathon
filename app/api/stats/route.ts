import { NextRequest, NextResponse } from "next/server"
import { z } from "zod"
import { handleApiError, resolveSessionOrg } from "@/lib/api/http"
import { ensureSessionSeeded } from "@/lib/db/demo"
import { getDashboardStats } from "@/lib/db/stats"
import { getSupabaseServerClient } from "@/lib/supabase/server"

const querySchema = z.object({
  mode: z.enum(["demo", "live"]).default("demo"),
})

export async function GET(request: NextRequest) {
  let org: string
  let mode: "demo" | "live"
  try {
    org = resolveSessionOrg(request)
    ;({ mode } = querySchema.parse(Object.fromEntries(request.nextUrl.searchParams.entries())))
  } catch (err) {
    return handleApiError(err)
  }

  const client = getSupabaseServerClient()
  if (!client) {
    return NextResponse.json({ supabaseConnected: false, localMode: true, sessionOrg: org })
  }

  try {
    if (mode === "demo") {
      await ensureSessionSeeded(client, org)
    }
    const stats = await getDashboardStats(client, org, mode)
    return NextResponse.json({ supabaseConnected: true, localMode: false, sessionOrg: org, ...stats })
  } catch (err) {
    const message = err instanceof Error ? err.message : "Supabase query failed"
    return NextResponse.json({ supabaseConnected: false, localMode: true, sessionOrg: org, error: message })
  }
}
