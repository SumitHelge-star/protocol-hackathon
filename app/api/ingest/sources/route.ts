import { NextRequest, NextResponse } from "next/server"
import { handleApiError, resolveSessionOrg } from "@/lib/api/http"
import { getGitHubEnvConfig, listIngestSources } from "@/lib/db/sources"
import { GITHUB_CAVEATS } from "@/lib/ingest/types"
import { getSupabaseServerClient } from "@/lib/supabase/server"

export async function GET(request: NextRequest) {
  let org: string
  try {
    org = resolveSessionOrg(request)
  } catch (err) {
    return handleApiError(err)
  }

  const gh = getGitHubEnvConfig()
  const client = getSupabaseServerClient()

  if (!client) {
    return NextResponse.json({
      supabaseConnected: false,
      localMode: true,
      sessionOrg: org,
      githubConfigured: gh.configured,
      webhookConfigured: Boolean(gh.webhookSecret),
      allowedRepos: gh.allowedRepos,
      sources: [],
      caveats: GITHUB_CAVEATS,
    })
  }

  try {
    const sources = await listIngestSources(client, org)
    return NextResponse.json({
      supabaseConnected: true,
      localMode: false,
      sessionOrg: org,
      githubConfigured: gh.configured,
      webhookConfigured: Boolean(gh.webhookSecret),
      allowedRepos: gh.allowedRepos,
      sources,
      caveats: GITHUB_CAVEATS,
    })
  } catch (err) {
    return handleApiError(err)
  }
}
