import type { TypedSupabaseClient } from "@/lib/supabase/server"
import type { AppMode, ResponseAction, ResponseActionStatus, ResponseActionType } from "@/lib/types"
import type { TablesInsert, TablesUpdate } from "@/types/database"
import { mapResponseActionRow } from "./mappers"

export async function listActions(
  client: TypedSupabaseClient,
  org: string,
  status?: ResponseActionStatus,
  mode?: AppMode,
): Promise<ResponseAction[]> {
  let query = client
    .from("response_actions")
    .select("*")
    .eq("org", org)
    .order("requested_at", { ascending: true })
  if (status) {
    query = query.eq("status", status)
  }
  if (mode) {
    query = query.eq("mode", mode)
  }
  const { data, error } = await query
  if (error) throw error
  return (data ?? []).map(mapResponseActionRow)
}

export async function getActionById(
  client: TypedSupabaseClient,
  org: string,
  actionId: string,
): Promise<ResponseAction | null> {
  const { data, error } = await client
    .from("response_actions")
    .select("*")
    .eq("org", org)
    .eq("id", actionId)
    .maybeSingle()
  if (error) throw error
  return data ? mapResponseActionRow(data) : null
}

export async function createPendingAction(
  client: TypedSupabaseClient,
  org: string,
  input: {
    id: string
    incidentId: string
    steps: ResponseActionType[]
    target: string
    title: string
    reason: string
    requestedAt: string
    mode?: AppMode
  },
): Promise<ResponseAction> {
  const row: TablesInsert<"response_actions"> = {
    id: input.id,
    org,
    mode: input.mode ?? "demo",
    incident_id: input.incidentId,
    type: input.steps[0],
    steps: input.steps,
    target: input.target,
    title: input.title,
    status: "Pending",
    reason: input.reason,
    requested_at: input.requestedAt,
  }
  const { data, error } = await client.from("response_actions").insert(row).select("*").single()
  if (error) throw error
  return mapResponseActionRow(data)
}

export async function transitionActionStatus(
  client: TypedSupabaseClient,
  org: string,
  actionId: string,
  fromStatus: ResponseActionStatus,
  patch: TablesUpdate<"response_actions">,
): Promise<ResponseAction | null> {
  const { data, error } = await client
    .from("response_actions")
    .update(patch)
    .eq("org", org)
    .eq("id", actionId)
    .eq("status", fromStatus)
    .select("*")
    .maybeSingle()
  if (error) throw error
  return data ? mapResponseActionRow(data) : null
}
