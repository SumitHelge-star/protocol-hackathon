import { createClient, type SupabaseClient } from "@supabase/supabase-js"
import type { Database } from "@/types/database"

export type TypedSupabaseClient = SupabaseClient<Database>

export const DEFAULT_ORG = process.env.TRIAGEIQ_DEFAULT_ORG || "acme-corp"

export function isSupabaseConfigured(): boolean {
  return Boolean(process.env.NEXT_PUBLIC_SUPABASE_URL && process.env.SUPABASE_SERVICE_ROLE_KEY)
}

let cachedClient: TypedSupabaseClient | null = null

/**
 * Server-only Supabase client authenticated with the service role key.
 * Never import this module from a `"use client"` file.
 * Returns null if Supabase env vars are missing so routes can degrade gracefully.
 */
export function getSupabaseServerClient(): TypedSupabaseClient | null {
  if (typeof window !== "undefined") {
    throw new Error("lib/supabase/server.ts must only be imported on the server")
  }
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL
  const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY
  if (!url || !serviceKey) return null

  if (!cachedClient) {
    cachedClient = createClient<Database>(url, serviceKey, {
      auth: { persistSession: false, autoRefreshToken: false },
    })
  }
  return cachedClient
}
