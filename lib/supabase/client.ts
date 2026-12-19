"use client"

import { createClient, type SupabaseClient } from "@supabase/supabase-js"
import type { Database } from "@/types/database"

let browserClient: SupabaseClient<Database> | null = null

export function isSupabaseBrowserConfigured(): boolean {
  return Boolean(process.env.NEXT_PUBLIC_SUPABASE_URL && process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY)
}

/**
 * Browser-only anon Supabase client (used only for optional Realtime subscriptions).
 * Tables use default-deny RLS for anon; mutations and reads go through server API routes.
 */
export function getSupabaseBrowserClient(): SupabaseClient<Database> | null {
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL
  const anonKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY
  if (!url || !anonKey) return null
  if (!browserClient) {
    browserClient = createClient<Database>(url, anonKey)
  }
  return browserClient
}
