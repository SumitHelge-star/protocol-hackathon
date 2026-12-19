"use client"

import { useEffect } from "react"
import useSWR from "swr"
import { getDemoSessionHeaders } from "@/lib/demo-session"
import { shouldFallbackToLocal, useDemo, type HttpError } from "@/lib/store"
import type { Alert, AuditEntry, Incident, LogEvent, ResponseAction } from "@/lib/types"

async function jsonFetcher<T>(url: string): Promise<T> {
  const res = await fetch(url, {
    headers: getDemoSessionHeaders(),
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) {
    const err = new Error(typeof data?.error === "string" ? data.error : `Request failed (${res.status})`) as HttpError
    err.status = res.status
    err.localMode = Boolean(data?.localMode)
    throw err
  }
  return data as T
}

interface StatsResponse {
  supabaseConnected: boolean
  localMode: boolean
  sessionOrg?: string
  totalEvents?: number
}

export function BackendSync() {
  const setBackendMode = useDemo((s) => s.setBackendMode)
  const syncFromRemote = useDemo((s) => s.syncFromRemote)
  const backendMode = useDemo((s) => s.backendMode)

  const { data: stats, error: statsError } = useSWR<StatsResponse>("/api/stats", jsonFetcher, {
    revalidateOnFocus: true,
    refreshInterval: 15000,
  })

  const isSupabase = Boolean(stats?.supabaseConnected) && backendMode !== "local"

  useEffect(() => {
    if (statsError) {
      if (shouldFallbackToLocal(statsError)) {
        setBackendMode("local", { notify: true })
      }
      return
    }
    if (stats) {
      setBackendMode(stats.supabaseConnected ? "supabase" : "local", {
        notify: !stats.supabaseConnected,
      })
    }
  }, [stats, statsError, setBackendMode])

  const { data: eventsRes, error: eventsError } = useSWR<{ events: LogEvent[] }>(
    isSupabase ? "/api/events?limit=1000" : null,
    jsonFetcher,
    { revalidateOnFocus: true },
  )

  const { data: incidentsRes, error: incidentsError } = useSWR<{
    incidents: Incident[]
    alerts: Alert[]
    actions: ResponseAction[]
  }>(isSupabase ? "/api/incidents" : null, jsonFetcher, { revalidateOnFocus: true })

  const { data: auditRes, error: auditError } = useSWR<{ audit: AuditEntry[] }>(
    isSupabase ? "/api/audit" : null,
    jsonFetcher,
    { revalidateOnFocus: true },
  )

  useEffect(() => {
    const err = eventsError ?? incidentsError ?? auditError
    if (err && shouldFallbackToLocal(err)) {
      setBackendMode("local", { notify: true })
    }
  }, [eventsError, incidentsError, auditError, setBackendMode])

  useEffect(() => {
    if (backendMode !== "supabase") return
    if (!eventsRes || !incidentsRes || !auditRes) return
    syncFromRemote({
      events: eventsRes.events,
      alerts: incidentsRes.alerts,
      incidents: incidentsRes.incidents,
      actions: incidentsRes.actions,
      audit: auditRes.audit,
    })
  }, [backendMode, eventsRes, incidentsRes, auditRes, syncFromRemote])

  return null
}
