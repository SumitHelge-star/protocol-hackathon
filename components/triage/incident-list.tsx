"use client"

import Link from "next/link"
import { useMemo, useState } from "react"
import { ChevronRight, Search, X } from "lucide-react"
import { Button } from "@/components/ui/button"
import { SEVERITY_ORDER, SEVERITY_RANK } from "@/lib/correlation"
import { getIncidentUsers, maskActor, maskText } from "@/lib/report"
import { resolveEffectiveMaskPii, useDemo } from "@/lib/store"
import type { IncidentStatus, Severity } from "@/lib/types"
import { cn } from "@/lib/utils"
import { ConfidenceBadge, formatDateTime, SeverityBadge, StatusBadge } from "./badges"

const STATUS_OPTIONS: IncidentStatus[] = ["Open", "Awaiting Approval", "Contained", "Resolved", "Reopened"]

export function IncidentList() {
  const incidents = useDemo((s) => s.incidents)
  const alertById = useDemo((s) => s.alertById)
  const hydrated = useDemo((s) => s.hydrated)
  const appMode = useDemo((s) => s.appMode)
  const maskPii = useDemo((s) => s.maskPii)
  const maskPiiByMode = useDemo((s) => s.maskPiiByMode)
  const [severityFilter, setSeverityFilter] = useState<"ALL" | Severity>("ALL")
  const [statusFilter, setStatusFilter] = useState<"ALL" | IncidentStatus>("ALL")
  const [query, setQuery] = useState("")

  const sorted = useMemo(
    () =>
      [...incidents].sort(
        (a, b) =>
          Number(a.status === "Resolved") - Number(b.status === "Resolved") ||
          SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
          b.updatedAt.localeCompare(a.updatedAt),
      ),
    [incidents],
  )

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    return sorted.filter((inc) => {
      if (severityFilter !== "ALL" && inc.severity !== severityFilter) return false
      if (statusFilter !== "ALL" && inc.status !== statusFilter) return false
      if (!q) return true
      const usersInfo = getIncidentUsers(
        inc,
        inc.alertIds.map((id) => alertById[id]),
      )
      const haystack = [inc.id, inc.title, ...usersInfo.users, ...inc.ips, ...inc.devices]
        .join(" ")
        .toLowerCase()
      return haystack.includes(q)
    })
  }, [sorted, severityFilter, statusFilter, query, alertById])

  const hasFilters = severityFilter !== "ALL" || statusFilter !== "ALL" || query.trim() !== ""
  const clearFilters = () => {
    setSeverityFilter("ALL")
    setStatusFilter("ALL")
    setQuery("")
  }

  if (sorted.length === 0) {
    return (
      <div className="flex flex-col items-center gap-2 rounded-lg border border-dashed border-border p-10 text-center">
        <p className="font-medium">No incidents yet</p>
        <p className="text-sm text-muted-foreground">
          {appMode === "live" ? (
            <>
              Ingest logs in{" "}
              <Link href="/sources" className="text-primary underline underline-offset-4 hover:text-primary/80">
                Sources
              </Link>{" "}
              and run detection on the dashboard to raise alerts.
            </>
          ) : (
            <>
              Stream logs from the{" "}
              <Link href="/" className="text-primary underline underline-offset-4 hover:text-primary/80">
                dashboard
              </Link>{" "}
              to let the detection rules raise alerts.
            </>
          )}
        </p>
      </div>
    )
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2 rounded-lg border border-border bg-card p-3">
        <label className="relative flex min-w-[14rem] flex-1 items-center">
          <Search className="pointer-events-none absolute left-2.5 size-4 text-muted-foreground" aria-hidden="true" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search user, title, or IP..."
            aria-label="Search incidents by user, title, or IP"
            className="h-8 w-full rounded-md border border-input bg-background pr-3 pl-8 text-sm text-foreground placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-2 focus-visible:ring-ring/40 focus-visible:outline-none"
          />
        </label>
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value as "ALL" | Severity)}
          aria-label="Filter by severity"
          className="h-8 rounded-md border border-input bg-background px-2.5 text-sm text-foreground focus-visible:border-ring focus-visible:ring-2 focus-visible:ring-ring/40 focus-visible:outline-none"
        >
          <option value="ALL">All severities</option>
          {SEVERITY_ORDER.map((sev) => (
            <option key={sev} value={sev}>
              {sev}
            </option>
          ))}
        </select>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value as "ALL" | IncidentStatus)}
          aria-label="Filter by status"
          className="h-8 rounded-md border border-input bg-background px-2.5 text-sm text-foreground focus-visible:border-ring focus-visible:ring-2 focus-visible:ring-ring/40 focus-visible:outline-none"
        >
          <option value="ALL">All statuses</option>
          {STATUS_OPTIONS.map((st) => (
            <option key={st} value={st}>
              {st}
            </option>
          ))}
        </select>
        {hasFilters ? (
          <Button size="sm" variant="ghost" onClick={clearFilters}>
            <X data-icon="inline-start" aria-hidden="true" />
            Clear filters
          </Button>
        ) : null}
      </div>

      {filtered.length === 0 ? (
        <div className="flex flex-col items-center gap-3 rounded-lg border border-dashed border-border p-10 text-center">
          <p className="font-medium">No incidents match your filters</p>
          <Button size="sm" variant="outline" onClick={clearFilters}>
            Clear filters
          </Button>
        </div>
      ) : (
        <ul className="flex flex-col gap-2">
          {filtered.map((inc) => {
            const incAlerts = inc.alertIds.map((id) => alertById[id]).filter(Boolean)
            const rules = [...new Set(incAlerts.map((a) => a.ruleId))]
            const usersInfo = getIncidentUsers(inc, incAlerts)
            const primaryUser = usersInfo.users[0] ?? inc.user
            const effectiveMask = resolveEffectiveMaskPii(
              { appMode, maskPii, hydrated, maskPiiByMode },
              inc.id.startsWith("LIVE-"),
            )
            const maskedLabel =
              usersInfo.extraCount > 0
                ? `${maskActor(primaryUser, effectiveMask)} +${usersInfo.extraCount}`
                : maskActor(primaryUser, effectiveMask)
            const srcSummary = inc.ips.length ? inc.ips.join(", ") : "no IP"
            return (
              <li key={inc.id}>
                <Link
                  href={`/incidents/${inc.id}`}
                  className={cn(
                    "flex items-center gap-4 rounded-lg border border-border bg-card px-4 py-3 transition-colors hover:bg-accent",
                    inc.status === "Resolved" && "opacity-70",
                    inc.severity === "Critical" && inc.status !== "Resolved" && "border-sev-critical/50",
                  )}
                >
                  <div className="flex min-w-0 flex-1 flex-col gap-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-xs text-muted-foreground">{inc.id}</span>
                      <SeverityBadge severity={inc.severity} />
                      <StatusBadge status={inc.status} />
                      <ConfidenceBadge value={inc.confidence} />
                      {usersInfo.extraCount > 0 ? (
                        <span className="rounded border border-border bg-background px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground">
                          {maskedLabel}
                        </span>
                      ) : null}
                    </div>
                    <span className="font-medium text-pretty">
                      {maskText(inc.title, usersInfo.users, effectiveMask)}
                    </span>
                    <span className="font-mono text-xs text-muted-foreground">
                      user {maskedLabel} · rules {rules.join(" ")} · {inc.alertIds.length} alerts · {inc.eventIds.length} events · src {srcSummary} · {formatDateTime(inc.updatedAt)}
                    </span>
                  </div>
                  <ChevronRight className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
                </Link>
              </li>
            )
          })}
        </ul>
      )}
    </div>
  )
}
