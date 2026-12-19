"use client"

import Link from "next/link"
import { ChevronRight } from "lucide-react"
import { SEVERITY_RANK } from "@/lib/correlation"
import { useDemo } from "@/lib/store"
import { cn } from "@/lib/utils"
import { ConfidenceBadge, formatDateTime, SeverityBadge, StatusBadge } from "./badges"

export function IncidentList() {
  const incidents = useDemo((s) => s.incidents)
  const alertById = useDemo((s) => s.alertById)
  const sorted = [...incidents].sort(
    (a, b) =>
      Number(a.status === "Resolved") - Number(b.status === "Resolved") ||
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      b.updatedAt.localeCompare(a.updatedAt),
  )

  if (sorted.length === 0) {
    return (
      <div className="flex flex-col items-center gap-2 rounded-lg border border-dashed border-border p-10 text-center">
        <p className="font-medium">No incidents yet</p>
        <p className="text-sm text-muted-foreground">
          Stream logs from the{" "}
          <Link href="/" className="text-primary underline-offset-4 hover:underline">
            dashboard
          </Link>{" "}
          to let the detection rules raise alerts.
        </p>
      </div>
    )
  }

  return (
    <ul className="flex flex-col gap-2">
      {sorted.map((inc) => {
        const rules = [...new Set(inc.alertIds.map((id) => alertById[id]?.ruleId).filter(Boolean))]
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
                </div>
                <span className="font-medium text-pretty">{inc.title}</span>
                <span className="font-mono text-xs text-muted-foreground">
                  rules {rules.join(" ")} · {inc.alertIds.length} alerts · {inc.eventIds.length} events · src {inc.ips.join(", ")} · {formatDateTime(inc.updatedAt)}
                </span>
              </div>
              <ChevronRight className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
            </Link>
          </li>
        )
      })}
    </ul>
  )
}
