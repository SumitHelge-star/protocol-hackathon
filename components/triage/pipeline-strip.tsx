import { Check } from "lucide-react"
import { cn } from "@/lib/utils"
import type { Incident, ResponseAction } from "@/lib/types"

const STAGES = ["Logs", "Detect", "Correlate", "Investigate", "Approve", "Contain", "Verify"] as const

export function pipelineStage(incident: Incident | undefined, actions: ResponseAction[], eventCount: number): number {
  if (!incident) return eventCount > 0 ? 1 : 0
  const own = actions.filter((a) => a.incidentId === incident.id)
  switch (incident.status) {
    case "Resolved":
      return 7
    case "Reopened":
      return 6
    case "Contained":
      return 6
    case "Awaiting Approval":
      return own.some((a) => a.status === "Approved") ? 5 : 4
    default:
      return 3
  }
}

export function PipelineStrip({ stage, reopened }: { stage: number; reopened?: boolean }) {
  return (
    <ol className="grid grid-cols-7 gap-1" aria-label="Triage pipeline">
      {STAGES.map((label, i) => {
        const done = i < stage
        const current = i === stage && stage < STAGES.length
        const failed = reopened && i === STAGES.length - 1
        return (
          <li key={label} className="flex min-w-0 flex-col gap-1.5" aria-current={current ? "step" : undefined}>
            <span
              className={cn(
                "h-1 rounded-full",
                failed ? "bg-sev-critical" : done ? "bg-primary" : current ? "bg-primary/40" : "bg-muted",
              )}
            />
            <span
              className={cn(
                "flex items-center gap-1 truncate text-[11px]",
                failed ? "text-sev-critical" : done ? "text-foreground" : current ? "text-primary" : "text-muted-foreground",
              )}
            >
              {done && !failed ? <Check className="size-3 shrink-0" aria-hidden="true" /> : null}
              {label}
            </span>
          </li>
        )
      })}
    </ol>
  )
}
