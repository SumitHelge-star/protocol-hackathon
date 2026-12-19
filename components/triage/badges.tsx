import { cn } from "@/lib/utils"
import type { IncidentStatus, ResponseActionStatus, Severity } from "@/lib/types"

export const SEVERITY_TEXT: Record<Severity, string> = {
  Critical: "text-sev-critical",
  High: "text-sev-high",
  Medium: "text-sev-medium",
  Low: "text-sev-low",
}

export const SEVERITY_BG: Record<Severity, string> = {
  Critical: "bg-sev-critical",
  High: "bg-sev-high",
  Medium: "bg-sev-medium",
  Low: "bg-sev-low",
}

const SEVERITY_BADGE: Record<Severity, string> = {
  Critical: "bg-sev-critical/15 text-sev-critical border-sev-critical/40",
  High: "bg-sev-high/15 text-sev-high border-sev-high/40",
  Medium: "bg-sev-medium/15 text-sev-medium border-sev-medium/40",
  Low: "bg-sev-low/15 text-sev-low border-sev-low/40",
}

const pill = "inline-flex h-5 shrink-0 items-center gap-1.5 rounded-md border px-1.5 text-[11px] font-medium leading-none whitespace-nowrap"

export function SeverityDot({ severity, className }: { severity: Severity; className?: string }) {
  return (
    <span
      className={cn("inline-block size-2 shrink-0 rounded-full", SEVERITY_BG[severity], className)}
      aria-label={`${severity} severity`}
      role="img"
    />
  )
}

export function SeverityBadge({ severity, className }: { severity: Severity; className?: string }) {
  return (
    <span className={cn(pill, "uppercase tracking-wide", SEVERITY_BADGE[severity], className)}>
      <span className={cn("size-1.5 rounded-full", SEVERITY_BG[severity])} aria-hidden="true" />
      {severity}
    </span>
  )
}

const STATUS_STYLE: Record<IncidentStatus, string> = {
  Open: "border-border bg-muted text-foreground",
  "Awaiting Approval": "border-primary/40 bg-primary/10 text-primary",
  Contained: "border-sev-medium/40 bg-sev-medium/10 text-sev-medium",
  Resolved: "border-sev-low/40 bg-sev-low/10 text-sev-low",
  Reopened: "border-sev-critical/40 bg-sev-critical/10 text-sev-critical",
}

export function StatusBadge({ status, className }: { status: IncidentStatus; className?: string }) {
  return <span className={cn(pill, STATUS_STYLE[status], className)}>{status}</span>
}

const ACTION_STYLE: Record<ResponseActionStatus, string> = {
  Pending: "border-primary/40 bg-primary/10 text-primary",
  Approved: "border-sev-medium/40 bg-sev-medium/10 text-sev-medium",
  Rejected: "border-border bg-muted text-muted-foreground",
  Executed: "border-sev-low/40 bg-sev-low/10 text-sev-low",
}

export function ActionStatusBadge({ status }: { status: ResponseActionStatus }) {
  return <span className={cn(pill, ACTION_STYLE[status])}>{status}</span>
}

export function ConfidenceBadge({ value, className }: { value: number; className?: string }) {
  return (
    <span className={cn(pill, "border-border bg-secondary font-mono text-foreground", className)}>
      <span className="text-muted-foreground">conf</span>
      {value}%
    </span>
  )
}

export function MitreTag({ id, name }: { id: string; name?: string }) {
  return (
    <span className={cn(pill, "border-border bg-background font-mono text-muted-foreground")}>
      {id}
      {name ? <span className="font-sans text-foreground">{name}</span> : null}
    </span>
  )
}

export function formatTime(iso: string) {
  return iso.slice(11, 19)
}

export function formatDateTime(iso: string) {
  return `${iso.slice(5, 10)} ${iso.slice(11, 19)} UTC`
}
