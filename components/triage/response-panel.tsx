"use client"

import { useEffect, useState } from "react"
import { Check, Loader2, RefreshCw, ShieldCheck, X } from "lucide-react"
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { getDemoSessionHeaders } from "@/lib/demo-session"
import { ruleSignatureFromAlerts } from "@/lib/personalization"
import { ACTION_LABEL, collectActors, maskActor, maskText, recommendAction } from "@/lib/report"
import { resolveEffectiveMaskPii, useDemo } from "@/lib/store"
import type { FollowUpScenario, Incident, ResponseAction } from "@/lib/types"
import { cn } from "@/lib/utils"
import { ActionStatusBadge, formatDateTime } from "./badges"

export function ActionCard({
  action,
  compact,
  targetUser,
  personalizationReasons,
  maskPiiOverride,
}: {
  action: ResponseAction
  compact?: boolean
  targetUser?: string
  personalizationReasons?: Record<string, string>
  maskPiiOverride?: boolean
}) {
  const approve = useDemo((s) => s.approve)
  const reject = useDemo((s) => s.reject)
  const busyActionId = useDemo((s) => s.busyActionId)
  const incidents = useDemo((s) => s.incidents)
  const alertById = useDemo((s) => s.alertById)
  const hydrated = useDemo((s) => s.hydrated)
  const appMode = useDemo((s) => s.appMode)
  const maskPii = useDemo((s) => s.maskPii)
  const maskPiiByMode = useDemo((s) => s.maskPiiByMode)
  const [confirmKind, setConfirmKind] = useState<"approve" | "reject" | null>(null)

  const incident = incidents.find((i) => i.id === action.incidentId)
  const isLiveAction = action.incidentId.startsWith("LIVE-") || Boolean(incident?.id.startsWith("LIVE-"))
  const effectiveMaskPii =
    maskPiiOverride ??
    resolveEffectiveMaskPii({ appMode, maskPii, hydrated, maskPiiByMode }, isLiveAction)
  const actors = collectActors(
    incident,
    incident ? incident.alertIds.map((id) => alertById[id]) : [],
  )
  if (targetUser && !actors.includes(targetUser)) actors.push(targetUser)
  const target = maskActor(targetUser ?? incident?.user ?? "target account", effectiveMaskPii)
  const isBusy = busyActionId === action.id
  const stepLabels = action.steps.map((s) => ACTION_LABEL[s]).join(" + ")
  const displayedTitle = maskText(action.title, actors, effectiveMaskPii)
  const displayedReasoning = maskText(action.reasoning, actors, effectiveMaskPii)
  const displayedDecidedBy = action.decidedBy ? maskText(action.decidedBy, actors, effectiveMaskPii) : "-"

  return (
    <>
      <div className="flex flex-col gap-3 rounded-md border border-border bg-background p-3">
        <div className="flex items-start justify-between gap-2">
          <span className="text-sm font-medium text-pretty">{displayedTitle}</span>
          <ActionStatusBadge status={action.status} />
        </div>
        <div className="flex flex-wrap gap-1">
          {action.steps.map((s) => (
            <span key={s} className="rounded border border-border px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground">
              {ACTION_LABEL[s]}
            </span>
          ))}
        </div>
        {!compact ? <p className="text-sm leading-relaxed text-foreground/85 text-pretty">{displayedReasoning}</p> : null}
        {personalizationReasons?.[action.steps[0]] ? (
          <p className="font-mono text-[11px] text-primary">
            Personalization: {personalizationReasons[action.steps[0]]}
          </p>
        ) : null}
        {action.status === "Pending" ? (
          <div className="flex gap-2">
            <Button size="sm" disabled={isBusy} onClick={() => setConfirmKind("approve")}>
              {isBusy ? (
                <Loader2 className="animate-spin" data-icon="inline-start" aria-hidden="true" />
              ) : (
                <Check data-icon="inline-start" aria-hidden="true" />
              )}
              Approve
            </Button>
            <Button size="sm" variant="outline" disabled={isBusy} onClick={() => setConfirmKind("reject")}>
              <X data-icon="inline-start" aria-hidden="true" />
              Reject
            </Button>
          </div>
        ) : action.status === "Approved" ? (
          <p className="flex items-center gap-2 text-sm text-sev-medium" aria-live="polite">
            <Loader2 className="size-4 animate-spin" aria-hidden="true" />
            Executing simulated containment...
          </p>
        ) : (
          <p className="font-mono text-xs text-muted-foreground">
            {action.status} by {displayedDecidedBy} at {action.decidedAt ? formatDateTime(action.decidedAt) : "-"}
          </p>
        )}
      </div>

      <AlertDialog open={confirmKind !== null} onOpenChange={(open) => !open && setConfirmKind(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {confirmKind === "approve" ? "Confirm Simulated Containment" : "Confirm Reject Action"}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {confirmKind === "approve"
                ? "This is a SIMULATED action. Nothing real will change. Approve?"
                : "Rejecting this recommendation leaves the incident Open without containment. Reject?"}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <dl className="grid grid-cols-[5.5rem_1fr] gap-x-2 gap-y-1 rounded-md border border-border bg-background p-2.5 text-xs">
            <dt className="text-muted-foreground">Action</dt>
            <dd className="font-mono">{stepLabels}</dd>
            <dt className="text-muted-foreground">Target</dt>
            <dd className="font-mono">{target}</dd>
            <dt className="text-muted-foreground">Incident</dt>
            <dd className="font-mono">{action.incidentId}</dd>
          </dl>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              disabled={isBusy}
              onClick={() => {
                const kind = confirmKind
                setConfirmKind(null)
                if (kind === "approve") approve(action.id)
                else if (kind === "reject") reject(action.id)
              }}
            >
              {confirmKind === "approve" ? "Approve (Simulated)" : "Reject"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}

const SCENARIOS: { value: FollowUpScenario; label: string; hint: string }[] = [
  { value: "clean", label: "Clean", hint: "Only the real user from their usual IP and laptop." },
  { value: "persistent", label: "Persistent attacker", hint: "Attacker reuses the token and the MFA device it registered." },
]

export function ResponsePanel({
  incident,
  remoteActions,
  maskPiiOverride,
}: {
  incident: Incident
  remoteActions?: ResponseAction[]
  maskPiiOverride?: boolean
}) {
  const storeActions = useDemo((s) => s.actions)
  const actions = remoteActions ?? storeActions
  const alertById = useDemo((s) => s.alertById)
  const scenario = useDemo((s) => s.scenario)
  const verifyResults = useDemo((s) => s.verifyResults)
  const busyIncidentId = useDemo((s) => s.busyIncidentId)
  const backendMode = useDemo((s) => s.backendMode)
  const actionError = useDemo((s) => s.actionError)
  const hydrated = useDemo((s) => s.hydrated)
  const appMode = useDemo((s) => s.appMode)
  const maskPii = useDemo((s) => s.maskPii)
  const maskPiiByMode = useDemo((s) => s.maskPiiByMode)
  const effectiveMaskPii =
    maskPiiOverride ??
    resolveEffectiveMaskPii({ appMode, maskPii, hydrated, maskPiiByMode }, incident.id.startsWith("LIVE-"))
  const { setScenario, simulateFollowUp, propose, clearActionError } = useDemo.getState()
  const [personalizationReasons, setPersonalizationReasons] = useState<Record<string, string>>({})
  const actors = collectActors(
    incident,
    incident.alertIds.map((id) => alertById[id]),
  )

  const own = actions.filter((a) => a.incidentId === incident.id)
  const current = [...own].reverse().find((a) => a.status === "Pending" || a.status === "Approved")
  const history = own.filter((a) => a !== current).reverse()
  const results = verifyResults.filter((r) => r.incidentId === incident.id).reverse()
  const isBusy = busyIncidentId === incident.id
  const canPropose =
    !current &&
    (incident.status === "Open" || incident.status === "Reopened") &&
    recommendAction(incident, incident.alertIds.map((id) => alertById[id])) !== null

  const ruleSig = ruleSignatureFromAlerts(
    incident.alertIds.map((id) => alertById[id]).filter((a): a is NonNullable<typeof a> => Boolean(a)),
  )
  const actionStepsCsv = [...new Set(own.flatMap((a) => a.steps))].join(",")

  useEffect(() => {
    if (backendMode !== "supabase" || !actionStepsCsv) return
    let cancelled = false
    fetch(
      `/api/preferences?ruleSignature=${encodeURIComponent(ruleSig)}&actionTypes=${encodeURIComponent(actionStepsCsv)}`,
      { headers: getDemoSessionHeaders() },
    )
      .then((res) => (res.ok ? (res.json() as Promise<{ reasons?: Record<string, string> }>) : null))
      .then((data) => {
        if (!cancelled && data?.reasons) {
          setPersonalizationReasons(data.reasons)
        }
      })
      .catch(() => {})
    return () => {
      cancelled = true
    }
  }, [backendMode, ruleSig, actionStepsCsv])

  return (
    <Card className={cn("gap-4", current?.status === "Pending" && "border-primary/50")}>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-sm">
          <ShieldCheck className="size-4 text-primary" aria-hidden="true" />
          Response
        </CardTitle>
        <CardDescription>Simulated actions. Nothing runs without analyst approval.</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {actionError ? (
          <div
            role="alert"
            className="flex items-start justify-between gap-2 rounded-md border border-sev-critical/40 bg-sev-critical/10 px-3 py-2 text-xs text-sev-critical"
          >
            <span>{actionError}</span>
            <button
              type="button"
              onClick={clearActionError}
              aria-label="Dismiss error"
              className="rounded p-0.5 text-sev-critical/80 hover:text-sev-critical"
            >
              <X className="size-3.5" aria-hidden="true" />
            </button>
          </div>
        ) : null}
        {current ? <ActionCard action={current} targetUser={incident.user} personalizationReasons={personalizationReasons} maskPiiOverride={effectiveMaskPii} /> : null}

        {canPropose ? (
          <Button variant="outline" size="sm" disabled={isBusy} onClick={() => propose(incident.id)}>
            <RefreshCw data-icon="inline-start" aria-hidden="true" />
            Propose a response action
          </Button>
        ) : null}

        {!current && !canPropose && incident.status === "Open" ? (
          <p className="text-sm leading-relaxed text-muted-foreground">
            No containment recommended. Severity and evidence are below the response threshold.
          </p>
        ) : null}

        {incident.status === "Contained" ? (
          <div className="flex flex-col gap-3 rounded-md border border-sev-medium/40 bg-sev-medium/5 p-3">
            <div className="flex flex-col gap-0.5">
              <span className="text-sm font-medium">Verify containment</span>
              <span className="text-xs leading-relaxed text-muted-foreground">
                {incident.id.startsWith("LIVE-")
                  ? "Verify newly ingested events or generate a simulated follow-up batch and run R6/G6 Persistence After Containment."
                  : "Generate follow-up logs and re-run detection, including R6 Persistence After Containment."}
              </span>
            </div>
            <fieldset className="flex flex-col gap-1.5">
              <legend className="sr-only">Follow-up scenario</legend>
              {SCENARIOS.map((s) => (
                <label
                  key={s.value}
                  className={cn(
                    "flex cursor-pointer items-start gap-2 rounded-md border p-2 text-sm",
                    scenario === s.value ? "border-primary/60 bg-primary/5" : "border-border",
                  )}
                >
                  <input
                    type="radio"
                    name="scenario"
                    value={s.value}
                    checked={scenario === s.value}
                    onChange={() => setScenario(s.value)}
                    className="mt-1 accent-primary"
                  />
                  <span className="flex flex-col gap-0.5">
                    <span>{s.label}</span>
                    <span className="text-xs text-muted-foreground">{s.hint}</span>
                  </span>
                </label>
              ))}
            </fieldset>
            <Button size="sm" disabled={isBusy} onClick={() => simulateFollowUp(incident.id)}>
              {isBusy ? <Loader2 className="animate-spin" data-icon="inline-start" aria-hidden="true" /> : null}
              Simulate follow-up logs
            </Button>
          </div>
        ) : null}

        {results.map((r) => (
          <div
            key={r.at + r.eventIds[0]}
            className={cn(
              "flex flex-col gap-1 rounded-md border p-3 text-sm",
              r.outcome === "Resolved" ? "border-sev-low/40 bg-sev-low/5" : "border-sev-critical/40 bg-sev-critical/5",
            )}
          >
            <span className={cn("font-medium", r.outcome === "Resolved" ? "text-sev-low" : "text-sev-critical")}>
              Verification {r.outcome === "Resolved" ? "passed" : "failed"}
            </span>
            <span className="text-xs leading-relaxed text-muted-foreground">
              {r.eventIds.length} follow-up events ({r.scenario}).{" "}
              {r.offendingEventIds.length
                ? `Persistence rule matched ${r.offendingEventIds.join(", ")}.`
                : "No rule matched any follow-up event."}
            </span>
            {r.aiExplanation ? (
              <span className="mt-1 border-t border-border/50 pt-1 text-xs leading-relaxed text-foreground/85">
                {maskText(r.aiExplanation, actors, effectiveMaskPii)}
              </span>
            ) : null}
          </div>
        ))}

        {history.length ? (
          <div className="flex flex-col gap-2">
            <span className="text-xs font-medium tracking-wide text-muted-foreground uppercase">Action history</span>
            {history.map((a) => (
              <ActionCard key={a.id} action={a} compact targetUser={incident.user} maskPiiOverride={effectiveMaskPii} />
            ))}
          </div>
        ) : null}
      </CardContent>
    </Card>
  )
}
