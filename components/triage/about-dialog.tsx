"use client"

import { Info } from "lucide-react"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog"

const CONSTRAINTS = [
  { title: "Demo mode: no authentication, synthetic data only", body: "This app runs in unauthenticated demo mode with per-browser-tab session isolation. Every user, IP, device and file is synthetic." },
  { title: "No real system changes", body: "Response actions only update simulated backend/session state and write a simulated log line. No external endpoint or IAM API is called." },
  { title: "Human approval required", body: "No containment step runs automatically. Every action waits for an analyst to approve or reject it." },
  { title: "Evidence for every finding", body: "Each finding links to the exact raw log lines that triggered it, so conclusions can be checked." },
  { title: "Live mode is strictly read-only", body: "Opt-in Live mode ingests allowlisted GitHub repository events or uploaded log files under your session. Secret-like matches are redacted before persistence, and PII masking defaults to ON." },
  { title: "No secrets or credentials", body: "The code ships no keys or tokens. The AI summary uses a template that can later be swapped for an LLM call." },
]

export function AboutDialog() {
  return (
    <Dialog>
      <DialogTrigger render={<Button variant="ghost" size="sm" className="justify-start" />}>
        <Info data-icon="inline-start" aria-hidden="true" />
        About / Safety
      </DialogTrigger>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>About TriageIQ</DialogTitle>
          <DialogDescription>
            A hackathon prototype for SOC triage: logs, detection, correlation, investigation, human-gated response and verification.
          </DialogDescription>
        </DialogHeader>
        <ul className="flex flex-col gap-3">
          {CONSTRAINTS.map((c) => (
            <li key={c.title} className="flex flex-col gap-0.5 rounded-md border border-border bg-background p-3">
              <span className="text-sm font-medium">{c.title}</span>
              <span className="text-sm leading-relaxed text-muted-foreground">{c.body}</span>
            </li>
          ))}
        </ul>
        <DialogFooter showCloseButton />
      </DialogContent>
    </Dialog>
  )
}
