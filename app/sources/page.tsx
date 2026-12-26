import { SourcesPanel } from "@/components/triage/sources-panel"

export default function SourcesPage() {
  return (
    <div className="mx-auto flex max-w-7xl flex-col gap-5">
      <div>
        <h1 className="text-lg font-semibold tracking-tight">Live Sources</h1>
        <p className="text-sm text-muted-foreground">
          Opt-in ingestion for uploaded JSON/NDJSON/CSV logs and read-only allowlisted GitHub repositories.
        </p>
      </div>
      <SourcesPanel />
    </div>
  )
}
