import { IncidentList } from "@/components/triage/incident-list"
import { PageHeader } from "@/components/triage/page-header"

export const metadata = { title: "Incidents - TriageIQ" }

export default function IncidentsPage() {
  return (
    <div className="mx-auto flex max-w-5xl flex-col gap-5">
      <PageHeader title="Incidents" description="Alerts correlated by user within a 30 minute window. Highest severity first." />
      <IncidentList />
    </div>
  )
}
