import { SeverityChart, TrendChart } from "@/components/triage/charts"
import { IncidentSpotlight, RulesPanel } from "@/components/triage/incident-spotlight"
import { KpiCards } from "@/components/triage/kpi-cards"
import { LiveLogFeed } from "@/components/triage/live-log-feed"
import { PageHeader } from "@/components/triage/page-header"

export default function DashboardPage() {
  return (
    <div className="mx-auto flex max-w-7xl flex-col gap-5">
      <PageHeader title="Dashboard" description="Synthetic SOC telemetry for acme-corp. Stream the logs and watch detections correlate." />
      <IncidentSpotlight />
      <KpiCards />
      <div className="grid gap-5 lg:grid-cols-[1fr_22rem]">
        <div className="flex min-w-0 flex-col gap-5">
          <LiveLogFeed />
          <TrendChart />
        </div>
        <div className="flex flex-col gap-5">
          <SeverityChart />
          <RulesPanel />
        </div>
      </div>
    </div>
  )
}
