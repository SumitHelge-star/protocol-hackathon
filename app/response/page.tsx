import { PageHeader } from "@/components/triage/page-header"
import { ResponseCenter } from "@/components/triage/response-center"

export const metadata = { title: "Response Center - TriageIQ" }

export default function ResponsePage() {
  return (
    <div className="mx-auto flex max-w-7xl flex-col gap-5">
      <PageHeader
        title="Response Center"
        description="Every containment step is simulated and needs an analyst decision. All decisions are written to the audit log."
      />
      <ResponseCenter />
    </div>
  )
}
