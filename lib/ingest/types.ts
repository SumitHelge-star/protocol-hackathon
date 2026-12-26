import type { LogEvent } from "@/lib/types"

export interface RejectedRow {
  index: number
  reason: string
  rawPreview?: string
}

export interface IngestParseResult {
  events: LogEvent[]
  rejected: RejectedRow[]
}

export interface IngestAdapter<TInput> {
  parse(input: TInput): IngestParseResult
}

export const GITHUB_CAVEATS = {
  eventsApiMaxEvents: 300,
  eventsApiMaxDays: 90,
  lagNotice:
    "GitHub's Events API returns at most 300 events from the last 90 days and can lag 1-5 minutes. GitHub does not expose IP address, country, or device fields.",
} as const
