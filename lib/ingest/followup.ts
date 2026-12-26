import { addSeconds, makeEvent } from "@/lib/data"
import type { FollowUpScenario, GitHubEventMetadata, LogEvent } from "@/lib/types"

/**
 * Synthesizes simulated follow-up GitHub activity after containment so the Verify
 * workflow can demonstrate both Resolved (benign activity) and Reopened (G6 persistence)
 * even when no new commits were pushed to the sandbox repository.
 */
export function buildFollowUpGitHubBatch(
  scenario: FollowUpScenario,
  run: number,
  startIso: string,
  actor: string,
  repo: string,
): LogEvent[] {
  const cleanRepo = repo.split(":")[0] || "owner/sandbox"
  if (scenario === "clean") {
    const ts = addSeconds(startIso, 60)
    return [
      {
        ...makeEvent({
          id: `LIVE-GHF${run}01`,
          timestamp: ts,
          eventType: "github_other",
          user: "dependabot[bot]",
          ip: null,
          country: null,
          device: null,
          resource: cleanRepo,
          status: "success",
          source: "github",
        }),
        sourceKind: "github",
        rawLine: `ts=${ts} source=github type=github_other user=dependabot[bot] repo=${cleanRepo} status=success`,
      },
    ]
  }

  const ts = addSeconds(startIso, 75)
  const metadata: GitHubEventMetadata = {
    repo: cleanRepo,
    ref: "refs/heads/main",
    defaultBranch: "main",
    forced: true,
    commitCount: 1,
  }
  return [
    {
      ...makeEvent({
        id: `LIVE-GHF${run}01`,
        timestamp: ts,
        eventType: "git_push",
        user: actor,
        ip: null,
        country: null,
        device: null,
        resource: `${cleanRepo}:refs/heads/main`,
        status: "forced",
        source: "github",
      }),
      sourceKind: "github",
      metadata,
      rawLine: `ts=${ts} source=github type=git_push user=${actor} resource=${cleanRepo}:refs/heads/main forced=true`,
    },
  ]
}
