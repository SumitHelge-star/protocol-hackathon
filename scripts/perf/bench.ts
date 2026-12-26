import { performance } from "node:perf_hooks"

/**
 * Quota-safe latency & caching benchmark harness for TriageIQ endpoints.
 *
 * Usage:
 *   npx tsx scripts/perf/bench.ts --runs 5 --concurrency 2
 *   npx tsx scripts/perf/bench.ts --web-url http://127.0.0.1:3000 --agent-url http://127.0.0.1:8000 --agent-token <tok>
 */

function flag(name: string, fallback: string): string {
  const idx = process.argv.indexOf(name)
  return idx !== -1 && idx + 1 < process.argv.length ? process.argv[idx + 1] : fallback
}

function pct(values: number[], p: number): number {
  if (values.length === 0) return 0
  const s = [...values].sort((a, b) => a - b)
  const idx = ((s.length - 1) * p) / 100
  const lo = Math.floor(idx)
  const hi = Math.ceil(idx)
  if (lo === hi) return Number(s[lo].toFixed(2))
  return Number((s[lo] + (s[hi] - s[lo]) * (idx - lo)).toFixed(2))
}

interface BenchResult {
  endpoint: string
  runs: number
  errors: number
  p50Ms: number
  p95Ms: number
  p99Ms: number
  notes?: string
}

async function runSeries(
  endpoint: string,
  runs: number,
  concurrency: number,
  fn: (i: number) => Promise<Response>,
  notes?: string,
): Promise<BenchResult> {
  const lats: number[] = []
  let errors = 0
  let cursor = 0

  async function worker() {
    while (true) {
      const i = cursor++
      if (i >= runs) break
      const t0 = performance.now()
      try {
        const res = await fn(i)
        await res.arrayBuffer()
        if (!res.ok) errors++
      } catch {
        errors++
      } finally {
        lats.push(performance.now() - t0)
      }
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, runs) }, () => worker()))
  return {
    endpoint,
    runs,
    errors,
    p50Ms: pct(lats, 50),
    p95Ms: pct(lats, 95),
    p99Ms: pct(lats, 99),
    notes,
  }
}

async function main() {
  const webUrl = flag("--web-url", "http://127.0.0.1:3000").replace(/\/+$/, "")
  const agentUrl = flag("--agent-url", "http://127.0.0.1:8000").replace(/\/+$/, "")
  const agentToken = flag("--agent-token", process.env.AGENT_SERVICE_TOKEN ?? "")
  const runs = Math.max(1, Number(flag("--runs", "5")))
  const concurrency = Math.max(1, Number(flag("--concurrency", "2")))
  const session = `demo-bench-${Math.random().toString(36).slice(2, 10)}`
  const headers = { "x-demo-session": session, "Content-Type": "application/json" }

  const results: BenchResult[] = []

  // Web endpoints (if reachable)
  let webUp: boolean
  try {
    const probe = await fetch(`${webUrl}/api/stats`, { headers, signal: AbortSignal.timeout(3000) })
    webUp = probe.ok
  } catch {
    webUp = false
  }

  if (webUp) {
    results.push(
      await runSeries("GET /api/events?limit=60", runs, concurrency, () =>
        fetch(`${webUrl}/api/events?limit=60`, { headers }),
      ),
    )
    results.push(
      await runSeries("GET /api/stats", runs, concurrency, () =>
        fetch(`${webUrl}/api/stats`, { headers }),
      ),
    )
    results.push(
      await runSeries("GET /api/incidents", runs, concurrency, () =>
        fetch(`${webUrl}/api/incidents`, { headers }),
      ),
    )
    results.push(
      await runSeries("POST /api/detect", 1, 1, () =>
        fetch(`${webUrl}/api/detect`, { method: "POST", headers }),
      ),
    )
    results.push(
      await runSeries("POST /api/correlate", 1, 1, () =>
        fetch(`${webUrl}/api/correlate`, { method: "POST", headers }),
      ),
    )
    results.push(
      await runSeries("POST /api/ai/investigate (template/proxy)", runs, 1, () =>
        fetch(`${webUrl}/api/ai/investigate`, {
          method: "POST",
          headers,
          body: JSON.stringify({ incidentId: "INC-0034", maskPii: false }),
        }),
      ),
    )
    // Cleanup benchmark session best-effort
    await fetch(`${webUrl}/api/demo/reset`, { method: "POST", headers }).catch(() => {})
  } else {
    console.log(`[bench] Web URL ${webUrl} unreachable; skipping web API measurements.`)
  }

  // Agent-service endpoints (if reachable + token set)
  if (agentToken) {
    let agentUp: boolean
    try {
      const probe = await fetch(`${agentUrl}/health`, { signal: AbortSignal.timeout(3000) })
      agentUp = probe.status === 200 || probe.status === 503
    } catch {
      agentUp = false
    }

    if (agentUp) {
      const aHeaders = { "Content-Type": "application/json", "x-agent-token": agentToken }
      const kbColdRes = await fetch(`${agentUrl}/knowledge/search`, {
        method: "POST",
        headers: aHeaders,
        body: JSON.stringify({ query: "R1 brute force T1110 bench cold", top_k: 5 }),
      })
      const kbCold = (await kbColdRes.json().catch(() => ({}))) as {
        latency_ms?: number
        embedding_cache_hit?: boolean
      }
      const kbWarmRes = await fetch(`${agentUrl}/knowledge/search`, {
        method: "POST",
        headers: aHeaders,
        body: JSON.stringify({ query: "R1 brute force T1110 bench cold", top_k: 5 }),
      })
      const kbWarm = (await kbWarmRes.json().catch(() => ({}))) as {
        latency_ms?: number
        embedding_cache_hit?: boolean
      }
      results.push(
        await runSeries(
          "POST /knowledge/search",
          runs,
          concurrency,
          () =>
            fetch(`${agentUrl}/knowledge/search`, {
              method: "POST",
              headers: aHeaders,
              body: JSON.stringify({ query: "R1 brute force T1110 bench cold", top_k: 5 }),
            }),
          `cold=${kbCold.latency_ms ?? "?"}ms(cache=${kbCold.embedding_cache_hit}) warm=${kbWarm.latency_ms ?? "?"}ms(cache=${kbWarm.embedding_cache_hit})`,
        ),
      )
    } else {
      console.log(`[bench] Agent URL ${agentUrl} unreachable; skipping agent-service measurements.`)
    }
  }

  console.log(JSON.stringify({ session, runs, concurrency, results }, null, 2))
}

main().catch((err) => {
  console.error(err)
  process.exit(1)
})
