/**
 * Pre-demo warmup script for Render free-tier agent-service cold starts.
 * Pings /health and executes one lightweight cached knowledge/search or health probe.
 *
 * Usage:
 *   AGENT_SERVICE_URL=https://triageiq-agent-service.onrender.com npm run warmup
 */

const AGENT_URL = (process.env.AGENT_SERVICE_URL ?? "http://127.0.0.1:8001").replace(/\/+$/, "")
const TOKEN = process.env.AGENT_SERVICE_TOKEN?.trim()

async function main() {
  const t0 = performance.now()
  console.log(`[warmup] Pinging ${AGENT_URL}/health ...`)
  const health = await fetch(`${AGENT_URL}/health`, { signal: AbortSignal.timeout(70_000) })
  const body = await health.text()
  console.log(`[warmup] /health -> HTTP ${health.status} in ${(performance.now() - t0).toFixed(0)}ms: ${body.slice(0, 200)}`)

  if (TOKEN) {
    const t1 = performance.now()
    const kb = await fetch(`${AGENT_URL}/knowledge/search`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-agent-token": TOKEN },
      body: JSON.stringify({ query: "R1 brute force T1110 warmup", top_k: 3 }),
      signal: AbortSignal.timeout(30_000),
    })
    console.log(`[warmup] /knowledge/search -> HTTP ${kb.status} in ${(performance.now() - t1).toFixed(0)}ms`)
  }
}

main().catch((err) => {
  console.error("[warmup] Failed:", err instanceof Error ? err.message : String(err))
  process.exit(1)
})

export {}
