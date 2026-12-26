import "dotenv/config"
import { createClient } from "@supabase/supabase-js"
import type { Database } from "../../types/database"

/**
 * Generates or cleans up a large synthetic performance benchmark dataset in a
 * dedicated org (`perf-bench-200k`) so demo sessions and template rows are never touched.
 *
 * Usage:
 *   npx tsx scripts/perf/seed_large.ts
 *   npx tsx scripts/perf/seed_large.ts --cleanup
 *   npx tsx scripts/perf/seed_large.ts --events 200000 --alerts 5000 --incidents 1000
 */

const PERF_ORG = "perf-bench-200k"
const BATCH_SIZE = 1000

function argVal(name: string, fallback: number): number {
  const idx = process.argv.indexOf(name)
  if (idx === -1 || idx + 1 >= process.argv.length) return fallback
  const n = Number(process.argv[idx + 1])
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback
}

async function main() {
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY
  if (!url || !key) {
    console.error("Missing NEXT_PUBLIC_SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY in environment.")
    process.exit(1)
  }

  const supabase = createClient<Database>(url, key, { auth: { persistSession: false } })
  const isCleanup = process.argv.includes("--cleanup")

  if (isCleanup) {
    console.log(`Cleaning up perf org '${PERF_ORG}'...`)
    for (const table of [
      "incident_alerts",
      "alert_events",
      "audit_log",
      "incidents",
      "alerts",
      "log_events",
    ] as const) {
      const { error } = await supabase.from(table).delete().eq("org", PERF_ORG)
      if (error) throw new Error(`Cleanup failed on ${table}: ${error.message}`)
    }
    console.log("Cleanup complete.")
    return
  }

  const eventCount = argVal("--events", 200_000)
  const alertCount = argVal("--alerts", 5_000)
  const incidentCount = argVal("--incidents", 1_000)
  const users = Array.from({ length: 50 }, (_, i) => `bench.user${i + 1}`)
  const ips = Array.from({ length: 80 }, (_, i) => `10.99.${Math.floor(i / 25)}.${(i % 25) + 1}`)
  const sources = ["auth", "vpn", "fileserver", "mfa"] as const
  const eventTypes = ["login_success", "login_failed", "file_access", "mfa_device_registered", "session_revoked"] as const
  const severities = ["Low", "Medium", "High", "Critical"] as const
  const statuses = ["Open", "Awaiting Approval", "Contained", "Resolved", "Reopened"] as const
  const startMs = Date.parse("2026-12-01T00:00:00Z")

  console.log(`Seeding ${eventCount} log_events into org='${PERF_ORG}' (batch=${BATCH_SIZE})...`)
  for (let offset = 0; offset < eventCount; offset += BATCH_SIZE) {
    const end = Math.min(offset + BATCH_SIZE, eventCount)
    const rows: Database["public"]["Tables"]["log_events"]["Insert"][] = []
    for (let i = offset; i < end; i++) {
      const ts = new Date(startMs + i * 1000).toISOString()
      const user = users[i % users.length]
      const ip = ips[i % ips.length]
      const source = sources[i % sources.length]
      const eventType = eventTypes[i % eventTypes.length]
      rows.push({
        id: `PERF-EVT-${String(i + 1).padStart(7, "0")}`,
        org: PERF_ORG,
        ts,
        source,
        event_type: eventType,
        username: user,
        ip,
        country: "IN",
        device: `laptop-${(i % 20) + 1}`,
        resource: eventType === "file_access" ? `/docs/report-${i % 200}.pdf` : null,
        status: eventType === "login_failed" ? "failure" : "success",
        raw_line: `${ts} ${source} ${eventType} user=${user} ip=${ip}`,
        batch: "initial",
        is_active: true,
        source_kind: "synthetic",
      })
    }
    const { error } = await supabase.from("log_events").upsert(rows, { onConflict: "org,id" })
    if (error) throw new Error(`log_events batch ${offset} failed: ${error.message}`)
    if ((end % 25_000) === 0 || end === eventCount) {
      console.log(`  log_events: ${end}/${eventCount}`)
    }
  }

  console.log(`Seeding ${alertCount} alerts...`)
  for (let offset = 0; offset < alertCount; offset += BATCH_SIZE) {
    const end = Math.min(offset + BATCH_SIZE, alertCount)
    const rows: Database["public"]["Tables"]["alerts"]["Insert"][] = []
    for (let i = offset; i < end; i++) {
      const ts = new Date(startMs + i * 35_000).toISOString()
      rows.push({
        id: `PERF-ALT-${String(i + 1).padStart(6, "0")}`,
        org: PERF_ORG,
        rule_id: `R${(i % 7) + 1}`,
        rule_name: `Perf Rule R${(i % 7) + 1}`,
        severity: severities[i % severities.length],
        confidence: 50 + (i % 50),
        mitre_id: "T1078",
        mitre_name: "Valid Accounts",
        username: users[i % users.length],
        ip: ips[i % ips.length],
        device: `laptop-${(i % 20) + 1}`,
        ts,
        mode: "demo",
      })
    }
    const { error } = await supabase.from("alerts").upsert(rows, { onConflict: "org,id" })
    if (error) throw new Error(`alerts batch ${offset} failed: ${error.message}`)
  }

  console.log(`Seeding ${incidentCount} incidents and links...`)
  const incRows: Database["public"]["Tables"]["incidents"]["Insert"][] = []
  const iaRows: Database["public"]["Tables"]["incident_alerts"]["Insert"][] = []
  for (let i = 0; i < incidentCount; i++) {
    const ts = new Date(startMs + i * 170_000).toISOString()
    const incId = `PERF-INC-${String(i + 1).padStart(5, "0")}`
    incRows.push({
      id: incId,
      org: PERF_ORG,
      title: `Perf Incident ${i + 1}: ${users[i % users.length]}`,
      severity: severities[i % severities.length],
      confidence: 55 + (i % 45),
      status: statuses[i % statuses.length],
      username: users[i % users.length],
      ips: [ips[i % ips.length]],
      devices: [`laptop-${(i % 20) + 1}`],
      started_at: ts,
      updated_at: ts,
      reopened_count: i % 5 === 0 ? 1 : 0,
      mode: "demo",
    })
    for (let j = 0; j < 5; j++) {
      const aIdx = (i * 5 + j) % alertCount
      iaRows.push({
        org: PERF_ORG,
        incident_id: incId,
        alert_id: `PERF-ALT-${String(aIdx + 1).padStart(6, "0")}`,
      })
    }
  }
  const { error: incErr } = await supabase.from("incidents").upsert(incRows, { onConflict: "org,id" })
  if (incErr) throw new Error(`incidents upsert failed: ${incErr.message}`)
  for (let offset = 0; offset < iaRows.length; offset += BATCH_SIZE) {
    const { error: iaErr } = await supabase
      .from("incident_alerts")
      .upsert(iaRows.slice(offset, offset + BATCH_SIZE), { onConflict: "org,incident_id,alert_id" })
    if (iaErr) throw new Error(`incident_alerts upsert failed: ${iaErr.message}`)
  }

  console.log(`Done seeding org='${PERF_ORG}'.`)
}

main().catch((err) => {
  console.error(err)
  process.exit(1)
})
