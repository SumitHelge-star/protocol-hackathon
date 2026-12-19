import "dotenv/config"
import { config } from "dotenv"
import { getSupabaseServerClient } from "../lib/supabase/server"

config({ path: ".env.local", override: false })

async function main() {
  const client = getSupabaseServerClient()
  if (!client) {
    console.error("Missing NEXT_PUBLIC_SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY in environment/.env.local")
    process.exit(1)
  }

  const hoursArg = Number(process.argv[2] ?? "24")
  const hours = Number.isFinite(hoursArg) && hoursArg > 0 ? hoursArg : 24
  const { data, error } = await client.rpc("cleanup_old_demo_sessions", {
    max_age: `${hours} hours`,
  })
  if (error) throw error
  console.log(`[cleanup-sessions] Deleted ${data ?? 0} demo session(s) older than ${hours}h.`)
}

main().catch((err) => {
  console.error("[cleanup-sessions] Failed:", err)
  process.exit(1)
})
