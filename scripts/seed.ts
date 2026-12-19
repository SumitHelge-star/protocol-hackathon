import "dotenv/config"
import { config } from "dotenv"
import { DEFAULT_ORG, getSupabaseServerClient } from "../lib/supabase/server"
import { resetDemoData, seedDemoData, seedTemplateData, TEMPLATE_ORG } from "../lib/db/demo"

config({ path: ".env.local", override: false })

async function main() {
  const mode = process.argv.includes("--reset") ? "reset" : "seed"
  const client = getSupabaseServerClient()
  if (!client) {
    console.error("Missing NEXT_PUBLIC_SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY in environment/.env.local")
    process.exit(1)
  }

  const tpl = await seedTemplateData(client)
  console.log(
    `[seed] Template org "${TEMPLATE_ORG}": ${tpl.initialCount} initial events + ${tpl.followUpTemplateCount} follow-up templates ready.`,
  )

  if (mode === "reset") {
    const res = await resetDemoData(client, DEFAULT_ORG)
    console.log(
      `[reset-demo] Reset org "${DEFAULT_ORG}" and re-seeded ${res.initialCount} initial events + ${res.followUpTemplateCount} inactive follow-up templates.`,
    )
  } else {
    const res = await seedDemoData(client, DEFAULT_ORG)
    console.log(
      `[seed] Upserted ${res.initialCount} initial events + ${res.followUpTemplateCount} inactive follow-up templates for default org "${DEFAULT_ORG}".`,
    )
  }
}

main().catch((err) => {
  console.error("[seed] Failed:", err)
  process.exit(1)
})
