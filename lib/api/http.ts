import { NextRequest, NextResponse } from "next/server"
import { z, ZodError } from "zod"
import { ServiceError } from "@/lib/db/service"
import { DEFAULT_ORG, getSupabaseServerClient, type TypedSupabaseClient } from "@/lib/supabase/server"

export const DEMO_SESSION_HEADER = "x-demo-session"

export const demoSessionSchema = z
  .string()
  .trim()
  .min(8, "x-demo-session must be at least 8 characters")
  .max(64, "x-demo-session must be at most 64 characters")
  .regex(/^demo-[a-zA-Z0-9_-]+$/, "x-demo-session must match demo-<id> using alphanumeric, '-' or '_' characters")

export function resolveSessionOrg(
  request?: NextRequest | Request,
  options: { required?: boolean } = {},
): string {
  const raw = request?.headers.get(DEMO_SESSION_HEADER)
  if (raw === null || raw === undefined || raw.trim() === "") {
    if (options.required) {
      throw new ServiceError(`Missing required ${DEMO_SESSION_HEADER} header`, 400)
    }
    return DEFAULT_ORG
  }
  const parsed = demoSessionSchema.safeParse(raw)
  if (!parsed.success) {
    throw new ServiceError(
      parsed.error.issues[0]?.message ?? `Invalid ${DEMO_SESSION_HEADER} header`,
      400,
    )
  }
  return parsed.data
}

export function requireSupabase(
  request?: NextRequest | Request,
  options: { requiredSession?: boolean } = {},
): { client: TypedSupabaseClient; org: string } {
  const org = resolveSessionOrg(request, { required: options.requiredSession })
  const client = getSupabaseServerClient()
  if (!client) {
    throw new ServiceError("Supabase environment variables are not configured", 503)
  }
  return { client, org }
}

export async function parseJsonBody<T>(
  request: NextRequest | Request,
  schema: z.ZodType<T>,
  options: { allowEmpty?: boolean } = {},
): Promise<T> {
  const text = await request.text()
  const trimmed = text.trim()
  if (!trimmed) {
    return schema.parse(options.allowEmpty ? undefined : {})
  }
  const raw = JSON.parse(trimmed)
  return schema.parse(raw)
}

export function handleApiError(err: unknown) {
  if (err instanceof SyntaxError) {
    return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 })
  }
  if (err instanceof ZodError) {
    return NextResponse.json(
      { error: "Invalid request payload", issues: err.flatten() },
      { status: 400 },
    )
  }
  if (err instanceof ServiceError) {
    return NextResponse.json(
      { error: err.message, localMode: err.status === 503 || err.status >= 500 },
      { status: err.status },
    )
  }
  const message = err instanceof Error ? err.message : "Internal server error"
  return NextResponse.json({ error: message, localMode: true }, { status: 500 })
}
