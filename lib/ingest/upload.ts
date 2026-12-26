import { z } from "zod"
import { formatRawLine } from "@/lib/data"
import type { EventType, LogEvent, LogSource } from "@/lib/types"
import { redactSecretsInText } from "./secrets"
import type { IngestParseResult, RejectedRow } from "./types"

function stableHashHex(input: string): string {
  let h1 = 0x811c9dc5
  let h2 = 0x9e3779b9
  for (let i = 0; i < input.length; i++) {
    const c = input.charCodeAt(i)
    h1 = Math.imul(h1 ^ c, 0x01000193)
    h2 = Math.imul(h2 ^ (c + i), 0x85ebca6b)
  }
  return (h1 >>> 0).toString(16).padStart(8, "0") + (h2 >>> 0).toString(16).padStart(8, "0")
}

export const MAX_UPLOAD_BYTES = 5 * 1024 * 1024 // 5 MB
export const MAX_UPLOAD_ROWS = 10_000

const VALID_EVENT_TYPES = [
  "login_failed",
  "login_success",
  "file_access",
  "mfa_device_registered",
  "session_revoked",
  "git_push",
  "git_ref_deleted",
  "git_ref_created",
  "collaborator_added",
  "repo_made_public",
  "github_other",
] as const

const VALID_SOURCES = ["auth", "vpn", "fileserver", "mfa", "github", "upload"] as const

const uploadRowSchema = z.object({
  timestamp: z.string().trim().refine((s) => !Number.isNaN(Date.parse(s)), "Invalid timestamp"),
  user: z.string().trim().min(1, "Missing user"),
  event_type: z.enum(VALID_EVENT_TYPES),
  ip: z
    .string()
    .trim()
    .optional()
    .nullable()
    .transform((v) => (v && v.length > 0 ? v : null)),
  country: z
    .string()
    .trim()
    .optional()
    .nullable()
    .transform((v) => (v && v.length > 0 ? v : null)),
  device: z
    .string()
    .trim()
    .optional()
    .nullable()
    .transform((v) => (v && v.length > 0 ? v : null)),
  resource: z
    .string()
    .trim()
    .optional()
    .nullable()
    .transform((v) => (v && v.length > 0 ? v : undefined)),
  status: z
    .string()
    .trim()
    .optional()
    .nullable()
    .transform((v) => (v && v.length > 0 ? v : "ok")),
  source: z
    .enum(VALID_SOURCES)
    .optional()
    .nullable()
    .transform((v) => v ?? undefined),
})

const DEFAULT_SOURCE_FOR: Record<EventType, LogSource> = {
  login_failed: "auth",
  login_success: "auth",
  file_access: "fileserver",
  mfa_device_registered: "mfa",
  session_revoked: "auth",
  git_push: "github",
  git_ref_deleted: "github",
  git_ref_created: "github",
  collaborator_added: "github",
  repo_made_public: "github",
  github_other: "github",
}

function parseCsvLine(line: string): string[] {
  const fields: string[] = []
  let current = ""
  let inQuotes = false
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]
    if (inQuotes) {
      if (ch === '"' && line[i + 1] === '"') {
        current += '"'
        i++
      } else if (ch === '"') {
        inQuotes = false
      } else {
        current += ch
      }
    } else if (ch === '"') {
      inQuotes = true
    } else if (ch === ",") {
      fields.push(current)
      current = ""
    } else {
      current += ch
    }
  }
  fields.push(current)
  return fields.map((f) => f.trim())
}

function parseCsvText(content: string): { rows: Array<Record<string, unknown>>; error?: string } {
  const lines = content
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0)
  if (lines.length === 0) return { rows: [], error: "CSV file is empty" }

  const headers = parseCsvLine(lines[0]).map((h) => h.toLowerCase())
  if (!headers.includes("timestamp") && !headers.includes("ts")) {
    return { rows: [], error: "CSV header must include 'timestamp' (or 'ts') column" }
  }
  if (!headers.includes("user") && !headers.includes("username")) {
    return { rows: [], error: "CSV header must include 'user' (or 'username') column" }
  }

  const rows: Array<Record<string, unknown>> = []
  for (let i = 1; i < lines.length; i++) {
    const cols = parseCsvLine(lines[i])
    const obj: Record<string, unknown> = {}
    headers.forEach((h, idx) => {
      obj[h] = cols[idx] ?? ""
    })
    rows.push(obj)
  }
  return { rows }
}

function normalizeRowKeys(raw: Record<string, unknown>): Record<string, unknown> {
  return {
    timestamp: raw.timestamp ?? raw.ts,
    user: raw.user ?? raw.username,
    event_type: raw.event_type ?? raw.eventType,
    ip: raw.ip ?? null,
    country: raw.country ?? null,
    device: raw.device ?? null,
    resource: raw.resource ?? null,
    status: raw.status ?? "ok",
    source: raw.source ?? null,
  }
}

export class UploadValidationError extends Error {
  status: number
  constructor(message: string, status = 400) {
    super(message)
    this.status = status
  }
}

export function parseUploadLogs(content: string, filename = "upload.json"): IngestParseResult {
  const byteLength = Buffer.byteLength(content, "utf8")
  if (byteLength > MAX_UPLOAD_BYTES) {
    throw new UploadValidationError(`File exceeds maximum size of ${MAX_UPLOAD_BYTES / (1024 * 1024)} MB`, 413)
  }

  const trimmed = content.trim()
  if (!trimmed) {
    throw new UploadValidationError("Uploaded file is empty", 400)
  }

  let rawObjects: unknown[]
  const lower = filename.toLowerCase()

  if (lower.endsWith(".csv") || (!trimmed.startsWith("[") && !trimmed.startsWith("{"))) {
    const csv = parseCsvText(trimmed)
    if (csv.error) throw new UploadValidationError(csv.error, 400)
    rawObjects = csv.rows
  } else if (trimmed.startsWith("[")) {
    let parsed: unknown
    try {
      parsed = JSON.parse(trimmed)
    } catch {
      throw new UploadValidationError("Invalid JSON array", 400)
    }
    if (!Array.isArray(parsed)) {
      throw new UploadValidationError("JSON root must be an array of log objects", 400)
    }
    rawObjects = parsed
  } else {
    // NDJSON
    const lines = trimmed.split(/\r?\n/).filter((l) => l.trim().length > 0)
    rawObjects = lines.map((line, i) => {
      try {
        return JSON.parse(line)
      } catch {
        return { __ndjsonParseError: `Invalid JSON at line ${i + 1}`, __raw: line }
      }
    })
  }

  if (rawObjects.length > MAX_UPLOAD_ROWS) {
    throw new UploadValidationError(`Upload exceeds maximum row limit of ${MAX_UPLOAD_ROWS}`, 413)
  }

  const events: LogEvent[] = []
  const rejected: RejectedRow[] = []

  rawObjects.forEach((item, index) => {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      rejected.push({ index, reason: "Row must be an object" })
      return
    }
    const obj = item as Record<string, unknown>
    if (typeof obj.__ndjsonParseError === "string") {
      rejected.push({
        index,
        reason: obj.__ndjsonParseError,
        rawPreview: String(obj.__raw ?? "").slice(0, 120),
      })
      return
    }

    const normalizedInput = normalizeRowKeys(obj)
    const parsed = uploadRowSchema.safeParse(normalizedInput)
    if (!parsed.success) {
      rejected.push({
        index,
        reason: parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; "),
        rawPreview: JSON.stringify(item).slice(0, 120),
      })
      return
    }

    const r = parsed.data
    const timestamp = new Date(r.timestamp).toISOString().replace(".000Z", "Z")
    const canonical = JSON.stringify([
      timestamp,
      r.user,
      r.event_type,
      r.ip,
      r.country,
      r.device,
      r.resource ?? null,
      r.status,
    ])
    const hash = stableHashHex(canonical)
    const externalId = `upload:${hash}`
    const id = `EVT-UP-${hash.slice(0, 12).toUpperCase()}`
    const source: LogSource = r.source ?? DEFAULT_SOURCE_FOR[r.event_type] ?? "upload"
    const safeStatus = redactSecretsInText(r.status)

    const base: Omit<LogEvent, "rawLine"> = {
      id,
      timestamp,
      source,
      sourceKind: "upload",
      externalId,
      eventType: r.event_type,
      user: r.user,
      ip: r.ip,
      country: r.country,
      device: r.device,
      resource: r.resource,
      status: safeStatus,
      ingestedAt: new Date().toISOString().replace(".000Z", "Z"),
      rawPayload: {
        timestamp,
        user: r.user,
        event_type: r.event_type,
        ip: r.ip,
        country: r.country,
        device: r.device,
        resource: r.resource ?? null,
        status: safeStatus,
      },
    }

    events.push({
      ...base,
      rawLine: formatRawLine(base),
    })
  })

  return { events, rejected }
}

export const SAMPLE_UPLOAD_CSV = [
  "timestamp,user,ip,country,device,event_type,resource,status",
  "2026-12-19T09:14:00Z,priya.sharma,185.220.101.47,Romania,unknown-linux,login_failed,,bad_password",
  "2026-12-19T09:14:20Z,priya.sharma,185.220.101.47,Romania,unknown-linux,login_failed,,bad_password",
  "2026-12-19T09:14:40Z,priya.sharma,185.220.101.47,Romania,unknown-linux,login_failed,,bad_password",
  "2026-12-19T09:15:00Z,priya.sharma,185.220.101.47,Romania,unknown-linux,login_failed,,bad_password",
  "2026-12-19T09:15:20Z,priya.sharma,185.220.101.47,Romania,unknown-linux,login_failed,,bad_password",
  "2026-12-19T09:16:00Z,priya.sharma,185.220.101.47,Romania,unknown-linux,login_success,,ok",
  "2026-12-19T09:20:00Z,priya.sharma,185.220.101.47,Romania,unknown-linux,file_access,/finance/payroll_2026.xlsx,2841190",
].join("\n")

export const SAMPLE_UPLOAD_JSON = JSON.stringify(
  [
    {
      timestamp: "2026-12-19T09:14:00Z",
      user: "priya.sharma",
      ip: "185.220.101.47",
      country: "Romania",
      device: "unknown-linux",
      event_type: "login_failed",
      resource: "",
      status: "bad_password",
    },
    {
      timestamp: "2026-12-19T09:16:00Z",
      user: "priya.sharma",
      ip: "185.220.101.47",
      country: "Romania",
      device: "unknown-linux",
      event_type: "login_success",
      resource: "",
      status: "ok",
    },
  ],
  null,
  2,
)
