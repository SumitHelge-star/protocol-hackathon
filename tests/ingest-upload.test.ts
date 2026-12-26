import { describe, expect, it } from "vitest"
import { runDetection } from "@/lib/detection"
import {
  MAX_UPLOAD_BYTES,
  MAX_UPLOAD_ROWS,
  parseUploadLogs,
  SAMPLE_UPLOAD_CSV,
  SAMPLE_UPLOAD_JSON,
  UploadValidationError,
} from "@/lib/ingest/upload"

describe("Upload ingestion adapter", () => {
  it("parses CSV, JSON array, and NDJSON log formats", () => {
    const csvRes = parseUploadLogs(SAMPLE_UPLOAD_CSV, "auth.csv")
    expect(csvRes.rejected).toHaveLength(0)
    expect(csvRes.events).toHaveLength(7)
    expect(csvRes.events[0].sourceKind).toBe("upload")

    const jsonRes = parseUploadLogs(SAMPLE_UPLOAD_JSON, "auth.json")
    expect(jsonRes.rejected).toHaveLength(0)
    expect(jsonRes.events).toHaveLength(2)

    const ndjson = JSON.parse(SAMPLE_UPLOAD_JSON)
      .map((row: unknown) => JSON.stringify(row))
      .join("\n")
    const ndjsonRes = parseUploadLogs(ndjson, "auth.ndjson")
    expect(ndjsonRes.rejected).toHaveLength(0)
    expect(ndjsonRes.events).toHaveLength(2)
  })

  it("quarantines malformed CSV/NDJSON rows while accepting valid rows", () => {
    const mixedCsv = [
      "timestamp,user,ip,country,device,event_type,resource,status",
      "2026-12-19T12:00:00Z,bob,10.0.0.5,US,mac-01,login_failed,,failed",
      "not-a-timestamp,bob,10.0.0.5,US,mac-01,login_failed,,failed",
      "2026-12-19T12:01:00Z,,10.0.0.5,US,mac-01,login_success,,success",
      "2026-12-19T12:02:00Z,bob,10.0.0.5,US,mac-01,login_success,,success",
    ].join("\n")

    const res = parseUploadLogs(mixedCsv, "mixed.csv")
    expect(res.events).toHaveLength(2)
    expect(res.rejected).toHaveLength(2)
  })

  it("enforces 5 MB byte limit and 10,000 row limit with 413 status", () => {
    const bigPayload = "a".repeat(MAX_UPLOAD_BYTES + 10)
    expect(() => parseUploadLogs(bigPayload, "big.json")).toThrowError(UploadValidationError)
    try {
      parseUploadLogs(bigPayload, "big.json")
    } catch (err) {
      expect((err as UploadValidationError).status).toBe(413)
    }

    const header = "timestamp,user,ip,country,device,event_type,resource,status"
    const row = "2026-12-19T12:00:00Z,alice,10.0.0.1,US,dev-1,login_success,,success"
    const tooManyRows = [header, ...Array.from({ length: MAX_UPLOAD_ROWS + 1 }, () => row)].join("\n")
    try {
      parseUploadLogs(tooManyRows, "many.csv")
      expect.unreachable("Expected 413 error")
    } catch (err) {
      expect(err).toBeInstanceOf(UploadValidationError)
      expect((err as UploadValidationError).status).toBe(413)
    }
  })

  it("runs auth detection rules R1-R4 on uploaded auth CSV logs", () => {
    const csvWithMfa = `${SAMPLE_UPLOAD_CSV.trim()}\n2026-12-19T09:18:00Z,priya.sharma,185.220.101.47,Romania,unknown-linux,mfa_device_registered,TOTP-rogue,ok`
    const parsed = parseUploadLogs(csvWithMfa, "attack.csv")
    const alerts = runDetection(parsed.events, {})
    const rules = new Set(alerts.map((a) => a.ruleId))
    expect(rules.has("R1")).toBe(true)
    expect(rules.has("R3")).toBe(true)
    expect(rules.has("R4")).toBe(true)
  })
})
