import { NextRequest, NextResponse } from "next/server"
import { handleApiError, requireSupabase } from "@/lib/api/http"
import { checkLiveGate, enforceDurableRateLimit } from "@/lib/api/security"
import { insertAuditEntry } from "@/lib/db/audit"
import { upsertLiveEvents } from "@/lib/db/events"
import { upsertIngestSource } from "@/lib/db/sources"
import { MAX_UPLOAD_BYTES, parseUploadLogs, UploadValidationError } from "@/lib/ingest/upload"

export async function POST(request: NextRequest) {
  try {
    const gate = checkLiveGate(request)
    if (gate) return gate

    const { client, org } = requireSupabase(request, { requiredSession: true })

    const limited = await enforceDurableRateLimit({
      client,
      routeGroup: "upload",
      sessionOrg: org,
      request,
      maxRequests: 30,
      windowSeconds: 60,
      failMode: "closed",
    })
    if (limited) return limited

    const contentType = request.headers.get("content-type") ?? ""
    if (!contentType.includes("multipart/form-data")) {
      return NextResponse.json({ error: "Expected multipart/form-data with a file field" }, { status: 400 })
    }

    const contentLength = Number(request.headers.get("content-length") ?? "0")
    if (contentLength > MAX_UPLOAD_BYTES + 16_384) {
      return NextResponse.json({ error: `Upload exceeds ${MAX_UPLOAD_BYTES} byte limit` }, { status: 413 })
    }

    const formData = await request.formData()
    const file = formData.get("file")
    if (!(file instanceof File)) {
      return NextResponse.json({ error: "Missing uploaded file under field 'file'" }, { status: 400 })
    }
    if (file.size === 0) {
      return NextResponse.json({ error: "Uploaded file is empty" }, { status: 400 })
    }
    if (file.size > MAX_UPLOAD_BYTES) {
      return NextResponse.json({ error: `File size exceeds ${MAX_UPLOAD_BYTES} bytes (5 MB)` }, { status: 413 })
    }

    const text = await file.text()
    const parsed = parseUploadLogs(text, file.name)

    const { accepted, duplicate } = await upsertLiveEvents(client, org, parsed.events, "upload", "live")
    const nowIso = new Date().toISOString().replace(".000Z", "Z")

    await client
      .from("demo_sessions")
      .upsert({ org, last_seen_at: nowIso }, { onConflict: "org" })

    await upsertIngestSource(client, org, {
      id: "SRC-UPLOAD",
      kind: "upload",
      label: file.name.slice(0, 120),
      config: {
        lastFilename: file.name.slice(0, 120),
        lastAccepted: accepted,
        lastDuplicate: duplicate,
        lastRejected: parsed.rejected.length,
      },
      lastPolledAt: nowIso,
      status: "active",
    })

    if (accepted > 0) {
      await insertAuditEntry(client, org, {
        ts: nowIso,
        actor: "analyst",
        action: "live_upload_ingested",
        entityType: "ingest_source",
        entityId: "SRC-UPLOAD",
        what: `Uploaded ${file.name.slice(0, 80)}: ${accepted} new event(s), ${duplicate} duplicate(s), ${parsed.rejected.length} rejected.`,
        extra: { accepted, duplicate, rejected: parsed.rejected.length },
      })
    }

    return NextResponse.json({
      ok: true,
      filename: file.name,
      accepted,
      duplicate,
      rejectedCount: parsed.rejected.length,
      rejected: parsed.rejected.slice(0, 50),
    })
  } catch (err) {
    if (err instanceof UploadValidationError) {
      return NextResponse.json({ error: err.message }, { status: err.status })
    }
    return handleApiError(err)
  }
}
