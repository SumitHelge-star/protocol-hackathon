import type { TypedSupabaseClient } from "@/lib/supabase/server"

type Row = Record<string, unknown>

interface QueryOp {
  table: string
  action: "select" | "insert" | "upsert" | "update" | "delete"
  payload?: Row | Row[]
  onConflict?: string
  filters: Array<(row: Row) => boolean>
  orders: Array<{ column: string; ascending: boolean }>
  rangeBounds?: [number, number]
  limitCount?: number
  wantCount?: boolean
  headOnly?: boolean
  returnSingle?: "single" | "maybeSingle" | "many"
}

export class InMemorySupabaseMock {
  tables: Record<string, Row[]> = {
    log_events: [],
    alerts: [],
    alert_events: [],
    incidents: [],
    incident_alerts: [],
    findings: [],
    finding_events: [],
    response_actions: [],
    audit_log: [],
    verification_runs: [],
    ai_investigations: [],
    analyst_feedback: [],
    agent_memories: [],
    org_preferences: [],
    decision_outcomes: [],
    demo_sessions: [],
    ingest_sources: [],
    rate_limits: [],
  }
  private auditSeq = 1
  private rateCounts = new Map<string, number>()

  from(table: string) {
    return new MockQueryBuilder(this, table)
  }

  rpc(fn: string, args: Record<string, unknown>) {
    if (fn === "increment_rate_limit") {
      const key = String(args.p_key ?? "")
      const windowSec = Math.max(1, Number(args.p_window_seconds ?? 60))
      const bucket = Math.floor(Date.now() / (windowSec * 1000))
      const fullKey = `${key}:${bucket}`
      const next = (this.rateCounts.get(fullKey) ?? 0) + 1
      this.rateCounts.set(fullKey, next)
      return Promise.resolve({ data: next, error: null })
    }
    return Promise.resolve({ data: null, error: { message: `RPC ${fn} not mocked` } })
  }

  asClient(): TypedSupabaseClient {
    return this as unknown as TypedSupabaseClient
  }

  execute(op: QueryOp): { data: Row[] | Row | null; error: null | { message: string }; count?: number } {
    const rows = this.tables[op.table]
    if (!rows) {
      return { data: null, error: { message: `Unknown table ${op.table}` } }
    }

    const applyFilters = (list: Row[]) => list.filter((r) => op.filters.every((fn) => fn(r)))
    const applySort = (list: Row[]) => {
      if (op.orders.length === 0) return list
      return [...list].sort((a, b) => {
        for (const o of op.orders) {
          const av = a[o.column]
          const bv = b[o.column]
          const cmp =
            typeof av === "number" && typeof bv === "number"
              ? av - bv
              : String(av ?? "").localeCompare(String(bv ?? ""))
          if (cmp !== 0) return o.ascending ? cmp : -cmp
        }
        return 0
      })
    }

    const recordTriggerAudit = (table: string, kind: "INSERT" | "UPDATE", prev: Row | null, next: Row) => {
      if (kind === "UPDATE" && prev && prev.status === next.status) return
      if (table === "incidents") {
        this.tables.audit_log.push({
          id: this.auditSeq++,
          org: next.org ?? "acme-corp",
          ts: next.updated_at ?? new Date().toISOString(),
          actor: "triageiq",
          action: kind === "INSERT" ? "incident_created" : "incident_status_changed",
          entity_type: "incident",
          entity_id: next.id,
          incident_id: next.id,
          action_id: null,
          details: {
            what:
              kind === "INSERT"
                ? `Incident created: ${next.title} (${next.severity}, ${next.confidence}% confidence) [${next.status}]`
                : `Incident status changed from ${prev?.status} to ${next.status}`,
          },
        })
      } else if (table === "response_actions") {
        this.tables.audit_log.push({
          id: this.auditSeq++,
          org: next.org ?? "acme-corp",
          ts: next.executed_at ?? next.decided_at ?? next.requested_at ?? new Date().toISOString(),
          actor: next.decided_by ?? "triageiq",
          action: kind === "INSERT" ? "action_proposed" : "action_status_changed",
          entity_type: "response_action",
          entity_id: next.id,
          incident_id: next.incident_id,
          action_id: next.id,
          details: {
            what:
              kind === "INSERT"
                ? `Recommended action proposed: ${next.title}`
                : `Action ${next.title} transitioned from ${prev?.status} to ${next.status}`,
          },
        })
      }
    }

    if (op.action === "select") {
      const matched = applySort(applyFilters(rows))
      const total = matched.length
      let sliced = matched
      if (op.rangeBounds) {
        sliced = matched.slice(op.rangeBounds[0], op.rangeBounds[1] + 1)
      } else if (op.limitCount !== undefined) {
        sliced = matched.slice(0, op.limitCount)
      }
      if (op.headOnly) {
        return { data: null, error: null, count: total }
      }
      if (op.returnSingle === "maybeSingle") {
        return { data: sliced[0] ? { ...sliced[0] } : null, error: null, count: total }
      }
      if (op.returnSingle === "single") {
        if (!sliced[0]) return { data: null, error: { message: "No row found" } }
        return { data: { ...sliced[0] }, error: null, count: total }
      }
      return { data: sliced.map((r) => ({ ...r })), error: null, count: total }
    }

    if (op.action === "insert" || op.action === "upsert") {
      const items = Array.isArray(op.payload) ? op.payload : op.payload ? [op.payload] : []
      const keys = (op.onConflict ?? "id").split(",").map((k) => k.trim())
      const written: Row[] = []

      for (const rawItem of items) {
        const defaults: Row =
          op.table === "log_events"
            ? { source_kind: "synthetic" }
            : op.table === "alerts" || op.table === "incidents" || op.table === "response_actions"
              ? { mode: "demo" }
              : {}
        const item: Row = {
          created_at: new Date().toISOString(),
          ...defaults,
          ...rawItem,
        }
        if (op.table === "audit_log" && item.id === undefined) {
          item.id = this.auditSeq++
        }
        const idx =
          op.action === "upsert"
            ? rows.findIndex((existing) =>
                keys.every((k) => {
                  if (k === "external_id" && (item[k] === null || item[k] === undefined)) {
                    return false
                  }
                  return existing[k] === item[k]
                }),
              )
            : -1
        if (idx >= 0) {
          const prev = { ...rows[idx] }
          const merged = { ...prev, ...item }
          rows[idx] = merged
          recordTriggerAudit(op.table, "UPDATE", prev, merged)
          written.push({ ...merged })
        } else {
          rows.push(item)
          recordTriggerAudit(op.table, "INSERT", null, item)
          written.push({ ...item })
        }
      }

      if (op.returnSingle === "single") return { data: written[0] ?? null, error: null }
      if (op.returnSingle === "maybeSingle") return { data: written[0] ?? null, error: null }
      return { data: written, error: null }
    }

    if (op.action === "update") {
      const patch = (op.payload ?? {}) as Row
      const updated: Row[] = []
      for (let i = 0; i < rows.length; i++) {
        if (op.filters.every((fn) => fn(rows[i]))) {
          const prev = { ...rows[i] }
          const next = { ...prev, ...patch }
          rows[i] = next
          recordTriggerAudit(op.table, "UPDATE", prev, next)
          updated.push({ ...next })
        }
      }
      if (op.returnSingle === "maybeSingle") return { data: updated[0] ?? null, error: null }
      if (op.returnSingle === "single") {
        if (!updated[0]) return { data: null, error: { message: "No row updated" } }
        return { data: updated[0], error: null }
      }
      return { data: updated, error: null }
    }

    if (op.action === "delete") {
      const kept: Row[] = []
      const removed: Row[] = []
      for (const r of rows) {
        if (op.filters.every((fn) => fn(r))) removed.push(r)
        else kept.push(r)
      }
      this.tables[op.table] = kept
      return { data: removed, error: null }
    }

    return { data: null, error: null }
  }
}

class MockQueryBuilder {
  private op: QueryOp
  constructor(
    private db: InMemorySupabaseMock,
    table: string,
  ) {
    this.op = {
      table,
      action: "select",
      filters: [],
      orders: [],
    }
  }

  select(_cols?: string, opts?: { count?: string; head?: boolean }) {
    if (opts?.count) this.op.wantCount = true
    if (opts?.head) this.op.headOnly = true
    return this
  }

  insert(payload: Row | Row[]) {
    this.op.action = "insert"
    this.op.payload = payload
    return this
  }

  upsert(payload: Row | Row[], opts?: { onConflict?: string }) {
    this.op.action = "upsert"
    this.op.payload = payload
    this.op.onConflict = opts?.onConflict
    return this
  }

  update(payload: Row) {
    this.op.action = "update"
    this.op.payload = payload
    return this
  }

  delete() {
    this.op.action = "delete"
    return this
  }

  eq(col: string, val: unknown) {
    this.op.filters.push((r) => r[col] === val)
    return this
  }

  in(col: string, vals: unknown[]) {
    const set = new Set(vals)
    this.op.filters.push((r) => set.has(r[col]))
    return this
  }

  neq(col: string, val: unknown) {
    this.op.filters.push((r) => r[col] !== val)
    return this
  }

  gte(col: string, val: string) {
    this.op.filters.push((r) => String(r[col] ?? "") >= val)
    return this
  }

  gt(col: string, val: string) {
    this.op.filters.push((r) => String(r[col] ?? "") > val)
    return this
  }

  lte(col: string, val: string) {
    this.op.filters.push((r) => String(r[col] ?? "") <= val)
    return this
  }

  not(col: string, opName: string, val: unknown) {
    if (opName === "is" && val === null) {
      this.op.filters.push((r) => r[col] !== null && r[col] !== undefined)
    }
    return this
  }

  order(col: string, opts?: { ascending?: boolean }) {
    this.op.orders.push({ column: col, ascending: opts?.ascending ?? true })
    return this
  }

  range(from: number, to: number) {
    this.op.rangeBounds = [from, to]
    return this
  }

  limit(n: number) {
    this.op.limitCount = n
    return this
  }

  maybeSingle() {
    this.op.returnSingle = "maybeSingle"
    return this.toPromise()
  }

  single() {
    this.op.returnSingle = "single"
    return this.toPromise()
  }

  then<TResult1 = unknown, TResult2 = never>(
    onfulfilled?: ((value: unknown) => TResult1 | PromiseLike<TResult1>) | null,
    onrejected?: ((reason: unknown) => TResult2 | PromiseLike<TResult2>) | null,
  ) {
    return this.toPromise().then(onfulfilled, onrejected)
  }

  private toPromise() {
    return Promise.resolve(this.db.execute(this.op))
  }
}
