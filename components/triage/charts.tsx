"use client"

import { Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { SEVERITY_ORDER } from "@/lib/correlation"
import { useDemo } from "@/lib/store"
import type { Severity } from "@/lib/types"

const SEVERITY_COLOR: Record<Severity, string> = {
  Critical: "var(--sev-critical)",
  High: "var(--sev-high)",
  Medium: "var(--sev-medium)",
  Low: "var(--sev-low)",
}

const tooltipStyle = {
  background: "var(--popover)",
  border: "1px solid var(--border)",
  borderRadius: 6,
  fontSize: 12,
  color: "var(--popover-foreground)",
}

export function SeverityChart() {
  const alerts = useDemo((s) => s.alerts)
  const data = SEVERITY_ORDER.map((sev) => ({ name: sev, value: alerts.filter((a) => a.severity === sev).length }))
  const total = alerts.length

  return (
    <Card className="gap-3">
      <CardHeader>
        <CardTitle className="text-sm">Alerts by severity</CardTitle>
        <CardDescription>Across all detection rules</CardDescription>
      </CardHeader>
      <CardContent className="flex items-center gap-4">
        <div className="relative size-32 shrink-0" role="img" aria-label={`Severity breakdown: ${data.map((d) => `${d.value} ${d.name}`).join(", ")}`}>
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie
                data={total ? data : [{ name: "None", value: 1 }]}
                dataKey="value"
                innerRadius={42}
                outerRadius={60}
                paddingAngle={total ? 3 : 0}
                stroke="none"
                isAnimationActive={false}
              >
                {(total ? data : [{ name: "None" }]).map((d) => (
                  <Cell key={d.name} fill={total ? SEVERITY_COLOR[d.name as Severity] : "var(--muted)"} />
                ))}
              </Pie>
            </PieChart>
          </ResponsiveContainer>
          <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
            <span className="font-mono text-xl font-medium">{total}</span>
            <span className="text-[11px] text-muted-foreground">alerts</span>
          </div>
        </div>
        <ul className="flex flex-1 flex-col gap-2 text-sm">
          {data.map((d) => (
            <li key={d.name} className="flex items-center gap-2">
              <span className="size-2.5 rounded-sm" style={{ background: SEVERITY_COLOR[d.name] }} aria-hidden="true" />
              <span className="text-muted-foreground">{d.name}</span>
              <span className="ml-auto font-mono tabular-nums">{d.value}</span>
            </li>
          ))}
        </ul>
      </CardContent>
    </Card>
  )
}

const BUCKET_MS = 5 * 60 * 1000

export function TrendChart() {
  const events = useDemo((s) => s.events)
  const appMode = useDemo((s) => s.appMode)

  const buckets = new Map<number, { other: number; failed: number }>()
  if (appMode === "demo") {
    const start = new Date("2026-12-19T08:00:00Z").getTime()
    const maxEventTs = Math.max(start, ...events.map((e) => new Date(e.timestamp).getTime()).filter(Number.isFinite))
    const end = Math.min(Math.max(new Date("2026-12-19T10:00:00Z").getTime(), maxEventTs), start + 6 * 3600 * 1000)
    for (let t = start; t < end; t += BUCKET_MS) buckets.set(t, { other: 0, failed: 0 })
    for (const e of events) {
      const t = new Date(e.timestamp).getTime()
      if (!Number.isFinite(t)) continue
      const key = start + Math.floor((t - start) / BUCKET_MS) * BUCKET_MS
      const b = buckets.get(key) ?? { other: 0, failed: 0 }
      if (e.eventType === "login_failed") b.failed++
      else b.other++
      buckets.set(key, b)
    }
  } else if (events.length > 0) {
    const times = events.map((e) => new Date(e.timestamp).getTime()).filter(Number.isFinite)
    const minTs = Math.min(...times)
    const maxTs = Math.max(...times)
    const span = maxTs - minTs
    const bucketSize = span > 4 * 3600 * 1000 ? Math.max(BUCKET_MS, Math.ceil(span / 24)) : BUCKET_MS
    const anchor = Math.floor(minTs / bucketSize) * bucketSize
    for (let t = anchor; t <= maxTs; t += bucketSize) buckets.set(t, { other: 0, failed: 0 })
    for (const e of events) {
      const t = new Date(e.timestamp).getTime()
      if (!Number.isFinite(t)) continue
      const key = anchor + Math.floor((t - anchor) / bucketSize) * bucketSize
      const b = buckets.get(key) ?? { other: 0, failed: 0 }
      if (e.eventType === "login_failed") b.failed++
      else b.other++
      buckets.set(key, b)
    }
  }
  const data = [...buckets.entries()].map(([t, v]) => ({ time: new Date(t).toISOString().slice(11, 16), ...v }))

  return (
    <Card className="gap-3">
      <CardHeader>
        <CardTitle className="text-sm">Event trend</CardTitle>
        <CardDescription className="flex items-center gap-3">
          <span>Events per 5 min (UTC)</span>
          <span className="flex items-center gap-1.5">
            <span className="size-2.5 rounded-sm bg-sev-high" aria-hidden="true" />
            Failed logins
          </span>
          <span className="flex items-center gap-1.5">
            <span className="size-2.5 rounded-sm bg-muted-foreground/40" aria-hidden="true" />
            Other
          </span>
        </CardDescription>
      </CardHeader>
      <CardContent className="h-36">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data} margin={{ top: 4, right: 4, left: -24, bottom: 0 }}>
            <CartesianGrid vertical={false} stroke="var(--border)" />
            <XAxis dataKey="time" tick={{ fill: "var(--muted-foreground)", fontSize: 10 }} tickLine={false} axisLine={false} interval={3} />
            <YAxis allowDecimals={false} tick={{ fill: "var(--muted-foreground)", fontSize: 10 }} tickLine={false} axisLine={false} />
            <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "var(--muted)", opacity: 0.4 }} />
            <Bar dataKey="other" name="Other" stackId="a" fill="var(--muted-foreground)" fillOpacity={0.4} isAnimationActive={false} />
            <Bar dataKey="failed" name="Failed logins" stackId="a" fill="var(--sev-high)" radius={[2, 2, 0, 0]} isAnimationActive={false} />
          </BarChart>
        </ResponsiveContainer>
      </CardContent>
    </Card>
  )
}
