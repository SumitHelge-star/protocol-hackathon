-- 008_perf_optimization.sql
-- Justified composite, partial, and keyset indexes plus SQL dashboard aggregation RPC.
-- Target queries verified via EXPLAIN (ANALYZE, BUFFERS) on perf-bench-200k
-- (200,000 log_events, 5,000 alerts, 1,000 incidents, 5,000 incident_alerts, 5,000 audit_log).

CREATE INDEX IF NOT EXISTS idx_log_events_active_org_src_ts_id
  ON public.log_events (org, source_kind, ts, id)
  WHERE is_active = true;

CREATE INDEX IF NOT EXISTS idx_log_events_active_org_user_ts_id
  ON public.log_events (org, source_kind, username, ts, id)
  WHERE is_active = true;

CREATE INDEX IF NOT EXISTS idx_log_events_active_org_ip_ts_id
  ON public.log_events (org, ip, ts, id)
  WHERE is_active = true;

CREATE INDEX IF NOT EXISTS idx_incidents_org_mode_sev_started
  ON public.incidents (org, mode, severity, started_at DESC, id);

CREATE INDEX IF NOT EXISTS idx_audit_log_org_ts_id_desc
  ON public.audit_log (org, ts DESC, id DESC);

-- Server-side dashboard aggregation using Postgres date_bin() without materializing raw rows.
CREATE OR REPLACE FUNCTION public.get_dashboard_stats(
  p_org text,
  p_mode text DEFAULT 'demo'
)
RETURNS jsonb
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = ''
AS $$
  SELECT jsonb_build_object(
    'totalEvents', coalesce(ev.total_events, 0),
    'failedLogins', coalesce(ev.failed_logins, 0),
    'activeAlerts', coalesce(inc.active_alerts, 0),
    'totalAlerts', coalesce(al.total_alerts, 0),
    'openIncidents', coalesce(inc.open_incidents, 0),
    'totalIncidents', coalesce(inc.total_incidents, 0),
    'resolvedCount', coalesce(inc.resolved_count, 0),
    'reopenedCount', coalesce(inc.reopened_count, 0),
    'severityBreakdown', jsonb_build_object(
      'Critical', coalesce(al.critical_cnt, 0),
      'High', coalesce(al.high_cnt, 0),
      'Medium', coalesce(al.medium_cnt, 0),
      'Low', coalesce(al.low_cnt, 0)
    ),
    'buckets5m', coalesce((
      SELECT jsonb_agg(
        jsonb_build_object(
          'time', to_char(b.bucket AT TIME ZONE 'UTC', 'HH24:MI'),
          'failed', b.failed,
          'other', b.other
        )
        ORDER BY b.bucket
      )
      FROM (
        SELECT
          date_bin(interval '5 minutes', ts, timestamptz '2026-01-01T00:00:00Z') AS bucket,
          count(*) FILTER (WHERE event_type = 'login_failed')::int AS failed,
          count(*) FILTER (WHERE event_type <> 'login_failed')::int AS other
        FROM public.log_events
        WHERE org = p_org
          AND is_active = true
          AND (
            (p_mode = 'demo' AND source_kind = 'synthetic')
            OR (p_mode = 'live' AND source_kind IN ('github', 'upload'))
          )
        GROUP BY 1
      ) b
    ), '[]'::jsonb)
  )
  FROM (
    SELECT
      count(*)::int AS total_events,
      count(*) FILTER (WHERE event_type = 'login_failed')::int AS failed_logins
    FROM public.log_events
    WHERE org = p_org
      AND is_active = true
      AND (
        (p_mode = 'demo' AND source_kind = 'synthetic')
        OR (p_mode = 'live' AND source_kind IN ('github', 'upload'))
      )
  ) ev
  CROSS JOIN (
    SELECT
      count(*)::int AS total_alerts,
      count(*) FILTER (WHERE severity = 'Critical')::int AS critical_cnt,
      count(*) FILTER (WHERE severity = 'High')::int AS high_cnt,
      count(*) FILTER (WHERE severity = 'Medium')::int AS medium_cnt,
      count(*) FILTER (WHERE severity = 'Low')::int AS low_cnt
    FROM public.alerts
    WHERE org = p_org AND mode = p_mode
  ) al
  CROSS JOIN (
    SELECT
      count(*)::int AS total_incidents,
      count(*) FILTER (WHERE status <> 'Resolved')::int AS open_incidents,
      count(*) FILTER (WHERE status = 'Resolved')::int AS resolved_count,
      count(*) FILTER (WHERE status = 'Reopened')::int AS reopened_count,
      coalesce((
        SELECT count(*)::int
        FROM public.incident_alerts ia
        JOIN public.incidents i ON i.org = ia.org AND i.id = ia.incident_id
        WHERE ia.org = p_org AND i.mode = p_mode AND i.status <> 'Resolved'
      ), 0) AS active_alerts
    FROM public.incidents
    WHERE org = p_org AND mode = p_mode
  ) inc;
$$;

REVOKE ALL ON FUNCTION public.get_dashboard_stats(text, text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.get_dashboard_stats(text, text) TO service_role;
