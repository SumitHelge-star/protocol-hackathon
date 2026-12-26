-- 009_rate_limits.sql
-- Durable DB-backed atomic sliding/fixed-window rate limiting table & RPC.
-- Default-deny RLS (service_role only); old windows cleaned up by cleanup_old_demo_sessions().

CREATE TABLE IF NOT EXISTS public.rate_limits (
  key text NOT NULL,
  window_start timestamptz NOT NULL,
  count integer NOT NULL DEFAULT 1 CHECK (count >= 1),
  PRIMARY KEY (key, window_start)
);

CREATE INDEX IF NOT EXISTS idx_rate_limits_window_start
  ON public.rate_limits (window_start);

ALTER TABLE public.rate_limits ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.rate_limits FROM PUBLIC, anon, authenticated;
GRANT ALL ON TABLE public.rate_limits TO service_role;

CREATE OR REPLACE FUNCTION public.increment_rate_limit(
  p_key text,
  p_window_seconds integer DEFAULT 60
)
RETURNS integer
LANGUAGE sql
SECURITY INVOKER
SET search_path = ''
AS $$
  INSERT INTO public.rate_limits (key, window_start, count)
  VALUES (
    left(p_key, 200),
    date_bin(
      make_interval(secs => greatest(p_window_seconds, 1)),
      now(),
      timestamptz '2026-01-01T00:00:00Z'
    ),
    1
  )
  ON CONFLICT (key, window_start)
  DO UPDATE SET count = public.rate_limits.count + 1
  RETURNING count;
$$;

REVOKE ALL ON FUNCTION public.increment_rate_limit(text, integer) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.increment_rate_limit(text, integer) TO service_role;

-- Extend cleanup_old_demo_sessions to also prune stale rate_limits windows.
CREATE OR REPLACE FUNCTION public.cleanup_old_demo_sessions(max_age interval DEFAULT interval '24 hours')
RETURNS integer
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = ''
AS $$
DECLARE
  v_orgs text[];
  v_deleted integer := 0;
BEGIN
  UPDATE public.agent_memories
  SET active = false
  WHERE active = true AND expires_at < now();

  DELETE FROM public.rate_limits
  WHERE window_start < now() - interval '2 hours';

  SELECT array_agg(org) INTO v_orgs
  FROM public.demo_sessions
  WHERE org LIKE 'demo-%'
    AND last_seen_at < now() - max_age;

  IF v_orgs IS NULL OR array_length(v_orgs, 1) IS NULL THEN
    RETURN 0;
  END IF;

  DELETE FROM public.agent_memories WHERE org = ANY(v_orgs);
  DELETE FROM public.analyst_feedback WHERE org = ANY(v_orgs);
  DELETE FROM public.decision_outcomes WHERE org = ANY(v_orgs);
  DELETE FROM public.org_preferences WHERE org = ANY(v_orgs);
  DELETE FROM public.ai_investigations WHERE org = ANY(v_orgs);
  DELETE FROM public.verification_runs WHERE org = ANY(v_orgs);
  DELETE FROM public.audit_log WHERE org = ANY(v_orgs);
  DELETE FROM public.response_actions WHERE org = ANY(v_orgs);
  DELETE FROM public.finding_events WHERE org = ANY(v_orgs);
  DELETE FROM public.findings WHERE org = ANY(v_orgs);
  DELETE FROM public.incident_alerts WHERE org = ANY(v_orgs);
  DELETE FROM public.incidents WHERE org = ANY(v_orgs);
  DELETE FROM public.alert_events WHERE org = ANY(v_orgs);
  DELETE FROM public.alerts WHERE org = ANY(v_orgs);
  DELETE FROM public.ingest_sources WHERE org = ANY(v_orgs);
  DELETE FROM public.log_events WHERE org = ANY(v_orgs);
  DELETE FROM public.demo_sessions WHERE org = ANY(v_orgs);

  v_deleted := array_length(v_orgs, 1);
  RETURN v_deleted;
END;
$$;
