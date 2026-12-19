-- 004_per_session_isolation.sql
-- Isolates every demo session (`org`) by scoping all primary keys and foreign keys to `(org, id)`,
-- adds `demo_sessions` tracking, and adds `cleanup_old_demo_sessions(interval)` for >24h cleanup.

create table if not exists public.demo_sessions (
  org text primary key,
  created_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now()
);

alter table public.demo_sessions enable row level security;
create index if not exists idx_demo_sessions_last_seen on public.demo_sessions (last_seen_at);

-- Drop legacy single-column foreign keys before upgrading PKs to composite (org, id)
alter table public.alert_events drop constraint if exists alert_events_alert_id_fkey;
alter table public.alert_events drop constraint if exists alert_events_event_id_fkey;
alter table public.incident_alerts drop constraint if exists incident_alerts_incident_id_fkey;
alter table public.incident_alerts drop constraint if exists incident_alerts_alert_id_fkey;
alter table public.findings drop constraint if exists findings_incident_id_fkey;
alter table public.finding_events drop constraint if exists finding_events_finding_id_fkey;
alter table public.finding_events drop constraint if exists finding_events_event_id_fkey;
alter table public.response_actions drop constraint if exists response_actions_incident_id_fkey;
alter table public.audit_log drop constraint if exists audit_log_incident_id_fkey;
alter table public.audit_log drop constraint if exists audit_log_action_id_fkey;
alter table public.verification_runs drop constraint if exists verification_runs_incident_id_fkey;
alter table public.verification_runs drop constraint if exists verification_runs_r6_alert_id_fkey;

-- Upgrade PKs to include `org` so multiple concurrent demo sessions never collide on IDs like EVT-0001 / INC-0046
alter table public.log_events drop constraint if exists log_events_pkey;
alter table public.log_events add constraint log_events_pkey primary key (org, id);

alter table public.alerts drop constraint if exists alerts_pkey;
alter table public.alerts add constraint alerts_pkey primary key (org, id);

alter table public.alert_events drop constraint if exists alert_events_pkey;
alter table public.alert_events add constraint alert_events_pkey primary key (org, alert_id, event_id);

alter table public.incidents drop constraint if exists incidents_pkey;
alter table public.incidents add constraint incidents_pkey primary key (org, id);

alter table public.incident_alerts drop constraint if exists incident_alerts_pkey;
alter table public.incident_alerts add constraint incident_alerts_pkey primary key (org, incident_id, alert_id);

alter table public.findings drop constraint if exists findings_pkey;
alter table public.findings add constraint findings_pkey primary key (org, id);

alter table public.finding_events drop constraint if exists finding_events_pkey;
alter table public.finding_events add constraint finding_events_pkey primary key (org, finding_id, event_id);

alter table public.response_actions drop constraint if exists response_actions_pkey;
alter table public.response_actions add constraint response_actions_pkey primary key (org, id);

alter table public.verification_runs drop constraint if exists verification_runs_pkey;
alter table public.verification_runs add constraint verification_runs_pkey primary key (org, id);

-- Recreate tenant-scoped composite foreign keys
alter table public.alert_events
  add constraint alert_events_alert_id_fkey foreign key (org, alert_id) references public.alerts(org, id) on delete cascade,
  add constraint alert_events_event_id_fkey foreign key (org, event_id) references public.log_events(org, id) on delete cascade;

alter table public.incident_alerts
  add constraint incident_alerts_incident_id_fkey foreign key (org, incident_id) references public.incidents(org, id) on delete cascade,
  add constraint incident_alerts_alert_id_fkey foreign key (org, alert_id) references public.alerts(org, id) on delete cascade;

alter table public.findings
  add constraint findings_incident_id_fkey foreign key (org, incident_id) references public.incidents(org, id) on delete cascade;

alter table public.finding_events
  add constraint finding_events_finding_id_fkey foreign key (org, finding_id) references public.findings(org, id) on delete cascade,
  add constraint finding_events_event_id_fkey foreign key (org, event_id) references public.log_events(org, id) on delete cascade;

alter table public.response_actions
  add constraint response_actions_incident_id_fkey foreign key (org, incident_id) references public.incidents(org, id) on delete cascade;

alter table public.audit_log
  add constraint audit_log_incident_id_fkey foreign key (org, incident_id) references public.incidents(org, id) on delete set null (incident_id),
  add constraint audit_log_action_id_fkey foreign key (org, action_id) references public.response_actions(org, id) on delete set null (action_id);

alter table public.verification_runs
  add constraint verification_runs_incident_id_fkey foreign key (org, incident_id) references public.incidents(org, id) on delete cascade,
  add constraint verification_runs_r6_alert_id_fkey foreign key (org, r6_alert_id) references public.alerts(org, id) on delete set null (r6_alert_id);

-- Covering indexes for composite foreign keys
create index if not exists idx_alert_events_org_event on public.alert_events (org, event_id);
create index if not exists idx_incident_alerts_org_alert on public.incident_alerts (org, alert_id);
create index if not exists idx_findings_org_incident on public.findings (org, incident_id);
create index if not exists idx_finding_events_org_event on public.finding_events (org, event_id);
create index if not exists idx_response_actions_org_incident on public.response_actions (org, incident_id);
create index if not exists idx_audit_log_org_incident on public.audit_log (org, incident_id);
create index if not exists idx_audit_log_org_action on public.audit_log (org, action_id);
create index if not exists idx_verification_runs_org_incident on public.verification_runs (org, incident_id);
create index if not exists idx_verification_runs_org_r6_alert on public.verification_runs (org, r6_alert_id);

-- Cleanup helper for expired demo-* sessions (default: older than 24 hours).
-- Never touches 'template' or 'acme-corp'. Not scheduled automatically; invoke manually or via pg_cron/script.
create or replace function public.cleanup_old_demo_sessions(max_age interval default interval '24 hours')
returns integer
language plpgsql
security invoker
set search_path = ''
as $$
declare
  v_orgs text[];
  v_deleted integer := 0;
begin
  select array_agg(org) into v_orgs
  from public.demo_sessions
  where org like 'demo-%'
    and last_seen_at < now() - max_age;

  if v_orgs is null or array_length(v_orgs, 1) is null then
    return 0;
  end if;

  delete from public.verification_runs where org = any(v_orgs);
  delete from public.audit_log where org = any(v_orgs);
  delete from public.response_actions where org = any(v_orgs);
  delete from public.finding_events where org = any(v_orgs);
  delete from public.findings where org = any(v_orgs);
  delete from public.incident_alerts where org = any(v_orgs);
  delete from public.incidents where org = any(v_orgs);
  delete from public.alert_events where org = any(v_orgs);
  delete from public.alerts where org = any(v_orgs);
  delete from public.log_events where org = any(v_orgs);
  delete from public.demo_sessions where org = any(v_orgs);

  v_deleted := array_length(v_orgs, 1);
  return v_deleted;
end;
$$;

revoke all on function public.cleanup_old_demo_sessions(interval) from public, anon, authenticated;
