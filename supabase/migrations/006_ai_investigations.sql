-- Additive migration 006: AI Investigator audit/result persistence (`ai_investigations`)

create table if not exists public.ai_investigations (
  id text not null,
  org text not null,
  incident_id text not null,
  mode text not null check (mode in ('demo', 'live')),
  source text not null check (source in ('gemini', 'template')),
  report jsonb not null,
  proposed_action jsonb not null,
  guardrail_notes jsonb not null default '[]'::jsonb,
  created_at timestamptz not null default now(),
  constraint ai_investigations_pkey primary key (org, id),
  constraint ai_investigations_incident_fk foreign key (org, incident_id)
    references public.incidents (org, id) on delete cascade
);

create index if not exists idx_ai_investigations_org_incident
  on public.ai_investigations (org, incident_id, created_at desc);

create index if not exists idx_ai_investigations_org_mode
  on public.ai_investigations (org, mode);

alter table public.ai_investigations enable row level security;

-- Extend session cleanup function so expired demo-% sessions also purge ai_investigations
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

  delete from public.ai_investigations where org = any(v_orgs);
  delete from public.verification_runs where org = any(v_orgs);
  delete from public.audit_log where org = any(v_orgs);
  delete from public.response_actions where org = any(v_orgs);
  delete from public.finding_events where org = any(v_orgs);
  delete from public.findings where org = any(v_orgs);
  delete from public.incident_alerts where org = any(v_orgs);
  delete from public.incidents where org = any(v_orgs);
  delete from public.alert_events where org = any(v_orgs);
  delete from public.alerts where org = any(v_orgs);
  delete from public.ingest_sources where org = any(v_orgs);
  delete from public.log_events where org = any(v_orgs);
  delete from public.demo_sessions where org = any(v_orgs);

  v_deleted := array_length(v_orgs, 1);
  return v_deleted;
end;
$$;

revoke all on function public.cleanup_old_demo_sessions(interval) from public, anon, authenticated;
