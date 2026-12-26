-- 005_live_sources.sql
-- Additive schema support for Live mode (GitHub activity & uploaded log files)
-- while keeping Demo mode (synthetic data) intact and isolated.

-- 1. Extend log_events for real ingested sources & nullable network/device fields
alter table public.log_events
  add column if not exists source_kind text not null default 'synthetic'
    check (source_kind in ('synthetic', 'github', 'upload')),
  add column if not exists external_id text,
  add column if not exists raw_payload jsonb,
  add column if not exists ingested_at timestamptz not null default now();

alter table public.log_events
  alter column ip drop not null,
  alter column country drop not null,
  alter column device drop not null;

alter table public.log_events drop constraint if exists log_events_source_check;
alter table public.log_events add constraint log_events_source_check
  check (source in ('auth', 'vpn', 'fileserver', 'mfa', 'github', 'upload'));

alter table public.log_events drop constraint if exists log_events_event_type_check;
alter table public.log_events add constraint log_events_event_type_check
  check (event_type in (
    'login_failed',
    'login_success',
    'file_access',
    'mfa_device_registered',
    'session_revoked',
    'git_push',
    'git_ref_deleted',
    'git_ref_created',
    'collaborator_added',
    'repo_made_public',
    'github_other'
  ));

alter table public.log_events drop constraint if exists log_events_batch_check;
alter table public.log_events add constraint log_events_batch_check
  check (batch in ('initial', 'followup_clean', 'followup_persistent', 'response', 'live', 'live_followup'));

-- Unique index so re-ingesting the same GitHub delivery/event or uploaded row is idempotent (NULLs are distinct)
create unique index if not exists idx_log_events_org_source_external
  on public.log_events (org, source_kind, external_id);

create index if not exists idx_log_events_org_source_kind
  on public.log_events (org, source_kind, ts);

-- 2. Extend alerts, incidents, findings, response_actions for GitHub rules G1-G6, nullable IP/device, and Demo/Live mode separation
alter table public.alerts
  add column if not exists mode text not null default 'demo'
    check (mode in ('demo', 'live'));

alter table public.alerts
  alter column ip drop not null,
  alter column device drop not null;

alter table public.alerts drop constraint if exists alerts_rule_id_check;
alter table public.alerts add constraint alerts_rule_id_check
  check (rule_id in ('R1', 'R2', 'R3', 'R4', 'R5', 'R6', 'R7', 'G1', 'G2', 'G3', 'G4', 'G5', 'G6'));

create index if not exists idx_alerts_org_mode on public.alerts (org, mode, ts);

alter table public.incidents
  add column if not exists mode text not null default 'demo'
    check (mode in ('demo', 'live'));

create index if not exists idx_incidents_org_mode on public.incidents (org, mode, started_at);

alter table public.findings drop constraint if exists findings_rule_id_check;
alter table public.findings add constraint findings_rule_id_check
  check (rule_id in ('R1', 'R2', 'R3', 'R4', 'R5', 'R6', 'R7', 'G1', 'G2', 'G3', 'G4', 'G5', 'G6'));

alter table public.response_actions
  add column if not exists mode text not null default 'demo'
    check (mode in ('demo', 'live'));

alter table public.response_actions drop constraint if exists response_actions_type_check;
alter table public.response_actions add constraint response_actions_type_check
  check (type in (
    'revoke_session',
    'disable_account',
    'block_ip',
    'force_password_reset',
    'revoke_github_access',
    'revert_force_push',
    'rotate_credential',
    'make_repo_private'
  ));

create index if not exists idx_response_actions_org_mode on public.response_actions (org, mode);

-- 3. New ingest_sources table (config stores non-secret metadata only; RLS default-deny)
create table if not exists public.ingest_sources (
  id text not null,
  org text not null default 'acme-corp',
  kind text not null check (kind in ('github', 'upload')),
  label text not null,
  config jsonb not null default '{}'::jsonb,
  last_polled_at timestamptz,
  last_etag text,
  status text not null default 'idle' check (status in ('idle', 'active', 'rate_limited', 'error')),
  created_at timestamptz not null default now(),
  primary key (org, id)
);

create index if not exists idx_ingest_sources_org_kind on public.ingest_sources (org, kind);
alter table public.ingest_sources enable row level security;

-- 4. Update cleanup_old_demo_sessions to also clean ingest_sources and live log_events (incl. raw_payload)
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
  delete from public.ingest_sources where org = any(v_orgs);
  delete from public.log_events where org = any(v_orgs);
  delete from public.demo_sessions where org = any(v_orgs);

  v_deleted := array_length(v_orgs, 1);
  return v_deleted;
end;
$$;

revoke all on function public.cleanup_old_demo_sessions(interval) from public, anon, authenticated;
