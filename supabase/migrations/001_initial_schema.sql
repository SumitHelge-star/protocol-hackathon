-- 001_initial_schema.sql
-- TriageIQ (Protocol 03: Hostile Takeover) schema with multi-tenant org column,
-- check constraints, foreign keys, covering indexes, and strict RLS (default-deny for anon/authenticated).

create table if not exists public.log_events (
  id text primary key,
  org text not null default 'acme-corp',
  ts timestamptz not null,
  source text not null check (source in ('auth', 'vpn', 'fileserver', 'mfa')),
  event_type text not null check (event_type in ('login_failed', 'login_success', 'file_access', 'mfa_device_registered', 'session_revoked')),
  username text not null,
  ip text not null,
  country text not null,
  device text not null,
  resource text,
  status text not null,
  raw_line text not null,
  batch text not null default 'initial' check (batch in ('initial', 'followup_clean', 'followup_persistent', 'response')),
  is_active boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.alerts (
  id text primary key,
  org text not null default 'acme-corp',
  rule_id text not null check (rule_id in ('R1', 'R2', 'R3', 'R4', 'R5', 'R6', 'R7')),
  rule_name text not null,
  severity text not null check (severity in ('Critical', 'High', 'Medium', 'Low')),
  confidence integer not null check (confidence >= 0 and confidence <= 100),
  mitre_id text not null,
  mitre_name text not null,
  username text not null,
  ip text not null,
  device text not null,
  ts timestamptz not null,
  created_at timestamptz not null default now()
);

create table if not exists public.alert_events (
  alert_id text not null references public.alerts(id) on delete cascade,
  event_id text not null references public.log_events(id) on delete cascade,
  org text not null default 'acme-corp',
  primary key (alert_id, event_id)
);

create table if not exists public.incidents (
  id text primary key,
  org text not null default 'acme-corp',
  title text not null,
  severity text not null check (severity in ('Critical', 'High', 'Medium', 'Low')),
  confidence integer not null check (confidence >= 0 and confidence <= 100),
  status text not null check (status in ('Open', 'Awaiting Approval', 'Contained', 'Resolved', 'Reopened')),
  username text not null,
  ips text[] not null default '{}',
  devices text[] not null default '{}',
  started_at timestamptz not null,
  updated_at timestamptz not null,
  contained_at timestamptz,
  reopened_count integer not null default 0 check (reopened_count >= 0)
);

create table if not exists public.incident_alerts (
  incident_id text not null references public.incidents(id) on delete cascade,
  alert_id text not null references public.alerts(id) on delete cascade,
  org text not null default 'acme-corp',
  primary key (incident_id, alert_id)
);

create table if not exists public.findings (
  id text primary key,
  org text not null default 'acme-corp',
  incident_id text not null references public.incidents(id) on delete cascade,
  rule_id text not null check (rule_id in ('R1', 'R2', 'R3', 'R4', 'R5', 'R6', 'R7')),
  title text not null,
  description text not null,
  severity text not null check (severity in ('Critical', 'High', 'Medium', 'Low')),
  confidence integer not null check (confidence >= 0 and confidence <= 100),
  created_at timestamptz not null default now()
);

create table if not exists public.finding_events (
  finding_id text not null references public.findings(id) on delete cascade,
  event_id text not null references public.log_events(id) on delete cascade,
  org text not null default 'acme-corp',
  primary key (finding_id, event_id)
);

create table if not exists public.response_actions (
  id text primary key,
  org text not null default 'acme-corp',
  incident_id text not null references public.incidents(id) on delete cascade,
  type text not null check (type in ('revoke_session', 'disable_account', 'block_ip', 'force_password_reset')),
  steps text[] not null default '{}',
  target text not null,
  title text not null,
  status text not null check (status in ('Pending', 'Approved', 'Rejected', 'Executed')),
  reason text not null,
  requested_at timestamptz not null default now(),
  decided_by text,
  decided_at timestamptz,
  executed_at timestamptz
);

create table if not exists public.audit_log (
  id bigserial primary key,
  org text not null default 'acme-corp',
  ts timestamptz not null default now(),
  actor text not null,
  action text not null,
  entity_type text not null,
  entity_id text not null,
  incident_id text references public.incidents(id) on delete set null,
  action_id text references public.response_actions(id) on delete set null,
  details jsonb not null default '{}'::jsonb
);

create table if not exists public.verification_runs (
  id text primary key,
  org text not null default 'acme-corp',
  incident_id text not null references public.incidents(id) on delete cascade,
  scenario text not null check (scenario in ('clean', 'persistent')),
  outcome text not null check (outcome in ('resolved', 'reopened')),
  r6_alert_id text references public.alerts(id) on delete set null,
  event_ids text[] not null default '{}',
  offending_event_ids text[] not null default '{}',
  ran_at timestamptz not null default now()
);

-- Indexes for query patterns and foreign keys
create index if not exists idx_log_events_org_ts on public.log_events (org, ts);
create index if not exists idx_log_events_username on public.log_events (username);
create index if not exists idx_log_events_ip on public.log_events (ip);
create index if not exists idx_log_events_org_active_batch on public.log_events (org, is_active, batch);

create index if not exists idx_alerts_org_ts on public.alerts (org, ts);
create index if not exists idx_alerts_username on public.alerts (username);
create index if not exists idx_alerts_ip on public.alerts (ip);

create index if not exists idx_alert_events_event_id on public.alert_events (event_id);

create index if not exists idx_incidents_org_started on public.incidents (org, started_at);
create index if not exists idx_incidents_username on public.incidents (username);
create index if not exists idx_incidents_status on public.incidents (status);

create index if not exists idx_incident_alerts_alert_id on public.incident_alerts (alert_id);

create index if not exists idx_findings_incident_id on public.findings (incident_id);
create index if not exists idx_finding_events_event_id on public.finding_events (event_id);

create index if not exists idx_response_actions_incident_id on public.response_actions (incident_id);
create index if not exists idx_response_actions_status on public.response_actions (status);

create index if not exists idx_audit_log_org_ts on public.audit_log (org, ts desc);
create index if not exists idx_audit_log_incident_id on public.audit_log (incident_id);
create index if not exists idx_audit_log_action_id on public.audit_log (action_id);

create index if not exists idx_verification_runs_incident_id on public.verification_runs (incident_id);
create index if not exists idx_verification_runs_r6_alert_id on public.verification_runs (r6_alert_id);

-- Row Level Security: enabled on EVERY table; default-deny for anon/authenticated (service_role bypasses RLS)
alter table public.log_events enable row level security;
alter table public.alerts enable row level security;
alter table public.alert_events enable row level security;
alter table public.incidents enable row level security;
alter table public.incident_alerts enable row level security;
alter table public.findings enable row level security;
alter table public.finding_events enable row level security;
alter table public.response_actions enable row level security;
alter table public.audit_log enable row level security;
alter table public.verification_runs enable row level security;
