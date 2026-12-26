-- Additive migration 007: Agent Memory (analyst_feedback, agent_memories) & Personalization (decision_outcomes, org_preferences)

create table if not exists public.analyst_feedback (
  id text not null,
  org text not null,
  incident_id text not null,
  ai_investigation_id text null,
  rating integer null check (rating is null or (rating >= 1 and rating <= 5)),
  helpful boolean null,
  verdict text not null check (verdict in ('true_positive', 'false_positive', 'unclear')),
  note text not null default '' check (char_length(note) <= 500),
  action_type text null,
  rule_ids jsonb not null default '[]'::jsonb,
  created_at timestamptz not null default now(),
  constraint analyst_feedback_pkey primary key (org, id),
  constraint analyst_feedback_incident_fk foreign key (org, incident_id)
    references public.incidents (org, id) on delete cascade
);

create index if not exists idx_analyst_feedback_org_incident
  on public.analyst_feedback (org, incident_id, created_at desc);

alter table public.analyst_feedback enable row level security;

create table if not exists public.agent_memories (
  id text not null,
  org text not null,
  scope text not null check (scope in ('user', 'ip', 'rule', 'org')),
  key text not null,
  value text not null check (char_length(value) <= 500),
  source_feedback_id text null,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default (now() + interval '30 days'),
  active boolean not null default true,
  constraint agent_memories_pkey primary key (org, id),
  constraint agent_memories_feedback_fk foreign key (org, source_feedback_id)
    references public.analyst_feedback (org, id) on delete set null
);

create index if not exists idx_agent_memories_lookup
  on public.agent_memories (org, scope, key) where active = true;

create index if not exists idx_agent_memories_feedback_fk
  on public.agent_memories (org, source_feedback_id);

create index if not exists idx_agent_memories_expires
  on public.agent_memories (org, expires_at) where active = true;

alter table public.agent_memories enable row level security;

create table if not exists public.org_preferences (
  org text primary key,
  preferred_action_order jsonb not null default '[]'::jsonb,
  live_mask_default boolean not null default true,
  updated_at timestamptz not null default now()
);

alter table public.org_preferences enable row level security;

create table if not exists public.decision_outcomes (
  id text not null,
  org text not null,
  incident_id text not null,
  rule_signature text not null,
  severity text not null check (severity in ('Critical', 'High', 'Medium', 'Low')),
  action_type text not null,
  decision text not null check (decision in ('Approved', 'Rejected')),
  created_at timestamptz not null default now(),
  constraint decision_outcomes_pkey primary key (org, id),
  constraint decision_outcomes_incident_fk foreign key (org, incident_id)
    references public.incidents (org, id) on delete cascade
);

create index if not exists idx_decision_outcomes_lookup
  on public.decision_outcomes (org, rule_signature, action_type);

create index if not exists idx_decision_outcomes_incident
  on public.decision_outcomes (org, incident_id);

alter table public.decision_outcomes enable row level security;

-- Extend session cleanup function cleanly for all Phase 4 tables & expired memories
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
  update public.agent_memories
  set active = false
  where active = true and expires_at < now();

  select array_agg(org) into v_orgs
  from public.demo_sessions
  where org like 'demo-%'
    and last_seen_at < now() - max_age;

  if v_orgs is null or array_length(v_orgs, 1) is null then
    return 0;
  end if;

  delete from public.agent_memories where org = any(v_orgs);
  delete from public.analyst_feedback where org = any(v_orgs);
  delete from public.decision_outcomes where org = any(v_orgs);
  delete from public.org_preferences where org = any(v_orgs);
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
