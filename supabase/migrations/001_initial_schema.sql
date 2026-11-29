
-- CODED GUARDIAN
-- Multi-user foundation: 1 owner + 5 members

create extension if not exists pgcrypto;

-- User profiles
create table if not exists public.guardian_profiles (
  id uuid primary key references auth.users(id)
    on delete cascade,

  owner_id uuid references auth.users(id)
    on delete cascade,

  role text not null
    check (role in ('owner', 'member')),

  status text not null default 'pending'
    check (status in ('pending', 'active', 'suspended', 'removed')),

  display_name text not null,

  whatsapp_e164 text,

  whatsapp_opt_in_at timestamptz,

  created_at timestamptz not null default now(),

  constraint valid_guardian_role check (
    (role = 'owner' and owner_id is null)
    or
    (role = 'member' and owner_id is not null)
  )
);

create index if not exists guardian_profiles_owner_idx
on public.guardian_profiles(owner_id);

-- One-time pairing invitations
create table if not exists public.pairing_invites (
  id uuid primary key default gen_random_uuid(),

  owner_id uuid not null references auth.users(id)
    on delete cascade,

  code_hash text not null unique,

  expires_at timestamptz not null,

  used_by uuid references auth.users(id),

  used_at timestamptz,

  revoked_at timestamptz,

  created_at timestamptz not null default now()
);

create index if not exists pairing_invites_owner_idx
on public.pairing_invites(owner_id);

-- Security events
create table if not exists public.guardian_events (
  id uuid primary key default gen_random_uuid(),

  owner_id uuid not null references auth.users(id)
    on delete cascade,

  subject_user_id uuid not null references auth.users(id)
    on delete cascade,

  event_type text not null,

  severity text not null
    check (severity in ('info', 'low', 'medium', 'high', 'critical')),

  title text not null,

  details jsonb not null default '{}'::jsonb,

  created_at timestamptz not null default now()
);

create index if not exists guardian_events_owner_idx
on public.guardian_events(owner_id, created_at desc);

create index if not exists guardian_events_member_idx
on public.guardian_events(subject_user_id, created_at desc);

-- WhatsApp notification delivery records
create table if not exists public.notification_deliveries (
  id uuid primary key default gen_random_uuid(),

  event_id uuid not null references public.guardian_events(id)
    on delete cascade,

  recipient_user_id uuid not null references auth.users(id)
    on delete cascade,

  recipient_phone text not null,

  channel text not null default 'whatsapp'
    check (channel = 'whatsapp'),

  status text not null default 'pending'
    check (status in ('pending', 'sent', 'failed')),

  provider_message_id text,

  error_code text,

  created_at timestamptz not null default now(),

  sent_at timestamptz,

  unique(event_id, recipient_user_id)
);

create index if not exists notification_deliveries_status_idx
on public.notification_deliveries(status, created_at);

-- Enable row-level security on every table
alter table public.guardian_profiles enable row level security;
alter table public.pairing_invites enable row level security;
alter table public.guardian_events enable row level security;
alter table public.notification_deliveries enable row level security;

-- No direct client access yet.
-- The authenticated backend will manage records
-- using its private service-role credential.

revoke all on public.guardian_profiles from anon, authenticated;
revoke all on public.pairing_invites from anon, authenticated;
revoke all on public.guardian_events from anon, authenticated;
revoke all on public.notification_deliveries from anon, authenticated;

grant all on public.guardian_profiles to service_role;
grant all on public.pairing_invites to service_role;
grant all on public.guardian_events to service_role;
grant all on public.notification_deliveries to service_role;
  
