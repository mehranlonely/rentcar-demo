-- Rentcar demo: initial Supabase schema
-- Run this file in Supabase SQL Editor. Never put service_role keys in the browser.

create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  role text not null default 'renter' check (role in ('renter','owner','operator','admin')),
  full_name text,
  phone text,
  verification_level smallint not null default 1 check (verification_level between 1 and 4),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public
as $$
declare requested_role text;
begin
  requested_role := coalesce(new.raw_user_meta_data->>'role','renter');
  if requested_role not in ('owner','renter') then requested_role := 'renter'; end if;
  insert into public.profiles(id, role, full_name, phone)
  values(new.id, requested_role,
    nullif(new.raw_user_meta_data->>'full_name',''),
    nullif(new.raw_user_meta_data->>'phone',''))
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
for each row execute procedure public.handle_new_user();

create or replace function public.protect_profile_role()
returns trigger language plpgsql
as $$
begin
  if new.role is distinct from old.role
     and coalesce(auth.role(),'') <> 'service_role' then
    raise exception 'Profile role cannot be changed from the client';
  end if;
  new.updated_at := now();
  return new;
end;
$$;
drop trigger if exists protect_profile_role_trigger on public.profiles;
create trigger protect_profile_role_trigger before update on public.profiles
for each row execute procedure public.protect_profile_role();

create table if not exists public.vehicles (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references public.profiles(id) on delete restrict,
  brand text not null,
  model text not null,
  model_year integer not null check (model_year between 1950 and 2100),
  plate_number text not null,
  city text not null,
  rental_modes text[] not null check (cardinality(rental_modes) > 0),
  min_days integer not null default 1 check (min_days > 0),
  description text,
  image_paths text[] not null default '{}',
  status text not null default 'draft' check (status in ('draft','pending_review','published','rejected','suspended')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists vehicles_owner_idx on public.vehicles(owner_id);
create index if not exists vehicles_search_idx on public.vehicles(city,status);

create table if not exists public.bookings (
  id uuid primary key default gen_random_uuid(),
  renter_id uuid not null references public.profiles(id) on delete restrict,
  owner_id uuid not null references public.profiles(id) on delete restrict,
  vehicle_id uuid not null references public.vehicles(id) on delete restrict,
  rental_mode text not null check (rental_mode in ('with_driver','without_driver')),
  start_at timestamptz not null,
  end_at timestamptz not null,
  total_amount bigint not null check (total_amount >= 0),
  deposit_amount bigint not null check (deposit_amount >= 0),
  commission_amount bigint not null check (commission_amount >= 0),
  status text not null default 'pending_owner' check (status in (
    'pending_owner','rejected','pending_operator','pending_payment','confirmed',
    'active','completed','cancelled','expired','disputed'
  )),
  hold_expires_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint booking_dates_valid check (end_at > start_at)
);
create index if not exists bookings_vehicle_dates_idx on public.bookings(vehicle_id,start_at,end_at);
create index if not exists bookings_renter_idx on public.bookings(renter_id,created_at desc);
create index if not exists bookings_owner_idx on public.bookings(owner_id,created_at desc);

create table if not exists public.booking_events (
  id bigint generated always as identity primary key,
  booking_id uuid not null references public.bookings(id) on delete cascade,
  actor_id uuid references public.profiles(id) on delete set null,
  event_type text not null,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists booking_events_booking_idx on public.booking_events(booking_id,created_at);

alter table public.profiles enable row level security;
alter table public.vehicles enable row level security;
alter table public.bookings enable row level security;
alter table public.booking_events enable row level security;

drop policy if exists "profile read self" on public.profiles;
create policy "profile read self" on public.profiles for select to authenticated using (id = auth.uid());
drop policy if exists "profile update self" on public.profiles;
create policy "profile update self" on public.profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid());

drop policy if exists "published vehicles visible" on public.vehicles;
create policy "published vehicles visible" on public.vehicles for select to anon,authenticated
using (status = 'published' or owner_id = auth.uid());
drop policy if exists "owner creates own vehicle" on public.vehicles;
create policy "owner creates own vehicle" on public.vehicles for insert to authenticated
with check (owner_id = auth.uid() and exists(select 1 from public.profiles p where p.id=auth.uid() and p.role='owner'));
drop policy if exists "owner updates own vehicle" on public.vehicles;
create policy "owner updates own vehicle" on public.vehicles for update to authenticated
using (owner_id = auth.uid()) with check (owner_id = auth.uid());

drop policy if exists "renter creates own booking" on public.bookings;
create policy "renter creates own booking" on public.bookings for insert to authenticated
with check (renter_id = auth.uid() and status = 'pending_owner');
drop policy if exists "parties read bookings" on public.bookings;
create policy "parties read bookings" on public.bookings for select to authenticated
using (renter_id = auth.uid() or owner_id = auth.uid());
drop policy if exists "parties read booking events" on public.booking_events;
create policy "parties read booking events" on public.booking_events for select to authenticated
using (exists(select 1 from public.bookings b where b.id=booking_id and (b.renter_id=auth.uid() or b.owner_id=auth.uid())));

-- Vehicle photos bucket. Keep it private; issue signed URLs after authorization.
insert into storage.buckets(id,name,public) values('vehicle-photos','vehicle-photos',false)
on conflict (id) do nothing;
drop policy if exists "owner uploads vehicle photos" on storage.objects;
create policy "owner uploads vehicle photos" on storage.objects for insert to authenticated
with check (bucket_id='vehicle-photos' and (storage.foldername(name))[1]=auth.uid()::text);
drop policy if exists "owner reads own vehicle photos" on storage.objects;
create policy "owner reads own vehicle photos" on storage.objects for select to authenticated
using (bucket_id='vehicle-photos' and (storage.foldername(name))[1]=auth.uid()::text);

-- IMPORTANT: promote the first trusted operator/admin manually in SQL Editor:
-- update public.profiles set role='admin' where id='AUTH_USER_UUID';
-- Do not expose a service_role key in any HTML or JavaScript file.
