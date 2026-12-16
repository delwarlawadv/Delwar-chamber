-- DELWAR & ASSOCIATES: single-chamber shared database
-- Run this entire script in Supabase SQL Editor after creating a project.
create extension if not exists pgcrypto;
create table if not exists public.profiles (
 id uuid primary key references auth.users(id) on delete cascade,
 email text, full_name text, role text not null default 'assistant'
 check (role in ('admin','lawyer','junior','assistant','accountant')),
 created_at timestamptz not null default now()
);
create table if not exists public.clients (
 id uuid primary key default gen_random_uuid(), name text not null, phone text, address text, note text,
 created_by uuid references auth.users(id), created_at timestamptz not null default now()
);
create table if not exists public.cases (
 id uuid primary key default gen_random_uuid(), case_no text not null, case_type text, title text, court text,
 plaintiff text, defendant text, assigned_to text, status text default 'চলমান', note text,
 created_by uuid references auth.users(id), created_at timestamptz not null default now()
);
create table if not exists public.hearings (
 id uuid primary key default gen_random_uuid(), case_id uuid references public.cases(id) on delete set null,
 hearing_date date not null, court text, note text, created_by uuid references auth.users(id), created_at timestamptz not null default now()
);
create table if not exists public.transactions (
 id uuid primary key default gen_random_uuid(), kind text not null check(kind in ('income','expense','due')),
 entry_date date not null, amount numeric(14,2) not null default 0, client_name text, description text,
 created_by uuid references auth.users(id), created_at timestamptz not null default now()
);
create or replace function public.is_chamber_member() returns boolean language sql stable security definer set search_path=public as $$
 select exists(select 1 from public.profiles where id=auth.uid()) $$;
create or replace function public.has_role(allowed text[]) returns boolean language sql stable security definer set search_path=public as $$
 select exists(select 1 from public.profiles where id=auth.uid() and role=any(allowed)) $$;
alter table public.profiles enable row level security;
alter table public.clients enable row level security;
alter table public.cases enable row level security;
alter table public.hearings enable row level security;
alter table public.transactions enable row level security;
drop policy if exists "profile self or admin read" on public.profiles;
create policy "profile self or admin read" on public.profiles for select to authenticated using (id=auth.uid() or public.has_role(array['admin']));
drop policy if exists "admin manage profiles" on public.profiles;
create policy "admin manage profiles" on public.profiles for all to authenticated using(public.has_role(array['admin'])) with check(public.has_role(array['admin']));
-- All chamber members can read shared case/client/diary data.
-- Admin/lawyer/junior/assistant can create and update case work.
-- Only admin can delete records. Finance is limited to admin/accountant.
do $$ declare t text; begin
 foreach t in array array['clients','cases','hearings'] loop
  execute format('drop policy if exists "members read %1$s" on public.%1$I',t);
  execute format('create policy "members read %1$s" on public.%1$I for select to authenticated using(public.is_chamber_member())',t);
  execute format('drop policy if exists "staff insert %1$s" on public.%1$I',t);
  execute format('create policy "staff insert %1$s" on public.%1$I for insert to authenticated with check(public.has_role(array[''admin'',''lawyer'',''junior'',''assistant'']))',t);
  execute format('drop policy if exists "staff update %1$s" on public.%1$I',t);
  execute format('create policy "staff update %1$s" on public.%1$I for update to authenticated using(public.has_role(array[''admin'',''lawyer'',''junior'',''assistant''])) with check(public.has_role(array[''admin'',''lawyer'',''junior'',''assistant'']))',t);
  execute format('drop policy if exists "admin delete %1$s" on public.%1$I',t);
  execute format('create policy "admin delete %1$s" on public.%1$I for delete to authenticated using(public.has_role(array[''admin'']))',t);
 end loop;
end $$;
drop policy if exists "finance read" on public.transactions;
create policy "finance read" on public.transactions for select to authenticated using(public.has_role(array['admin','accountant']));
drop policy if exists "finance insert" on public.transactions;
create policy "finance insert" on public.transactions for insert to authenticated with check(public.has_role(array['admin','accountant']));
drop policy if exists "finance update" on public.transactions;
create policy "finance update" on public.transactions for update to authenticated using(public.has_role(array['admin','accountant'])) with check(public.has_role(array['admin','accountant']));
drop policy if exists "admin delete transactions" on public.transactions;
create policy "admin delete transactions" on public.transactions for delete to authenticated using(public.has_role(array['admin']));
