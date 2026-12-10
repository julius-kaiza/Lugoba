-- Lugoba High School: media platform foundation (Supabase/PostgreSQL)
-- Apply in a dedicated project after reviewing the deployment checklist.
create extension if not exists pgcrypto;

-- School-scoped roles. MASTER_SUPER_ADMIN is global; all other roles are scoped.
create table if not exists public.user_roles (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  school_id uuid,
  role text not null check (role in ('MASTER_SUPER_ADMIN','SCHOOL_ADMIN','CONTENT_EDITOR','MEDIA_MANAGER','VIEWER')),
  created_at timestamptz not null default now(),
  unique(user_id, school_id, role),
  check ((role = 'MASTER_SUPER_ADMIN' and school_id is null) or (role <> 'MASTER_SUPER_ADMIN' and school_id is not null))
);

create or replace function public.is_master_super_admin()
returns boolean language sql stable security definer set search_path = public
as $$ select exists(select 1 from public.user_roles r where r.user_id = auth.uid() and r.role = 'MASTER_SUPER_ADMIN' and r.school_id is null); $$;

create or replace function public.has_school_role(p_school_id uuid, p_roles text[])
returns boolean language sql stable security definer set search_path = public
as $$ select public.is_master_super_admin() or exists(
  select 1 from public.user_roles r where r.user_id = auth.uid() and r.school_id = p_school_id and r.role = any(p_roles)
); $$;

create table if not exists public.schools (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  slug text not null unique,
  created_at timestamptz not null default now()
);
insert into public.schools(name,slug) values ('Lugoba High School','lugoba-high-school') on conflict(slug) do nothing;

create table if not exists public.media_folders (
  id uuid primary key default gen_random_uuid(),
  school_id uuid not null references public.schools(id) on delete cascade,
  parent_id uuid references public.media_folders(id) on delete cascade,
  name text not null,
  slug text not null,
  visibility text not null default 'private' check (visibility in ('public','private','restricted')),
  created_by uuid references auth.users(id) on delete set null,
  created_at timestamptz not null default now(),
  unique(school_id,parent_id,slug)
);

create table if not exists public.media_assets (
  id uuid primary key default gen_random_uuid(),
  school_id uuid not null references public.schools(id) on delete cascade,
  folder_id uuid references public.media_folders(id) on delete set null,
  uploaded_by uuid references auth.users(id) on delete set null,
  original_name text not null,
  storage_bucket text not null check (storage_bucket in ('school-public-media','school-private-files')),
  storage_path text not null,
  mime_type text not null,
  media_category text not null check (media_category in ('image','video','audio','document','presentation','spreadsheet','archive','other')),
  extension text,
  size_bytes bigint not null check (size_bytes > 0),
  checksum_sha256 text,
  width integer,
  height integer,
  duration_seconds numeric,
  title text,
  description text,
  alt_text text,
  caption text,
  tags text[] not null default '{}',
  access_level text not null default 'private' check (access_level in ('public','authenticated','restricted','private')),
  processing_status text not null default 'uploaded' check (processing_status in ('pending','uploaded','processing','ready','quarantined','failed')),
  is_featured boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique(storage_bucket,storage_path)
);
create index if not exists media_assets_school_created_idx on public.media_assets(school_id,created_at desc);
create index if not exists media_assets_type_idx on public.media_assets(school_id,media_category,created_at desc);
create index if not exists media_assets_folder_idx on public.media_assets(folder_id);
create index if not exists media_assets_tags_idx on public.media_assets using gin(tags);

create table if not exists public.media_variants (
  id uuid primary key default gen_random_uuid(),
  asset_id uuid not null references public.media_assets(id) on delete cascade,
  variant_key text not null,
  storage_bucket text not null,
  storage_path text not null,
  mime_type text not null,
  width integer,
  height integer,
  size_bytes bigint,
  created_at timestamptz not null default now(),
  unique(asset_id,variant_key)
);

create table if not exists public.audit_logs (
  id bigint generated always as identity primary key,
  school_id uuid references public.schools(id) on delete set null,
  actor_id uuid references auth.users(id) on delete set null,
  action text not null,
  resource_type text not null,
  resource_id text,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists audit_logs_school_created_idx on public.audit_logs(school_id,created_at desc);

alter table public.user_roles enable row level security;
alter table public.schools enable row level security;
alter table public.media_folders enable row level security;
alter table public.media_assets enable row level security;
alter table public.media_variants enable row level security;
alter table public.audit_logs enable row level security;

-- Roles: only a master super admin can grant/revoke roles. Users can read their own roles.
create policy "read own roles or master" on public.user_roles for select to authenticated
using (user_id = auth.uid() or public.is_master_super_admin());
create policy "master manages roles" on public.user_roles for all to authenticated
using (public.is_master_super_admin()) with check (public.is_master_super_admin());

create policy "schools visible publicly" on public.schools for select to anon, authenticated using (true);
create policy "master manages schools" on public.schools for all to authenticated
using (public.is_master_super_admin()) with check (public.is_master_super_admin());

create policy "folder read by school members" on public.media_folders for select to anon, authenticated
using (visibility='public' or public.has_school_role(school_id,array['SCHOOL_ADMIN','CONTENT_EDITOR','MEDIA_MANAGER','VIEWER']));
create policy "folder managers write" on public.media_folders for all to authenticated
using (public.has_school_role(school_id,array['SCHOOL_ADMIN','MEDIA_MANAGER']))
with check (public.has_school_role(school_id,array['SCHOOL_ADMIN','MEDIA_MANAGER']));

create policy "public media metadata readable" on public.media_assets for select to anon, authenticated
using ((access_level='public' and processing_status='ready') or public.has_school_role(school_id,array['SCHOOL_ADMIN','CONTENT_EDITOR','MEDIA_MANAGER','VIEWER']));
create policy "media managers insert" on public.media_assets for insert to authenticated
with check (public.has_school_role(school_id,array['SCHOOL_ADMIN','MEDIA_MANAGER']) and uploaded_by=auth.uid());
create policy "media managers update" on public.media_assets for update to authenticated
using (public.has_school_role(school_id,array['SCHOOL_ADMIN','MEDIA_MANAGER']))
with check (public.has_school_role(school_id,array['SCHOOL_ADMIN','MEDIA_MANAGER']));
create policy "media managers delete" on public.media_assets for delete to authenticated
using (public.has_school_role(school_id,array['SCHOOL_ADMIN','MEDIA_MANAGER']));

create policy "variants follow parent access" on public.media_variants for select to anon, authenticated
using (exists(select 1 from public.media_assets a where a.id=asset_id and ((a.access_level='public' and a.processing_status='ready') or public.has_school_role(a.school_id,array['SCHOOL_ADMIN','CONTENT_EDITOR','MEDIA_MANAGER','VIEWER']))));
create policy "media managers manage variants" on public.media_variants for all to authenticated
using (exists(select 1 from public.media_assets a where a.id=asset_id and public.has_school_role(a.school_id,array['SCHOOL_ADMIN','MEDIA_MANAGER'])))
with check (exists(select 1 from public.media_assets a where a.id=asset_id and public.has_school_role(a.school_id,array['SCHOOL_ADMIN','MEDIA_MANAGER'])));

create policy "audit visible to admins" on public.audit_logs for select to authenticated
using (public.is_master_super_admin() or (school_id is not null and public.has_school_role(school_id,array['SCHOOL_ADMIN'])));
create policy "audit insert by signed in actor" on public.audit_logs for insert to authenticated
with check (actor_id=auth.uid() and (school_id is null or public.has_school_role(school_id,array['SCHOOL_ADMIN','MEDIA_MANAGER','CONTENT_EDITOR'])));

-- Storage buckets: public assets for approved website media; private bucket for restricted files.
insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
values
 ('school-public-media','school-public-media',true,52428800,
  array['image/jpeg','image/png','image/webp','image/avif','image/gif','video/mp4','video/webm','audio/mpeg','audio/mp4','audio/ogg','audio/wav','application/pdf','application/msword','application/vnd.openxmlformats-officedocument.wordprocessingml.document','application/vnd.ms-powerpoint','application/vnd.openxmlformats-officedocument.presentationml.presentation','application/vnd.ms-excel','application/vnd.openxmlformats-officedocument.spreadsheetml.sheet','application/vnd.oasis.opendocument.text','application/vnd.oasis.opendocument.spreadsheet','text/plain','text/csv']),
 ('school-private-files','school-private-files',false,104857600,null)
on conflict(id) do update set public=excluded.public,file_size_limit=excluded.file_size_limit,allowed_mime_types=excluded.allowed_mime_types;

-- Object key convention: <school_uuid>/<folder_slug>/<uuid>.<ext>. The first path segment is the tenant ID.
create policy "public approved media download" on storage.objects for select to anon, authenticated
using (bucket_id='school-public-media');
create policy "private files readable by school members" on storage.objects for select to authenticated
using (bucket_id='school-private-files' and (public.is_master_super_admin() or exists(
 select 1 from public.user_roles r where r.user_id=auth.uid() and r.school_id::text=(storage.foldername(name))[1]
)));
create policy "school media managers upload" on storage.objects for insert to authenticated
with check (bucket_id in ('school-public-media','school-private-files') and exists(
 select 1 from public.user_roles r where r.user_id=auth.uid() and r.school_id::text=(storage.foldername(name))[1]
 and r.role in ('SCHOOL_ADMIN','MEDIA_MANAGER')
) or (bucket_id in ('school-public-media','school-private-files') and public.is_master_super_admin()));
create policy "school media managers update" on storage.objects for update to authenticated
using (bucket_id in ('school-public-media','school-private-files') and (public.is_master_super_admin() or exists(
 select 1 from public.user_roles r where r.user_id=auth.uid() and r.school_id::text=(storage.foldername(name))[1] and r.role in ('SCHOOL_ADMIN','MEDIA_MANAGER')
))) with check (bucket_id in ('school-public-media','school-private-files'));
create policy "school media managers delete" on storage.objects for delete to authenticated
using (bucket_id in ('school-public-media','school-private-files') and (public.is_master_super_admin() or exists(
 select 1 from public.user_roles r where r.user_id=auth.uid() and r.school_id::text=(storage.foldername(name))[1] and r.role in ('SCHOOL_ADMIN','MEDIA_MANAGER')
)));

-- NOTE: Do not expose service_role keys in browsers. Add virus scanning, MIME sniffing,
-- quota enforcement and content moderation in a trusted server/Edge Function before production.
