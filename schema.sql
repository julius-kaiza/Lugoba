-- Lugoba High School base schema. Apply first in a fresh Supabase project.
create extension if not exists pgcrypto;
create table if not exists public.schools (
 id uuid primary key default gen_random_uuid(), name text not null, slug text not null unique,
 created_at timestamptz not null default now()
);
insert into public.schools(name,slug) values ('Lugoba High School','lugoba-high-school') on conflict(slug) do nothing;
create table if not exists public.user_roles (
 id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users(id) on delete cascade,
 school_id uuid references public.schools(id) on delete cascade,
 role text not null check(role in ('MASTER_SUPER_ADMIN','SCHOOL_ADMIN','CONTENT_EDITOR','MEDIA_MANAGER','VIEWER','ACADEMIC_MANAGER','ADMISSIONS_OFFICER')),
 created_at timestamptz not null default now(),
 check((role='MASTER_SUPER_ADMIN' and school_id is null) or (role<>'MASTER_SUPER_ADMIN' and school_id is not null))
);
create unique index if not exists user_roles_unique_scope on public.user_roles(user_id,coalesce(school_id,'00000000-0000-0000-0000-000000000000'::uuid),role);
create or replace function public.is_master_super_admin() returns boolean language sql stable security definer set search_path=public,pg_temp as $$
 select exists(select 1 from public.user_roles r where r.user_id=auth.uid() and r.role='MASTER_SUPER_ADMIN' and r.school_id is null)
$$;
create or replace function public.has_school_role(p_school_id uuid,p_roles text[]) returns boolean language sql stable security definer set search_path=public,pg_temp as $$
 select public.is_master_super_admin() or exists(select 1 from public.user_roles r where r.user_id=auth.uid() and r.school_id=p_school_id and r.role=any(p_roles))
$$;
revoke all on function public.is_master_super_admin() from public;
revoke all on function public.has_school_role(uuid,text[]) from public;
grant execute on function public.is_master_super_admin() to anon,authenticated;
grant execute on function public.has_school_role(uuid,text[]) to anon,authenticated;
create table if not exists public.media_folders (
 id uuid primary key default gen_random_uuid(), school_id uuid not null references public.schools(id) on delete cascade,
 parent_id uuid references public.media_folders(id) on delete cascade, name text not null, slug text not null,
 visibility text not null default 'private' check(visibility in ('public','private','restricted')),
 created_by uuid references auth.users(id) on delete set null, created_at timestamptz not null default now(), unique(school_id,parent_id,slug)
);
insert into public.media_folders(school_id,name,slug,visibility)
select s.id, v.name, v.slug, 'private'
from public.schools s
cross join (values ('General','general'),('News & announcements','news'),('Events','events'),('Academics','academics'),('Sports & clubs','sports'),('Admissions','admissions'),('Documents','documents'),('Branding','branding')) as v(name,slug)
where s.slug='lugoba-high-school'
  and not exists(select 1 from public.media_folders f where f.school_id=s.id and f.parent_id is null and f.slug=v.slug)
on conflict do nothing;
create table if not exists public.media_assets (
 id uuid primary key default gen_random_uuid(), school_id uuid not null references public.schools(id) on delete cascade,
 folder_id uuid references public.media_folders(id) on delete set null, uploaded_by uuid references auth.users(id) on delete set null,
 original_name text not null, storage_bucket text not null check(storage_bucket in ('school-public-media','school-private-files')),
 storage_path text not null, mime_type text not null,
 media_category text not null check(media_category in ('image','video','audio','document','presentation','spreadsheet','archive','other')),
 extension text, size_bytes bigint not null check(size_bytes>0), checksum_sha256 text, title text, description text, alt_text text,
 caption text, tags text[] not null default '{}', access_level text not null default 'private' check(access_level in ('public','authenticated','restricted','private')),
 processing_status text not null default 'pending' check(processing_status in ('pending','uploaded','processing','ready','quarantined','failed')),
 created_at timestamptz not null default now(), updated_at timestamptz not null default now(), unique(storage_bucket,storage_path)
);
create index if not exists media_assets_school_created_idx on public.media_assets(school_id,created_at desc);
create table if not exists public.audit_logs (
 id bigint generated always as identity primary key, school_id uuid references public.schools(id) on delete set null,
 actor_id uuid references auth.users(id) on delete set null, action text not null, resource_type text not null,
 resource_id text, details jsonb not null default '{}'::jsonb, created_at timestamptz not null default now()
);
alter table public.schools enable row level security;
alter table public.user_roles enable row level security;
alter table public.media_folders enable row level security;
alter table public.media_assets enable row level security;
alter table public.audit_logs enable row level security;
drop policy if exists lugoba_schools_public_read on public.schools;
create policy lugoba_schools_public_read on public.schools for select to anon,authenticated using(true);
drop policy if exists lugoba_schools_master_write on public.schools;
create policy lugoba_schools_master_write on public.schools for all to authenticated using(public.is_master_super_admin()) with check(public.is_master_super_admin());
drop policy if exists lugoba_roles_self_read on public.user_roles;
create policy lugoba_roles_self_read on public.user_roles for select to authenticated using(user_id=auth.uid() or public.is_master_super_admin());
drop policy if exists lugoba_roles_master_write on public.user_roles;
create policy lugoba_roles_master_write on public.user_roles for all to authenticated using(public.is_master_super_admin()) with check(public.is_master_super_admin());
drop policy if exists lugoba_folders_read on public.media_folders;
create policy lugoba_folders_read on public.media_folders for select to anon,authenticated using(visibility='public' or public.has_school_role(school_id,array['SCHOOL_ADMIN','CONTENT_EDITOR','MEDIA_MANAGER','VIEWER']));
drop policy if exists lugoba_folders_write on public.media_folders;
create policy lugoba_folders_write on public.media_folders for all to authenticated using(public.has_school_role(school_id,array['SCHOOL_ADMIN','MEDIA_MANAGER'])) with check(public.has_school_role(school_id,array['SCHOOL_ADMIN','MEDIA_MANAGER']));
drop policy if exists lugoba_media_public_read on public.media_assets;
create policy lugoba_media_public_read on public.media_assets for select to anon,authenticated using(access_level='public' and processing_status='ready' or public.has_school_role(school_id,array['SCHOOL_ADMIN','CONTENT_EDITOR','MEDIA_MANAGER','VIEWER']));
drop policy if exists lugoba_media_manager_insert on public.media_assets;
create policy lugoba_media_manager_insert on public.media_assets for insert to authenticated with check(public.has_school_role(school_id,array['SCHOOL_ADMIN','MEDIA_MANAGER']) and uploaded_by=auth.uid());
drop policy if exists lugoba_media_manager_update on public.media_assets;
create policy lugoba_media_manager_update on public.media_assets for update to authenticated using(public.has_school_role(school_id,array['SCHOOL_ADMIN','MEDIA_MANAGER'])) with check(public.has_school_role(school_id,array['SCHOOL_ADMIN','MEDIA_MANAGER']));
drop policy if exists lugoba_media_manager_delete on public.media_assets;
create policy lugoba_media_manager_delete on public.media_assets for delete to authenticated using(public.has_school_role(school_id,array['SCHOOL_ADMIN','MEDIA_MANAGER']));
drop policy if exists lugoba_audit_read on public.audit_logs;
create policy lugoba_audit_read on public.audit_logs for select to authenticated using(public.is_master_super_admin() or public.has_school_role(school_id,array['SCHOOL_ADMIN']));
drop policy if exists lugoba_audit_insert on public.audit_logs;
create policy lugoba_audit_insert on public.audit_logs for insert to authenticated with check(actor_id=auth.uid() and (school_id is null or public.has_school_role(school_id,array['SCHOOL_ADMIN','MEDIA_MANAGER','CONTENT_EDITOR'])));
insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types) values
 ('school-public-media','school-public-media',true,52428800,array['image/jpeg','image/png','image/webp','image/avif','image/gif','video/mp4','video/webm','audio/mpeg','audio/mp4','audio/ogg','audio/wav','application/pdf','application/msword','application/vnd.openxmlformats-officedocument.wordprocessingml.document','application/vnd.ms-powerpoint','application/vnd.openxmlformats-officedocument.presentationml.presentation','application/vnd.ms-excel','application/vnd.openxmlformats-officedocument.spreadsheetml.sheet','text/plain','text/csv']),
 ('school-private-files','school-private-files',false,104857600,null)
on conflict(id) do update set public=excluded.public,file_size_limit=excluded.file_size_limit,allowed_mime_types=excluded.allowed_mime_types;
-- Storage policies scope writes to the school UUID in path segment one.
drop policy if exists lugoba_storage_public_read on storage.objects;
create policy lugoba_storage_public_read on storage.objects for select to anon,authenticated using(bucket_id='school-public-media');
drop policy if exists lugoba_storage_private_read on storage.objects;
create policy lugoba_storage_private_read on storage.objects for select to authenticated using(bucket_id='school-private-files' and (public.is_master_super_admin() or exists(select 1 from public.user_roles r where r.user_id=auth.uid() and r.school_id::text=(storage.foldername(name))[1])));
drop policy if exists lugoba_storage_insert on storage.objects;
create policy lugoba_storage_insert on storage.objects for insert to authenticated with check(bucket_id in ('school-public-media','school-private-files') and (public.is_master_super_admin() or exists(select 1 from public.user_roles r where r.user_id=auth.uid() and r.school_id::text=(storage.foldername(name))[1] and r.role in ('SCHOOL_ADMIN','MEDIA_MANAGER'))));
drop policy if exists lugoba_storage_update on storage.objects;
create policy lugoba_storage_update on storage.objects for update to authenticated using(bucket_id in ('school-public-media','school-private-files') and (public.is_master_super_admin() or exists(select 1 from public.user_roles r where r.user_id=auth.uid() and r.school_id::text=(storage.foldername(name))[1] and r.role in ('SCHOOL_ADMIN','MEDIA_MANAGER')))) with check(bucket_id in ('school-public-media','school-private-files') and (public.is_master_super_admin() or exists(select 1 from public.user_roles r where r.user_id=auth.uid() and r.school_id::text=(storage.foldername(name))[1] and r.role in ('SCHOOL_ADMIN','MEDIA_MANAGER'))));
drop policy if exists lugoba_storage_delete on storage.objects;
create policy lugoba_storage_delete on storage.objects for delete to authenticated using(bucket_id in ('school-public-media','school-private-files') and (public.is_master_super_admin() or exists(select 1 from public.user_roles r where r.user_id=auth.uid() and r.school_id::text=(storage.foldername(name))[1] and r.role in ('SCHOOL_ADMIN','MEDIA_MANAGER'))));

-- Lugoba High School CMS core. Apply AFTER schema.sql in Supabase SQL Editor.
-- RLS is school-scoped. Do not expose service_role credentials to the browser.
-- Extend the original role constraint for the CMS's departmental roles.
alter table public.user_roles drop constraint if exists user_roles_role_check;
alter table public.user_roles add constraint user_roles_role_check check (role in ('MASTER_SUPER_ADMIN','SCHOOL_ADMIN','CONTENT_EDITOR','MEDIA_MANAGER','VIEWER','ACADEMIC_MANAGER','ADMISSIONS_OFFICER'));
create table if not exists public.cms_pages (
 id uuid primary key default gen_random_uuid(),
 school_id uuid not null references public.schools(id) on delete cascade,
 parent_id uuid references public.cms_pages(id) on delete set null,
 title text not null check (length(trim(title)) between 1 and 100),
 slug text not null check (slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$'),
 summary text not null default '',
 seo_title text not null default '',
 seo_description text not null default '',
 status text not null default 'draft' check (status in ('draft','published','scheduled','archived')),
 publish_at timestamptz,
 created_by uuid references auth.users(id) on delete set null,
 updated_by uuid references auth.users(id) on delete set null,
 created_at timestamptz not null default now(),
 updated_at timestamptz not null default now(),
 unique(school_id,slug)
);
create index if not exists cms_pages_school_status_idx on public.cms_pages(school_id,status,updated_at desc);
create table if not exists public.cms_page_sections (
 id uuid primary key default gen_random_uuid(),
 page_id uuid not null references public.cms_pages(id) on delete cascade,
 school_id uuid not null references public.schools(id) on delete cascade,
 position integer not null check(position > 0),
 section_type text not null check(section_type in ('text','notice','image','button','download','gallery','video','table','list','custom')),
 heading text not null default '',
 body text not null default '',
 media_url text not null default '',
 settings jsonb not null default '{}'::jsonb,
 created_by uuid references auth.users(id) on delete set null,
 created_at timestamptz not null default now(),
 unique(page_id,position)
);
create index if not exists cms_sections_page_position_idx on public.cms_page_sections(page_id,position);
create table if not exists public.cms_navigation (
 id uuid primary key default gen_random_uuid(),
 school_id uuid not null references public.schools(id) on delete cascade,
 parent_id uuid references public.cms_navigation(id) on delete cascade,
 label text not null check(length(trim(label)) between 1 and 80),
 url text not null,
 position integer not null default 1,
 enabled boolean not null default true,
 location text not null default 'header' check(location in ('header','footer','quick_links','mobile')),
 created_at timestamptz not null default now()
);
create index if not exists cms_navigation_school_position_idx on public.cms_navigation(school_id,location,position);

alter table public.cms_pages enable row level security;
alter table public.cms_page_sections enable row level security;
alter table public.cms_navigation enable row level security;

-- Public visitors can read only published pages; authenticated staff need an explicit school role.
drop policy if exists "cms pages read published or staff" on public.cms_pages;
create policy "cms pages read published or staff" on public.cms_pages for select to anon,authenticated
using ((status='published' and (publish_at is null or publish_at <= now())) or public.has_school_role(school_id,array['SCHOOL_ADMIN','CONTENT_EDITOR','ACADEMIC_MANAGER','ADMISSIONS_OFFICER','VIEWER']));
drop policy if exists "cms editors manage pages" on public.cms_pages;
create policy "cms editors manage pages" on public.cms_pages for all to authenticated
using (public.has_school_role(school_id,array['SCHOOL_ADMIN','CONTENT_EDITOR']))
with check (public.has_school_role(school_id,array['SCHOOL_ADMIN','CONTENT_EDITOR']));

drop policy if exists "cms sections read published parent or staff" on public.cms_page_sections;
create policy "cms sections read published parent or staff" on public.cms_page_sections for select to anon,authenticated
using (exists(select 1 from public.cms_pages p where p.id=page_id and ((p.status='published' and (p.publish_at is null or p.publish_at<=now())) or public.has_school_role(p.school_id,array['SCHOOL_ADMIN','CONTENT_EDITOR','ACADEMIC_MANAGER','ADMISSIONS_OFFICER','VIEWER']))));
drop policy if exists "cms editors manage sections" on public.cms_page_sections;
create policy "cms editors manage sections" on public.cms_page_sections for all to authenticated
using (public.has_school_role(school_id,array['SCHOOL_ADMIN','CONTENT_EDITOR']))
with check (public.has_school_role(school_id,array['SCHOOL_ADMIN','CONTENT_EDITOR']) and exists(select 1 from public.cms_pages p where p.id=page_id and p.school_id=public.cms_page_sections.school_id));

drop policy if exists "cms navigation public read" on public.cms_navigation;
create policy "cms navigation public read" on public.cms_navigation for select to anon,authenticated
using (enabled or public.has_school_role(school_id,array['SCHOOL_ADMIN','CONTENT_EDITOR','VIEWER']));
drop policy if exists "cms navigation editors manage" on public.cms_navigation;
create policy "cms navigation editors manage" on public.cms_navigation for all to authenticated
using (public.has_school_role(school_id,array['SCHOOL_ADMIN','CONTENT_EDITOR']))
with check (public.has_school_role(school_id,array['SCHOOL_ADMIN','CONTENT_EDITOR']));

-- Update timestamps consistently.
create or replace function public.set_cms_updated_at() returns trigger language plpgsql as $$
begin new.updated_at=now(); return new; end; $$;
drop trigger if exists cms_pages_updated_at on public.cms_pages;
create trigger cms_pages_updated_at before update on public.cms_pages for each row execute function public.set_cms_updated_at();

-- Lugoba High School: harden Storage object policies.
-- Review the existing policies in Supabase before applying. This migration replaces
-- the broad original object update check with tenant-aware path validation.

-- Remove the initial policy names from schema.sql, if present.
drop policy if exists "public approved media download" on storage.objects;
drop policy if exists "private files readable by school members" on storage.objects;
drop policy if exists "school media managers upload" on storage.objects;
drop policy if exists "school media managers update" on storage.objects;
drop policy if exists "school media managers delete" on storage.objects;

-- Public objects can be downloaded anonymously, but public bucket writes remain role-gated.
create policy "lugoba public media read" on storage.objects
for select to anon, authenticated
using (bucket_id = 'school-public-media');

-- Private objects are only readable by a school member whose school UUID is the first path segment.
create policy "lugoba private media read" on storage.objects
for select to authenticated
using (
  bucket_id = 'school-private-files'
  and (
    public.is_master_super_admin()
    or exists (
      select 1 from public.user_roles r
      where r.user_id = auth.uid()
        and r.school_id::text = (storage.foldername(name))[1]
        and r.role in ('SCHOOL_ADMIN','CONTENT_EDITOR','MEDIA_MANAGER','VIEWER')
    )
  )
);

-- Only school admins/media managers (or master super admins) may upload, update, or delete.
-- Both USING and WITH CHECK validate the tenant path, preventing a user from moving an
-- object into another school's folder through an update.
create policy "lugoba media manager insert" on storage.objects
for insert to authenticated
with check (
  bucket_id in ('school-public-media','school-private-files')
  and (
    public.is_master_super_admin()
    or exists (
      select 1 from public.user_roles r
      where r.user_id = auth.uid()
        and r.school_id::text = (storage.foldername(name))[1]
        and r.role in ('SCHOOL_ADMIN','MEDIA_MANAGER')
    )
  )
);

create policy "lugoba media manager update" on storage.objects
for update to authenticated
using (
  bucket_id in ('school-public-media','school-private-files')
  and (
    public.is_master_super_admin()
    or exists (
      select 1 from public.user_roles r
      where r.user_id = auth.uid()
        and r.school_id::text = (storage.foldername(name))[1]
        and r.role in ('SCHOOL_ADMIN','MEDIA_MANAGER')
    )
  )
)
with check (
  bucket_id in ('school-public-media','school-private-files')
  and (
    public.is_master_super_admin()
    or exists (
      select 1 from public.user_roles r
      where r.user_id = auth.uid()
        and r.school_id::text = (storage.foldername(name))[1]
        and r.role in ('SCHOOL_ADMIN','MEDIA_MANAGER')
    )
  )
);

create policy "lugoba media manager delete" on storage.objects
for delete to authenticated
using (
  bucket_id in ('school-public-media','school-private-files')
  and (
    public.is_master_super_admin()
    or exists (
      select 1 from public.user_roles r
      where r.user_id = auth.uid()
        and r.school_id::text = (storage.foldername(name))[1]
        and r.role in ('SCHOOL_ADMIN','MEDIA_MANAGER')
    )
  )
);

-- Lugoba High School CMS production hardening migration.
-- Apply AFTER the repository's existing schema.sql and the CMS core migration.
-- Run in Supabase SQL editor as a database owner. Review against your live schema first.
begin;

-- Ensure all expected CMS roles are accepted by the original role constraint.
alter table public.user_roles drop constraint if exists user_roles_role_check;
alter table public.user_roles add constraint user_roles_role_check
  check (role in ('MASTER_SUPER_ADMIN','SCHOOL_ADMIN','CONTENT_EDITOR','MEDIA_MANAGER','VIEWER','ACADEMIC_MANAGER','ADMISSIONS_OFFICER'));

-- Tenant integrity: prevent a page parent or navigation parent from crossing schools.
create or replace function public.cms_assert_page_parent_school()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  if new.parent_id is not null and not exists (
    select 1 from public.cms_pages p where p.id = new.parent_id and p.school_id = new.school_id
  ) then raise exception 'Parent page must belong to the same school'; end if;
  return new;
end; $$;
drop trigger if exists cms_page_parent_school_guard on public.cms_pages;
create trigger cms_page_parent_school_guard before insert or update of parent_id, school_id
on public.cms_pages for each row execute function public.cms_assert_page_parent_school();

create or replace function public.cms_assert_navigation_parent_school()
returns trigger language plpgsql security definer set search_path = public
as $$
begin
  if new.parent_id is not null and not exists (
    select 1 from public.cms_navigation n where n.id = new.parent_id and n.school_id = new.school_id
  ) then raise exception 'Parent navigation item must belong to the same school'; end if;
  return new;
end; $$;
drop trigger if exists cms_navigation_parent_school_guard on public.cms_navigation;
create trigger cms_navigation_parent_school_guard before insert or update of parent_id, school_id
on public.cms_navigation for each row execute function public.cms_assert_navigation_parent_school();

-- Soft deletion preserves recovery and auditability.
alter table public.cms_pages add column if not exists deleted_at timestamptz;
alter table public.cms_pages add column if not exists version integer not null default 1;
alter table public.cms_pages add column if not exists published_at timestamptz;
create index if not exists cms_pages_live_lookup_idx
  on public.cms_pages(school_id, slug) where deleted_at is null and status = 'published';
create index if not exists cms_pages_recycle_idx on public.cms_pages(school_id, deleted_at) where deleted_at is not null;

create or replace function public.cms_touch_page()
returns trigger language plpgsql set search_path = public
as $$
begin
  new.updated_at := now();
  if tg_op = 'UPDATE' then new.version := old.version + 1; end if;
  if new.status = 'published' and old.status is distinct from 'published' then new.published_at := now(); end if;
  return new;
end; $$;
drop trigger if exists cms_pages_updated_at on public.cms_pages;
drop trigger if exists cms_pages_touch on public.cms_pages;
create trigger cms_pages_touch before update on public.cms_pages for each row execute function public.cms_touch_page();

-- Remove permissive legacy CMS policies by known names, then install explicit policies.
drop policy if exists "cms pages read published or staff" on public.cms_pages;
drop policy if exists "cms editors manage pages" on public.cms_pages;
drop policy if exists lugoba_cms_pages_public_read on public.cms_pages;
drop policy if exists lugoba_cms_pages_staff_read on public.cms_pages;
drop policy if exists lugoba_cms_pages_staff_write on public.cms_pages;
create policy lugoba_cms_pages_public_read on public.cms_pages for select to anon, authenticated
using (deleted_at is null and status = 'published' and (publish_at is null or publish_at <= now()));
create policy lugoba_cms_pages_staff_read on public.cms_pages for select to authenticated
using (public.has_school_role(school_id, array['MASTER_SUPER_ADMIN','SCHOOL_ADMIN','CONTENT_EDITOR','ACADEMIC_MANAGER','ADMISSIONS_OFFICER','VIEWER']));
create policy lugoba_cms_pages_staff_write on public.cms_pages for all to authenticated
using (deleted_at is null and public.has_school_role(school_id, array['MASTER_SUPER_ADMIN','SCHOOL_ADMIN','CONTENT_EDITOR']))
with check (public.has_school_role(school_id, array['MASTER_SUPER_ADMIN','SCHOOL_ADMIN','CONTENT_EDITOR']));

-- Public section reads must be through a currently published, non-deleted parent page.
drop policy if exists "cms sections read published parent or staff" on public.cms_page_sections;
drop policy if exists "cms editors manage sections" on public.cms_page_sections;
drop policy if exists lugoba_cms_sections_public_read on public.cms_page_sections;
drop policy if exists lugoba_cms_sections_staff_read on public.cms_page_sections;
drop policy if exists lugoba_cms_sections_staff_write on public.cms_page_sections;
create policy lugoba_cms_sections_public_read on public.cms_page_sections for select to anon, authenticated
using (exists(select 1 from public.cms_pages p where p.id = page_id and p.school_id = cms_page_sections.school_id
  and p.deleted_at is null and p.status = 'published' and (p.publish_at is null or p.publish_at <= now())));
create policy lugoba_cms_sections_staff_read on public.cms_page_sections for select to authenticated
using (public.has_school_role(school_id, array['MASTER_SUPER_ADMIN','SCHOOL_ADMIN','CONTENT_EDITOR','ACADEMIC_MANAGER','ADMISSIONS_OFFICER','VIEWER']));
create policy lugoba_cms_sections_staff_write on public.cms_page_sections for all to authenticated
using (public.has_school_role(school_id, array['MASTER_SUPER_ADMIN','SCHOOL_ADMIN','CONTENT_EDITOR']))
with check (public.has_school_role(school_id, array['MASTER_SUPER_ADMIN','SCHOOL_ADMIN','CONTENT_EDITOR'])
  and exists(select 1 from public.cms_pages p where p.id = page_id and p.school_id = cms_page_sections.school_id));

-- Navigation: public sees enabled items only; staff can manage within their tenant.
drop policy if exists "cms navigation public read" on public.cms_navigation;
drop policy if exists "cms navigation editors manage" on public.cms_navigation;
drop policy if exists lugoba_cms_navigation_public_read on public.cms_navigation;
drop policy if exists lugoba_cms_navigation_staff_read on public.cms_navigation;
drop policy if exists lugoba_cms_navigation_staff_write on public.cms_navigation;
create policy lugoba_cms_navigation_public_read on public.cms_navigation for select to anon, authenticated
using (enabled = true);
create policy lugoba_cms_navigation_staff_read on public.cms_navigation for select to authenticated
using (public.has_school_role(school_id, array['MASTER_SUPER_ADMIN','SCHOOL_ADMIN','CONTENT_EDITOR','VIEWER']));
create policy lugoba_cms_navigation_staff_write on public.cms_navigation for all to authenticated
using (public.has_school_role(school_id, array['MASTER_SUPER_ADMIN','SCHOOL_ADMIN','CONTENT_EDITOR']))
with check (public.has_school_role(school_id, array['MASTER_SUPER_ADMIN','SCHOOL_ADMIN','CONTENT_EDITOR']));

-- Enforce RLS even if a table was created outside the migration sequence.
alter table public.cms_pages enable row level security;
alter table public.cms_page_sections enable row level security;
alter table public.cms_navigation enable row level security;

commit;

begin;
create table if not exists public.school_public_settings(
 school_id uuid primary key references public.schools(id) on delete cascade,
 school_name text not null default 'Lugoba High School', whatsapp_number text not null default '',
 whatsapp_greeting text not null default 'Hello Lugoba High School. I would like to make an enquiry.',
 updated_at timestamptz not null default now()
);
create table if not exists public.contact_enquiries(
 id uuid primary key default gen_random_uuid(), school_id uuid not null references public.schools(id) on delete cascade,
 name text not null check(length(trim(name)) between 2 and 100), phone text not null check(length(trim(phone)) between 5 and 30),
 email text, topic text not null, message text not null check(length(trim(message)) between 2 and 2000),
 source text not null default 'website', status text not null default 'new' check(status in ('new','in_review','responded','closed','spam')),
 created_at timestamptz not null default now()
);
create index if not exists contact_enquiries_school_created_idx on public.contact_enquiries(school_id,created_at desc);
create table if not exists public.school_news(
 id uuid primary key default gen_random_uuid(), school_id uuid not null references public.schools(id) on delete cascade,
 title text not null, slug text not null, summary text not null default '', category text not null default 'SCHOOL NEWS',
 status text not null default 'draft' check(status in ('draft','published','archived')),
 published_at timestamptz, created_at timestamptz not null default now(), updated_at timestamptz not null default now(),
 unique(school_id,slug)
);
create index if not exists school_news_public_idx on public.school_news(school_id,published_at desc) where status='published';
alter table public.school_public_settings enable row level security;
alter table public.contact_enquiries enable row level security;
alter table public.school_news enable row level security;
drop policy if exists lugoba_public_settings_read on public.school_public_settings;
create policy lugoba_public_settings_read on public.school_public_settings for select to anon,authenticated using(true);
drop policy if exists lugoba_public_settings_admin on public.school_public_settings;
create policy lugoba_public_settings_admin on public.school_public_settings for all to authenticated using(public.has_school_role(school_id,array['SCHOOL_ADMIN'])) with check(public.has_school_role(school_id,array['SCHOOL_ADMIN']));
drop policy if exists lugoba_contact_public_insert on public.contact_enquiries;
create policy lugoba_contact_public_insert on public.contact_enquiries for insert to anon,authenticated with check(source='website' and status='new' and length(trim(name)) between 2 and 100 and length(trim(message)) between 2 and 2000);
drop policy if exists lugoba_contact_staff_read on public.contact_enquiries;
create policy lugoba_contact_staff_read on public.contact_enquiries for select to authenticated using(public.has_school_role(school_id,array['SCHOOL_ADMIN','ADMISSIONS_OFFICER']));
drop policy if exists lugoba_contact_staff_update on public.contact_enquiries;
create policy lugoba_contact_staff_update on public.contact_enquiries for update to authenticated using(public.has_school_role(school_id,array['SCHOOL_ADMIN','ADMISSIONS_OFFICER'])) with check(public.has_school_role(school_id,array['SCHOOL_ADMIN','ADMISSIONS_OFFICER']));
drop policy if exists lugoba_news_public_read on public.school_news;
create policy lugoba_news_public_read on public.school_news for select to anon,authenticated using(status='published' and published_at<=now());
drop policy if exists lugoba_news_staff_read on public.school_news;
create policy lugoba_news_staff_read on public.school_news for select to authenticated using(public.has_school_role(school_id,array['SCHOOL_ADMIN','CONTENT_EDITOR','ACADEMIC_MANAGER']));
drop policy if exists lugoba_news_staff_write on public.school_news;
create policy lugoba_news_staff_write on public.school_news for all to authenticated using(public.has_school_role(school_id,array['SCHOOL_ADMIN','CONTENT_EDITOR','ACADEMIC_MANAGER'])) with check(public.has_school_role(school_id,array['SCHOOL_ADMIN','CONTENT_EDITOR','ACADEMIC_MANAGER']));
commit;

