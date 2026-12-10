# Lugoba High School — Rebuilt Website and CMS Source

This archive is a rebuilt source package for the Lugoba High School public website and Supabase-backed administration foundation. It preserves the dark-green/gold identity and provides no-code page/content administration entry points. It is source code, not a live deployed service.

## Start here
1. Extract the ZIP.
2. Create a **dedicated Supabase project for Lugoba**.
3. In Supabase SQL Editor, run migrations in numeric order: `0001_base_schema.sql` through `0007_delegated_permissions_and_school_modules.sql`.
4. Configure `config/supabase-config.js` and `admin/supabase-config.js` with the project URL and public anon/publishable key. Never put a `service_role` key in browser files.
5. Create the first Auth user in Supabase Dashboard. Use the SQL in `docs/ADMIN-PROVISIONING.sql` to assign the first school admin.
6. Sign in at `/admin/cms.html`; use `/admin/control.html` for Master Super Admin controls and `/admin/content.html` for school content.
7. Deploy the folder to HTTPS static hosting.

## Role controls
The Master Super Admin is global. School admins are school-scoped and cannot manage Master Super Admin accounts. Migration 0007 adds granular permission grants and a trigger protecting Master roles, including protection against demoting/removing the final Master account. See `docs/ROLE-PERMISSION-MATRIX.md`.

## Content support
The package includes public pages, CMS page editing, navigation/settings, media library, and new structured data modules for academic resources, news, events, staff, gallery albums, admissions and contact enquiries. The content manager is a basic no-code management surface; it does not yet implement every advanced workflow. See `docs/CONTENT-COVERAGE.md` and `docs/REMAINING_GAPS_AUDIT.md`.

## Media safety
The browser upload screen is not a malware scanner. Before accepting public uploads in production, implement trusted server-side MIME sniffing, extension allowlists, quotas, rate limits, malware scanning/quarantine, and safe private-file authorization. Never expose private admission documents through public buckets.

## Test before launch
Use `tests/SMOKE_TESTS.md` plus the security tests in `docs/SECURITY.md`. Verify RLS with separate anonymous, school-admin, content-editor, admissions-officer, media-manager and Master accounts. Check cross-school access denial, Master-role protection, upload restrictions, applicant privacy, backups and restore.

## Known incomplete areas
This is not a complete student information/finance/attendance ERP. Advanced admission review, applicant communications, document verification, export/reporting, staff editing, gallery item workflows, calendar UI, scheduled publishing, background processing, malware scanning, anti-spam and restore tooling are not fully implemented. The live Supabase project, credentials, Auth users and hosting are not included in a ZIP and have not been configured or tested here.
