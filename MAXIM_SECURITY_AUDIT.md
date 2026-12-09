# MAXIM SPIN PRO — Engineering audit

## Scope inspected
- `index.html`, `pro.html`, and the SQL setup/migration files in the repository.
- This is a static source review. It is not a live penetration test and does not verify the current Supabase database state.

## Changes in this hardening pass
- Avatar URLs are now restricted to HTTPS before being inserted into image markup; images use lazy loading, async decoding, and a no-referrer policy.
- LIVE DISPLAY share tokens are stored as SHA-256 digests instead of MD5 digests. Existing MD5 tokens will stop validating after the updated SQL function is applied; admins must generate a fresh LIVE link after the migration.
- Added an idempotent SQL hardening patch that prevents more than one active SUPER ADMIN and adds indexes for common owner-scoped reads. It deliberately stops if the database already contains multiple active SUPER ADMIN rows.

## Important operational constraints
- The SQL patch must be run in Supabase SQL Editor by the project owner. It has not been run from this environment.
- Apply the updated `display_share_setup.sql` after `user_approval_setup.sql`. Then sign in as the owner and create a new LIVE link; old links based on MD5 will no longer work.
- Do not run the initial setup migrations blindly on a database already in use. Confirm migration history and back up data first.
- `pro.html` remains a browser-local demo using localStorage; it is not tenant-synced with the Supabase app.
- TikTok account selection is local UI state; automated LIVE event ingestion requires a separate server-side event receiver.
- Access keys are an optional management feature, not a mandatory gate protecting every page.

## Required verification before production use
1. Run the SQL migrations in the documented order, with a backup and a review of existing role rows.
2. Confirm exactly one active SUPER ADMIN exists.
3. Test with two separate user accounts and verify cross-tenant SELECT/INSERT/UPDATE/DELETE isolation.
4. Verify rejected/pending users cannot access app data.
5. Create, use, rotate, and revoke a LIVE token; verify an old token fails and a new token only returns its owner's data.
6. Test MODE 3 with insufficient balance, exact 10-coin balance, concurrent spins, and rollback behavior.
7. Test mobile/desktop layout, reduced-motion preferences, and browser storage disabled/full.

## Not claimed
No system is impossible to upgrade, bug-free, or perfectly secure. This review does not certify the live database, deployment, or third-party CDN availability.
