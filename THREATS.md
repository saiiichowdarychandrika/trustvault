# THREATS

Each row: the attack, how the app stops it, and the test that proves it (`tests/test_security.py`).

| # | Attack | Defence | Test |
|---|---|---|---|
| 1 | Change/guess a document id or URL (IDOR) | Every route calls `access_for()` against the DB; unrelated users get 404 (existence not revealed); ids are random UUIDs (defence in depth only) | `TestG1.test_unshared_doc_unreachable` |
| 2 | Call endpoints directly / without login | `login_required` on every route except login/register | `TestG1.test_anonymous_refused` |
| 3 | Use a previously valid link after revoke | No tokens or cached grants; share row is deleted and re-checked on each request | `TestG2G3.test_levels_and_revoke` |
| 4 | View-only user downloads | `/download` requires level `download` or owner; else 403 | `TestG2G3.test_levels_and_revoke` |
| 5 | Non-owner shares/revokes/deletes (even a user with download) | `CAN_MANAGE` = owner or admin, enforced server-side | `TestG4.test_only_owner_or_admin_manage` |
| 6 | Edit/delete audit rows via the app | No route writes to audit except `audit()`; DB triggers abort UPDATE/DELETE | `TestG5.test_cannot_edit_or_delete` |
| 7 | Tamper with audit via raw DB access | SHA-256 hash chain; `/audit` shows BROKEN position | `TestG5.test_tampering_is_detected` |
| 8 | Missing or duplicate audit entries | Action and its audit row commit in one `BEGIN IMMEDIATE` transaction | `TestG5.test_one_entry_per_action_and_chain` |
| 9 | CSRF (force a logged-in user to share/revoke) | Per-session CSRF token on every POST; SameSite=Lax cookie | `TestG1.test_csrf_required` |
| 10 | Stolen DB leaks passwords | Werkzeug salted password hashes | `TestG1.test_password_is_hashed` |
| 11 | Uploaded HTML/SVG runs script on our origin | Only pdf/png/jpg/gif/txt served inline; everything else octet-stream; `nosniff` + CSP `sandbox` | manual (see below) |
| 12 | Session fixation / stale role | `session.clear()` on login; role read from DB each request | code review |
| 13 | Audit viewing leaks others' activity | Owners see only rows for their documents; admins see all | `TestG5.test_visibility` |

| 14 | Password brute-forcing | 5 failed logins per username in 10 min -> 429 lockout (counted from the audit log; resets after a successful login) | `TestFeatures.test_login_lockout` |
| 15 | Error pages leaking whether a document exists | 404 wording is identical for 'missing' and 'no access' | `TestFeatures.test_friendly_404` |
| 16 | Reading another owner's trail via `?doc=` filter | Owner scoping is applied first; the filter only narrows | `TestFeatures.test_doc_audit_filter_and_scope` |

## Known limits (honest)
- A **view** user can see the content in the browser; nothing technical stops screenshots/copying. Download is blocked, not "save as".
- Lockout is per username (not per IP), so an attacker can temporarily lock a known victim out. Trade-off accepted; no data is exposed.
- Someone with full DB write access *and* knowledge of the algorithm could recompute the whole chain; anchor the latest hash externally to close this.
- Admins can manage sharing and read the audit log but deliberately cannot read file contents.
- Manual check for #11: upload an `.html` file containing `<script>alert(1)</script>`, open `/view` — it must download, not execute.
