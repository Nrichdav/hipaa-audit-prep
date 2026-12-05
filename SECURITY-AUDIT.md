# Security audit and penetration test: HIPAA Audit Prep Tracker

Date: 2026-12-05. Tester: the repo owner, on their own code, on throwaway local instances with separate data directories (no real data touched).
**This is not an independent third-party assessment.** It is a thorough self-audit by the same party that wrote much of the code. Get an outside penetration test before selling to clinics (see "Not covered").

## Method
1. Static analysis: Bandit over all Python; manual review of auth, sessions, crypto, SQL, templates, file/URL handling.
2. Dependency scan: pip-audit on `requirements.txt` (no known vulnerabilities at time of test).
3. Live attacks against a running server (waitress, real HTTP): anonymous route sweep of all 20 routes; CSRF (missing/wrong/cross-session token, GET logout); authorization (viewer/editor vs admin routes, role tampering); session theft/replay/revocation; login enumeration (message and timing), lockout, brute-force flood; SQL injection, stored XSS and template injection across every field and page; entity/path tampering; oversized bodies and fields; update-pack upload (garbage, oversized, tampered, wrong key, rollback); SSRF through the update URL (loopback, link-local, IPv6, hex/decimal/short IP forms, file://); audit-log forgery; file permissions; concurrency (24 parallel writes); login-flood latency; TLS protocol versions in network mode.
4. Fix, add regression tests (23 new), then re-run the same attacks against a fresh instance (before/after below).

## Findings

| ID | Severity | Finding | Status |
|---|---|---|---|
| SEC-01 | **High** | Sessions lived only in the client cookie. A user deleted by an admin, or a user who logged out, kept working with a copied cookie until idle timeout; role came from the cookie. | **Fixed**: server-side sessions; identity and role read from the database on every request; revoked on logout, deletion, password change/reset, 2FA change; 12-hour absolute lifetime. |
| SEC-02 | **High** | The audit log was described as tamper-evident but used plain SHA-256: anyone with file access could delete an entry, recompute the chain, and the screen still said "chain verified". Demonstrated. | **Fixed (with limits)**: HMAC with a separate secret key; unambiguous encoding; old logs still verify. New "integrity anchor" (`number:hash`) you save outside the computer proves later that nothing was removed. Residual risk R1. |
| SEC-03 | Medium | Account enumeration: login failure took ~52 ms for real users vs ~100 ms for unknown ones, and a locked account said "locked". | **Fixed**: exactly one password hash per attempt; one identical message for wrong password, unknown user and locked account. |
| SEC-04 | Medium | Unauthenticated audit flooding: each failed login wrote a row with an unbounded username (50,000 characters accepted), enabling disk growth and burying real events. | **Fixed**: fields bounded (64/60/300), per-address throttle (30 failures per 10 minutes, then HTTP 429 with a single audit notice). |
| SEC-05 | Medium | No two-factor sign-in, no password change, no admin reset (the app recommended MFA to clinics but lacked it). | **Fixed**: password change; admin reset with forced change; TOTP (RFC 6238) with recovery codes, replay protection, secret encrypted at rest, optional "require for everyone", dashboard finding for accounts without it. |
| SEC-06 | Medium | A correctly signed update pack with missing fields would crash pages; `individual_days: 0` would raise false deadlines; a corrupt pack on disk could keep the app failing at every start. | **Fixed**: strict schema and range checks (1 to 60 days, required fields); any bad or unreadable pack is ignored and built-in content is used. |
| SEC-07 | Medium | Network mode used Flask's development server. | **Fixed**: waitress locally; cheroot with TLS in network mode (verified TLS 1.2/1.3 only, plain HTTP refused, HSTS sent). |
| SEC-08 | Low | scrypt N=2^15 (below current guidance); hash format did not record parameters. | **Fixed**: N=2^16, parameters stored per hash, old hashes upgraded at next login. |
| SEC-09 | Low | No common-password or username check. | **Fixed**. |
| SEC-10 | Low | Invalid date input caused HTTP 500; unbounded integers. | **Fixed**: friendly message; integers capped. |
| SEC-11 | Low | No HSTS in HTTPS mode, no Permissions-Policy. | **Fixed**. |
| SEC-12 | Low | "No PHI" text check bypassed by `ssn 123456789`, `5551234567`, "john dot doe at gmail dot com", "born March 4 1980". | **Improved**; inherent limit remains (R4). |
| SEC-13 | (found during fix) | My new session guard wiped the pending two-factor state on stray requests such as a browser fetching the favicon. | **Fixed before release**; regression test added. |

## Before / after (same attack, same method)
| Attack | Before | After |
|---|---|---|
| Deleted user's session | works (200) | refused (302) |
| Cookie replay after logout | works (200) | refused (302) |
| Login failure timing (real vs unknown) | 52 ms vs 100 ms | 106 ms vs 104 ms |
| Lock status revealed | yes | one identical message |
| Forged audit chain, no key | "chain verified" | "TAMPERING DETECTED" |
| Audit flood, 40 requests | +30 rows, 50,002-char names | 29 refused (429), +12 rows, 64-char names |
| Pack missing required keys / 0-day deadline | accepted | rejected |
| Invalid date | HTTP 500 | friendly 200 |

## What held up (tested, no issue found)
Anonymous access to all 20 routes (all redirect to sign-in); CSRF (missing, wrong, other-session token all 400; GET logout 405); viewer and editor blocked from admin routes (403) and role tampering in the cookie ignored; SQL injection (users table intact; generic table queries only ever use fixed table names selected from an allow-list, so the Bandit B608 warnings are false positives); stored XSS and `{{7*7}}` template injection in every field, practice name and officer names, across all pages including the binder; entity-name injection (404); oversized body (413) and oversized update file (413); tampered, wrong-key, garbage and rollback packs; SSRF via update URL (loopback, localhost, 169.254.169.254, IPv6, hex/decimal/short IPs, file:// all refused); data directory 0700 and key/database files 0600; concurrency (24 parallel writes, no errors); login flood (other pages stayed fast).

## Residual risks: status after the second round (2026-12-05)
| ID | Risk | Status |
|---|---|---|
| R1 | Keys beside the database | **Fixed where the OS provides a key store** (GNOME Keyring/KWallet, macOS Keychain; Windows Credential Manager is untested). Keys move there automatically, old key files are overwritten and deleted, and a missing key is never silently regenerated (the app stops and points to restore). Without a key store the app falls back to files, says so on the dashboard, and still relies on full-disk encryption. A copied data folder alone no longer exposes the encrypted notes; an attacker running as the same logged-in OS user still can. |
| R2 | DNS rebinding in update fetch | **Fixed**: one lookup, every answer must be public, and the connection goes to that exact address (certificate still checked against the real name). Tested with a rebinding resolver. |
| R3 | Self-signed certificate | **Reduced, not eliminated**: the certificate fingerprint is printed at start and shown on the Account page so staff can verify the browser warning; a certificate you supply (`tls.crt`/`tls.key`) is used and never replaced; the built-in one renews itself before expiry. A browser-trusted certificate (internal CA or a domain you control) is the only way to remove the warning entirely. |
| R4 | PHI text check is heuristic | **Improved** (honorific + name, street addresses; no false alarms on tested technical wording). **Cannot be fully fixed**: software cannot reliably recognise arbitrary names. Mitigated by notice text and the 'no PHI' design. |
| R5 | Lockout used to block sign-in | **Fixed for the common case**: the 5-strike lock is per username **and** computer, so an outsider locks only their own address. Sustained guessing (30 failures across any addresses) still locks the account until it expires or an admin presses Unlock. A distributed attacker can still force that lock; the cost is a delay, not data exposure. |
| R6 | CSP allowed inline styles | **Fixed**: `style-src` uses a per-response nonce; every inline `style=` is rewritten into a class; no inline event handlers remain. (This also exposed that the Print button and the delete/quit confirmations were dead code under the no-script policy; the Print button is removed and confirmations are now required checkboxes.) |
| R7 | Single update signing key | **Mitigated**: multiple trusted keys are supported for rotation (see UPDATE-PROCESS.md). Key custody remains a process control for the vendor. |
| New | No backup | **Added**: Backup page produces a passphrase-encrypted file (database + keys); restore is a command-line action with the program stopped (`python app.py --restore FILE`), and the dashboard flags backups older than 30 days. Restore verified end to end against the real OS key store. |

Remaining open: R1 (same-user attacker, key-store-less machines), R3 (warning without a trusted certificate), R4 (inherent), R5 (distributed lockout delay), and R7 (vendor key custody is a procedure, not code). Windows build and Windows key store are untested.

## Not covered (do before selling)
Independent third-party penetration test; real-browser testing (including the final installer); the Windows/macOS build and installer (untested here); backup/restore procedures; multi-computer load; physical and OS-level security of clinic machines; supply-chain integrity of the build pipeline; accessibility; formal threat model for the vendor side (key custody, release pipeline). Retest after any change to authentication, sessions, updates or crypto.

## How to re-run
`.venv/bin/python -m unittest tests` (76 tests, including the security regressions named `test_sec_*`). Pen-test scripts used here were throwaway; the regression tests encode the same attacks.
