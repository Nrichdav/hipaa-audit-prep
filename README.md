# HIPAA Audit Prep Tracker

Local audit-readiness tracker for dental and small clinics. Runs on your own machine; no cloud, no accounts, no telemetry.

    ./run.sh            # http://127.0.0.1:5443, this computer only
    ./run.sh --lan      # HTTPS (self-signed) for other PCs on the clinic network

## State modules
Choose your state at setup (Users & settings later). All 50 states and DC have a breach-notification module (patient deadline, regulator notice). Washington also has records and access rules; Tennessee has dental retention. Other state rules (retention, access, boards) are not encoded: see `LEGAL-REVIEW.md`.

## What it does
Risk analysis (46 items mapped to 45 CFR 164), 12 policy templates, asset inventory, BAA register, workforce training, incident/breach log with 60-day clock, backup-test log, remediation tasks, dashboard of audit findings, printable evidence binder.
Stay-on-top features: a Deadlines page (training, BAA renewals, policy reviews, backup tests, breach clocks) with calendar (.ics) export, readiness-score history, one-click "+ Task" from any finding, encrypted evidence attachments (PDF/PNG/JPG/TXT/CSV, 5 MB, stored inside the encrypted-at-rest database and included in backups), and CSV import for assets, vendors, staff and tasks.
Items from the Jan 2025 HHS Security Rule proposal are tagged "2027-ready". That rule is **not final** (check federalregister.gov / reginfo.gov RIN 0945-AA22).

## Security design
Full results: `SECURITY-AUDIT.md`.
- No PHI stored. Free-text fields are Fernet-encrypted at rest. Keys live in the operating system's key store when available (else in 0600 files, flagged on the dashboard); turn on full-disk encryption either way. Use **Backup** monthly: one passphrase-encrypted file with data and keys. Restore: `python app.py --restore FILE.hapbak`.
- Server-side sessions revoked on logout, user deletion, password or 2FA change; 15-minute idle and 12-hour absolute limits; role always read from the database.
- scrypt password hashes (N=2^16, upgraded automatically), 12+ characters, common-password and username checks, 5-strike lockout and a per-address throttle; one identical error for every failed sign-in.
- Optional (or required) authenticator-app two-factor sign-in with recovery codes.
- HMAC-keyed audit chain plus an integrity anchor you save outside the computer; records actions, never field contents.
- CSRF tokens, strict cookies, CSP (no scripts), HSTS in HTTPS mode, roles: admin, editor, viewer (read-only).
- `--lan` mode forces TLS 1.2+ (cheroot). A self-signed certificate triggers a browser warning; use your own certificate for production.
- Update packs are Ed25519-signed, strictly validated, version-monotonic, and ignored if corrupt.

## Penetration test results
Full report: [`SECURITY-AUDIT.md`](SECURITY-AUDIT.md) (2026-12-05). This was a self-audit by an AI assistant on throwaway local instances, **not an independent third-party test**. Independent review is welcome.

- **Method:** Bandit static analysis, pip-audit (no known vulnerable dependencies), and live attacks against a running server: CSRF, authorization and role tampering, session theft/replay, login enumeration and brute force, SQL injection, XSS and template injection, SSRF via the update URL, malicious update packs, audit-log forgery, oversized input, concurrency and TLS versions.
- **Findings:** 13 total. 2 High (sessions survived logout/user deletion; audit-log chain could be forged), 5 Medium (account enumeration, audit flooding, no 2FA, bad update-pack handling, dev server in network mode), 5 Low, 1 regression caught before release. All fixed and covered by regression tests (`test_sec_*`).
- **Before / after:** deleted-user session 200 -> 302; cookie replay after logout 200 -> 302; login timing 52 ms vs 100 ms -> 106 ms vs 104 ms; forged audit chain "verified" -> "TAMPERING DETECTED"; audit flood +30 rows -> 429 after the limit.
- **Still open:** same-user attacker and machines without an OS key store, certificate warning in `--lan` mode, inherent limits of PHI pattern-matching, distributed lockout delay. Windows/macOS builds are untested.

## Limits
It does not certify compliance, give legal advice, or replace a qualified risk assessor. Policy templates need review by counsel. Not yet implemented: automatic backups, a one-click backup button, multi-practice support, an independent third-party penetration test.

Tests: `.venv/bin/python -m unittest tests`

## License
MIT (see `LICENSE.txt`). Not legal advice; does not certify HIPAA compliance.
