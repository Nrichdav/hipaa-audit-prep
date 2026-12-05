# Yearly update and release process (vendor)

## How updates reach clinics
A **content pack** (`2027.1.hapack`) is a digitally signed data file. It replaces state modules (and, when HIPAA changes, the federal questions and policy templates). It never touches a clinic's records or edited policies, never runs code, and cannot be installed unless it verifies against the public key shipped with the app (`update_key.pub`).

Delivery options (the app works the same for all):
1. **Email (recommended if you sell):** send the `.hapack` to paying customers (BCC or a mail service). The clinic goes to Updates, chooses the file, reviews the change list, clicks Install. Works on air-gapped PCs.
2. **GitHub:** attach the `.hapack` to a Release, or commit `latest.hapack`. A clinic admin may paste the https link into Updates > "Check for updates online" (opt-in; plain download, redirects followed safely). **Use a separate packs-only repository, never the source repo**, until you decide the licensing model. A public repo gives the pack to everyone, which matters if updates are the paid product; email (or a private download link) keeps it for subscribers. The signature stops forgery, not sharing.
3. **Manual download link:** any https URL works the same way.

No telemetry: the app never contacts you on its own. You will not know who updated. That is deliberate and is what keeps you outside business-associate status (see `LEGAL-REVIEW.md`).

## One-time setup
1. `python3 tools/keygen.py` creates `private.pem` and `update_key.pub`.
2. Move `private.pem` OFFLINE (encrypted USB plus a second backup copy). **Never commit it** (it is already in `.gitignore`). Losing it means you cannot ever sign an update clinics will accept; leaking it means anyone can. Ship `update_key.pub` with every copy of the app.

## Every January (and after any major rule change)
1. **Federal:** check HHS/OCR for the Security Rule status (RIN 0945-AA22). If a final rule is published, update `content.py` (questions, policy text, remove "2027-ready" tags that became mandatory, add effective dates) and build with `--with-federal`.
2. **Each state module:** open `states_data.py` / `states.py`. For every entry, re-read the statute or AG page, and clear every item in its `verify` list (the pending-bill items first). Search the state legislature for new bills and signed acts from the past session. Update numbers, citations and text; set `verified_on` (WA is in `states.py`).
3. Items still unconfirmed stay in `verify`: say so honestly.
4. Run `.venv/bin/python -m unittest tests` (all green).
5. Have the attorney review the diff (`git diff`), especially deadline and threshold changes. Keep their sign-off (email is fine) with the release record.
6. Write plain release notes (one line per change, including re-verified-no-change).
7. Bump `BASE_VERSION` / `BASE_RELEASED` in `states.py` AFTER building the pack so new installs start current:
   `tools/build_pack.py --version 2027.1 --released 2027-01-20 --notes notes.txt --key /offline/private.pem [--with-federal]`
8. Test: install the pack on a scratch copy (Updates page) and confirm the change list matches your notes.
9. Send it (email / GitHub release). Keep the pack and the notes forever (6-year documentation habit).

## Out-of-cycle updates
Issue a pack within days of: a final HIPAA Security Rule, an enacted change to a state breach law, a new state health-privacy law, or an error you find. Same steps, shorter review.

## What clinics see
- A banner and a dashboard finding if their content is over 12 months old.
- A review screen before installing: release notes, which modules change, and whether their state is affected.
- After installing: a "review these changes" card until an admin or editor confirms. The confirmation is logged (who and when), which is useful audit evidence that the practice stayed current.

## Obligations to keep in mind (confirm with counsel)
- The license promises reasonable efforts, not currency (LICENSE.txt section 7). Do not market updates as a guarantee of compliance.
- If you sell yearly updates, say what they include and when, and that lapsed subscriptions still run on old content with a stale-content warning.
- Your email list is customer contact data (not PHI). Follow email-marketing rules; updates tied to the product are transactional, but get advice before promotional emails.
- Never accept a clinic's database or backups for troubleshooting.

## Rotating the signing key (do this before you need to)
`update_key.pub` may contain **more than one** public key (paste the PEM blocks one after another). A pack is accepted if any installed key verifies it.
1. Generate the new pair offline (`tools/keygen.py`, keep the new private key offline too).
2. Ship an app release whose `update_key.pub` contains **old + new** public keys. Clinics get this through your normal installer update.
3. Once nearly all clinics have it, sign packs with the new key only.
4. In a later release, remove the old public key.
If the old key leaked, step 2 must go out as a full installer release (a pack cannot carry keys, by design), and the old key should be dropped as soon as practical. Keep a written key-custody note: who holds the private key, where the offline copies are, who can approve a release.
