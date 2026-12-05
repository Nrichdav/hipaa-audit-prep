# Legal review notes (prepared by an AI assistant, NOT a licensed attorney - not legal advice)

Have a licensed health-privacy attorney review this file, the in-app wording, and `content.py` before distribution.

## Changes already made
1. Renamed "HIPAA Ready" to "HIPAA Audit Prep Tracker": "ready"/"compliant" wording can read as a compliance guarantee (FTC deceptive-claims risk). HHS/OCR certifies no software.
2. Disclaimers: not legal advice, no attorney-client relationship, no certification, no HHS endorsement. Setup requires a recorded acknowledgment.
3. Policy templates: practice-chosen numbers (12 chars, 15 min, daily, 15 days...) are [bracketed]; a policy cannot be adopted until every bracket is resolved. Reason: an auditor and OCR measure a practice against its OWN written policies; over-promising creates violations.
4. Best practice vs. requirement: annual risk analysis, same-day deprovisioning and annual training are labeled as recommendations/proposals where the current rule says only "periodic"/"prompt".
5. NPRM items are cited as "NPRM (proposed, not final)" with no invented section numbers.
6. Records HIPAA requires be kept 6 years (164.316(b)(2)) can no longer be deleted in-app (incidents, BAAs, workforce/training, contingency tests). Deletion of such records could be spoliation.
7. Free-text fields reject SSN/email/phone/DOB/MRN patterns so the tool doesn't become a PHI repository (and so the vendor doesn't become a business associate).
8. Binder labeled as a self-prepared record, not an attestation.

## Open questions for counsel
- Business associate status: stays outside BA status only if the vendor never creates, receives, maintains or transmits PHI. Remote support, cloud hosting or telemetry would change that and require a BAA.
- Pattern-matching cannot guarantee no PHI is entered; consider a stronger user agreement.
- Distribution terms: license, warranty disclaimer, limitation of liability, indemnity, E&O/cyber insurance, whether selling "compliance" software triggers state consumer-protection law.
- State law: stricter privacy/breach/retention rules (and state AG notice duties) vary by state; add state modules for target states.
- Dental-specific: dental practices are covered entities only if they bill electronically; confirm applicability per client. 42 CFR Part 2 and state-specific categories (mental health, minors) are not covered.
- Verify every CFR citation and the 60-day/30-day periods against current eCFR; confirm NPRM (Jan 2025) status before relying on "2027-ready" labels.
- Self-signed TLS and local-only key storage: confirm they meet client risk tolerance for "reasonable and appropriate" safeguards.
- Clinics' own use: the generated binder is discoverable in an investigation or litigation; counsel should advise on privilege and honest-recordkeeping practices.

## State modules (added)
- `states.py` holds one module per state. Only Washington exists; all other states fall back to "federal baseline only" and the UI says so. No state rules were guessed.
- A module can only tighten HIPAA (HIPAA preempts only less-protective state law). WA changes: 30-day patient notice clock (RCW 19.255.010) instead of 60; flags possible WA Attorney General notice when >500 people affected; 15/21-working-day access and 10-day amendment timelines (RCW 70.02.080/.100); dental record retention 6 years from last treatment (WAC 246-817-310); My Health My Data Act review question; non-editable state addenda on the privacy, incident and retention policies and in the binder.
- Facts came from the statute/AG pages plus secondary law-firm summaries (checked 2026-12-05). Open items for counsel are listed in `states.py` under `verify` and shown in the UI: AG-notice timing for HIPAA covered entities, MHMDA entity-level exemption, minors' record retention, non-dental professions, and unencoded WA categories (mental health, SUD, minors' consent).
- Maintenance duty: state law changes. Someone must re-verify each module on a schedule (suggest each January and after each legislative session) and bump `verified_on`.

## 50-state + DC modules (added 2026-12-05)
- **Scope:** every state and DC has a module with its *breach-notification* rules (patient deadline, regulator notice and threshold). Retention, patient-access timing, licensing-board rules and sensitive-record rules are NOT encoded except Washington (full) and Tennessee dental retention. Each module says so in the app.
- **Method:** one search per state against the statute/AG page plus law-firm summaries. Sources frequently conflicted (e.g. "more than N" vs "N or more", whether a no-harm finding avoids AG notice, 2024-2026 amendments). `states_data.py` lists every discrepancy in `verify` and the UI shows it as "confirm with counsel".
- **Conservative rule:** where sources disagreed on a threshold, the lower number is used. The app only prompts the user to "confirm", so a false prompt is safer than a missed one.
- **Needs primary-source verification before sale:** TX (AG deadline 30 vs 60 days), CA (15-day AG clock trigger), NJ (30-day patient deadline claim), AL/AR/IN/AZ (AG day counts appear only in summaries), VA (AG trigger and medical-information statute), UT, OK (2026 changes), LA (Administrative Code 10-day rule), MI/MS/CT/RI/MO/IL pending-bill items, KY/WY/GA HIPAA-entity treatment.
- **HIPAA-covered entities:** many states deem HIPAA compliance sufficient for patient notice yet still require regulator notice; each module carries a general caution. Counsel should decide per state.
- **Maintenance duty:** assign someone to re-verify all modules each January and after each legislative session; bump `verified_on`. A stale module is worse than none.

## Updates (added)
- Delivery is by signed content pack via email and/or GitHub (see `UPDATE-PROCESS.md`). Packs are data only, Ed25519-signed, schema-checked, version-monotonic. The app never phones home; the optional online check is opt-in and sends only a plain HTTPS GET.
- Counsel to confirm: (a) a public packs repo gives paid content away; (b) email-marketing rules for update announcements; (c) what the yearly subscription promises; (d) the vendor's duty when it learns of an error in a pack it shipped (suggest a notice process and an out-of-cycle fix policy); (e) the signing key is a critical asset: document custody and a loss/compromise plan.
