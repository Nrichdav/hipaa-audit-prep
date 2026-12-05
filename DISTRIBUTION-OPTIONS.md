# Distribution decision (AI-prepared, not legal advice - confirm with a licensed attorney)

## What is set now
**Proprietary, all rights reserved, free 30-day evaluation, then a paid per-practice license** (`LICENSE.txt`). Chosen because it is the only choice that keeps every later option open: you can always open-source or dual-license later, but code released under an open-source license cannot be taken back for the versions already released.

## Your options
| Model | Money | Trust/credibility | Risk |
|---|---|---|---|
| **A. Paid, proprietary (current)** | License + yearly update subscription | Clinics cannot inspect the code unless you grant it | Piracy; clinics must trust the security claims |
| **B. Open source (MIT/Apache)** | None directly; sell support/setup | Auditable by anyone | Anyone, including competitors, can sell it; no way to reclaim |
| **C. Open source (AGPL-3.0) + paid commercial license (dual license)** | Companies that cannot accept AGPL buy a commercial license | Auditable; copyleft stops closed competing SaaS forks | Needs you to own all the copyright (contributor agreement); AGPL scares some buyers |
| **D. Source-available (PolyForm Shield / BSL)** | Paid for commercial use | Code can be read | Not "open source"; some clinics' IT dislike it |
| **E. Open core** | Free core, paid state modules/updates | Core auditable | Must decide which parts are paid; modules are the real value |

## Recommendation
Start with **A**, with the state modules and their updates as the recurring-revenue product (the law changes, so the content is what clinics pay to keep current). If you later want auditability as a selling point, move to **C** or **E**. Do not publish the code publicly under any license until you decide.

## Things to do (an attorney can help)
1. **Form an entity** (Washington LLC) and put its legal name in `LICENSE.txt` in place of the bracketed placeholders. Selling under your own name leaves your personal assets exposed to claims.
2. **Insurance:** ask a broker about technology errors-and-omissions plus cyber liability. Clients will ask, and a compliance tool that "misses" a rule is the classic claim.
3. **Trademark:** run a search on "HIPAA Audit Prep Tracker" before spending on branding; a descriptive name is weak and may conflict with others.
4. **Copyright:** much of this code was written with AI assistance. In the U.S., purely AI-generated material may not be copyrightable; human-authored selection, arrangement and edits can be. Keep records of your own contributions and ask counsel how that affects enforcing the license.
5. **Sales taxes / business license:** Washington may tax software sales; check with the Department of Revenue and your city.
6. **Never** take or touch client PHI (support, hosting, telemetry) without a business associate agreement and a much larger security program.
7. **Reseller or hosting deals** (serving many clinics for them) change your legal position; they need their own agreement.
