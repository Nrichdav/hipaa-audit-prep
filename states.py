"""State law modules. A module may only contain provisions that were checked
against a primary source, with the source listed. Anything uncertain goes in
`verify` and is surfaced in the UI as "confirm with counsel".

HIPAA preempts only state law that is LESS protective, so a stricter state rule
applies on top of the federal baseline. Modules therefore only tighten.

To add a state: copy the WA entry, fill every field, cite sources, set
verified_on. tests.py refuses modules without sources/verified_on.
"""

STATES = {
    "": {
        "name": "Federal baseline only (no state module)",
        "verified_on": None,
        "breach": {}, "retention_years": None, "overrides": {}, "questions": [], "addenda": {},
        "verify": ["No state rules are applied. Most states add stricter privacy, breach, retention or licensing-board rules."],
        "sources": [],
    },
    "WA": {
        "name": "Washington",
        "verified_on": "2026-12-05",
        # individual notice and AG notice, per RCW 19.255.010 as summarized by the WA AG
        "breach": {"individual_days": 30, "ag_min": 501, "ag_label": "Washington Attorney General", "ag_text": "when more than 500 Washington residents are affected"},
        "retention_years": 6,
        "overrides": {
            "V3": ("Written patient requests to inspect or copy records are answered within 15 working days (21 working days with written reasons if delayed).", "RCW 70.02.080; WAC 246-817-310"),
            "B1": ("A breach notification procedure exists (patients within 30 days of discovery under Washington law, which is stricter than HIPAA's 60; HHS; and the Washington AG where more than 500 residents are affected).", "164.400-414; RCW 19.255.010"),
        },
        "questions": [
            ("WA1", "State", "RCW 70.02.100", "Patient requests to correct or amend records are acted on within 10 days, or the patient is notified of an extension.", 2, False),
            ("WA2", "State", "WAC 246-817-310", "Dental patient records are kept readily accessible for at least 6 years from the last treatment (other professions: check your licensing board's rule).", 3, False),
            ("WA3", "State", "RCW 19.255.010", "The breach procedure covers Washington Attorney General notice when more than 500 Washington residents are affected (number affected, time frame, containment steps, copy of patient notice).", 3, False),
            ("WA4", "State", "RCW 19.373 (My Health My Data Act)", "Website/app/marketing tools (analytics, ad pixels, intake forms) that collect health-related data outside of HIPAA PHI have been reviewed with counsel for My Health My Data Act obligations (consent, privacy policy, no geofencing).", 2, False),
        ],
        "addenda": {
            "privacy": "WASHINGTON ADDENDUM (RCW 70.02): Written requests to examine or copy health care information are answered no later than 15 working days after receipt. If more time is needed, the patient receives written reasons and a date no later than 21 working days after receipt. Requests to correct or amend a record are acted on within 10 days (the patient is notified if an extension is needed). Denials follow RCW 70.02.090. Where Washington and federal rules differ, {{practice}} follows whichever is stricter.",
            "incident": "WASHINGTON ADDENDUM (RCW 19.255.010): Notice to affected Washington residents is required no later than 30 days after discovery of a breach, which is shorter than HIPAA's 60-day outer limit; {{practice}} uses the 30-day clock. If more than 500 Washington residents are affected, the Washington Attorney General is also notified, including the number of affected Washington residents (or an estimate), the time frame of the breach, steps taken to contain it, and a copy of the patient notice. Counsel confirms the AG timing that applies to HIPAA covered entities.",
            "retention": "WASHINGTON ADDENDUM: Licensed dentists keep patient records readily accessible for at least six years from the last treatment (WAC 246-817-310). Records of minors may need to be kept longer; confirm the current rule with counsel or the licensing commission. Disposal follows HIPAA destruction rules.",
        },
        "verify": [
            "AG-notice timing for HIPAA-covered entities: sources describe it as tied to the federal (HHS) notice, while the general rule is 30 days. This tool conservatively tracks 30 days.",
            "Whether the My Health My Data Act exempts HIPAA covered entities as entities or only exempts PHI as data is disputed in the sources reviewed. WA4 asks counsel to decide.",
            "Retention for minors' dental records was not confirmed in the current WAC text.",
            "Other professions (medical, chiropractic, physical therapy, etc.) have their own board retention rules; only dental is encoded.",
            "Other Washington rules not encoded: mental-health and substance-use records, reproductive/sensitive categories, minor-consent rules, sale-of-data rules.",
        ],
        "sources": [
            ("RCW 19.255.010 - breach notification", "https://app.leg.wa.gov/RCW/default.aspx?cite=19.255.010"),
            ("WA Attorney General - data breach laws", "https://atg.wa.gov/washington-s-data-breach-notification-laws"),
            ("WAC 246-817-310 - dental patient record retention", "https://lawfilesext.leg.wa.gov/law/WAC/WAC%20246%20%20TITLE/WAC%20246%20-817%20%20CHAPTER/WAC%20246%20-817%20-310.htm"),
            ("RCW 70.02 - Uniform Health Care Information Act", "https://app.leg.wa.gov/RCW/default.aspx?Cite=70.02"),
            ("RCW 19.373 - My Health My Data Act", "https://lawfilesext.leg.wa.gov/Law/RCWPDF/RCW%20%2019%20%20TITLE/RCW%20%2019%20.373%20%20CHAPTER/RCW%20%2019%20.373%20%20COMBINEDCHAPTER.pdf"),
        ],
    },
}


# ---- generated modules for every other jurisdiction (breach rules only; see LEGAL-REVIEW.md)
from states_data import DATA

GENERIC_VERIFY = [
    "Many states treat HIPAA-covered entities as compliant with the state consumer-notice rule but still require regulator (AG) notice; confirm how your state treats covered entities.",
    "Only breach-notification rules were researched for this state. State medical-records retention, patient-access timing, board rules and sensitive-record rules (mental health, substance use, minors, reproductive health) are NOT encoded: check your licensing board and counsel.",
    "Based on statute pages, state AG pages and law-firm summaries; several states amended their laws recently.",
]

TN_RETENTION = ("TN2", "State", "Tenn. Comp. R. & Regs. 0460-02-.12", "Dental records are kept at least 7 years from last contact (adults); minor patients' records until one year past majority or 7 years from last contact, whichever is longer.", 3, False)


def _build(code, row):
    name, cite, url, ind, ag_min, ag, when, verify = row
    pre = code
    if ind is None:
        pat = "without unreasonable delay (HIPAA's 60-day outer limit still applies)"
    elif ind < 60:
        pat = f"within {ind} days of discovery, which is stricter than HIPAA's 60"
    else:
        pat = f"within {ind} days (the same outer limit as HIPAA)"
    if ag_min is None:
        reg = f"{name}'s general breach statute requires no routine regulator notice (confirm for HIPAA entities)"
    else:
        reg = f"the {ag} is notified {when}"
    qtext = f"The breach procedure follows {name} law: patients are notified {pat}, and {reg}."
    b = {}
    if ind is not None: b["individual_days"] = ind
    if ag_min is not None:
        b.update(ag_min=ag_min, ag_label=ag, ag_text=when)
    addendum = (f"{name.upper()} ADDENDUM ({cite}): Notice to affected {name} residents is made {pat}. "
                + (f"The {ag} is notified {when}. " if ag_min is not None else "No routine regulator notice was identified under the general breach statute; counsel confirms. ")
                + "{{practice}} follows whichever of the HIPAA and state rules is stricter. Counsel confirms current requirements.")
    qs = [(f"{pre}1", "State", cite, qtext, 3, False)]
    ov = {}
    if b:
        ov["B1"] = (f"A breach notification procedure exists (patients {pat}; HHS under HIPAA; and state regulator notice where {name} requires it).", f"164.400-414; {cite}")
    mod = {"name": name, "verified_on": "2026-12-05", "breach": b, "retention_years": None,
           "overrides": ov, "questions": qs, "addenda": {"incident": addendum},
           "verify": verify + GENERIC_VERIFY,
           "sources": [(f"{name} breach law - {cite}", url)]}
    if code == "TN":
        mod["questions"].append(TN_RETENTION)
        mod["addenda"]["retention"] = "TENNESSEE ADDENDUM (Tenn. Comp. R. & Regs. 0460-02-.12): Dental records are kept at least 7 years from last contact for adults; for minors, until one year past the age of majority or 7 years from last contact, whichever is longer. Counsel confirms for other professions."
        mod["sources"].append(("Tenn. Comp. R. & Regs. 0460-02-.12 (dental records)", "https://www.law.cornell.edu/regulations/tennessee/Tenn-Comp-R-Regs-0460-02-.12"))
    return mod


for _c, _r in DATA.items():
    if _c != "WA":
        STATES[_c] = _build(_c, _r)

BASE_VERSION = "2026.1"      # content version built into this release
BASE_RELEASED = "2026-12-05"

# alphabetical selector with the federal-only choice first
STATES = {"": STATES[""], **dict(sorted(((k, v) for k, v in STATES.items() if k), key=lambda kv: kv[1]["name"]))}

BUILTIN = STATES  # what build_pack.py ships
