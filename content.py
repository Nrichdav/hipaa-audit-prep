"""Static compliance content: risk-analysis questions and policy templates.

Each question: (id, safeguard, citation, text, impact 1-3, proposed)
`proposed` marks items the January 2025 HHS Security Rule NPRM would make
mandatory. That rule is NOT final; these are shown as "2027-ready" extras.
"""

SAFEGUARDS = ["Administrative", "Physical", "Technical", "Privacy", "Breach"]

QUESTIONS = [
    # ---- Administrative (Security Rule 164.308)
    ("A1", "Administrative", "164.308(a)(1)(ii)(A)", "A written, enterprise-wide security risk analysis covering all ePHI was completed and is reviewed at least annually (annual review is OCR guidance and is proposed to become mandatory).", 3, True),
    ("A2", "Administrative", "164.308(a)(1)(ii)(B)", "A risk management plan exists and identified risks are tracked to remediation.", 3, False),
    ("A3", "Administrative", "164.308(a)(1)(ii)(C)", "A sanction policy for workforce members who violate HIPAA policies exists and is applied.", 2, False),
    ("A4", "Administrative", "164.308(a)(1)(ii)(D)", "System activity records (EHR, server, email audit logs) are reviewed on a regular schedule.", 2, False),
    ("A5", "Administrative", "164.308(a)(2)", "A named Security Official is responsible for the security program.", 3, False),
    ("A6", "Administrative", "164.308(a)(3)", "Staff access to ePHI is authorized and supervised based on job role.", 2, False),
    ("A7", "Administrative", "164.308(a)(3)(ii)(C)", "Access is removed promptly (best practice: same day) when a workforce member leaves or changes roles.", 3, False),
    ("A8", "Administrative", "164.308(a)(4)", "Access follows minimum-necessary, role-based rules, reviewed at least annually.", 2, False),
    ("A9", "Administrative", "164.308(a)(5)", "All workforce members receive HIPAA security awareness training (including phishing) at hire and periodically (annual refresher recommended).", 3, False),
    ("A10", "Administrative", "164.308(a)(6)", "A documented security incident response procedure exists and staff know how to report.", 3, False),
    ("A11", "Administrative", "164.308(a)(7)(ii)(A)", "ePHI is backed up on a defined schedule, with at least one copy offline or immutable.", 3, False),
    ("A12", "Administrative", "164.308(a)(7)(ii)(B-C)", "Disaster recovery and emergency-mode operation plans are documented, with target restore times.", 2, True),
    ("A13", "Administrative", "164.308(a)(7)(ii)(D)", "Backups are restore-tested and the contingency plan is exercised at least [annually].", 2, True),
    ("A14", "Administrative", "164.308(a)(8)", "A periodic technical and non-technical evaluation of safeguards is performed.", 2, False),
    ("A15", "Administrative", "164.308(b)", "A signed Business Associate Agreement exists with every vendor that touches ePHI.", 3, False),
    ("A16", "Administrative", "NPRM (proposed, not final)", "A written inventory of all technology assets that touch ePHI and a network map are maintained.", 2, True),
    # ---- Physical (164.310)
    ("P1", "Physical", "164.310(a)", "Servers, network gear and paper records are in locked or access-controlled areas.", 2, False),
    ("P2", "Physical", "164.310(a)(2)(iii-iv)", "Visitors and maintenance/repair activity in ePHI areas are controlled and recorded.", 1, False),
    ("P3", "Physical", "164.310(b-c)", "Workstations auto-lock, and screens are positioned away from public view.", 2, False),
    ("P4", "Physical", "164.310(d)(2)(i-ii)", "Drives, phones, copiers and other media are securely wiped or destroyed before disposal or reuse.", 3, False),
    ("P5", "Physical", "164.310(d)(2)(iii)", "Movement of portable media and devices holding ePHI is tracked.", 1, False),
    # ---- Technical (164.312)
    ("T1", "Technical", "164.312(a)(2)(i)", "Every user has a unique login; no shared accounts.", 3, False),
    ("T2", "Technical", "164.312(d)", "Multi-factor authentication is enforced on EHR, email, remote access and admin accounts.", 3, True),
    ("T3", "Technical", "164.312(a)(2)(iii)", "Sessions log off automatically after inactivity.", 2, False),
    ("T4", "Technical", "164.312(a)(2)(iv)", "ePHI is encrypted at rest on laptops, servers, phones and backups.", 3, True),
    ("T5", "Technical", "164.312(e)", "ePHI is encrypted in transit (TLS, VPN, secure email/fax/portal).", 3, True),
    ("T6", "Technical", "164.312(b)", "Audit logging is enabled in the EHR and key systems, and logs are retained.", 2, False),
    ("T7", "Technical", "164.312(c)", "Controls protect ePHI from improper alteration (permissions, backups, change control).", 1, False),
    ("T8", "Technical", "164.308(a)(5)(ii)(B)", "Anti-malware / endpoint protection runs and updates on all devices.", 3, True),
    ("T9", "Technical", "NPRM (proposed, not final)", "Critical patches are applied promptly (proposed: within 15 days) and unsupported software is retired.", 2, True),
    ("T10", "Technical", "NPRM (proposed, not final)", "Vulnerability scans run at least every 6 months and penetration testing at least annually.", 2, True),
    ("T11", "Technical", "NPRM (proposed, not final)", "A firewall is in place and the network is segmented (guest Wi-Fi and medical devices separated).", 3, True),
    ("T12", "Technical", "164.312(a)(2)(ii)", "An emergency (break-glass) access procedure for ePHI exists.", 1, False),
    # ---- Privacy Rule
    ("V1", "Privacy", "164.520", "A Notice of Privacy Practices is posted, on the website, and given to patients.", 2, False),
    ("V2", "Privacy", "164.530(a)", "A named Privacy Official is designated.", 2, False),
    ("V3", "Privacy", "164.524", "Patient access requests can be fulfilled within 30 days (one 30-day extension allowed with written notice), with a documented process.", 3, False),
    ("V4", "Privacy", "164.502(b)", "A minimum-necessary policy governs uses and disclosures.", 2, False),
    ("V5", "Privacy", "164.508", "Signed authorizations are obtained for disclosures that are not treatment, payment or operations.", 2, False),
    ("V6", "Privacy", "164.528", "Disclosures that must be accounted for are tracked.", 1, False),
    # ---- Breach / documentation
    ("B1", "Breach", "164.400-414", "A breach notification procedure exists (patients and HHS within 60 days; media/HHS rules for 500+).", 3, False),
    ("B2", "Breach", "164.316(b)", "All policies, risk analyses, training and incident records are retained for at least 6 years (state law may require longer).", 2, False),
]

POLICIES = {
    "risk": ("Security Management and Risk Analysis", "164.308(a)(1)",
        """{{practice}} will conduct an accurate and thorough risk analysis of all electronic protected health information (ePHI) at least [annually] and whenever systems, vendors or operations change significantly.
1. The Security Official ({{security_officer}}) owns the analysis and the risk management plan.
2. Identified risks are rated, assigned an owner and a due date, and tracked until closed.
3. The analysis, plan and evidence of remediation are retained for six (6) years.
4. Activity logs of key systems are reviewed at least [monthly]."""),
    "workforce": ("Workforce Security and Sanctions", "164.308(a)(3), (a)(1)(ii)(C)",
        """1. Access to ePHI is granted only by role, approved by the Security Official.
2. On termination or role change, all access (EHR, email, VPN, building keys, shared passwords) is removed the [same business day].
3. Workforce members who violate HIPAA policy are subject to documented sanctions up to termination. Sanctions are recorded.
4. Workforce members may report concerns without retaliation."""),
    "access": ("Access Control and Authentication", "164.312(a), (d)",
        """1. Every user has a unique ID. Shared accounts are prohibited.
2. Multi-factor authentication is required for EHR, email, remote access and administrator accounts.
3. Passwords must be at least [12] characters; they are never written down in public view or shared.
4. Sessions lock automatically after no more than [15] minutes of inactivity.
5. Access rights are reviewed at least [annually] by {{security_officer}}.
6. An emergency access procedure is documented for urgent patient-care situations."""),
    "training": ("Security Awareness Training", "164.308(a)(5)",
        """1. All workforce members complete HIPAA privacy and security training within [30] days of hire and at least [annually].
2. Training covers phishing, password hygiene, device security, incident reporting and the minimum-necessary rule.
3. Attendance is recorded and retained for six (6) years."""),
    "incident": ("Incident Response and Breach Notification", "164.308(a)(6), 164.400-414",
        """1. Anyone who suspects an incident (lost device, misdirected record, malware, unauthorized access) reports it immediately to {{security_officer}}.
2. The incident is logged with the date of discovery. The four-factor risk assessment is completed: nature of the PHI, who received it, whether it was actually viewed, and how far risk has been mitigated.
3. Unless low probability of compromise is demonstrated, it is a breach. Affected individuals are notified without unreasonable delay and no later than 60 days after discovery.
4. Breaches affecting 500 or more individuals are reported to HHS and prominent media at the same time; smaller breaches are reported to HHS within 60 days after the end of the calendar year.
5. Business associates must notify {{practice}} of breaches as the agreement requires."""),
    "contingency": ("Contingency, Backup and Disaster Recovery", "164.308(a)(7)",
        """1. ePHI is backed up at least [daily], with at least one copy offline or immutable and one stored off-site.
2. Restore tests are performed and recorded at least [annually].
3. A disaster recovery plan lists critical systems, restore priority and target recovery times.
4. An emergency-mode plan describes how patient care continues on paper during an outage.
5. The plan is exercised at least [annually] and updated afterward."""),
    "devices": ("Device and Media Controls", "164.310(d)",
        """1. All devices holding ePHI are listed in the asset inventory.
2. Laptops, phones and portable media holding ePHI are encrypted.
3. Before disposal or reuse, media is wiped to NIST SP 800-88 standards or physically destroyed, and the action is recorded.
4. Personal devices may access ePHI only if approved by {{security_officer}} and encrypted."""),
    "physical": ("Facility and Workstation Security", "164.310(a)-(c)",
        """1. Server/network equipment and paper records are kept in locked or access-controlled areas.
2. Visitors are escorted in ePHI areas; maintenance visits are recorded.
3. Workstations auto-lock and screens face away from public view.
4. Keys and access codes are reassigned or changed when staff leave."""),
    "transmission": ("Encryption and Transmission Security", "164.312(a)(2)(iv), (e)",
        """1. ePHI is encrypted at rest and in transit using current industry standards (e.g., AES-256, TLS 1.2+).
2. ePHI is emailed or texted only through approved secure channels.
3. Guest Wi-Fi is segregated from the clinical network.
4. Software is kept patched; critical patches are applied within [15] days."""),
    "baa": ("Business Associate Management", "164.308(b), 164.502(e)",
        """1. Before any vendor creates, receives, maintains or transmits ePHI for {{practice}}, a signed Business Associate Agreement is required.
2. All business associates are listed in the BAA register with renewal dates.
3. BAAs are reviewed at least [annually]. Vendors are asked to confirm their security safeguards annually.
4. Agreements are terminated and data returned or destroyed if a vendor violates terms."""),
    "privacy": ("Privacy Practices and Patient Rights", "164.520-528",
        """1. {{privacy_officer}} is the designated Privacy Official.
2. The Notice of Privacy Practices is posted in the office and on the website and given to new patients.
3. Patient requests for access are fulfilled within 30 days; copies in electronic form are provided when requested and readily producible.
4. Requests for amendment and for an accounting of disclosures are handled per 45 CFR 164.526 and 164.528.
5. Only the minimum necessary PHI is used or disclosed, except for treatment.
6. Disclosures other than for treatment, payment or operations require a signed authorization."""),
    "retention": ("Documentation and Retention", "164.316(b)",
        """1. All HIPAA policies, risk analyses, training records, BAAs, incident and breach records are kept for six (6) years, or longer where state law requires from creation or last effective date.
2. Policies are reviewed at least annually and whenever the law or operations change.
3. Documentation is available to the workforce members who need it."""),
}
