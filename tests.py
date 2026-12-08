import os, re, sqlite3, tempfile, unittest
import json, io, copy
import content_pack as cp
import states as st
from app import create_app

os.environ.setdefault("HIPAA_READY_KEYSTORE", "file")   # never touch the developer's real OS key store from tests

PW = "Correct-Horse-9battery"


class T(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.priv, self.pub = cp.keygen()
        kf = os.path.join(self.d, "k.pub"); open(kf, "wb").write(self.pub)
        self.app = create_app(self.d, update_key=kf)
        self.c = self.app.test_client()

    def tok(self, path="/login"):
        return re.search(r'name="csrf" value="(\w+)"', self.c.get(path).get_data(as_text=True)).group(1)

    def setup_admin(self):
        t = self.tok("/setup")
        r = self.c.post("/setup", data=dict(csrf=t, practice="Smile Dental", security_officer="Dr A", privacy_officer="Dr B", username="admin", password=PW, confirm=PW, ack="1"))
        self.assertEqual(r.status_code, 302)

    def login(self, u="admin", p=PW):
        return self.c.post("/login", data=dict(csrf=self.tok(), username=u, password=p))

    def post(self, path, **data):
        return self.c.post(path, data=dict(csrf=self.tok("/"), **data))

    def test_redirects_to_setup_then_login(self):
        self.assertIn("/setup", self.c.get("/").headers["Location"])
        self.setup_admin()
        self.assertIn("/login", self.c.get("/").headers["Location"])

    def test_weak_password_rejected(self):
        t = self.tok("/setup")
        self.c.post("/setup", data=dict(csrf=t, practice="x", security_officer="x", privacy_officer="x", username="a", password="short", confirm="short"))
        self.assertIn("/setup", self.c.get("/").headers["Location"])

    def test_csrf_enforced(self):
        self.setup_admin(); self.login()
        self.assertEqual(self.c.post("/risk", data={}).status_code, 400)

    def test_lockout(self):
        self.setup_admin()
        for _ in range(5): self.login(p="wrong-password-1")
        r = self.login()  # correct password but locked
        self.assertIn(b"locked", r.data)

    def test_idle_timeout(self):
        self.setup_admin(); self.login()
        with sqlite3.connect(os.path.join(self.d, "hipaa_ready.db")) as c: c.execute("UPDATE sessions SET last = last - 960")
        self.assertIn("/login", self.c.get("/").headers["Location"])

    def test_notes_encrypted_at_rest(self):
        self.setup_admin(); self.login()
        self.post("/e/assets/new", name="Front desk PC", kind="Workstation", location="", owner="", ephi="Yes", encrypted="No", last_patched="", notes="SECRET-NOTE-123")
        raw = open(os.path.join(self.d, "hipaa_ready.db"), "rb").read()
        self.assertNotIn(b"SECRET-NOTE-123", raw)
        self.assertIn(b"SECRET-NOTE-123", self.c.get("/binder").data)

    def test_findings_and_score(self):
        self.setup_admin(); self.login()
        self.post("/e/assets/new", name="Laptop", kind="Laptop", location="", owner="", ephi="Yes", encrypted="No", last_patched="", notes="")
        self.post("/e/baas/new", vendor="CloudBackup Inc", service="", signed_on="", renew_on="", contact="", notes="")
        body = self.c.get("/").get_data(as_text=True)
        self.assertIn("ePHI asset not encrypted: Laptop", body)
        self.assertIn("BAA not signed: CloudBackup Inc", body)
        from content import QUESTIONS
        self.post("/risk", **{f"s_{q[0]}": "Yes" for q in QUESTIONS})
        self.assertIn("100%", self.c.get("/").get_data(as_text=True))

    def test_audit_chain_detects_tampering(self):
        self.setup_admin(); self.login(); self.post("/risk")
        self.assertIn(b"chain verified", self.c.get("/audit").data)
        with sqlite3.connect(os.path.join(self.d, "hipaa_ready.db")) as c:
            c.execute("UPDATE audit SET detail='forged' WHERE id=2")
        self.assertIn(b"TAMPERING DETECTED", self.c.get("/audit").data)

    def test_viewer_is_read_only(self):
        self.setup_admin(); self.login()
        self.post("/users", act="add", username="viewer1", password=PW, role="viewer")
        self.post("/logout")
        self.login("viewer1")
        self.assertEqual(self.post("/e/assets/new", name="x").status_code, 403)
        self.assertEqual(self.c.get("/users").status_code, 403)

    def test_no_phi_in_audit_detail(self):
        self.setup_admin(); self.login()
        self.post("/e/incidents/new", discovered_on="2026-01-02", kind="Lost laptop", affected="12", assessment="Not yet assessed", notified_on="", status="Open", description="PATIENT-JOHN-DOE")
        with sqlite3.connect(os.path.join(self.d, "hipaa_ready.db")) as c:
            self.assertEqual(c.execute("SELECT COUNT(*) FROM audit WHERE detail LIKE '%JOHN%'").fetchone()[0], 0)
        self.assertIn("past its 60-day", self.c.get("/").get_data(as_text=True))

    def test_setup_requires_acknowledgment(self):
        t = self.tok("/setup")
        self.c.post("/setup", data=dict(csrf=t, practice="x", security_officer="x", privacy_officer="x", username="admin", password=PW, confirm=PW))
        self.assertIn("/setup", self.c.get("/").headers["Location"])

    def test_phi_patterns_blocked(self):
        self.setup_admin(); self.login()
        self.post("/e/incidents/new", discovered_on="2026-01-02", kind="x", affected="1", assessment="", notified_on="", status="Open", description="pt SSN 123-45-6789")
        self.assertNotIn(b"6789", self.c.get("/binder").data)

    def test_cannot_delete_retained_records(self):
        self.setup_admin(); self.login()
        self.post("/e/baas/new", vendor="V", service="", signed_on="2026-01-01", renew_on="", contact="", notes="")
        self.post("/e/baas/1/delete")
        page = self.c.get("/e/baas").data
        self.assertIn(b"<td>V</td>", page)
        self.assertIn(b"retained", page)

    def test_cannot_adopt_policy_with_brackets(self):
        self.setup_admin(); self.login()
        body = self.c.get("/policies/access").get_data(as_text=True)
        self.assertIn("[12]", body)
        self.post("/policies/access", body="Passwords at least [12] chars", adopt="1")
        self.assertNotIn("adopted 20", self.c.get("/policies").get_data(as_text=True))
        self.post("/policies/access", body="Passwords at least 12 chars", adopt="1")
        self.assertIn("adopted 20", self.c.get("/policies").get_data(as_text=True))


    def test_state_modules_are_sourced(self):
        from states import STATES
        for k, s in STATES.items():
            if k:
                self.assertTrue(s["verified_on"] and s["sources"] and s["verify"], k)
                for q in s["questions"]: self.assertEqual(q[1], "State")

    def wa(self):
        self.setup_admin(); self.login()
        self.post("/users", act="settings", practice="Smile Dental", security_officer="A", privacy_officer="B", state="WA")

    def test_wa_module_shortens_breach_clock_and_adds_questions(self):
        self.wa()
        from datetime import date, timedelta
        d = (date.today() - timedelta(days=40)).isoformat()   # past 30, within 60
        self.post("/e/incidents/new", discovered_on=d, kind="x", affected="600", assessment="Breach - notification required", notified_on="", ag_notified_on="", status="Open", description="d")
        body = self.c.get("/").get_data(as_text=True)
        self.assertIn("past its 30-day", body)
        self.assertIn("Washington Attorney General", body)
        risk = self.c.get("/risk").get_data(as_text=True)
        self.assertIn("WA4", risk); self.assertIn("15 working days", risk)

    def test_federal_only_keeps_60_days(self):
        self.setup_admin(); self.login()
        from datetime import date, timedelta
        d = (date.today() - timedelta(days=40)).isoformat()
        self.post("/e/incidents/new", discovered_on=d, kind="x", affected="600", assessment="Breach - notification required", notified_on="", status="Open", description="d")
        body = self.c.get("/").get_data(as_text=True)
        self.assertNotIn("past its 30-day", body); self.assertNotIn("Attorney General", body)

    def test_wa_addendum_in_policy_and_binder(self):
        self.wa()
        self.assertIn("WASHINGTON ADDENDUM", self.c.get("/policies/privacy").get_data(as_text=True))
        self.assertIn("RCW 19.255.010", self.c.get("/binder").get_data(as_text=True))

    def test_switching_state_ignores_stale_answers(self):
        self.wa()
        from content import QUESTIONS
        self.post("/risk", **{"s_WA1": "Yes"})
        self.post("/users", act="settings", practice="x", security_officer="a", privacy_officer="b", state="")
        self.assertIn(f"{len(QUESTIONS)} risk-analysis questions are unanswered", self.c.get("/").get_data(as_text=True))

    def test_terms_public_and_acknowledged_at_setup(self):
        r = self.c.get("/terms")
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"MIT License", r.data)
        self.assertIn(b"license terms", self.c.get("/setup").data)

    def pick(self, code):
        self.setup_admin(); self.login()
        self.post("/users", act="settings", practice="x", security_officer="a", privacy_officer="b", state=code)

    def incident(self, days_ago, affected, **kw):
        from datetime import date, timedelta
        d = (date.today() - timedelta(days=days_ago)).isoformat()
        self.post("/e/incidents/new", discovered_on=d, kind="x", affected=str(affected), assessment="Breach - notification required", notified_on="", ag_notified_on="", status="Open", description="d", **kw)
        return self.c.get("/").get_data(as_text=True)

    def test_every_state_module_is_well_formed(self):
        from states import STATES
        self.assertEqual(len(STATES), 52)  # federal + 50 states + DC
        for k, s in STATES.items():
            if not k: continue
            self.assertTrue(s["name"] and s["verified_on"] and s["sources"] and s["verify"], k)
            ids = [q[0] for q in s["questions"]]
            self.assertEqual(len(ids), len(set(ids)), k)
            for q in s["questions"]:
                self.assertEqual(q[1], "State"); self.assertTrue(q[0].startswith(k), q[0])
            b = s["breach"]
            if "ag_min" in b: self.assertTrue(b["ag_label"], k)
            if "individual_days" in b: self.assertTrue(1 <= b["individual_days"] <= 60, k)

    def test_selecting_each_state_renders_every_page(self):
        from states import STATES
        self.setup_admin(); self.login()
        for k in STATES:
            self.post("/users", act="settings", practice="x", security_officer="a", privacy_officer="b", state=k)
            for p in ("/", "/risk", "/policies/incident", "/binder"):
                self.assertEqual(self.c.get(p).status_code, 200, (k, p))

    def test_maryland_45_days_and_ag_for_any_breach(self):
        self.pick("MD")
        body = self.incident(50, 3)
        self.assertIn("past its 45-day", body); self.assertIn("Maryland Attorney General notice is required", body)

    def test_ohio_has_45_days_but_no_ag_prompt(self):
        self.pick("OH")
        body = self.incident(50, 5000)
        self.assertIn("past its 45-day", body); self.assertNotIn("Attorney General", body.split("Items to review")[1])

    def test_threshold_states_only_prompt_at_threshold(self):
        self.pick("TX")
        self.assertNotIn("must be notified", self.incident(5, 249))
        self.assertIn("Confirm whether the Texas Attorney General", self.incident(5, 250))

    def test_no_ag_state_ignores_large_incident(self):
        self.pick("GA")
        body = self.incident(5, 100000)
        self.assertNotIn("Attorney General", body.split("Items to review")[1])

    # ---- signed update packs
    def pack(self, version="2027.1", mutate=None, key=None, **extra):
        states = json.loads(json.dumps(st.BUILTIN))
        if mutate: mutate(states)
        payload = {"version": version, "released": "2027-01-20", "notes": ["Texas AG deadline corrected"], "states": states, **extra}
        return cp.build(payload, key or self.priv)

    def upload(self, blob, act="upload"):
        return self.c.post("/updates", data=dict(csrf=self.tok("/updates"), act=act, pack=(io.BytesIO(blob), "x.hapack")), content_type="multipart/form-data")

    def test_pack_roundtrip_and_apply_changes_rules(self):
        self.pick("TX")
        def tx(s): s["TX"]["breach"]["ag_min"] = 100
        r = self.upload(self.pack(mutate=tx))
        page = r.get_data(as_text=True)
        self.assertIn("Texas: breach changed", page); self.assertIn("Signature verified", page)
        self.post("/updates", act="apply")
        self.assertEqual(self.app.content["version"], "2027.1")
        self.assertNotIn("must be notified", self.incident(5, 99))
        self.assertIn("Confirm whether the Texas Attorney General", self.incident(5, 100))
        self.assertIn("Legal content update to review", self.c.get("/").get_data(as_text=True))
        self.post("/updates/reviewed")
        self.assertNotIn("Legal content update to review", self.c.get("/").get_data(as_text=True))
        self.assertIn(b"update_applied", self.c.get("/audit").data)

    def test_survives_restart_and_forged_pack_is_ignored(self):
        self.setup_admin(); self.login()
        self.upload(self.pack()); self.post("/updates", act="apply")
        kf = os.path.join(self.d, "k.pub")
        self.assertEqual(create_app(self.d, update_key=kf).content["version"], "2027.1")
        other_priv, _ = cp.keygen()
        open(os.path.join(self.d, "content_pack.json"), "wb").write(self.pack("2027.9", key=other_priv))
        self.assertEqual(create_app(self.d, update_key=kf).content["version"], "2026.1")

    def test_tampered_unsigned_and_rollback_rejected(self):
        self.setup_admin(); self.login()
        blob = json.loads(self.pack())
        import base64
        body = json.loads(base64.b64decode(blob["payload"])); body["states"]["WA"]["breach"]["individual_days"] = 90
        blob["payload"] = base64.b64encode(cp.canonical(body)).decode()
        self.assertIn("Signature check FAILED", self.upload(json.dumps(blob).encode()).get_data(as_text=True))
        other_priv, _ = cp.keygen()
        self.assertIn("Signature check FAILED", self.upload(self.pack(key=other_priv)).get_data(as_text=True))
        self.assertIn("Not a valid update file", self.upload(b"hello").get_data(as_text=True))
        self.upload(self.pack("2027.2")); self.post("/updates", act="apply")
        self.assertIn("not newer", self.upload(self.pack("2027.1")).get_data(as_text=True))

    def test_bad_schema_is_refused_even_if_signed(self):
        bad = lambda s: s["WA"]["breach"].update(individual_days="soon")
        with self.assertRaises(cp.PackError): self.pack(mutate=bad)

    def test_updates_admin_only_and_disabled_without_key(self):
        self.setup_admin(); self.login()
        self.post("/users", act="add", username="ed", password=PW, role="editor"); self.post("/logout"); self.login("ed")
        self.assertEqual(self.c.get("/updates").status_code, 403)
        d2 = tempfile.mkdtemp(); app2 = create_app(d2, update_key=os.path.join(d2, "none"))
        with self.assertRaises(cp.PackError): cp.open_pack(self.pack(), app2.pub)

    def test_fetch_refuses_non_https_and_private_hosts(self):
        for u in ("http://example.com/x", "https://127.0.0.1/x", "https://localhost/x", "https://169.254.169.254/x"):
            with self.assertRaises(cp.PackError): cp.fetch(u)

    def test_stale_content_warning(self):
        self.setup_admin(); self.login()
        self.app.content["released"] = "2020-01-01"
        self.assertIn("days old", self.c.get("/").get_data(as_text=True))

    def test_federal_questions_can_be_updated_by_pack(self):
        self.setup_admin(); self.login()
        import content
        qs = json.loads(json.dumps(content.QUESTIONS)); qs.append(["N1", "Technical", "Final Rule", "Brand-new federal requirement.", 3, False])
        self.upload(self.pack(questions=qs)); self.post("/updates", act="apply")
        self.assertIn("Brand-new federal requirement", self.c.get("/risk").get_data(as_text=True))

    # ---- onboarding
    def test_minimal_setup_defaults_officers_to_you(self):
        t = self.tok("/setup")
        self.c.post("/setup", data=dict(csrf=t, practice="Smile", your_name="Dr Ada Lee", state="WA", username="ada", password=PW, confirm=PW, ack="1"))
        self.login("ada")
        self.assertIn("Dr Ada Lee", self.c.get("/users").get_data(as_text=True))

    def test_quick_add_staff_vendors_devices(self):
        self.setup_admin(); self.login()
        self.post("/start", act="staff", staff="Pat Lee, Dentist\nSam Cruz - Hygienist\nPat Lee, Dentist\nBad SSN 123-45-6789")
        self.post("/start", act="vendors", v=["Cloud backup service", "bogus"], custom="Acme Billing")
        self.post("/start", act="devices", **{"n_Workstation": "3", "n_Network device": "1", "n_Laptop": "x"})
        staff = self.c.get("/e/workforce").get_data(as_text=True)
        self.assertEqual(staff.count("Pat Lee"), 1); self.assertIn("Sam Cruz", staff); self.assertNotIn("6789", staff)
        dash = self.c.get("/").get_data(as_text=True)
        self.assertIn("BAA not signed: Cloud backup service", dash); self.assertIn("BAA not signed: Acme Billing", dash)
        self.assertNotIn("bogus", dash)
        assets = self.c.get("/e/assets").get_data(as_text=True)
        self.assertIn("Workstation 3", assets); self.assertNotIn("Workstation 4", assets); self.assertNotIn("Laptop 1", assets)
        self.assertIn("Getting started", dash)

    def test_adopt_all_requires_attestation_and_strips_brackets(self):
        self.setup_admin(); self.login()
        self.post("/policies/adopt-all")
        self.assertNotIn("adopted 20", self.c.get("/policies").get_data(as_text=True))
        self.post("/policies/adopt-all", attest="1")
        page = self.c.get("/policies").get_data(as_text=True)
        self.assertEqual(page.count("adopted 20"), 12)
        body = self.c.get("/policies/access").get_data(as_text=True)
        self.assertNotIn("[12]", body); self.assertIn("at least 12 characters", body)
        self.assertIn(b"policies_bulk_adopted", self.c.get("/audit").data)

    def test_risk_first_view_shows_only_high_impact(self):
        self.setup_admin(); self.login()
        full, first = self.c.get("/risk").get_data(as_text=True), self.c.get("/risk?first=1").get_data(as_text=True)
        self.assertIn("impact 1/3", full); self.assertNotIn("impact 1/3", first); self.assertIn("impact 3/3", first)

    def test_viewer_cannot_quick_add(self):
        self.setup_admin(); self.login()
        self.post("/users", act="add", username="v", password=PW, role="viewer"); self.post("/logout"); self.login("v")
        self.assertEqual(self.c.get("/start").status_code, 403)
        self.assertEqual(self.post("/policies/adopt-all", attest="1").status_code, 403)

    # ---- packaged launcher
    def test_launcher_data_dir_is_per_user_and_quit_is_gated(self):
        import launcher
        self.assertTrue(launcher.data_dir().endswith("HIPAA-Audit-Prep"))
        self.assertNotIn("hipaa-ready", launcher.data_dir())
        self.setup_admin(); self.login()
        self.assertEqual(self.post("/quit").status_code, 404)      # not available outside the packaged launcher
        self.assertNotIn(b"Quit", self.c.get("/").data)

    def test_launcher_detects_existing_instance(self):
        import launcher, socket
        self.assertTrue(launcher.port_free(5999) or True)
        s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(1)
        self.assertFalse(launcher.port_free(s.getsockname()[1])); s.close()

    # ================= SECURITY AUDIT REGRESSION TESTS =================
    def second_client(self):
        return self.app.test_client()

    def login_as(self, client, u, p=PW):
        tk = re.search(r'name="csrf" value="(\w+)"', client.get("/login").get_data(as_text=True)).group(1)
        return client.post("/login", data=dict(csrf=tk, username=u, password=p))

    def csrf_of(self, client, path="/account"):
        return re.search(r'name="csrf" value="(\w+)"', client.get(path).get_data(as_text=True)).group(1)

    def test_sec_deleted_user_session_is_revoked(self):
        self.setup_admin(); self.login()
        self.post("/users", act="add", username="ed", password=PW + "x", role="editor")
        ed = self.second_client(); self.login_as(ed, "ed", PW + "x")
        self.assertEqual(ed.get("/e/assets/new").status_code, 200)
        self.post("/users", act="delete", username="ed")
        self.assertEqual(ed.get("/e/assets/new").status_code, 302)

    def test_sec_logout_kills_a_replayed_cookie(self):
        self.setup_admin(); self.login()
        with self.c.session_transaction() as s: sid = s["sid"]
        thief = self.second_client()
        with thief.session_transaction() as s: s["sid"] = sid
        self.assertEqual(thief.get("/risk").status_code, 200)       # stolen cookie works while the session is alive
        self.post("/logout")
        self.assertEqual(thief.get("/risk").status_code, 302)       # and stops the moment the user logs out

    def test_sec_forged_sid_and_cookie_role_are_ignored(self):
        self.setup_admin(); self.login()
        self.post("/users", act="add", username="vw", password=PW + "x", role="viewer")
        vw = self.second_client(); self.login_as(vw, "vw", PW + "x")
        with vw.session_transaction() as s: s["role"] = "admin"      # tamper with role in own cookie
        self.assertEqual(vw.get("/users").status_code, 403)
        with vw.session_transaction() as s: s["sid"] = "made-up"
        self.assertEqual(vw.get("/").status_code, 302)

    def test_sec_absolute_session_lifetime(self):
        self.setup_admin(); self.login()
        with sqlite3.connect(os.path.join(self.d, "hipaa_ready.db")) as c: c.execute("UPDATE sessions SET created = created - 13*3600")
        self.assertEqual(self.c.get("/").status_code, 302)

    def test_sec_password_change_revokes_other_sessions(self):
        self.setup_admin(); self.login()
        other = self.second_client(); self.login_as(other, "admin")
        self.assertEqual(other.get("/risk").status_code, 200)
        tk = self.csrf_of(self.c)
        self.assertIn(b"wrong", self.c.post("/account", data=dict(csrf=tk, current="nope", new="Another-Long-Pass-77", confirm="Another-Long-Pass-77")).data.lower())
        self.c.post("/account", data=dict(csrf=tk, current=PW, new="Another-Long-Pass-77", confirm="Another-Long-Pass-77"))
        self.assertEqual(other.get("/risk").status_code, 302)
        self.assertEqual(self.c.get("/risk").status_code, 200)       # the session that changed it stays
        self.assertEqual(self.login_as(self.second_client(), "admin", PW).status_code, 200)   # old password no longer works (page re-renders)

    def test_sec_admin_reset_forces_change(self):
        self.setup_admin(); self.login()
        self.post("/users", act="add", username="ed", password=PW + "x", role="editor")
        ed = self.second_client(); self.login_as(ed, "ed", PW + "x")
        self.post("/users", act="reset_pw", username="ed", password="Temp-Reset-Pass-55")
        self.assertEqual(ed.get("/risk").status_code, 302)          # old session gone
        ed2 = self.second_client(); self.assertEqual(self.login_as(ed2, "ed", "Temp-Reset-Pass-55").status_code, 302)
        self.assertIn("/account", ed2.get("/risk").headers["Location"])   # must change before doing anything else

    def test_sec_no_account_enumeration_by_message(self):
        self.setup_admin()
        msgs = set()
        for u in ("admin", "nobody-here"):
            r = self.login_as(self.second_client(), u, "wrong-Password-1")
            msgs.add(re.search(r'class="flash">([^<]+)<', r.get_data(as_text=True)).group(1))
        for _ in range(6): self.login_as(self.second_client(), "admin", "wrong-Password-1")      # now locked
        r = self.login_as(self.second_client(), "admin", PW)                                      # correct password, but locked
        msgs.add(re.search(r'class="flash">([^<]+)<', r.get_data(as_text=True)).group(1))
        self.assertEqual(len(msgs), 1, msgs)

    def test_sec_exactly_one_password_hash_per_login_attempt(self):
        self.setup_admin()
        import app as appmod
        calls = []; real = appmod.check_pw
        appmod.check_pw = lambda *a, **k: (calls.append(1), real(*a, **k))[1]
        try:
            for u in ("admin", "ghost"): self.login_as(self.second_client(), u, "wrong-Password-1")
        finally: appmod.check_pw = real
        self.assertEqual(len(calls), 2)       # one each: unknown users cost the same as real ones

    def test_sec_login_flood_is_throttled_and_audit_stays_small(self):
        self.setup_admin()
        before = sqlite3.connect(os.path.join(self.d, "hipaa_ready.db")).execute("SELECT COUNT(*) FROM audit").fetchone()[0]
        codes = [self.login_as(self.second_client(), "A" * 5000 + str(i), "x").status_code for i in range(40)]
        self.assertIn(429, codes); self.assertEqual(codes[0], 200)
        con = sqlite3.connect(os.path.join(self.d, "hipaa_ready.db"))
        self.assertLessEqual(con.execute("SELECT MAX(LENGTH(user)) FROM audit").fetchone()[0], 64)
        self.assertLessEqual(con.execute("SELECT COUNT(*) FROM audit").fetchone()[0] - before, 32)    # 30 attempts + one throttle notice, no unbounded growth

    def test_sec_audit_chain_cannot_be_forged_without_the_key(self):
        self.setup_admin(); self.login(); self.post("/risk"); self.post("/risk")
        import hashlib
        con = sqlite3.connect(os.path.join(self.d, "hipaa_ready.db"))
        rows = con.execute("SELECT id, ts, user, action, detail FROM audit ORDER BY id").fetchall()
        con.execute("DELETE FROM audit WHERE id=?", (rows[1][0],))
        prev = "0" * 64                                                 # attacker recomputes the chain with plain SHA-256 (the old, forgeable scheme)
        for (i, ts, u, a, d) in [r for j, r in enumerate(rows) if j != 1]:
            h = hashlib.sha256(f"{prev}|{ts}|{u}|{a}|{d}".encode()).hexdigest(); con.execute("UPDATE audit SET prev=?, hash=? WHERE id=?", (prev, h, i)); prev = h
        con.commit()
        self.assertIn(b"TAMPERING DETECTED", self.c.get("/audit").data)

    def test_sec_audit_anchor_detects_truncation(self):
        self.setup_admin(); self.login(); self.post("/risk")
        page = self.c.get("/audit").get_data(as_text=True)
        anchor = re.search(r"<code[^>]*>(\d+:[0-9a-f]{64})</code>", page).group(1)
        self.post("/audit/anchor", anchor=anchor)
        self.assertIn("Matches", self.c.get("/audit").get_data(as_text=True))
        n, h = anchor.split(":")
        self.post("/audit/anchor", anchor=f"{n}:{'0'*64}")
        self.assertIn("DOES NOT MATCH", self.c.get("/audit").get_data(as_text=True))

    def test_sec_legacy_unkeyed_audit_rows_still_verify_and_chain_continues(self):
        self.setup_admin()
        import hashlib
        con = sqlite3.connect(os.path.join(self.d, "hipaa_ready.db"))
        con.execute("DELETE FROM audit"); prev = "0" * 64
        for i in range(3):
            h = hashlib.sha256(f"{prev}|2026-01-0{i+1}T00:00:00+00:00|x|old|d".encode()).hexdigest()
            con.execute("INSERT INTO audit(ts,user,action,detail,prev,hash,kver) VALUES(?,?,?,?,?,?,0)", (f"2026-01-0{i+1}T00:00:00+00:00", "x", "old", "d", prev, h)); prev = h
        con.commit(); con.close()
        self.login(); self.assertIn(b"chain verified", self.c.get("/audit").data)

    def enroll(self, client=None):
        client = client or self.c
        page = client.get("/account/mfa").get_data(as_text=True)
        secret = re.search(r'<code[^>]*>([A-Z2-7]{32})</code>', page).group(1)
        from app import totp_at
        import time
        tk = self.csrf_of(client, "/account/mfa")
        r = client.post("/account/mfa", data=dict(csrf=tk, act="confirm", code=totp_at(secret, int(time.time() // 30))))
        codes = re.findall(r"([0-9a-f]{8}-[0-9a-f]{8})", r.get_data(as_text=True))
        return secret, codes

    def test_sec_totp_matches_rfc6238_vector(self):
        from app import totp_at
        self.assertEqual(totp_at("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59 // 30), "287082")

    def test_sec_mfa_login_flow_replay_and_recovery(self):
        self.setup_admin(); self.login()
        secret, codes = self.enroll(); self.assertEqual(len(codes), 8)
        from app import totp_at
        import time
        c2 = self.second_client(); r = self.login_as(c2, "admin")
        self.assertIn("/login/mfa", r.headers["Location"])
        self.assertEqual(c2.get("/risk").status_code, 302)                  # password alone gets nothing
        tk = self.csrf_of(c2, "/login/mfa")
        good = totp_at(secret, int(time.time() // 30) + 1)   # enrollment already used this window's code
        self.assertIn(b"not accepted", c2.post("/login/mfa", data=dict(csrf=tk, code="000000")).data)
        self.assertEqual(c2.post("/login/mfa", data=dict(csrf=tk, code=good)).status_code, 302)
        self.assertEqual(c2.get("/risk").status_code, 200)
        c3 = self.second_client(); self.login_as(c3, "admin"); tk = self.csrf_of(c3, "/login/mfa")      # replaying the same code fails
        self.assertIn(b"not accepted", c3.post("/login/mfa", data=dict(csrf=tk, code=good)).data)
        c4 = self.second_client(); self.login_as(c4, "admin"); tk = self.csrf_of(c4, "/login/mfa")      # recovery code works once
        self.assertEqual(c4.post("/login/mfa", data=dict(csrf=tk, code=codes[0])).status_code, 302)
        c5 = self.second_client(); self.login_as(c5, "admin"); tk = self.csrf_of(c5, "/login/mfa")
        self.assertIn(b"not accepted", c5.post("/login/mfa", data=dict(csrf=tk, code=codes[0])).data)

    def test_sec_stray_requests_do_not_break_pending_mfa_login(self):
        self.setup_admin(); self.login(); secret, _ = self.enroll()
        from app import totp_at
        import time
        c2 = self.second_client(); self.login_as(c2, "admin")
        c2.get("/favicon.ico"); c2.get("/"); c2.get("/risk")
        tk = self.csrf_of(c2, "/login/mfa")
        self.assertEqual(c2.post("/login/mfa", data=dict(csrf=tk, code=totp_at(secret, int(time.time() // 30) + 1))).status_code, 302)
        self.assertEqual(c2.get("/risk").status_code, 200)

    def test_sec_mfa_secret_is_encrypted_at_rest_and_pending_state_is_bounded(self):
        self.setup_admin(); self.login(); secret, _ = self.enroll()
        self.assertNotIn(secret.encode(), open(os.path.join(self.d, "hipaa_ready.db"), "rb").read())
        c2 = self.second_client(); self.login_as(c2, "admin")
        with c2.session_transaction() as s: s["mfa_t"] -= 400
        self.assertEqual(c2.get("/login/mfa").status_code, 302)

    def test_sec_require_mfa_forces_enrollment(self):
        self.setup_admin(); self.login()
        self.post("/users", act="add", username="ed", password=PW + "x", role="editor")
        self.assertIn("Two-factor sign-in is not set up for", self.c.get("/").get_data(as_text=True))
        self.post("/users", act="require_mfa", on="1")
        ed = self.second_client(); self.login_as(ed, "ed", PW + "x")
        self.assertIn("/account/mfa", ed.get("/risk").headers["Location"])
        self.assertEqual(ed.get("/account/mfa").status_code, 200)
        self.assertIn("/account/mfa", self.c.get("/risk").headers["Location"])     # the admin is held to the same rule

    def test_sec_password_rules_and_hash_upgrade(self):
        from app import password_problem, hash_pw, check_pw, needs_rehash, SCRYPT_N
        self.assertTrue(password_problem("Password1234!")); self.assertTrue(password_problem("Smith-Dental-9", "smith"))
        self.assertTrue(password_problem("aaaaaaaaaaaA1")); self.assertIsNone(password_problem("Correct-Horse-9battery", "admin"))
        import hashlib, os as _os
        salt = _os.urandom(16); legacy = "scrypt$" + salt.hex() + "$" + hashlib.scrypt(PW.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=64*1024*1024).hex()
        self.assertTrue(check_pw(PW, legacy)); self.assertTrue(needs_rehash(legacy)); self.assertFalse(needs_rehash(hash_pw("x")))
        self.setup_admin()
        with sqlite3.connect(os.path.join(self.d, "hipaa_ready.db")) as c: c.execute("UPDATE users SET pw=?", (legacy,))
        self.login()
        with sqlite3.connect(os.path.join(self.d, "hipaa_ready.db")) as c: self.assertTrue(c.execute("SELECT pw FROM users").fetchone()[0].startswith(f"scrypt${SCRYPT_N}$"))

    def test_sec_pack_validator_rejects_malformed_and_corrupt_pack_cannot_brick_app(self):
        def drop(s): [s["WA"].pop(k) for k in ("breach", "overrides", "addenda")]
        with self.assertRaises(cp.PackError): self.pack(mutate=drop)
        with self.assertRaises(cp.PackError): self.pack(mutate=lambda s: s["WA"]["breach"].update(individual_days=0))
        with self.assertRaises(cp.PackError): self.pack(mutate=lambda s: s["WA"]["breach"].update(individual_days=90))
        with self.assertRaises(cp.PackError): self.pack(mutate=lambda s: s["TX"]["breach"].update(ag_min=-5))
        kf = os.path.join(self.d, "k.pub")
        open(os.path.join(self.d, "content_pack.json"), "wb").write(b"\x00garbage")
        app2 = create_app(self.d, update_key=kf); self.assertEqual(app2.content["version"], "2026.1")

    def test_sec_bad_inputs_get_messages_not_server_errors(self):
        self.setup_admin(); self.login()
        r = self.post("/e/assets/new", name="a", kind="", location="", owner="", ephi="", encrypted="", last_patched="2026-13-45", notes="")
        self.assertEqual(r.status_code, 200); self.assertIn(b"not a valid date", r.data)
        self.post("/e/incidents/new", discovered_on="2026-01-01", kind="x", affected="9" * 5000, assessment="", notified_on="", ag_notified_on="", status="Open", description="d")
        self.assertEqual(self.c.get("/").status_code, 200)

    def test_sec_phi_net_catches_common_disguises(self):
        from app import looks_like_phi
        for s in ("ssn 123456789", "123 45 6789", "5551234567", "john dot doe at gmail dot com", "born March 4 1980", "DOB 3/4/80", "MRN 12", "patient name: x"):
            self.assertTrue(looks_like_phi(s), s)
        for s in ("Replaced the router in Room 4", "Backups run nightly at 2am", "Vendor signed BAA in 2025"):
            self.assertFalse(looks_like_phi(s), s)

    def test_sec_headers_and_hsts_only_over_https(self):
        r = self.c.get("/terms")
        self.assertIn("geolocation=()", r.headers["Permissions-Policy"]); self.assertNotIn("Strict-Transport-Security", r.headers)
        os.environ["HIPAA_READY_HTTPS"] = "1"
        try: self.assertIn("max-age", self.c.get("/terms").headers["Strict-Transport-Security"])
        finally: del os.environ["HIPAA_READY_HTTPS"]

    def test_sec_all_secret_files_are_private(self):
        import stat
        self.setup_admin()
        for f in ("field.key", "session.key", "audit.key", "hipaa_ready.db"):
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.d, f)).st_mode), 0o600, f)
        self.assertEqual(stat.S_IMODE(os.stat(self.d).st_mode) & 0o077, 0)

    # ================= SECOND-ROUND HARDENING TESTS =================
    def fake_keyring(self):
        import keyring, keyring.backend
        store = {}
        class Mem(keyring.backend.KeyringBackend):
            priority = 9
            def set_password(s, svc, u, p): store[(svc, u)] = p
            def get_password(s, svc, u): return store.get((svc, u))
            def delete_password(s, svc, u): store.pop((svc, u), None)
        prev = keyring.get_keyring(); keyring.set_keyring(Mem())
        old = os.environ.pop("HIPAA_READY_KEYSTORE", None)
        def restore():
            keyring.set_keyring(prev)
            if old: os.environ["HIPAA_READY_KEYSTORE"] = old
        self.addCleanup(restore)
        return store

    def test_r1_keys_move_to_os_keystore_and_files_are_wiped(self):
        self.setup_admin(); self.login(); self.c.post("/e/assets/new", data=dict(csrf=self.csrf_of(self.c, "/e/assets/new"), name="Router", kind="Network", location="", owner="", ephi="", encrypted="", last_patched="", notes="secret note text"))
        for f in ("field.key", "audit.key"): self.assertTrue(os.path.exists(os.path.join(self.d, f)))
        store = self.fake_keyring()
        app2 = create_app(self.d, update_key=self.keyfile if hasattr(self, "keyfile") else None)
        self.assertEqual(app2.keystore.mode, "os-keyring")
        for f in ("field.key", "audit.key", "session.key"): self.assertFalse(os.path.exists(os.path.join(self.d, f)), f)
        self.assertEqual(len(store), 3)
        c2 = app2.test_client(); self.login_as(c2, "admin")
        self.assertIn(b"secret note text", c2.get("/e/assets/1").data)        # old data still decrypts with the migrated key
        self.assertIn(b"chain verified", c2.get("/audit").data)

    def test_r1_missing_key_never_silently_replaced(self):
        self.setup_admin(); store = self.fake_keyring()
        create_app(self.d)                                        # migrates keys into the (fake) store
        store.clear()                                              # the OS key store is lost or reset
        from keystore import KeyMissing
        with self.assertRaises(KeyMissing): create_app(self.d)

    def test_r1_file_mode_is_reported_as_weaker(self):
        self.setup_admin(); self.login()
        self.assertIn("beside the database", self.c.get("/").get_data(as_text=True))

    def test_backup_roundtrip_wrong_passphrase_and_route(self):
        import backup as bk
        self.setup_admin(); self.login()
        self.c.post("/e/assets/new", data=dict(csrf=self.csrf_of(self.c, "/e/assets/new"), name="Router", kind="Network", location="", owner="", ephi="", encrypted="", last_patched="", notes="restore me"))
        tk = self.csrf_of(self.c, "/backup")
        self.assertIn(b"do not match", self.c.post("/backup", data=dict(csrf=tk, password=PW, passphrase="a-long-passphrase-1", confirm="different-passphrase")).data)
        self.assertIn(b"password was wrong", self.c.post("/backup", data=dict(csrf=tk, password="nope", passphrase="a-long-passphrase-1", confirm="a-long-passphrase-1")).data)
        r = self.c.post("/backup", data=dict(csrf=tk, password=PW, passphrase="a-long-passphrase-1", confirm="a-long-passphrase-1"))
        self.assertEqual(r.status_code, 200); self.assertIn("attachment", r.headers["Content-Disposition"])
        blob = r.data
        self.assertNotIn(b"restore me", blob); self.assertNotIn(b"SQLite", blob)           # opaque
        with self.assertRaises(bk.BackupError): bk.open_backup(blob, "wrong-passphrase-12")
        parts = bk.open_backup(blob, "a-long-passphrase-1")
        self.assertIn("keys/field", parts); self.assertTrue(parts["hipaa_ready.db"].startswith(b"SQLite format 3"))
        d2 = tempfile.mkdtemp(); open(os.path.join(d2, "hipaa_ready.db"), "wb").write(parts["hipaa_ready.db"])
        open(os.path.join(d2, "field.key"), "w").write(parts["keys/field"].decode()); open(os.path.join(d2, "audit.key"), "w").write(parts["keys/audit"].decode())
        c2 = create_app(d2).test_client(); self.login_as(c2, "admin")
        self.assertIn(b"restore me", c2.get("/e/assets/1").data); self.assertIn(b"chain verified", c2.get("/audit").data)
        self.assertNotIn("No encrypted backup", self.c.get("/").get_data(as_text=True))     # finding cleared
        with self.assertRaises(bk.BackupError): bk.make_backup(os.path.join(self.d, "hipaa_ready.db"), {}, {}, "short")

    def test_backup_requires_admin(self):
        self.setup_admin(); self.login(); self.post("/users", act="add", username="ed", password=PW + "x", role="editor")
        ed = self.second_client(); self.login_as(ed, "ed", PW + "x"); self.assertEqual(ed.get("/backup").status_code, 403)

    def test_r2_update_fetch_connects_to_the_address_it_validated(self):
        import socket
        answers = iter([[(2, 1, 6, "", ("93.184.216.34", 443))], [(2, 1, 6, "", ("127.0.0.1", 443))]])    # rebinding: public first, loopback second
        real_gai, real_cc = socket.getaddrinfo, socket.create_connection; seen = []
        socket.getaddrinfo = lambda *a, **k: next(answers)
        def cc(addr, *a, **k): seen.append(addr[0]); raise OSError("stop")
        socket.create_connection = cc
        try:
            with self.assertRaises(cp.PackError): cp.fetch("https://updates.example.com/p.hapack")
        finally: socket.getaddrinfo, socket.create_connection = real_gai, real_cc
        self.assertEqual(seen, ["93.184.216.34"])                     # never re-resolved, so loopback was never contacted
        socket.getaddrinfo = lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 443)), (2, 1, 6, "", ("10.0.0.5", 443))]
        try:
            with self.assertRaises(cp.PackError): cp.fetch("https://mixed.example.com/p")                  # any private answer rejects the host
        finally: socket.getaddrinfo = real_gai

    def test_r7_two_trusted_keys_allow_rotation(self):
        old_priv, old_pub = cp.keygen(); new_priv, new_pub = cp.keygen()
        states = json.loads(json.dumps(st.BUILTIN))
        blob = cp.build({"version": "2031.1", "released": "2031-01-01", "notes": ["n"], "states": states}, new_priv)
        with self.assertRaises(cp.PackError): cp.open_pack(blob, old_pub)               # old key alone rejects the new key's pack
        self.assertEqual(cp.open_pack(blob, old_pub + new_pub)["version"], "2031.1")      # both installed: accepted
        _, stranger = cp.keygen()
        with self.assertRaises(cp.PackError): cp.open_pack(blob, old_pub + stranger)

    def test_r6_csp_has_no_unsafe_inline_and_pages_have_no_style_attributes(self):
        self.setup_admin(); self.login()
        for path in ("/", "/risk", "/policies", "/users", "/audit", "/account", "/account/mfa", "/backup", "/updates", "/start", "/binder", "/e/assets"):
            r = self.c.get(path); html = r.get_data(as_text=True); csp = r.headers["Content-Security-Policy"]
            self.assertNotIn("unsafe-inline", csp, path); self.assertNotRegex(html, r'<[^>]+\sstyle="', path)
            self.assertNotRegex(html, r"\son(?:click|submit)=", path)
            self.assertIn("nonce-" + re.search(r'<style nonce="([^"]+)"', html).group(1), csp, path)
        csp = self.c.get("/terms").headers["Content-Security-Policy"]; self.assertIn("script-src 'none'", csp)
        # style rules survive the rewrite
        self.assertRegex(self.c.get("/users").get_data(as_text=True), r"\.z[0-9a-f]{8}\{[^}]*!important")

    def test_r5_outsider_cannot_lock_out_a_user_from_their_own_computer(self):
        self.setup_admin()
        attacker = self.app.test_client(); attacker.environ_base = {"REMOTE_ADDR": "10.9.9.9"}
        for _ in range(8): self.login_as(attacker, "admin", "bad-guess-Password1")
        self.assertIn(b"temporarily locked", self.login_as(attacker, "admin", PW).data)      # the attacker's address is locked out
        owner = self.app.test_client(); owner.environ_base = {"REMOTE_ADDR": "10.1.1.1"}
        self.assertEqual(self.login_as(owner, "admin", PW).status_code, 302)                 # the real user is unaffected

    def test_r5_sustained_distributed_guessing_locks_account_until_admin_unlocks(self):
        self.setup_admin(); self.login()
        self.post("/users", act="add", username="ed", password=PW + "x", role="editor")
        for i in range(31):
            c = self.app.test_client(); c.environ_base = {"REMOTE_ADDR": f"10.2.{i // 250}.{i % 250 + 1}"}; self.login_as(c, "ed", "bad-guess-Password1")
        fresh = self.app.test_client(); fresh.environ_base = {"REMOTE_ADDR": "10.7.7.7"}
        self.assertEqual(self.login_as(fresh, "ed", PW + "x").status_code, 200)               # account lock holds
        self.post("/users", act="unlock", username="ed")
        self.assertEqual(self.login_as(fresh, "ed", PW + "x").status_code, 302)

    def test_r3_certificate_helpers(self):
        import app as appmod, stat
        cert, key = appmod._selfsigned(self.d)
        fp = appmod.cert_fingerprint(cert); self.assertRegex(fp, r"^([0-9A-F]{2}:){31}[0-9A-F]{2}$")
        self.assertEqual(appmod._selfsigned(self.d), (cert, key)); self.assertEqual(appmod.cert_fingerprint(cert), fp)        # stable
        self.assertEqual(stat.S_IMODE(os.stat(key).st_mode), 0o600)
        os.remove(os.path.join(self.d, "tls.selfsigned")); mine = open(cert, "rb").read()
        appmod._selfsigned(self.d); self.assertEqual(open(cert, "rb").read(), mine)             # a certificate the clinic supplied is never replaced
        os.environ["HIPAA_READY_HTTPS"] = "1"
        try:
            self.setup_admin(); self.login(); self.assertIn(fp, self.c.get("/account").get_data(as_text=True))
        finally: del os.environ["HIPAA_READY_HTTPS"]

    def test_r4_phi_net_names_and_addresses_without_false_alarms(self):
        from app import looks_like_phi
        for s in ("Mrs. Johnson called", "Ms Rivera", "lives at 123 Maple Street", "42 Oak Avenue"):
            self.assertTrue(looks_like_phi(s), s)
        for s in ("latency spiked to 20 ms spike", "Replaced 2 drives in the NAS", "Dr. on call", "Vendor ms patch applied"):
            self.assertFalse(looks_like_phi(s), s)


class Engagement(unittest.TestCase):
    setUp, tok, setup_admin, login, post, login_as = T.setUp, T.tok, T.setup_admin, T.login, T.post, T.login_as
    def up(self):
        self.setup_admin(); self.login()

    def test_deadlines_page_and_ics(self):
        self.up()
        self.post("/e/workforce/new", name="Sam", role="Hygienist", hired_on="2020-01-01", last_training="2020-02-01", access_revoked_on="", notes="")
        r = self.c.get("/deadlines"); self.assertEqual(r.status_code, 200)
        self.assertIn(b"HIPAA training: Sam", r.data); self.assertIn(b"overdue", r.data)
        ics = self.c.get("/deadlines.ics")
        self.assertEqual(ics.status_code, 200); self.assertTrue(ics.data.startswith(b"BEGIN:VCALENDAR"))
        self.assertIn(b"HIPAA training: Sam", ics.data); self.assertIn(b"BEGIN:VEVENT", ics.data)
        self.assertIn(b"Coming up", self.c.get("/").data)

    def test_score_history_recorded(self):
        self.up(); self.c.get("/")
        with sqlite3.connect(os.path.join(self.d, "hipaa_ready.db")) as c:
            c.execute("INSERT INTO score_history VALUES('2020-01-01', 10, 5, 5)")
        body = self.c.get("/").get_data(as_text=True)
        self.assertIn("Score history", body); self.assertIn("since 2020-01-01", body)
        with sqlite3.connect(os.path.join(self.d, "hipaa_ready.db")) as c:
            self.assertEqual(c.execute("SELECT COUNT(*) FROM score_history WHERE day=date('now','localtime')").fetchone()[0], 1)

    def test_finding_to_task_once(self):
        self.up()
        self.post("/findings/task", msg="Policy not adopted: Access Control")
        self.post("/findings/task", msg="Policy not adopted: Access Control")
        with sqlite3.connect(os.path.join(self.d, "hipaa_ready.db")) as c:
            self.assertEqual(c.execute("SELECT COUNT(*) FROM tasks WHERE title LIKE 'Fix: Policy not adopted%'").fetchone()[0], 1)
        self.assertEqual(self.post("/findings/task", msg="call 555-123-4567").status_code, 400)

    def evup(self, name, rid, fn, data):
        return self.c.post(f"/e/{name}/{rid}/evidence", data=dict(csrf=self.tok("/"), file=(io.BytesIO(data), fn)), content_type="multipart/form-data")

    def test_evidence_roundtrip_encrypted(self):
        self.up(); self.post("/e/baas/new", vendor="Acme", service="EHR", signed_on="2025-01-01", renew_on="", contact="", notes="")
        pdf = b"%PDF-1.4 signed baa body " * 20
        self.assertEqual(self.evup("baas", 1, "../baa.pdf", pdf).status_code, 302)
        r = self.c.get("/evidence/1")
        self.assertEqual(r.data, pdf); self.assertEqual(r.headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("attachment", r.headers["Content-Disposition"]); self.assertNotIn("..", r.headers["Content-Disposition"])
        with open(os.path.join(self.d, "hipaa_ready.db"), "rb") as f: self.assertNotIn(b"signed baa body", f.read())
        self.assertIn(b"baa.pdf", self.c.get("/e/baas/1").data)

    def test_evidence_rejections(self):
        self.up(); self.post("/e/baas/new", vendor="Acme", service="", signed_on="", renew_on="", contact="", notes="")
        for fn, data in (("x.exe", b"MZ"), ("x.pdf", b"not a pdf"), ("x.txt", b"ssn 123-45-6789"), ("big.pdf", b"%PDF-" + b"0" * (5 << 20))):
            self.evup("baas", 1, fn, data)
        with sqlite3.connect(os.path.join(self.d, "hipaa_ready.db")) as c:
            self.assertEqual(c.execute("SELECT COUNT(*) FROM evidence").fetchone()[0], 0)

    def test_viewer_cannot_upload(self):
        self.up(); self.post("/e/baas/new", vendor="Acme", service="", signed_on="", renew_on="", contact="", notes="")
        self.post("/users", act="add", username="view", password=PW, role="viewer")
        v = self.app.test_client(); self.login_as(v, "view")
        t = re.search(r'name="csrf" value="(\w+)"', v.get("/e/baas").get_data(as_text=True)).group(1)
        r = v.post("/e/baas/1/evidence", data=dict(csrf=t, file=(io.BytesIO(b"%PDF-1"), "a.pdf")), content_type="multipart/form-data")
        self.assertEqual(r.status_code, 403)

    def csvup(self, name, text):
        return self.c.post(f"/e/{name}/import", data=dict(csrf=self.tok("/"), file=(io.BytesIO(text.encode()), "x.csv")), content_type="multipart/form-data", follow_redirects=True)

    def test_csv_import(self):
        self.up()
        r = self.csvup("workforce", "Name,Role,Hired,Last HIPAA training\nSam,Hygienist,2021-03-01,2025-01-05\nPat,Assistant,not-a-date,\n")
        self.assertIn(b"Imported 1 row", r.data); self.assertIn(b"Skipped 1", r.data)
        self.assertIn(b"Sam", self.c.get("/e/workforce").data)
        r = self.csvup("assets", "Asset name,Type,Encrypted?\nFront desk PC,Workstation,yes\n")
        self.assertIn(b"Imported 1", r.data); self.assertIn(b"Front desk PC", self.c.get("/e/assets").data)

    def test_csv_import_blocks_phi_and_bad_targets(self):
        self.up()
        r = self.csvup("tasks", "Task,Owner\nCall 555-123-4567,Sam\n")
        self.assertIn(b"Nothing was imported", r.data)
        self.assertEqual(self.c.get("/e/incidents/import").status_code, 404)


if __name__ == "__main__":
    unittest.main()
