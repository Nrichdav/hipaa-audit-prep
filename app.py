"""HIPAA Ready - local HIPAA audit-readiness tracker for small practices.

Stores compliance evidence only (no patient PHI). Local SQLite, free-text
fields encrypted at rest, hash-chained audit log, MFA-less local login with
lockout, CSRF protection, and auto-logout.
"""
import base64, hashlib, html, hmac, json, os, re, secrets, sqlite3, struct, sys, threading, time
from datetime import date, datetime, timedelta, timezone
from functools import wraps

from cryptography.fernet import Fernet
from keystore import Keystore, KeyMissing
import backup as bk
from flask import (Flask, Response, abort, flash, g, redirect, render_template, request,
                   session, url_for)
from jinja2 import DictLoader

import content_pack as cp
from content import POLICIES, QUESTIONS, SAFEGUARDS
from states import BASE_RELEASED, BASE_VERSION, BUILTIN
from templates import TEMPLATES

DATA_DIR = os.environ.get("HIPAA_READY_DATA", os.path.join(os.path.dirname(os.path.abspath(__file__)), "data"))
IDLE_MINUTES = 15
MAX_FAILS, LOCK_MINUTES = 5, 15     # per username AND computer address
ACCOUNT_FAILS = 30                # sustained guessing from anywhere: account locks until an admin unlocks or the timer ends
ABSOLUTE_HOURS = 12            # a session can never live longer than this, however active
IP_FAIL_LIMIT, IP_WINDOW = 30, 600   # failed logins per client address per 10 minutes
ROLES = ("admin", "editor", "viewer")

# ---- generic entities: name -> (title, fields). type: text|date|select|int|area(encrypted)
EVIDENCE_MAX = 5 << 20          # 5 MB per file
EVIDENCE_PER_RECORD = 10
EVIDENCE_TYPES = {"pdf": ("application/pdf", b"%PDF-"), "png": ("image/png", b"\x89PNG\r\n\x1a\n"), "jpg": ("image/jpeg", b"\xff\xd8\xff"),
                  "jpeg": ("image/jpeg", b"\xff\xd8\xff"), "txt": ("text/plain; charset=utf-8", b""), "csv": ("text/csv; charset=utf-8", b"")}
IMPORTABLE = ("assets", "baas", "workforce", "tasks")
NO_DELETE = {"incidents", "baas", "workforce", "drills"}
VENDOR_TYPES = ["Practice management / EHR software", "Cloud backup service", "Email / office suite (Microsoft 365, Google Workspace, etc.)",
                "IT support / managed service provider", "Billing / claims clearinghouse", "Dental lab or imaging center", "Answering / call service",
                "Patient texting, reminders or e-forms", "Website / online scheduling", "Records shredding / destruction", "Payment processor", "Outside accountant or attorney with patient-data access"]
DEVICE_TYPES = ["Workstation", "Laptop", "Server", "Phone/Tablet", "Network device", "Medical device", "Cloud service", "Paper records"]
YN = ["Yes", "No", "N/A"]
ENTITIES = {
    "assets": ("Asset inventory", [
        ("name", "Asset name", "text", None),
        ("kind", "Type", "select", ["Workstation", "Laptop", "Server", "Phone/Tablet", "Network device", "Medical device", "Cloud service", "Paper records"]),
        ("location", "Location", "text", None),
        ("owner", "Owner", "text", None),
        ("ephi", "Holds ePHI?", "select", ["Yes", "No"]),
        ("encrypted", "Encrypted?", "select", YN),
        ("last_patched", "Last patched", "date", None),
        ("notes", "Notes", "area", None)]),
    "baas": ("Business associates", [
        ("vendor", "Vendor", "text", None),
        ("service", "Service provided", "text", None),
        ("signed_on", "BAA signed", "date", None),
        ("renew_on", "Review/renewal due", "date", None),
        ("contact", "Contact", "text", None),
        ("notes", "Notes", "area", None)]),
    "workforce": ("Workforce & training", [
        ("name", "Name", "text", None),
        ("role", "Role", "text", None),
        ("hired_on", "Hired", "date", None),
        ("last_training", "Last HIPAA training", "date", None),
        ("access_revoked_on", "Access revoked (if left)", "date", None),
        ("notes", "Notes / sanctions", "area", None)]),
    "incidents": ("Incidents & breaches", [
        ("discovered_on", "Discovered", "date", None),
        ("kind", "Type", "text", None),
        ("affected", "Approx. individuals affected (count only; include state-resident count if known)", "int", None),
        ("assessment", "Four-factor assessment", "select", ["Not yet assessed", "Low probability of compromise", "Breach - notification required"]),
        ("notified_on", "Patient notifications sent", "date", None),
        ("ag_notified_on", "State Attorney General notified (if required)", "date", None),
        ("status", "Status", "select", ["Open", "Closed"]),
        ("description", "Description (do NOT enter patient names or PHI)", "area", None)]),
    "drills": ("Backup & contingency tests", [
        ("performed_on", "Date performed", "date", None),
        ("kind", "Test", "select", ["Backup restore", "Disaster recovery exercise", "Emergency-mode (downtime) drill"]),
        ("result", "Result", "select", ["Pass", "Fail"]),
        ("notes", "Notes / restore time", "area", None)]),
    "tasks": ("Remediation tasks", [
        ("title", "Task", "text", None),
        ("owner", "Owner", "text", None),
        ("due_on", "Due", "date", None),
        ("status", "Status", "select", ["Open", "In progress", "Done"]),
        ("notes", "Notes", "area", None)]),
}


HERE = os.path.dirname(os.path.abspath(__file__))


def load_content(data_dir, pub):
    """Built-in content, upgraded by an installed signed pack when it is newer. A bad pack is ignored."""
    c = {"version": BASE_VERSION, "released": BASE_RELEASED, "states": BUILTIN, "questions": QUESTIONS, "policies": POLICIES, "notes": []}
    path = os.path.join(data_dir, "content_pack.json")
    if os.path.exists(path) and pub:
        try:
            with open(path, "rb") as f: p = cp.open_pack(f.read(), pub)
            if cp.vtuple(p["version"]) > cp.vtuple(BASE_VERSION):
                c.update(version=p["version"], released=p["released"], notes=p["notes"],
                         states={**BUILTIN, **p.get("states", {})},
                         questions=p.get("questions", QUESTIONS), policies=p.get("policies", POLICIES))
        except Exception:       # a bad or unreadable pack must never stop the app: fall back to built-in content
            pass
    for m in c["states"].values():
        for k, v in (("breach", {}), ("overrides", {}), ("questions", []), ("addenda", {}), ("verify", []), ("sources", [])): m.setdefault(k, v)
    if "" not in c["states"]: c["states"][""] = BUILTIN[""]
    return c


def create_app(data_dir=None, update_key=None):
    data_dir = data_dir or DATA_DIR
    os.makedirs(data_dir, mode=0o700, exist_ok=True)
    ks = Keystore(data_dir)
    db_exists = os.path.exists(os.path.join(data_dir, "hipaa_ready.db"))
    app = Flask(__name__)
    app.jinja_loader = DictLoader(TEMPLATES)
    app.config.update(
        DB=os.path.join(data_dir, "hipaa_ready.db"),
        SECRET_KEY=ks.get("session", lambda: secrets.token_hex(32)),
        SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=bool(os.environ.get("HIPAA_READY_HTTPS")),
        MAX_CONTENT_LENGTH=1 << 20)
    fernet = Fernet(ks.get("field", lambda: Fernet.generate_key().decode(), required=db_exists).encode())
    app.keystore = ks
    app.fernet = fernet
    kp = update_key or os.path.join(HERE, "update_key.pub")
    app.pub = open(kp, "rb").read() if os.path.exists(kp) else None
    app.content = load_content(data_dir, app.pub)
    c = sqlite3.connect(app.config["DB"]); init_db(c); c.commit(); c.close()
    os.chmod(app.config["DB"], 0o600)

    def db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DB"])
            g.db.row_factory = sqlite3.Row
        return g.db

    @app.teardown_appcontext
    def _close(_):
        d = g.pop("db", None)
        if d: d.close()

    enc = lambda s: fernet.encrypt(s.encode()).decode() if s else ""
    dec = lambda s: fernet.decrypt(s.encode()).decode() if s else ""

    # ---------------- audit log (HMAC-keyed hash chain, never stores field contents)
    akey = ks.get("audit", lambda: secrets.token_hex(32), required=db_exists and _has_keyed_audit(os.path.join(data_dir, "hipaa_ready.db"))).encode()

    def _chain(prev, ts, user, action, detail, kver):
        if kver == 0:   # legacy unkeyed format, kept only so old logs still verify
            return hashlib.sha256(f"{prev}|{ts}|{user}|{action}|{detail}".encode()).hexdigest()
        return hmac.new(akey, json.dumps([prev, ts, user, action, detail]).encode(), hashlib.sha256).hexdigest()

    def audit(action, detail="", user=None):
        d = db()
        prev = d.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        prev = prev["hash"] if prev else "0" * 64
        ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
        user = (user or session.get("user", "-"))[:64]
        action, detail = action[:60], (detail or "")[:300]
        d.execute("INSERT INTO audit(ts,user,action,detail,prev,hash,kver) VALUES(?,?,?,?,?,?,1)", (ts, user, action, detail, prev, _chain(prev, ts, user, action, detail, 1)))
        d.commit()

    def verify_audit():
        prev = "0" * 64
        for r in db().execute("SELECT * FROM audit ORDER BY id"):
            if r["prev"] != prev or not hmac.compare_digest(r["hash"], _chain(prev, r["ts"], r["user"], r["action"], r["detail"], r["kver"] or 0)):
                return False, r["id"]
            prev = r["hash"]
        return True, None

    def anchor():
        r = db().execute("SELECT id, hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        return f"{r['id']}:{r['hash']}" if r else "0:"

    def setting(k, default=""):
        r = db().execute("SELECT v FROM settings WHERE k=?", (k,)).fetchone()
        return r["v"] if r else default

    def state():
        sts = app.content["states"]
        return sts.get(setting("state", "")) or sts[""]

    def active_questions():
        st, out = state(), []
        for q in app.content["questions"]:
            o = st["overrides"].get(q[0])
            out.append((q[0], q[1], o[1], o[0], q[4], q[5]) if o else q)
        return out + list(st["questions"])

    def groups():
        qs = active_questions()
        return [(s, [q for q in qs if q[1] == s]) for s in SAFEGUARDS + ["State"] if any(q[1] == s for q in qs)]

    def addendum(key):
        t = state()["addenda"].get(key)
        return t.replace("{{practice}}", setting("practice", "the practice")) if t else None

    # ---------------- auth
    def csrf_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_hex(16)
        return session["csrf"]

    OPEN = ("login", "login_mfa", "setup", "terms")

    def new_session(uid):
        """Server-side session: revocable on logout, user deletion, password or role change."""
        db().execute("DELETE FROM sessions WHERE ? - last > ?", (time.time(), ABSOLUTE_HOURS * 3600))
        keep = session.get("csrf")
        session.clear()
        sid, now = secrets.token_urlsafe(32), time.time()
        db().execute("INSERT INTO sessions(sid,uid,created,last) VALUES(?,?,?,?)", (sid, uid, now, now)); db().commit()
        session["sid"] = sid; session["csrf"] = secrets.token_hex(16)

    def drop_sessions(uid, keep_sid=None):
        db().execute("DELETE FROM sessions WHERE uid=? AND sid<>?", (uid, keep_sid or "")); db().commit()

    @app.before_request
    def guard():
        if request.endpoint == "static": return
        if request.method == "POST":
            if request.endpoint == "evidence_upload": request.max_content_length = EVIDENCE_MAX + (1 << 16)
            sent = request.form.get("csrf", "")
            if not hmac.compare_digest(sent, session.get("csrf", "x")):
                abort(400, "Bad or missing CSRF token. Reload the page.")
        if request.endpoint in OPEN: return
        if db().execute("SELECT 1 FROM users LIMIT 1").fetchone() is None:
            return redirect(url_for("setup"))
        sid = session.get("sid")
        row = db().execute("SELECT s.sid, s.created, s.last, u.id uid, u.username, u.role, u.must_change, u.mfa_secret FROM sessions s JOIN users u ON u.id=s.uid WHERE s.sid=?", (sid,)).fetchone() if sid else None
        if not row:
            session.pop("sid", None); return redirect(url_for("login"))    # keep any pending two-factor state intact
        now = time.time()
        if now - row["last"] > IDLE_MINUTES * 60 or now - row["created"] > ABSOLUTE_HOURS * 3600:
            db().execute("DELETE FROM sessions WHERE sid=?", (sid,)); db().commit()
            audit("session_timeout", user=row["username"]); session.clear()
            flash("Logged out after inactivity."); return redirect(url_for("login"))
        db().execute("UPDATE sessions SET last=? WHERE sid=?", (now, sid)); db().commit()
        # identity and role always come from the database, never from the cookie
        session["user"], session["role"], session["uid"] = row["username"], row["role"], row["uid"]
        free = ("account", "account_mfa", "logout", "terms")
        if request.endpoint not in free:
            if row["must_change"]:
                flash("Choose a new password to continue."); return redirect(url_for("account"))
            if setting("require_mfa") == "1" and not row["mfa_secret"]:
                flash("Your practice requires two-factor sign-in. Set it up to continue."); return redirect(url_for("account_mfa"))
        if request.method == "POST" and session["role"] == "viewer" and request.endpoint not in ("logout", "account", "account_mfa"):
            abort(403, "Read-only account.")

    @app.after_request
    def headers(r):
        r.headers["Cache-Control"] = "no-store"
        r.headers["X-Frame-Options"] = "DENY"
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["Referrer-Policy"] = "no-referrer"
        r.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=(), payment=()"
        if os.environ.get("HIPAA_READY_HTTPS"): r.headers["Strict-Transport-Security"] = "max-age=31536000"
        if r.mimetype == "text/html" and not r.direct_passthrough:
            nonce = secrets.token_urlsafe(16)
            r.set_data(_strip_inline_styles(r.get_data(as_text=True), nonce))
            r.headers["Content-Security-Policy"] = f"default-src 'self'; style-src 'nonce-{nonce}'; script-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"
        else:
            r.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        return r

    def role_required(*roles):
        def deco(f):
            @wraps(f)
            def w(*a, **k):
                if session.get("role") not in roles: abort(403)
                return f(*a, **k)
            return w
        return deco

    app.jinja_env.globals.update(quittable=lambda: bool(app.config.get('QUITTABLE')), csrf=csrf_token, entities=ENTITIES, session=session,
                                 practice=lambda: setting("practice", "Your Practice"), today=date.today, state=lambda: state())

    @app.route("/terms")
    def terms():
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "LICENSE.txt")) as f:
            return render_template("terms.html", text=f.read())

    @app.route("/setup", methods=["GET", "POST"])
    def setup():
        if db().execute("SELECT 1 FROM users LIMIT 1").fetchone(): return redirect(url_for("login"))
        if request.method == "POST":
            f = request.form
            err = password_problem(f["password"], f["username"]) or (None if f.get("ack") else "You must accept the notice to continue.")
            if err or f["password"] != f["confirm"]:
                flash(err or "Passwords do not match."); return render_template("setup.html", states=app.content["states"])
            db().execute("INSERT INTO users(username,pw,role) VALUES(?,?,'admin')", (f["username"].strip()[:64], hash_pw(f["password"])))
            me = f.get("your_name", "").strip() or f["username"].strip()
            vals = {"practice": f.get("practice", "").strip(), "security_officer": f.get("security_officer", "").strip() or me,
                    "privacy_officer": f.get("privacy_officer", "").strip() or me}
            for k, v in vals.items():
                db().execute("INSERT OR REPLACE INTO settings VALUES(?,?)", (k, v))
            db().execute("INSERT OR REPLACE INTO settings VALUES('state',?)", (f.get("state", "") if f.get("state", "") in app.content["states"] else "",))
            db().commit()
            audit("setup", f"admin {f['username'].strip()}; disclaimer acknowledged", user=f["username"].strip())
            flash("Account created. Sign in to start the guided checklist.")
            return redirect(url_for("login"))
        return render_template("setup.html", states=app.content["states"])

    fails_by_ip = {}
    GENERIC = "Invalid username or password, or the account is temporarily locked."

    def throttled(ip):
        now = time.time(); lst = [t for t in fails_by_ip.get(ip, []) if now - t < IP_WINDOW]
        fails_by_ip[ip] = lst
        if len(fails_by_ip) > 5000:
            for k in [k for k, v in fails_by_ip.items() if not v or now - v[-1] > IP_WINDOW]: fails_by_ip.pop(k, None)
        return len(lst) >= IP_FAIL_LIMIT

    def note_fail(ip):
        lst = fails_by_ip.setdefault(ip, []); lst.append(time.time())
        if len(lst) == IP_FAIL_LIMIT: audit("login_throttled", f"{ip}: too many failed sign-ins; further attempts from this address are refused for {IP_WINDOW // 60} minutes", user="-")

    def finish_login(row):
        db().execute("UPDATE users SET fails=0, locked_until=NULL WHERE id=?", (row["id"],)); db().commit()
        pair_clear(row["username"], request.remote_addr or "?")
        new_session(row["id"]); audit("login", row["username"], user=row["username"])
        return redirect(url_for("dashboard"))

    pair_fails = {}

    def pair_locked(u, ip):
        now = time.time(); lst = [t for t in pair_fails.get((u.lower(), ip), []) if now - t < LOCK_MINUTES * 60]
        pair_fails[(u.lower(), ip)] = lst
        return len(lst) >= MAX_FAILS

    def pair_fail(u, ip):
        if len(pair_fails) > 5000:
            cut = time.time() - LOCK_MINUTES * 60
            for k in [k for k, v in pair_fails.items() if not v or v[-1] < cut]: pair_fails.pop(k, None)
        pair_fails.setdefault((u.lower(), ip), []).append(time.time())

    def pair_clear(u, ip=None):
        for k in [k for k in pair_fails if k[0] == u.lower() and (ip is None or k[1] == ip)]: pair_fails.pop(k, None)

    def count_fail(row, now):
        fails = row["fails"] + 1
        lock = (now + timedelta(minutes=LOCK_MINUTES)).isoformat() if fails >= ACCOUNT_FAILS else None
        db().execute("UPDATE users SET fails=?, locked_until=? WHERE id=?", (0 if lock else fails, lock, row["id"])); db().commit()

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            ip = request.remote_addr or "?"
            if throttled(ip):
                flash("Too many failed attempts from this computer. Wait a few minutes."); return render_template("login.html"), 429
            u = request.form.get("username", "").strip()[:64]
            pw = request.form.get("password", "")[:256]
            row = db().execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
            now = datetime.now(timezone.utc)
            locked = pair_locked(u, ip) or bool(row and row["locked_until"] and datetime.fromisoformat(row["locked_until"]) > now)
            ok = check_pw(pw, row["pw"] if row else dummy_hash())     # exactly one password hash for every request
            if row and ok and not locked:
                if needs_rehash(row["pw"]):
                    db().execute("UPDATE users SET pw=? WHERE id=?", (hash_pw(pw), row["id"])); db().commit()
                if row["mfa_secret"]:
                    keep = secrets.token_hex(16); session.clear(); session["csrf"] = keep
                    session["mfa_uid"], session["mfa_t"] = row["id"], time.time()
                    return redirect(url_for("login_mfa"))
                return finish_login(row)
            if not locked: pair_fail(u, ip)
            if row and not locked: count_fail(row, now)
            note_fail(ip)
            audit("login_locked" if locked else "login_failed", u, user=u)
            flash(GENERIC)
        return render_template("login.html")

    @app.route("/login/mfa", methods=["GET", "POST"])
    def login_mfa():
        uid = session.get("mfa_uid")
        if not uid or time.time() - session.get("mfa_t", 0) > 300:
            session.pop("mfa_uid", None); flash("Sign in again."); return redirect(url_for("login"))
        row = db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        if request.method == "POST" and row:
            ip, now = request.remote_addr or "?", datetime.now(timezone.utc)
            if throttled(ip): return render_template("login_mfa.html"), 429
            locked = pair_locked(row["username"], ip) or bool(row["locked_until"] and datetime.fromisoformat(row["locked_until"]) > now)
            code = request.form.get("code", "").strip().replace(" ", "")[:32]
            good = False
            if not locked:
                secret = dec(row["mfa_secret"])
                c = totp_verify(secret, code, row["mfa_last"] or 0)
                if c:
                    db().execute("UPDATE users SET mfa_last=? WHERE id=?", (c, row["id"])); db().commit(); good = True
                else:
                    h = hashlib.sha256(code.lower().replace("-", "").encode()).hexdigest()
                    rec = json.loads(row["recovery"] or "[]")
                    if h in rec:
                        rec.remove(h); db().execute("UPDATE users SET recovery=? WHERE id=?", (json.dumps(rec), row["id"])); db().commit()
                        audit("mfa_recovery_code_used", row["username"], user=row["username"]); good = True
            if good: return finish_login(row)
            if not locked: pair_fail(row["username"], ip); count_fail(row, now)
            note_fail(ip); audit("mfa_failed", row["username"], user=row["username"]); flash("That code was not accepted. A code can only be used once: if you just used it, wait for the next one.")
        return render_template("login_mfa.html")

    @app.route("/logout", methods=["POST"])
    def logout():
        audit("logout")
        if session.get("sid"): db().execute("DELETE FROM sessions WHERE sid=?", (session["sid"],)); db().commit()
        session.clear(); return redirect(url_for("login"))

    @app.route("/account", methods=["GET", "POST"])
    def account():
        row = db().execute("SELECT * FROM users WHERE id=?", (session["uid"],)).fetchone()
        if request.method == "POST":
            f = request.form
            err = None
            if not check_pw(f.get("current", "")[:256], row["pw"]): err = "Current password is wrong."
            elif f.get("new") != f.get("confirm"): err = "New passwords do not match."
            else: err = password_problem(f.get("new", ""), row["username"])
            if err: flash(err)
            else:
                db().execute("UPDATE users SET pw=?, must_change=0, fails=0, locked_until=NULL WHERE id=?", (hash_pw(f["new"]), row["id"])); db().commit()
                drop_sessions(row["id"], session.get("sid")); audit("password_changed"); flash("Password changed. Other sessions were signed out.")
                return redirect(url_for("dashboard"))
        cp_ = os.path.join(data_dir, "tls.crt")
        fp = cert_fingerprint(cp_) if os.environ.get("HIPAA_READY_HTTPS") and os.path.exists(cp_) else None
        return render_template("account.html", mfa=bool(row["mfa_secret"]), forced=bool(row["must_change"]), fp=fp)

    @app.route("/account/mfa", methods=["GET", "POST"])
    def account_mfa():
        row = db().execute("SELECT * FROM users WHERE id=?", (session["uid"],)).fetchone()
        f = request.form
        if request.method == "POST" and f.get("act") == "disable" and row["mfa_secret"]:
            if setting("require_mfa") == "1": flash("Your practice requires two-factor sign-in, so it cannot be turned off.")
            elif check_pw(f.get("password", "")[:256], row["pw"]) and totp_verify(dec(row["mfa_secret"]), f.get("code", "").strip(), 0):
                db().execute("UPDATE users SET mfa_secret=NULL, mfa_last=0, recovery=NULL WHERE id=?", (row["id"],)); db().commit()
                drop_sessions(row["id"], session.get("sid")); audit("mfa_disabled"); flash("Two-factor sign-in turned off.")
            else: flash("Password or code was wrong.")
            return redirect(url_for("account_mfa"))
        if row["mfa_secret"]:
            return render_template("mfa.html", enrolled=True)
        if request.method == "POST" and f.get("act") == "confirm":
            secret = session.get("mfa_new", "")
            c = totp_verify(secret, f.get("code", "").strip(), 0) if secret else None
            if c:
                codes = [secrets.token_hex(4) + "-" + secrets.token_hex(4) for _ in range(8)]
                db().execute("UPDATE users SET mfa_secret=?, mfa_last=?, recovery=? WHERE id=?", (enc(secret), c, json.dumps([hashlib.sha256(x.replace("-", "").encode()).hexdigest() for x in codes]), row["id"])); db().commit()
                session.pop("mfa_new", None); drop_sessions(row["id"], session.get("sid")); audit("mfa_enabled")
                return render_template("mfa.html", enrolled=True, codes=codes)
            flash("That code did not match. Check the time on your phone and try again.")
        if "mfa_new" not in session: session["mfa_new"] = base64.b32encode(os.urandom(20)).decode()
        sec = session["mfa_new"]
        uri = f"otpauth://totp/HIPAA%20Audit%20Prep:{row['username']}?secret={sec}&issuer=HIPAA%20Audit%20Prep"
        return render_template("mfa.html", enrolled=False, secret=sec, uri=uri)

    # ---------------- readiness engine
    def answers():
        return {r["qid"]: r for r in db().execute("SELECT * FROM answers")}

    def findings():
        """Returns (score 0-100, list of (severity, message, link))."""
        F, today_ = [], date.today()
        aq = active_questions(); sm = state()
        ans = {k: v for k, v in answers().items() if k in {q[0] for q in aq}}
        earned = total = 0.0
        for q in aq:
            qid, _, _, text, imp, prop = q
            a = ans.get(qid); st = a["status"] if a else None
            total += imp
            earned += imp * {"Yes": 1, "Partial": .5}.get(st, 1 if st == "N/A" else 0)
            if st in ("No", "Partial") and imp == 3:
                F.append(("high" if st == "No" else "med", f"{qid}: {text}", url_for("risk") + "#" + qid))
        unanswered = len(aq) - len(ans)
        if unanswered: F.insert(0, ("high", f"{unanswered} risk-analysis questions are unanswered.", url_for("risk")))
        score = round(100 * earned / total) if total else 0
        d = lambda s: date.fromisoformat(s) if s else None
        age = (today_ - date.fromisoformat(app.content["released"])).days
        if age > 365:
            F.append(("med", f"Legal content (version {app.content['version']}) is {age} days old. Apply the latest update so state and federal rules are current.", url_for("updates")))
        for r in db().execute("SELECT * FROM baas"):
            if not r["signed_on"]: F.append(("high", f"BAA not signed: {r['vendor']}", url_for("elist", name="baas")))
            elif d(r["renew_on"]) and d(r["renew_on"]) < today_: F.append(("med", f"BAA review overdue: {r['vendor']}", url_for("elist", name="baas")))
        for r in db().execute("SELECT * FROM workforce"):
            lt = d(r["last_training"])
            if not r["access_revoked_on"] and (not lt or (today_ - lt).days > 365):
                F.append(("high", f"Training overdue: {r['name']}", url_for("elist", name="workforce")))
        for r in db().execute("SELECT * FROM assets WHERE ephi='Yes' AND encrypted='No'"):
            F.append(("high", f"ePHI asset not encrypted: {r['name']}", url_for("elist", name="assets")))
        for r in db().execute("SELECT * FROM incidents WHERE status='Open'"):
            days = min(60, sm["breach"].get("individual_days", 60))
            due = d(r["discovered_on"]) + timedelta(days=days) if r["discovered_on"] else None
            if due and due < today_ and not r["notified_on"] and r["assessment"] != "Low probability of compromise":
                F.append(("high", f"Incident {r['discovered_on']} is past its {days}-day patient notification deadline", url_for("elist", name="incidents")))
            thr = sm["breach"].get("ag_min")
            if thr is not None and not r["ag_notified_on"] and r["assessment"] != "Low probability of compromise":
                n = int(r["affected"]) if r["affected"] else None
                lbl, txt = sm["breach"]["ag_label"], sm["breach"].get("ag_text", "")
                if thr <= 1:
                    F.append(("high", f"Incident {r['discovered_on']}: {lbl} notice is required {txt}. Record the date it was sent.", url_for("elist", name="incidents")))
                elif n is not None and n >= thr:
                    F.append(("high", f"Incident {r['discovered_on']}: affects {n} people. Confirm whether the {lbl} must be notified ({txt}).", url_for("elist", name="incidents")))
        if app.keystore.mode == "file":
            F.append(("med", "Encryption keys are stored in a file beside the database because no operating-system key store was found. Anyone who copies the whole data folder can read the encrypted notes. Turn on full-disk encryption and keep backups only in encrypted form.", url_for("backup_view")))
        lb = setting("last_backup")
        try: stale = not lb or (date.today() - date.fromisoformat(lb)).days > 30
        except ValueError: stale = True
        if stale: F.append(("med", "No encrypted backup of this program's data in the last 30 days. Make one under Backup and store it somewhere other than this computer.", url_for("backup_view")))
        nomfa = [r["username"] for r in db().execute("SELECT username FROM users WHERE mfa_secret IS NULL OR mfa_secret=''")]
        if nomfa: F.append(("med", f"Two-factor sign-in is not set up for: {', '.join(nomfa[:8])}. Turn it on under Account, and require it for everyone under Users.", url_for("account_mfa")))
        recent = [r for r in db().execute("SELECT performed_on FROM drills WHERE result='Pass'") if d(r["performed_on"]) and (today_ - d(r["performed_on"])).days <= 365]
        if not recent: F.append(("med", "No passing backup/contingency test in the last 12 months.", url_for("elist", name="drills")))
        adopted = {r["key"]: r for r in db().execute("SELECT * FROM policies")}
        for k, (title, *_x) in app.content["policies"].items():
            a = adopted.get(k)
            if not a or not a["adopted_on"]: F.append(("med", f"Policy not adopted: {title}", url_for("policy", key=k)))
            elif d(a["reviewed_on"] or a["adopted_on"]) < today_ - timedelta(days=365):
                F.append(("med", f"Policy review overdue: {title}", url_for("policy", key=k)))
        F.sort(key=lambda x: {"high": 0, "med": 1}.get(x[0], 2))
        return score, F

    def progress():
        d = db(); n = lambda q: d.execute(q).fetchone()[0]
        aq = active_questions(); ids = {q[0] for q in aq}
        answered = len([k for k in answers() if k in ids])
        staff = n("SELECT COUNT(*) FROM workforce"); trained = n("SELECT COUNT(*) FROM workforce WHERE last_training IS NOT NULL AND last_training<>''")
        pols = n("SELECT COUNT(*) FROM policies WHERE adopted_on IS NOT NULL AND adopted_on<>''")
        steps = [
            ("Add your team", staff > 0, f"{staff} added", url_for("start") + "#staff"),
            ("List your vendors", n("SELECT COUNT(*) FROM baas") > 0, f"{n('SELECT COUNT(*) FROM baas')} listed", url_for("start") + "#vendors"),
            ("List your devices", n("SELECT COUNT(*) FROM assets") > 0, f"{n('SELECT COUNT(*) FROM assets')} listed", url_for("start") + "#devices"),
            ("Answer the risk analysis", answered == len(aq), f"{answered} of {len(aq)}", url_for("risk")),
            ("Adopt your policies", pols >= len(app.content["policies"]), f"{pols} of {len(app.content['policies'])}", url_for("policies")),
            ("Record staff training", staff > 0 and trained == staff, f"{trained} of {staff}", url_for("elist", name="workforce")),
            ("Test a backup", n("SELECT COUNT(*) FROM drills WHERE result='Pass'") > 0, "", url_for("elist", name="drills")),
        ]
        return steps

    @app.route("/start", methods=["GET", "POST"])
    @role_required("admin", "editor")
    def start():
        d = db()
        if request.method == "POST":
            act = request.form.get("act")
            if act == "staff":
                have = {r["name"].lower() for r in d.execute("SELECT name FROM workforce")}; add = 0
                for line in request.form.get("staff", "").splitlines()[:200]:
                    parts = [x.strip() for x in re.split(r"[,\t;-]{1}", line, maxsplit=1)]
                    if parts and parts[0] and parts[0].lower() not in have and not looks_like_phi(line):
                        d.execute("INSERT INTO workforce(name,role,hired_on,last_training,access_revoked_on,notes) VALUES(?,?,?,?,?,?)",
                                  (parts[0][:100], (parts[1] if len(parts) > 1 else "")[:100], "", "", "", "")); have.add(parts[0].lower()); add += 1
                d.commit(); audit("quick_add_staff", f"{add} added"); flash(f"Added {add} team member(s). Record each person's training date next.")
            elif act == "vendors":
                have = {r["vendor"].lower() for r in d.execute("SELECT vendor FROM baas")}; add = 0
                picks = [v for v in request.form.getlist("v") if v in VENDOR_TYPES] + [x.strip()[:100] for x in request.form.get("custom", "").splitlines()[:30] if x.strip()]
                for v in picks:
                    if v.lower() not in have:
                        d.execute("INSERT INTO baas(vendor,service,signed_on,renew_on,contact,notes) VALUES(?,?,?,?,?,?)", (v, "", "", "", "", "")); have.add(v.lower()); add += 1
                d.commit(); audit("quick_add_vendors", f"{add} added")
                flash(f"Added {add} vendor(s). Rename each to the real company and enter the date its Business Associate Agreement was signed. Vendors without a signed date show as findings.")
            elif act == "devices":
                have = {r["name"].lower() for r in d.execute("SELECT name FROM assets")}; add = 0
                for kind in DEVICE_TYPES:
                    cnt = request.form.get("n_" + kind, "")
                    for i in range(1, (min(int(cnt), 50) if cnt.isdigit() else 0) + 1):
                        nm = f"{kind} {i}"
                        if nm.lower() not in have:
                            d.execute("INSERT INTO assets(name,kind,location,owner,ephi,encrypted,last_patched,notes) VALUES(?,?,?,?,?,?,?,?)",
                                      (nm, kind, "", "", "No" if kind == "Network device" else "Yes", "", "", "")); have.add(nm.lower()); add += 1
                d.commit(); audit("quick_add_devices", f"{add} added")
                flash(f"Added {add} device(s). Open each to say whether it is encrypted, since unencrypted devices holding patient data are flagged.")
            return redirect(url_for("start"))
        return render_template("start.html", vendors=VENDOR_TYPES, devices=DEVICE_TYPES, steps=progress())

    @app.route("/policies/adopt-all", methods=["POST"])
    @role_required("admin", "editor")
    def adopt_all():
        if not request.form.get("attest"):
            flash("Tick the confirmation box first."); return redirect(url_for("policies"))
        today_, n = date.today().isoformat(), 0
        have = {r["key"]: r for r in db().execute("SELECT * FROM policies")}
        for k in app.content["policies"]:
            if k in have and have[k]["adopted_on"]: continue
            body = re.sub(r"\[([^\]]+)\]", r"\1", policy_text(k))
            db().execute("INSERT OR REPLACE INTO policies(key,body,adopted_on,reviewed_on,approved_by) VALUES(?,?,?,?,?)", (k, enc(body), today_, today_, session["user"])); n += 1
        db().commit(); audit("policies_bulk_adopted", f"{n} policies with suggested values; attested by {session['user']}")
        flash(f"Adopted {n} polic(ies) with the suggested values. Read each one and edit anything that is not what your practice really does."); return redirect(url_for("policies"))

    @app.route("/")
    def dashboard():
        score, F = findings()
        ans = answers(); aq = active_questions()
        prop = [q for q in aq if q[5] and (q[0] not in ans or ans[q[0]]["status"] in ("No", "Partial"))]
        hist, prev = record_score(score, sum(1 for f in F if f[0] == "high"), sum(1 for f in F if f[0] == "med"))
        t0 = date.today(); soon = [i for i in due_items() if (i[0] - t0).days <= 30][:6]
        return render_template("dashboard.html", hist=hist, prev=prev, soon=soon, t=t0, score=score, findings=F, nprop=len(prop), nq=len(aq), review=setting("pending_review"), cver=app.content["version"], steps=progress() if session["role"] != "viewer" else [])

    @app.route("/risk", methods=["GET", "POST"])
    def risk():
        if request.method == "POST":
            if session["role"] == "viewer": abort(403)
            if any(looks_like_phi(request.form.get(f"n_{q[0]}", "")) for q in active_questions()):
                flash("A note looks like it contains personal identifiers (SSN, email, phone). Remove them; nothing was saved."); return redirect(url_for("risk"))
            for q in active_questions():
                st = request.form.get(f"s_{q[0]}")
                if st in ("Yes", "Partial", "No", "N/A"):
                    db().execute("INSERT OR REPLACE INTO answers(qid,status,notes,updated) VALUES(?,?,?,?)",
                                 (q[0], st, enc(request.form.get(f"n_{q[0]}", "")[:2000]), date.today().isoformat()))
            db().commit(); audit("risk_analysis_saved"); flash("Risk analysis saved.")
            return redirect(url_for("risk"))
        ans = {k: (v["status"], dec(v["notes"])) for k, v in answers().items()}
        gs = groups()
        allq = {q[0] for q in active_questions()}
        n_all, n_done = len(allq), len([k for k in ans if k in allq])
        if request.args.get("first"):
            gs = [(s, [q for q in qs if q[4] == 3]) for s, qs in gs]; gs = [(s, qs) for s, qs in gs if qs]
        return render_template("risk.html", groups=gs, ans=ans, first=bool(request.args.get("first")), n_all=n_all, n_done=n_done)

    @app.route("/policies")
    def policies():
        adopted = {r["key"]: r for r in db().execute("SELECT * FROM policies")}
        return render_template("policies.html", policies=app.content["policies"], adopted=adopted)

    def policy_text(key):
        r = db().execute("SELECT body FROM policies WHERE key=?", (key,)).fetchone()
        if r and r["body"]: return dec(r["body"])
        body = app.content["policies"][key][2]
        for k, v in (("practice", setting("practice", "the Practice")), ("security_officer", setting("security_officer", "the Security Official")), ("privacy_officer", setting("privacy_officer", "the Privacy Official"))):
            body = body.replace("{{%s}}" % k, v or k)
        return body

    @app.route("/policies/<key>", methods=["GET", "POST"])
    def policy(key):
        if key not in app.content["policies"]: abort(404)
        if request.method == "POST":
            if session["role"] == "viewer": abort(403)
            f = request.form; today_ = date.today().isoformat()
            if f.get("adopt") and re.search(r"\[[^\]]+\]", f["body"]):
                flash("Resolve every [bracketed] item to what your practice actually does before adopting."); return redirect(url_for("policy", key=key))
            old = db().execute("SELECT * FROM policies WHERE key=?", (key,)).fetchone()
            adopted = (old["adopted_on"] if old and old["adopted_on"] else today_) if f.get("adopt") else (old["adopted_on"] if old else None)
            db().execute("INSERT OR REPLACE INTO policies(key,body,adopted_on,reviewed_on,approved_by) VALUES(?,?,?,?,?)",
                         (key, enc(f["body"][:20000]), adopted, today_ if f.get("adopt") else (old["reviewed_on"] if old else None), session["user"] if f.get("adopt") else (old["approved_by"] if old else None)))
            db().commit(); audit("policy_saved", key + (" adopted" if f.get("adopt") else ""))
            flash("Policy saved."); return redirect(url_for("policies"))
        meta = db().execute("SELECT * FROM policies WHERE key=?", (key,)).fetchone()
        return render_template("policy.html", key=key, p=app.content["policies"][key], body=policy_text(key), meta=meta, addendum=addendum(key))

    # ---------------- generic entity CRUD
    def ent(name):
        if name not in ENTITIES: abort(404)
        return ENTITIES[name]

    def row_view(name, r):
        out = dict(r)
        for f, _, t, _o in ENTITIES[name][1]:
            if t == "area": out[f] = dec(r[f])
        return out

    @app.route("/e/<name>")
    def elist(name):
        title, fields = ent(name)
        rows = [row_view(name, r) for r in db().execute(f"SELECT * FROM {name} ORDER BY id DESC")]
        return render_template("list.html", importable=name in IMPORTABLE, name=name, title=title, fields=[f for f in fields if f[2] != "area"], rows=rows)

    @app.route("/e/<name>/new", methods=["GET", "POST"])
    @app.route("/e/<name>/<int:rid>", methods=["GET", "POST"])
    @role_required("admin", "editor")
    def eform(name, rid=None):
        title, fields = ent(name)
        row = db().execute(f"SELECT * FROM {name} WHERE id=?", (rid,)).fetchone() if rid else None
        if rid and not row: abort(404)
        if request.method == "POST":
            vals = []
            for f, label, t, opts in fields:
                v = request.form.get(f, "").strip()[:4000]
                if t == "area" and looks_like_phi(v):
                    flash("That text looks like it contains personal identifiers (SSN, email or phone). Remove them: this tool must not hold PHI.")
                    return render_template("form.html", name=name, title=title, fields=fields, row={**row_view(name, row), **request.form.to_dict()} if row else request.form.to_dict())
                if t == "select" and v not in opts: v = ""
                if t == "date" and v:
                    try: date.fromisoformat(v)
                    except ValueError:
                        flash(f"'{label}' is not a valid date. Use year-month-day, for example 2026-03-14.")
                        return render_template("form.html", name=name, title=title, fields=fields, row={**(row_view(name, row) if row else {}), **request.form.to_dict()})
                if t == "int": v = v[:9] if v.isdigit() else ""
                vals.append(enc(v) if t == "area" else v)
            names = [f[0] for f in fields]
            if rid:
                db().execute(f"UPDATE {name} SET " + ",".join(f"{n}=?" for n in names) + " WHERE id=?", vals + [rid])
            else:
                rid = db().execute(f"INSERT INTO {name}({','.join(names)}) VALUES({','.join('?'*len(names))})", vals).lastrowid
            db().commit(); audit(f"{name}_saved", f"id={rid}")
            return redirect(url_for("elist", name=name))
        return render_template("form.html", name=name, title=title, fields=fields, row=row_view(name, row) if row else {})

    @app.route("/e/<name>/<int:rid>/delete", methods=["POST"])
    @role_required("admin", "editor")
    def edelete(name, rid):
        ent(name)
        if name in NO_DELETE:
            flash("Compliance records must be retained for at least 6 years (45 CFR 164.316(b)(2)). Edit or close the record instead of deleting it.")
            return redirect(url_for("elist", name=name))
        db().execute(f"DELETE FROM {name} WHERE id=?", (rid,)); db().execute("DELETE FROM evidence WHERE entity=? AND rid=?", (name, rid)); db().commit()
        audit(f"{name}_deleted", f"id={rid}"); return redirect(url_for("elist", name=name))


    # ---------------- deadlines, score history, evidence, CSV import
    def _d(s):
        try: return date.fromisoformat(s) if s else None
        except ValueError: return None

    def due_items():
        """Everything with a date attached: (due, label, url, group). Overdue items have due < today."""
        t, out = date.today(), []
        r = db().execute("SELECT MAX(updated) m FROM answers").fetchone()["m"]
        out.append(((_d(r) + timedelta(days=365)) if _d(r) else t, "Review the annual risk analysis", url_for("risk"), "Assess"))
        adopted = {x["key"]: x for x in db().execute("SELECT * FROM policies")}
        for k, (title, *_x) in app.content["policies"].items():
            p = adopted.get(k)
            if p and p["adopted_on"]:
                base = _d(p["reviewed_on"] or p["adopted_on"])
                if base: out.append((base + timedelta(days=365), f"Review policy: {title}", url_for("policy", key=k), "Policies"))
        for x in db().execute("SELECT * FROM workforce WHERE access_revoked_on IS NULL OR access_revoked_on=''"):
            lt = _d(x["last_training"])
            out.append(((lt + timedelta(days=365)) if lt else t, f"HIPAA training: {x['name']}", url_for("eform", name="workforce", rid=x["id"]), "Training"))
        for x in db().execute("SELECT * FROM baas"):
            if _d(x["renew_on"]): out.append((_d(x["renew_on"]), f"Review BAA: {x['vendor']}", url_for("eform", name="baas", rid=x["id"]), "Vendors"))
        passes = [_d(x["performed_on"]) for x in db().execute("SELECT performed_on FROM drills WHERE result='Pass'") if _d(x["performed_on"])]
        out.append(((max(passes) + timedelta(days=365)) if passes else t, "Backup / contingency test", url_for("elist", name="drills"), "Continuity"))
        lb = _d(setting("last_backup"))
        out.append(((lb + timedelta(days=30)) if lb else t, "Make an encrypted backup of this program's data", url_for("backup_view"), "Continuity"))
        for x in db().execute("SELECT * FROM tasks WHERE status<>'Done'"):
            if _d(x["due_on"]): out.append((_d(x["due_on"]), f"Task: {x['title']}", url_for("eform", name="tasks", rid=x["id"]), "Tasks"))
        days = min(60, state()["breach"].get("individual_days", 60))
        for x in db().execute("SELECT * FROM incidents WHERE status='Open'"):
            if _d(x["discovered_on"]) and not x["notified_on"] and x["assessment"] != "Low probability of compromise":
                out.append((_d(x["discovered_on"]) + timedelta(days=days), f"Patient notification deadline (incident {x['discovered_on']})", url_for("eform", name="incidents", rid=x["id"]), "Incidents"))
        return sorted(out, key=lambda i: i[0])

    def record_score(score, hi, md):
        d = db(); t = date.today().isoformat()
        d.execute("INSERT OR REPLACE INTO score_history VALUES(?,?,?,?)", (t, score, hi, md)); d.commit()
        rows = d.execute("SELECT * FROM score_history ORDER BY day DESC LIMIT 24").fetchall()[::-1]
        prev = [r for r in rows if r["day"] < t]
        return rows, (prev[-1] if prev else None)

    @app.route("/deadlines")
    def deadlines():
        t = date.today(); items = due_items()
        buckets = [("Overdue", "high", [i for i in items if i[0] < t]),
                   ("Next 30 days", "med", [i for i in items if 0 <= (i[0] - t).days <= 30]),
                   ("Next 90 days", "", [i for i in items if 30 < (i[0] - t).days <= 90]),
                   ("Later this year", "", [i for i in items if 90 < (i[0] - t).days <= 400])]
        return render_template("deadlines.html", buckets=buckets, t=t)

    @app.route("/deadlines.ics")
    def deadlines_ics():
        def esc(s): return s.replace("\\", "\\\\").replace(";", "\\;").replace(",", "\\,").replace("\n", " ").replace("\r", "")
        prac = setting("practice", "Practice")
        lines = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//HIPAA Audit Prep//EN", "CALSCALE:GREGORIAN"]
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        for due, label, _u, grp in due_items():
            due = max(due, date.today())
            uid = hashlib.sha256(f"{label}|{grp}".encode()).hexdigest()[:24] + "@hipaa-audit-prep"
            lines += ["BEGIN:VEVENT", f"UID:{uid}", f"DTSTAMP:{stamp}", f"DTSTART;VALUE=DATE:{due.strftime('%Y%m%d')}",
                      f"DTEND;VALUE=DATE:{(due + timedelta(days=1)).strftime('%Y%m%d')}", f"SUMMARY:{esc(prac + ': ' + label)}",
                      "BEGIN:VALARM", "ACTION:DISPLAY", "TRIGGER:-P7D", f"DESCRIPTION:{esc(label)}", "END:VALARM", "END:VEVENT"]
        lines.append("END:VCALENDAR")
        audit("deadlines_exported")
        return Response("\r\n".join(lines) + "\r\n", mimetype="text/calendar", headers={"Content-Disposition": 'attachment; filename="hipaa-deadlines.ics"', "Cache-Control": "no-store"})

    @app.route("/findings/task", methods=["POST"])
    @role_required("admin", "editor")
    def finding_task():
        msg = request.form.get("msg", "").strip()[:200]
        if not msg or looks_like_phi(msg): abort(400)
        title = "Fix: " + msg
        if db().execute("SELECT 1 FROM tasks WHERE title=? AND status<>'Done'", (title,)).fetchone():
            flash("There is already an open task for that item.")
        else:
            rid = db().execute("INSERT INTO tasks(title,owner,due_on,status,notes) VALUES(?,?,?,?,?)",
                               (title, "", (date.today() + timedelta(days=30)).isoformat(), "Open", "")).lastrowid
            db().commit(); audit("tasks_saved", f"id={rid} from finding")
            flash("Task created, due in 30 days. Assign an owner and adjust the date under Remediation tasks.")
        return redirect(url_for("dashboard"))

    # evidence: encrypted at rest inside the database, so backups include it
    def evidence_list(name, rid):
        if name not in ENTITIES or not rid: return []
        return db().execute("SELECT id, filename, size, uploaded, uploader FROM evidence WHERE entity=? AND rid=? ORDER BY id", (name, rid)).fetchall()
    app.jinja_env.globals["evidence_list"] = evidence_list

    def safe_name(n):
        n = re.sub(r"[^A-Za-z0-9._ -]", "_", os.path.basename((n or "").replace("\\", "/")))[:80].strip(" .")
        return n or "file"

    @app.route("/e/<name>/<int:rid>/evidence", methods=["POST"])
    @role_required("admin", "editor")
    def evidence_upload(name, rid):
        ent(name)
        if not db().execute(f"SELECT 1 FROM {name} WHERE id=?", (rid,)).fetchone(): abort(404)
        back = redirect(url_for("eform", name=name, rid=rid) + "#evidence")
        f = request.files.get("file")
        if not f or not f.filename: flash("Choose a file first."); return back
        fn = safe_name(f.filename); ext = fn.rsplit(".", 1)[-1].lower() if "." in fn else ""
        if ext not in EVIDENCE_TYPES: flash("Allowed file types: PDF, PNG, JPG, TXT, CSV."); return back
        data = f.read(EVIDENCE_MAX + 1)
        if len(data) > EVIDENCE_MAX: flash("That file is larger than 5 MB."); return back
        if not data: flash("That file is empty."); return back
        mime, magic = EVIDENCE_TYPES[ext]
        if not data.startswith(magic): flash("The file contents do not match its type."); return back
        if ext in ("txt", "csv"):
            try: txt = data.decode("utf-8")
            except UnicodeDecodeError: flash("Text files must be UTF-8."); return back
            if looks_like_phi(txt): flash("That file looks like it contains personal identifiers. Remove them: this tool must not hold PHI. Nothing was saved."); return back
        if db().execute("SELECT COUNT(*) FROM evidence WHERE entity=? AND rid=?", (name, rid)).fetchone()[0] >= EVIDENCE_PER_RECORD:
            flash(f"Up to {EVIDENCE_PER_RECORD} files per record."); return back
        eid = db().execute("INSERT INTO evidence(entity,rid,filename,mime,size,uploaded,uploader,data) VALUES(?,?,?,?,?,?,?,?)",
                           (name, rid, fn, mime, len(data), date.today().isoformat(), session["user"], fernet.encrypt(data))).lastrowid
        db().commit(); audit("evidence_added", f"{name}#{rid} file#{eid}"); flash(f"Attached {fn}.")
        return back

    @app.route("/evidence/<int:eid>")
    def evidence_get(eid):
        r = db().execute("SELECT * FROM evidence WHERE id=?", (eid,)).fetchone()
        if not r: abort(404)
        try: data = fernet.decrypt(bytes(r["data"]))
        except Exception: abort(500)
        audit("evidence_viewed", f"file#{eid}")
        return Response(data, mimetype=r["mime"].split(";")[0], headers={"Content-Disposition": f'attachment; filename="{r["filename"]}"',
                        "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"})

    @app.route("/evidence/<int:eid>/delete", methods=["POST"])
    @role_required("admin")
    def evidence_delete(eid):
        r = db().execute("SELECT entity, rid FROM evidence WHERE id=?", (eid,)).fetchone()
        if not r: abort(404)
        db().execute("DELETE FROM evidence WHERE id=?", (eid,)); db().commit(); audit("evidence_deleted", f"file#{eid}")
        flash("Attachment removed.")
        return redirect(url_for("eform", name=r["entity"], rid=r["rid"]) + "#evidence")

    # CSV import for the bulk lists
    def import_cols(name):
        return [f for f in ENTITIES[name][1] if f[2] != "area" or f[0] == "notes"]

    @app.route("/e/<name>/template.csv")
    @role_required("admin", "editor")
    def import_template(name):
        if name not in IMPORTABLE: abort(404)
        import csv, io
        buf = io.StringIO(); w = csv.writer(buf); w.writerow([f[1] for f in import_cols(name)])
        return Response(buf.getvalue(), mimetype="text/csv", headers={"Content-Disposition": f'attachment; filename="{name}-template.csv"'})

    @app.route("/e/<name>/import", methods=["GET", "POST"])
    @role_required("admin", "editor")
    def import_csv(name):
        import csv, io
        if name not in IMPORTABLE: abort(404)
        title, _fields = ent(name); cols = import_cols(name)
        if request.method == "POST":
            f = request.files.get("file")
            if not f or not f.filename: flash("Choose a CSV file first."); return redirect(url_for("import_csv", name=name))
            try: text = f.read(1 << 20).decode("utf-8-sig")
            except UnicodeDecodeError: flash("The file must be saved as UTF-8 CSV."); return redirect(url_for("import_csv", name=name))
            rd = csv.reader(io.StringIO(text)); rows = list(rd)
            if len(rows) < 2: flash("The file has no data rows."); return redirect(url_for("import_csv", name=name))
            if len(rows) > 501: flash("Up to 500 rows at a time."); return redirect(url_for("import_csv", name=name))
            norm = lambda s: re.sub(r"[^a-z0-9]", "", s.lower())
            lookup = {}
            for fld in cols: lookup[norm(fld[0])] = fld; lookup[norm(fld[1])] = fld
            idx = {}
            for i, h in enumerate(rows[0]):
                if norm(h) in lookup: idx[lookup[norm(h)][0]] = i
            if not idx: flash("No column headings matched. Download the template and use its first row."); return redirect(url_for("import_csv", name=name))
            good, bad = [], 0
            for r in rows[1:]:
                if not any(c.strip() for c in r): continue
                vals, ok = {}, True
                for fld in cols:
                    k, label, t, opts = fld
                    v = (r[idx[k]].strip()[:2000] if k in idx and idx[k] < len(r) else "")
                    if looks_like_phi(v):
                        flash("A value looks like it contains personal identifiers (SSN, email, phone). Nothing was imported: remove them and try again."); return redirect(url_for("import_csv", name=name))
                    if t == "select" and v not in opts:
                        m = [o for o in opts if o.lower() == v.lower()]; v = m[0] if m else ""
                    if t == "date" and v:
                        try: date.fromisoformat(v)
                        except ValueError: ok = False
                    if t == "int": v = v[:9] if v.isdigit() else ""
                    vals[k] = v
                if ok and any(vals.values()): good.append(vals)
                else: bad += 1
            names = [c[0] for c in ENTITIES[name][1]]
            for vals in good:
                row = [enc(vals.get(n, "")) if n == "notes" and name != "incidents" else vals.get(n, "") for n in names]
                db().execute(f"INSERT INTO {name}({','.join(names)}) VALUES({','.join('?'*len(names))})", row)
            db().commit(); audit(f"{name}_imported", f"rows={len(good)}")
            flash(f"Imported {len(good)} row(s)." + (f" Skipped {bad} with an invalid date or no data." if bad else ""))
            return redirect(url_for("elist", name=name))
        return render_template("import.html", name=name, title=title, cols=cols)

    # ---------------- admin
    @app.route("/audit")
    @role_required("admin", "editor")
    def audit_view():
        ok, bad = verify_audit()
        rows = db().execute("SELECT * FROM audit ORDER BY id DESC LIMIT 500").fetchall()
        return render_template("audit.html", rows=rows, ok=ok, bad=bad, anchor=anchor())

    @app.route("/audit/anchor", methods=["POST"])
    @role_required("admin", "editor")
    def audit_anchor():
        """Check a previously saved 'number:hash' value. Detects deleted or rewritten history even if the whole database was edited."""
        m = re.fullmatch(r"\s*(\d{1,9}):([0-9a-f]{64})\s*", request.form.get("anchor", ""))
        if not m: flash("Enter the saved value exactly as shown (number, colon, 64 characters).")
        else:
            r = db().execute("SELECT hash FROM audit WHERE id=?", (int(m[1]),)).fetchone()
            ok, _ = verify_audit()
            flash("Matches: history up to that point is unchanged." if r and ok and hmac.compare_digest(r["hash"], m[2]) else "DOES NOT MATCH: the log was altered, truncated or restored from a different copy since that value was saved.")
        return redirect(url_for("audit_view"))

    @app.route("/backup", methods=["GET", "POST"])
    @role_required("admin")
    def backup_view():
        if request.method == "POST":
            f = request.form
            row = db().execute("SELECT pw FROM users WHERE id=?", (session["uid"],)).fetchone()
            if not check_pw(f.get("password", "")[:256], row["pw"]): flash("Your password was wrong.")
            elif f.get("passphrase") != f.get("confirm"): flash("The two backup passphrases do not match.")
            else:
                try:
                    keys = {n: ks.get(n, None) for n in ("field", "audit")}
                    extra = {}
                    cpk = os.path.join(data_dir, "content_pack.json")
                    if os.path.exists(cpk):
                        with open(cpk, "rb") as fh: extra["content_pack.json"] = fh.read()
                    blob = bk.make_backup(app.config["DB"], keys, extra, f.get("passphrase", ""))
                except bk.BackupError as e:
                    flash(str(e)); return redirect(url_for("backup_view"))
                db().execute("INSERT OR REPLACE INTO settings VALUES('last_backup',?)", (date.today().isoformat(),)); db().commit()
                audit("backup_created")
                return Response(blob, mimetype="application/octet-stream", headers={"Content-Disposition": f'attachment; filename="hipaa-prep-backup-{date.today().isoformat()}.hapbak"', "Cache-Control": "no-store"})
        return render_template("backup.html", last=setting("last_backup"), mode=app.keystore.mode)

    @app.route("/users", methods=["GET", "POST"])
    @role_required("admin")
    def users():
        if request.method == "POST":
            f = request.form; act = f.get("act")
            if act == "add":
                err = password_problem(f["password"], f["username"])
                if err or f["role"] not in ROLES or not f["username"].strip(): flash(err or "Invalid input.")
                else:
                    try:
                        db().execute("INSERT INTO users(username,pw,role) VALUES(?,?,?)", (f["username"].strip()[:64], hash_pw(f["password"]), f["role"])); db().commit()
                        audit("user_added", f"{f['username'].strip()} as {f['role']}")
                    except sqlite3.IntegrityError: flash("Username exists.")
            elif act == "delete" and f["username"] != session["user"]:
                tgt = db().execute("SELECT id FROM users WHERE username=?", (f["username"],)).fetchone()
                if tgt: db().execute("DELETE FROM sessions WHERE uid=?", (tgt["id"],))
                db().execute("DELETE FROM users WHERE username=?", (f["username"],)); db().commit(); audit("user_deleted", f["username"])
            elif act == "unlock":
                db().execute("UPDATE users SET fails=0, locked_until=NULL WHERE username=?", (f.get("username", ""),)); db().commit()
                pair_clear(f.get("username", "")); audit("user_unlocked", f.get("username", "")[:64]); flash("Sign-in unlocked.")
            elif act == "reset_pw":
                tgt = db().execute("SELECT * FROM users WHERE username=?", (f.get("username", ""),)).fetchone()
                err = password_problem(f.get("password", ""), f.get("username", ""))
                if not tgt or err: flash(err or "No such user.")
                else:
                    db().execute("UPDATE users SET pw=?, must_change=1, fails=0, locked_until=NULL WHERE id=?", (hash_pw(f["password"]), tgt["id"])); drop_sessions(tgt["id"])
                    audit("password_reset", f["username"]); flash("Temporary password set. They must choose a new one at next sign-in.")
            elif act == "reset_mfa":
                tgt = db().execute("SELECT id FROM users WHERE username=?", (f.get("username", ""),)).fetchone()
                if tgt:
                    db().execute("UPDATE users SET mfa_secret=NULL, mfa_last=0, recovery=NULL WHERE id=?", (tgt["id"],)); drop_sessions(tgt["id"]); audit("mfa_reset", f["username"]); flash("Two-factor sign-in cleared for that user.")
            elif act == "require_mfa":
                db().execute("INSERT OR REPLACE INTO settings VALUES('require_mfa',?)", ("1" if f.get("on") else "0",)); db().commit(); audit("require_mfa", "on" if f.get("on") else "off")
            elif act == "settings":
                for k in ("practice", "security_officer", "privacy_officer"):
                    db().execute("INSERT OR REPLACE INTO settings VALUES(?,?)", (k, f.get(k, "").strip()))
                if f.get("state", "") in app.content["states"]:
                    db().execute("INSERT OR REPLACE INTO settings VALUES('state',?)", (f["state"],))
                db().commit(); audit("settings_changed", "state=" + (f.get("state") or "federal"))
            return redirect(url_for("users"))
        return render_template("users.html", users=db().execute("SELECT username,role,locked_until,(mfa_secret IS NOT NULL AND mfa_secret<>'') mfa FROM users").fetchall(), require_mfa=setting("require_mfa") == "1",
                               s={k: setting(k) for k in ("practice", "security_officer", "privacy_officer", "state")}, roles=ROLES, states=app.content["states"])

    # ---------------- signed content updates
    def preview(blob):
        p = cp.open_pack(blob, app.pub)
        cur = app.content
        if cp.vtuple(p["version"]) <= cp.vtuple(cur["version"]):
            raise cp.PackError(f"This update ({p['version']}) is not newer than the installed content ({cur['version']}).")
        ch = cp.changes(cur["states"], p.get("states", {}), cur["questions"], p.get("questions", cur["questions"]), cur["policies"], p.get("policies", cur["policies"]))
        mine = setting("state", "")
        return p, ch, mine in p.get("states", {}) and any(c.startswith(p["states"][mine]["name"] + ":") for c in ch)

    @app.route("/updates", methods=["GET", "POST"])
    @role_required("admin")
    def updates():
        pend = os.path.join(data_dir, "pending_pack.json")
        info = None
        if request.method == "POST":
            act = request.form.get("act")
            try:
                if act == "url":
                    u = request.form.get("update_url", "").strip()[:500]
                    db().execute("INSERT OR REPLACE INTO settings VALUES('update_url',?)", (u,)); db().commit()
                    audit("update_url_set", "cleared" if not u else "set"); flash("Saved."); return redirect(url_for("updates"))
                if act in ("upload", "check"):
                    blob = request.files["pack"].read(cp.MAX_BYTES + 1) if act == "upload" else cp.fetch(setting("update_url"))
                    p, ch, mine = preview(blob)
                    with open(pend, "wb") as f: f.write(blob)
                    audit("update_staged", f"version {p['version']}" + (" (online check)" if act == "check" else ""))
                    info = dict(p=p, changes=ch, mine=mine, state=setting("state", ""))
                elif act == "apply":
                    with open(pend, "rb") as f: blob = f.read()
                    p, ch, mine = preview(blob)
                    tmp = os.path.join(data_dir, "content_pack.json.tmp")
                    with open(tmp, "wb") as f: f.write(blob)
                    os.replace(tmp, os.path.join(data_dir, "content_pack.json")); os.remove(pend)
                    app.content = load_content(data_dir, app.pub)
                    audit("update_applied", f"version {p['version']}; {len(ch)} change(s)")
                    note = "; ".join(ch[:30]) if ch else "no rule changes"
                    if mine or any(c.startswith("Federal") for c in ch):
                        db().execute("INSERT OR REPLACE INTO settings VALUES('pending_review',?)", (f"Content updated to {p['version']}. Review: " + note,)); db().commit()
                    flash(f"Updated to content version {p['version']}.")
                    return redirect(url_for("dashboard"))
            except (cp.PackError, KeyError) as e:
                flash(str(e) if isinstance(e, cp.PackError) else "Choose an update file first.")
        c = app.content
        age = (date.today() - date.fromisoformat(c["released"])).days
        return render_template("updates.html", c=c, age=age, key_ok=bool(app.pub), url=setting("update_url"), info=info)

    @app.route("/quit", methods=["POST"])
    @role_required("admin")
    def quit_app():
        if not app.config.get("QUITTABLE"): abort(404)
        audit("app_quit"); threading.Timer(0.6, os._exit, [0]).start()
        return "<p>HIPAA Audit Prep has stopped. You can close this tab. Double-click the program to start it again.</p>"

    @app.route("/updates/reviewed", methods=["POST"])
    @role_required("admin", "editor")
    def updates_reviewed():
        db().execute("DELETE FROM settings WHERE k='pending_review'"); db().commit()
        audit("update_reviewed", f"content {app.content['version']} reviewed by {session['user']}")
        flash("Recorded. The review is in the audit log."); return redirect(url_for("dashboard"))

    @app.route("/binder")
    def binder():
        audit("binder_exported")
        score, F = findings()
        data = {n: [row_view(n, r) for r in db().execute(f"SELECT * FROM {n}")] for n in ENTITIES}
        pol = [(k, app.content["policies"][k][0], app.content["policies"][k][1], policy_text(k) + (("\n\n" + addendum(k)) if addendum(k) else ""), db().execute("SELECT * FROM policies WHERE key=?", (k,)).fetchone()) for k in app.content["policies"]]
        ans = {k: (v["status"], dec(v["notes"]), v["updated"]) for k, v in answers().items()}
        ok, _ = verify_audit()
        return render_template("binder.html", score=score, findings=F, data=data, pol=pol, ans=ans,
                               groups=groups(),
                               audit_ok=ok, audit_n=db().execute("SELECT COUNT(*) c FROM audit").fetchone()["c"],
                               generated=datetime.now().strftime("%Y-%m-%d %H:%M"), cver=app.content["version"], crel=app.content["released"])

    app.findings = findings
    return app


# ---------------- helpers
_TAG_STYLE = re.compile(r'<[a-zA-Z][^<>]*\sstyle="[^"]*"[^<>]*>')


def _strip_inline_styles(page, nonce):
    """Turn every style="..." attribute into a generated class and ship the rules in one nonce-protected <style>,
    so the Content-Security-Policy needs no 'unsafe-inline' for styles."""
    rules = {}

    def fix(m):
        tag = m.group(0); sm = re.search(r'\sstyle="([^"]*)"', tag)
        decl = html.unescape(sm.group(1)); cls = "z" + hashlib.sha1(decl.encode()).hexdigest()[:8]
        rules[cls] = ";".join(p.strip() + " !important" for p in decl.split(";") if p.strip())
        tag = tag.replace(sm.group(0), "", 1)
        cm = re.search(r'\sclass="([^"]*)"', tag)
        if cm: return tag.replace(cm.group(0), f' class="{cm.group(1)} {cls}"', 1)
        return re.sub(r"^<(\w+)", rf'<\1 class="{cls}"', tag, count=1)
    page = _TAG_STYLE.sub(fix, page)
    css = "".join(f".{c}{{{d}}}" for c, d in rules.items())
    page = page.replace("<style>", f'<style nonce="{nonce}">', 1)
    return page.replace("</head>", f'<style nonce="{nonce}">{css}</style></head>', 1) if css else page


def _has_keyed_audit(db_path):
    try:
        c = sqlite3.connect(db_path)
        try: return c.execute("SELECT 1 FROM audit WHERE kver=1 LIMIT 1").fetchone() is not None
        finally: c.close()
    except sqlite3.Error:
        return False


def _key(path, make):
    if not os.path.exists(path):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f: f.write(make())
    with open(path) as f: return f.read().strip()


SCRYPT_N = 2 ** 16          # 64 MiB; stored in each hash so it can be raised later and old hashes upgraded at login
_MAXMEM = 160 * 1024 * 1024


def hash_pw(pw, n=SCRYPT_N):
    salt = os.urandom(16)
    return f"scrypt${n}$" + salt.hex() + "$" + hashlib.scrypt(pw.encode(), salt=salt, n=n, r=8, p=1, maxmem=_MAXMEM).hex()


def _parts(stored):
    p = stored.split("$")
    return (2 ** 15, p[1], p[2]) if len(p) == 3 else (int(p[1]), p[2], p[3])   # legacy 3-part hashes used N=2^15


def check_pw(pw, stored):
    try:
        n, salt, h = _parts(stored)
        got = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=n, r=8, p=1, maxmem=_MAXMEM).hex()
        return hmac.compare_digest(got, h)
    except Exception:
        return False


def needs_rehash(stored):
    try: return _parts(stored)[0] < SCRYPT_N
    except Exception: return True


_dummy = []


def dummy_hash():
    if not _dummy: _dummy.append(hash_pw("never-a-real-password-" + secrets.token_hex(8)))
    return _dummy[0]


def totp_at(secret_b32, counter):
    h = hmac.new(base64.b32decode(secret_b32), struct.pack(">Q", counter), "sha1").digest()
    o = h[-1] & 15
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7fffffff) % 10 ** 6:06d}"


def totp_verify(secret_b32, code, last_counter):
    """RFC 6238, 30-second steps, one step of clock drift allowed, a code can never be used twice."""
    if not (secret_b32 and re.fullmatch(r"\d{6}", code or "")): return None
    now = int(time.time() // 30)
    for c in (now - 1, now, now + 1):
        if c > last_counter and hmac.compare_digest(totp_at(secret_b32, c), code): return c
    return None


MONTHS = r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*"
PHI_RE = re.compile(
    r"\b\d{3}[- ]\d{2}[- ]\d{4}\b|\b\d{9,10}\b"                                   # SSN styles, bare 9-10 digit numbers
    r"|[\w.+-]+@[\w-]+\.[\w.]+|[\w.+-]+\s*(?:\(at\)|\[at\]|\bat\b)\s*[\w-]+\s*(?:\(dot\)|\bdot\b)\s*\w+"  # emails, spelled-out emails
    r"|\(?\b\d{3}\)?[-. ]\d{3}[-. ]\d{4}\b"                                         # phones
    r"|\b\d{1,5} [A-Za-z]+ (?:street|avenue|ave|road|boulevard|blvd|lane)\b"
    r"|\b(?:dob|date of birth|born|mrn|medical record (?:no|number)|patient name|patient:)\b"
    rf"|\b{MONTHS}\.? \d{{1,2}}(?:st|nd|rd|th)?,? (?:19|20)\d\d\b|\b\d{{1,2}}[/-]\d{{1,2}}[/-](?:19|20)?\d\d\b", re.I)


NAME_RE = re.compile(r"\b(?:Mr|Mrs|Ms|Miss)\.? [A-Z][a-z]{2,}")      # case-sensitive: "20 ms spike" must not match


def looks_like_phi(s):
    """A speed bump, not a guarantee: it cannot recognise names or addresses. Users are told never to enter PHI."""
    return bool(PHI_RE.search(s or "") or NAME_RE.search(s or ""))


COMMON = {"password1234", "password1234!", "passwordpassword", "qwertyuiop12", "123456789012", "letmein12345", "welcome12345", "administrator1", "changeme1234", "iloveyou1234"}


def password_problem(pw, username=""):
    if len(pw) < 12: return "Password must be at least 12 characters."
    if len(pw) > 256: return "Password is too long."
    if pw.lower() == pw or not any(c.isdigit() for c in pw): return "Use a mix of upper/lower case and at least one digit."
    low = pw.lower()
    if low in COMMON or (username and len(username) >= 3 and username.lower() in low): return "That password is too easy to guess. Do not use common words or your username."
    if len(set(low)) < 5: return "That password is too repetitive."
    return None


def init_db(c):
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, pw TEXT, role TEXT, fails INTEGER DEFAULT 0, locked_until TEXT,
        must_change INTEGER DEFAULT 0, mfa_secret TEXT, mfa_last INTEGER DEFAULT 0, recovery TEXT);
    CREATE TABLE IF NOT EXISTS sessions(sid TEXT PRIMARY KEY, uid INTEGER, created REAL, last REAL);
    CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
    CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts TEXT, user TEXT, action TEXT, detail TEXT, prev TEXT, hash TEXT);
    CREATE TABLE IF NOT EXISTS answers(qid TEXT PRIMARY KEY, status TEXT, notes TEXT, updated TEXT);
    CREATE TABLE IF NOT EXISTS policies(key TEXT PRIMARY KEY, body TEXT, adopted_on TEXT, reviewed_on TEXT, approved_by TEXT);
    CREATE TABLE IF NOT EXISTS score_history(day TEXT PRIMARY KEY, score INTEGER, high INTEGER, med INTEGER);
    CREATE TABLE IF NOT EXISTS evidence(id INTEGER PRIMARY KEY, entity TEXT, rid INTEGER, filename TEXT, mime TEXT, size INTEGER, uploaded TEXT, uploader TEXT, data BLOB);
    """)
    for tbl, cols in (("users", {"must_change": "INTEGER DEFAULT 0", "mfa_secret": "TEXT", "mfa_last": "INTEGER DEFAULT 0", "recovery": "TEXT"}), ("audit", {"kver": "INTEGER DEFAULT 0"})):
        have = {r[1] for r in c.execute(f"PRAGMA table_info({tbl})")}
        for col, typ in cols.items():
            if col not in have: c.execute(f"ALTER TABLE {tbl} ADD COLUMN {col} {typ}")
    c.execute("PRAGMA journal_mode=WAL")
    for n, (_, fields) in ENTITIES.items():
        c.execute(f"CREATE TABLE IF NOT EXISTS {n}(id INTEGER PRIMARY KEY, " + ", ".join(f"{f[0]} TEXT" for f in fields) + ")")
        have = {r[1] for r in c.execute(f"PRAGMA table_info({n})")}
        for f in fields:
            if f[0] not in have: c.execute(f"ALTER TABLE {n} ADD COLUMN {f[0]} TEXT")


def restore_cli(path, force):
    import getpass
    with open(path, "rb") as f: blob = f.read()
    try: parts = bk.open_backup(blob, getpass.getpass("Backup passphrase: "))
    except bk.BackupError as e:
        print("Restore failed:", e); sys.exit(1)
    os.makedirs(DATA_DIR, mode=0o700, exist_ok=True)
    dbp = os.path.join(DATA_DIR, "hipaa_ready.db")
    if os.path.exists(dbp):
        if not force:
            print(f"A database already exists in {DATA_DIR}. Re-run with --force to move it aside and restore."); sys.exit(1)
        os.rename(dbp, dbp + f".before-restore-{int(time.time())}")
    fd = os.open(dbp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f: f.write(parts["hipaa_ready.db"])
    ks = Keystore(DATA_DIR)
    for n in ("field", "audit"):
        if f"keys/{n}" in parts: ks.set(n, parts[f"keys/{n}"].decode())
    if "content_pack.json" in parts:
        with open(os.path.join(DATA_DIR, "content_pack.json"), "wb") as f: f.write(parts["content_pack.json"])
    print(f"Restored into {DATA_DIR} (keys stored in: {ks.mode}). Start the program and sign in as before.")


def main():
    if "--restore" in sys.argv:
        restore_cli(sys.argv[sys.argv.index("--restore") + 1], "--force" in sys.argv); return
    host, port = "127.0.0.1", 5443
    app_kwargs = {}
    lan = "--lan" in sys.argv
    if lan:
        # Serving other PCs on the clinic network: TLS is mandatory.
        host = "0.0.0.0"
        os.environ["HIPAA_READY_HTTPS"] = "1"
    app = create_app()
    print(f"HIPAA Audit Prep running at {'https' if lan else 'http'}://{host if host != '0.0.0.0' else '<this-computer-ip>'}:{port}")
    if lan:
        from cheroot.ssl.builtin import BuiltinSSLAdapter
        from cheroot.wsgi import Server
        cert, key = _selfsigned(DATA_DIR)
        print("Certificate fingerprint (SHA-256). Staff should check it matches when their browser shows a warning:\n  " + cert_fingerprint(cert))
        srv = Server((host, port), app, numthreads=8)
        srv.ssl_adapter = BuiltinSSLAdapter(cert, key)
        try: srv.start()
        except KeyboardInterrupt: srv.stop()
    else:
        from waitress import serve
        serve(app, host=host, port=port, threads=8)


def cert_fingerprint(cert_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    with open(cert_path, "rb") as f: c = x509.load_pem_x509_certificate(f.read())
    h = c.fingerprint(hashes.SHA256()).hex().upper()
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))


def _selfsigned(data_dir):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    cert, key = os.path.join(data_dir, "tls.crt"), os.path.join(data_dir, "tls.key")
    def expiring():
        try:
            with open(cert, "rb") as f: c = x509.load_pem_x509_certificate(f.read())
            return c.not_valid_after_utc - datetime.now(timezone.utc) < timedelta(days=30)
        except Exception:
            return True
    # A certificate you supply (tls.crt / tls.key from your IT provider) is used as is and never replaced.
    if not os.path.exists(cert) or (os.path.exists(os.path.join(data_dir, "tls.selfsigned")) and expiring()):
        open(os.path.join(data_dir, "tls.selfsigned"), "w").close()
        os.makedirs(data_dir, mode=0o700, exist_ok=True)
        k = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "hipaa-ready.local")])
        c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(datetime.now(timezone.utc))
             .not_valid_after(datetime.now(timezone.utc) + timedelta(days=825)).sign(k, hashes.SHA256()))
        fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        with open(cert, "wb") as f: f.write(c.public_bytes(serialization.Encoding.PEM))
    return cert, key


if __name__ == "__main__":
    main()
