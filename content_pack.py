"""Signed legal-content packs (state modules + optional federal questions/policies).

A pack is JSON: {"format":1, "payload": base64(canonical JSON), "sig": base64(Ed25519 signature)}.
The app ships only the PUBLIC key (update_key.pub). The private key stays offline with the vendor.
Packs are verified, schema-checked, and must carry a strictly newer version than the installed one.
Nothing in a pack executes: it is data only.
"""
import base64, http.client, ipaddress, json, re, socket, ssl, urllib.parse
from datetime import date

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

FORMAT = 1
MAX_BYTES = 2 << 20
GROUPS = {"Administrative", "Physical", "Technical", "Privacy", "Breach", "State"}
BREACH_KEYS = {"individual_days": int, "ag_min": int, "ag_label": str, "ag_text": str}


class PackError(Exception):
    pass


def vtuple(v):
    m = re.fullmatch(r"(\d{4})\.(\d{1,3})", v if isinstance(v, str) else "")
    if not m:
        raise PackError("Version must look like 2027.1")
    return int(m[1]), int(m[2])


def canonical(d):
    return json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def build(payload, private_pem):
    validate(payload)
    key = serialization.load_pem_private_key(private_pem, password=None)
    body = canonical(payload)
    return json.dumps({"format": FORMAT, "payload": base64.b64encode(body).decode(),
                       "sig": base64.b64encode(key.sign(body)).decode()}).encode()


def open_pack(blob, pub_pem):
    """Verify signature, then validate. Returns the payload dict or raises PackError."""
    if not pub_pem:
        raise PackError("No update key is installed, so updates are disabled.")
    if len(blob) > MAX_BYTES:
        raise PackError("File is too large.")
    try:
        env = json.loads(blob)
        body, sig = base64.b64decode(env["payload"], validate=True), base64.b64decode(env["sig"], validate=True)
        if env.get("format") != FORMAT:
            raise PackError("Unsupported pack format.")
        # more than one trusted key may be installed (one per line block) so the signing key can be rotated
        keys = re.findall(rb"-----BEGIN PUBLIC KEY-----.+?-----END PUBLIC KEY-----", pub_pem, re.S)
        for kb in keys:
            try:
                serialization.load_pem_public_key(kb).verify(sig, body); break
            except InvalidSignature:
                continue
        else:
            raise InvalidSignature()
    except InvalidSignature:
        raise PackError("Signature check FAILED. This file was not issued by the vendor or was altered.")
    except PackError:
        raise
    except Exception:
        raise PackError("Not a valid update file.")
    payload = json.loads(body)
    validate(payload)
    return payload


def _str(x, n=4000):
    if not isinstance(x, str) or len(x) > n:
        raise PackError("Bad text field.")
    return x


def _url(x):
    if not _str(x, 500).startswith("https://"):
        raise PackError("Source links must be https.")


def _question(q, allow):
    if not isinstance(q, list) or len(q) != 6:
        raise PackError("Bad question.")
    _str(q[0], 20); _str(q[2], 200); _str(q[3])
    if q[1] not in allow or q[4] not in (1, 2, 3) or not isinstance(q[5], bool):
        raise PackError("Bad question.")


def validate(p):
    if not isinstance(p, dict):
        raise PackError("Bad payload.")
    vtuple(p.get("version"))
    try:
        date.fromisoformat(p.get("released", ""))
    except Exception:
        raise PackError("Bad release date.")
    if not isinstance(p.get("notes"), list) or len(p["notes"]) > 100:
        raise PackError("Bad release notes.")
    [_str(n, 1000) for n in p["notes"]]
    for code, m in (p.get("states") or {}).items():
        if not re.fullmatch(r"([A-Z]{2})?", code) or not isinstance(m, dict):
            raise PackError("Bad state code.")
        _str(m.get("name"), 100)
        for k, typ in (("breach", dict), ("overrides", dict), ("questions", list), ("addenda", dict), ("verify", list), ("sources", list)):
            if not isinstance(m.get(k), typ):
                raise PackError(f"{code or 'federal'}: required field '{k}' is missing.")
        if m.get("sources") or code:
            if not m.get("verified_on"):
                raise PackError(f"{code}: missing verified_on.")
            date.fromisoformat(m["verified_on"])
            if not m.get("sources") or not m.get("verify"):
                raise PackError(f"{code}: needs sources and a verify list.")
        b = m["breach"]
        for k, v in b.items():
            if BREACH_KEYS.get(k) is None or not isinstance(v, BREACH_KEYS[k]) or isinstance(v, bool):
                raise PackError(f"{code}: bad breach field {k}.")
        if "individual_days" in b and not 1 <= b["individual_days"] <= 60:
            raise PackError(f"{code}: individual_days must be 1 to 60 (HIPAA's outer limit).")
        if "ag_min" in b and (not 1 <= b["ag_min"] <= 1_000_000 or not b.get("ag_label")):
            raise PackError(f"{code}: bad regulator notice rule.")
        if m.get("retention_years") is not None and not (isinstance(m["retention_years"], int) and 1 <= m["retention_years"] <= 100):
            raise PackError(f"{code}: bad retention_years.")
        for k, o in (m.get("overrides") or {}).items():
            _str(k, 20)
            if not isinstance(o, list) or len(o) != 2:
                raise PackError("Bad override.")
            [_str(x) for x in o]
        ids = []
        for q in m.get("questions") or []:
            _question(q, {"State"}); ids.append(q[0])
        if len(ids) != len(set(ids)):
            raise PackError(f"{code}: duplicate question ids.")
        for k, t in (m.get("addenda") or {}).items():
            _str(k, 40); _str(t, 8000)
        [_str(v, 1000) for v in m.get("verify") or []]
        for s in m.get("sources") or []:
            if not isinstance(s, list) or len(s) != 2:
                raise PackError("Bad source.")
            _str(s[0], 300); _url(s[1])
    if "questions" in p:
        if not isinstance(p["questions"], list):
            raise PackError("Bad questions.")
        for q in p["questions"]:
            _question(q, GROUPS - {"State"})
    if "policies" in p:
        if not isinstance(p["policies"], dict):
            raise PackError("Bad policies.")
        for k, v in p["policies"].items():
            _str(k, 40)
            if not isinstance(v, list) or len(v) != 3:
                raise PackError("Bad policy.")
            [_str(x, 20000) for x in v]


def keygen():
    k = Ed25519PrivateKey.generate()
    priv = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    pub = k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return priv, pub


def changes(old_states, new_states, old_q, new_q, old_p, new_p):
    """Human-readable list of what differs, for the review screen."""
    out = []
    for code, m in new_states.items():
        o = old_states.get(code)
        if o is None:
            out.append(f"{m['name']}: new module"); continue
        diff = [k for k in ("breach", "overrides", "questions", "addenda", "retention_years") if json.dumps(o.get(k), sort_keys=True) != json.dumps(m.get(k), sort_keys=True)]
        if diff:
            out.append(f"{m['name']}: {', '.join(diff)} changed")
        elif json.dumps(o.get("verify")) != json.dumps(m.get("verify")) or o.get("verified_on") != m.get("verified_on"):
            out.append(f"{m['name']}: re-verified {m.get('verified_on')} (no rule change)")
    if json.dumps(old_q) != json.dumps(new_q):
        out.append("Federal HIPAA risk-analysis questions changed")
    if json.dumps(old_p, sort_keys=True) != json.dumps(new_p, sort_keys=True):
        out.append("Federal HIPAA policy templates changed (review any policy you already adopted)")
    return out


def _resolve_public(host, port):
    """Resolve once, require every answer to be a public address, and return the address to connect to.
    Connecting to this exact address (not re-resolving) closes the DNS-rebinding gap."""
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise PackError("Could not find that address.")
    ips = [ai[4][0] for ai in infos]
    if not ips or not all(ipaddress.ip_address(i).is_global for i in ips):
        raise PackError("Update address must be a public internet host.")
    return ips[0]


def _check_public(url):
    u = urllib.parse.urlparse(url)
    if u.scheme != "https" or not u.hostname:
        raise PackError("Update address must start with https://")
    return u, _resolve_public(u.hostname, u.port or 443)


class _Pinned(http.client.HTTPSConnection):
    def __init__(self, host, ip, port, timeout):
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self._ip = ip

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)   # certificate is checked against the real name


def fetch(url, timeout=10, hops=3):
    """Optional opt-in check. HTTPS only, public addresses only, at most 3 redirects (each re-checked,
    so GitHub release links work), size-capped. Sends a plain GET: no identifiers, no practice data.
    The host sees the clinic's IP address."""
    for _ in range(hops + 1):
        u, ip = _check_public(url)
        conn = _Pinned(u.hostname, ip, u.port or 443, timeout)
        try:
            conn.request("GET", (u.path or "/") + ("?" + u.query if u.query else ""), headers={"User-Agent": "HIPAA-Audit-Prep-Tracker", "Host": u.netloc})
            r = conn.getresponse()
            if r.status in (301, 302, 303, 307, 308):
                loc = r.getheader("Location")
                if not loc: raise PackError(f"Could not download the update (HTTP {r.status}).")
                url = urllib.parse.urljoin(url, loc); continue
            if r.status != 200:
                raise PackError(f"Could not download the update (HTTP {r.status}).")
            data = r.read(MAX_BYTES + 1)
        except (OSError, http.client.HTTPException, ssl.SSLError) as e:
            raise PackError(f"Could not download the update ({e}).")
        finally:
            conn.close()
        if len(data) > MAX_BYTES:
            raise PackError("File is too large.")
        return data
    raise PackError("Too many redirects.")
