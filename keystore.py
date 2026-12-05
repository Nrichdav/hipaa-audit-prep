"""Where the encryption keys live.

Preferred: the operating system's credential store (GNOME Keyring / KWallet, macOS Keychain, Windows Credential
Manager) so a copied data folder or database backup is useless without the logged-in OS user's login.
Fallback: files in the data folder (mode 0600), which the app reports as weaker.

A missing key is NEVER silently replaced when data already exists, because a new key would make every
encrypted field unreadable. The app stops and tells the user to restore from a backup instead.
"""
import hashlib, os

SERVICE = "HIPAA-Audit-Prep"


class KeyMissing(RuntimeError):
    pass


def _backend():
    if os.environ.get("HIPAA_READY_KEYSTORE") == "file":
        return None
    try:
        import keyring
        from keyring.backends import fail
        k = keyring.get_keyring()
        if isinstance(k, fail.Keyring) or getattr(k, "priority", 1) <= 0:
            return None
        keyring.set_password(SERVICE, "probe", "1")
        ok = keyring.get_password(SERVICE, "probe") == "1"
        keyring.delete_password(SERVICE, "probe")
        return keyring if ok else None
    except Exception:
        return None


def shred(path):
    try:
        n = os.path.getsize(path)
        with open(path, "r+b") as f:
            f.write(b"\0" * n); f.flush(); os.fsync(f.fileno())
        os.remove(path)
    except OSError:
        pass


class Keystore:
    def __init__(self, data_dir):
        self.dir = data_dir
        self.kr = _backend()
        self.mode = "os-keyring" if self.kr else "file"
        self._id = hashlib.sha256(os.path.abspath(data_dir).encode()).hexdigest()[:16]

    def _user(self, name): return f"{self._id}:{name}"
    def _path(self, name): return os.path.join(self.dir, name + ".key")

    def _write_file(self, name, value):
        p = self._path(name)
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f: f.write(value)

    def set(self, name, value):
        if self.kr:
            self.kr.set_password(SERVICE, self._user(name), value)
            if self.kr.get_password(SERVICE, self._user(name)) != value: raise KeyMissing("Could not save the key to the operating system key store.")
            if os.path.exists(self._path(name)): shred(self._path(name))
        else:
            self._write_file(name, value)

    def get(self, name, make, required=False):
        """required: True when losing this key would lose data (so never invent a replacement)."""
        p = self._path(name)
        if self.kr:
            v = self.kr.get_password(SERVICE, self._user(name))
            if v:
                if os.path.exists(p): shred(p)       # an old copy beside the database is now only a liability
                return v
            if os.path.exists(p):                    # migrate an existing install
                with open(p) as f: v = f.read().strip()
                self.set(name, v); return v
        elif os.path.exists(p):
            with open(p) as f: return f.read().strip()
        if required:
            raise KeyMissing(f"The '{name}' encryption key is missing but data exists. Restore from a backup "
                             f"(python app.py --restore FILE). The program will not create a new key, because that would make saved notes unreadable.")
        v = make(); self.set(name, v); return v
