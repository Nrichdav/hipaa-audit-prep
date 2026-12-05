"""Passphrase-encrypted backup of everything needed to restore: database, encryption keys, content pack.
Format: MAGIC + 16-byte salt + Fernet token(zip). Passphrase is stretched with scrypt (N=2^15)."""
import base64, hashlib, io, os, sqlite3, zipfile
from cryptography.fernet import Fernet, InvalidToken

MAGIC = b"HAPBAK1\n"


class BackupError(Exception):
    pass


def _fernet(passphrase, salt):
    k = hashlib.scrypt(passphrase.encode(), salt=salt, n=2 ** 15, r=8, p=1, maxmem=128 * 1024 * 1024, dklen=32)
    return Fernet(base64.urlsafe_b64encode(k))


def make_backup(db_path, keys, extra, passphrase):
    """keys: {name: value}; extra: {filename: bytes}."""
    if len(passphrase) < 12: raise BackupError("Backup passphrase must be at least 12 characters.")
    src = sqlite3.connect(db_path)
    try: snap = src.serialize()
    finally: src.close()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("hipaa_ready.db", bytes(snap))
        for n, v in keys.items(): z.writestr(f"keys/{n}", v)
        for n, b in extra.items(): z.writestr(n, b)
    salt = os.urandom(16)
    return MAGIC + salt + _fernet(passphrase, salt).encrypt(buf.getvalue())


def open_backup(blob, passphrase):
    if not blob.startswith(MAGIC) or len(blob) < len(MAGIC) + 20: raise BackupError("This is not a backup file from this program.")
    salt = blob[len(MAGIC):len(MAGIC) + 16]
    try: raw = _fernet(passphrase, salt).decrypt(blob[len(MAGIC) + 16:])
    except InvalidToken: raise BackupError("Wrong passphrase, or the file is damaged.")
    out = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        for n in z.namelist():
            if n.startswith("/") or ".." in n: raise BackupError("Unsafe backup contents.")
            out[n] = z.read(n)
    if "hipaa_ready.db" not in out: raise BackupError("Backup has no database.")
    return out
