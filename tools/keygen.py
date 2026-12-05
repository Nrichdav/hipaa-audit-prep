#!/usr/bin/env python3
"""Run ONCE by the vendor. Writes private.pem (keep OFFLINE, back it up, never commit) and ../update_key.pub (ships with the app)."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from content_pack import keygen
root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
priv_path, pub_path = os.path.join(root, "private.pem"), os.path.join(root, "update_key.pub")
if os.path.exists(priv_path) or os.path.exists(pub_path):
    sys.exit("Refusing to overwrite an existing key. Delete both files first only if you accept that all issued packs become unverifiable.")
priv, pub = keygen()
fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "wb") as f: f.write(priv)
open(pub_path, "wb").write(pub)
print("Wrote private.pem (move it OFFLINE now; do not ship it) and update_key.pub (ship with the app).")
