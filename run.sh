#!/usr/bin/env bash
# Start HIPAA Ready. Usage: ./run.sh          (this computer only)
#                          ./run.sh --lan    (other clinic PCs, HTTPS)
cd "$(dirname "$0")"
[ -d .venv ] || { python3 -m venv .venv && .venv/bin/pip install -q -r requirements.txt; }
exec .venv/bin/python app.py "$@"
