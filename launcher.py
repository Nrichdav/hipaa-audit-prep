"""Double-click entry point for packaged builds (Windows/macOS/Linux).
Starts the app on this computer only, opens the browser, and keeps data in the user's own profile
folder (never next to the program, so reinstalling or updating the program never touches records)."""
import os, socket, sys, threading, time, urllib.request, webbrowser

APP = "HIPAA-Audit-Prep"


def data_dir():
    home = os.path.expanduser("~")
    if sys.platform.startswith("win"):
        base = os.environ.get("APPDATA") or os.path.join(home, "AppData", "Roaming")
    elif sys.platform == "darwin":
        base = os.path.join(home, "Library", "Application Support")
    else:
        base = os.environ.get("XDG_DATA_HOME") or os.path.join(home, ".local", "share")
    return os.path.join(base, APP)


def port_free(p):
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", p)) != 0


def already_ours(p):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{p}/terms", timeout=2) as r:
            return b"License terms" in r.read()
    except Exception:
        return False


def main(preferred=5443, open_browser=True):
    dd = data_dir()
    os.makedirs(dd, mode=0o700, exist_ok=True)
    os.environ["HIPAA_READY_DATA"] = dd
    port = preferred
    if not port_free(port):
        if already_ours(port):            # second double-click: just show the existing window
            if open_browser: webbrowser.open(f"http://127.0.0.1:{port}")
            return
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
    from app import create_app
    from waitress import serve
    app = create_app(dd)
    app.config["QUITTABLE"] = True
    if open_browser:
        threading.Timer(1.2, webbrowser.open, [f"http://127.0.0.1:{port}"]).start()
    serve(app, host="127.0.0.1", port=port, threads=4)


if __name__ == "__main__":
    main()
