"""Test the server from OUTSIDE (another computer): agent ports must be closed, the login page must ask for a password."""
import base64
import json
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request

from agentguard.facts import KNOWN_PORTS

# What to ask each service. A login page usually answers 200 (or redirects to one), so we test a part
# that must be protected: 401/403 there means "login required", 200 means "open without a login".
PROBES = {9119: "/api/config", 8642: "/v1/models", 11434: "/api/tags", 5678: "/rest/workflows"}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def tcp_state(host, port, timeout=3.0):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return "open"
    except socket.timeout:
        return "filtered"
    except ConnectionRefusedError:
        return "closed"
    except OSError:
        return "filtered"


def http_status(url, auth=None, timeout=6.0):
    """(status, note). Accepts self-signed certificates but says so."""
    ctx = ssl.create_default_context()
    note = ""
    req = urllib.request.Request(url, headers={"User-Agent": "agent-guard-verify"})
    if auth:
        req.add_header("Authorization", "Basic " + base64.b64encode(auth.encode()).decode())
    for attempt in (0, 1):
        try:
            opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ctx))
            with opener.open(req, timeout=timeout) as r:
                return r.status, note
        except urllib.error.HTTPError as exc:
            return exc.code, note
        except urllib.error.URLError as exc:
            if attempt == 0 and isinstance(exc.reason, ssl.SSLError):
                ctx = ssl._create_unverified_context()
                note = "self-signed certificate"
                continue
            return None, str(exc.reason)
        except (socket.timeout, OSError) as exc:
            return None, str(exc)
    return None, note


def page_text(url, timeout=6.0):
    try:
        opener = urllib.request.build_opener(NoRedirect)
        with opener.open(url, timeout=timeout) as r:
            return r.read(100000).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        try:
            return exc.read(100000).decode("utf-8", "replace")
        except Exception:
            return ""
    except (OSError, ValueError, urllib.error.URLError):
        return ""


def identify_shared(target, port):
    """3000 and 8080 are used by many apps: only call it an AI agent if the page says so."""
    text = page_text("http://%s:%d/" % (target, port)).lower()
    for marker, name in (("open webui", "Open WebUI"), ("open-webui", "Open WebUI"), ("hermes", "Hermes Workspace"),
                         ("n8n", "n8n"), ("ollama", "Ollama")):
        if marker in text:
            return name
    return None


def hermes_status(target, port, timeout=6.0):
    """The Hermes dashboard's public /api/status: version and whether a login is required (no password needed)."""
    try:
        opener = urllib.request.build_opener(NoRedirect)
        with opener.open("http://%s:%d/api/status" % (target, port), timeout=timeout) as r:
            data = json.loads(r.read(200000).decode("utf-8", "replace"))
        return data if isinstance(data, dict) and "version" in data else None
    except (OSError, ValueError, urllib.error.URLError):
        return None


def run(target, ports=(), url=None, login=None):
    checks = []
    all_ports = sorted(set(KNOWN_PORTS) | set(ports))
    for port in all_ports:
        st = tcp_state(target, port)
        name = KNOWN_PORTS.get(port, (None, "port %d" % port))[1]
        if st != "open":
            checks.append({"check": "port %d" % port, "status": "pass",
                           "detail": "%s: %s from outside" % (name, "blocked" if st == "filtered" else "closed")})
            continue
        if not KNOWN_PORTS.get(port, (None, None, True))[2]:
            found = identify_shared(target, port)
            if not found:
                checks.append({"check": "port %d" % port, "status": "info",
                               "detail": "port %d is open, not identified as an AI agent: check what it is" % port})
                continue
            name = "%s (port %d)" % (found, port)
        path = PROBES.get(port, "/")
        code, note = http_status("http://%s:%d%s" % (target, port, path))
        if port == 9119:
            st = hermes_status(target, port)
            if st:
                leak = ("Anyone can read /api/status: Hermes %s, login required: %s (%s), install ID, gateway state."
                        % (st.get("version"), "yes" if st.get("auth_required") else "NO",
                           ", ".join(st.get("auth_providers") or []) or "none"))
                checks.append({"check": "hermes info", "status": "fail" if st.get("auth_required") is False else "warn",
                               "detail": leak})
        if code in (401, 403) or (code and 300 <= code < 400):
            checks.append({"check": "port %d" % port, "status": "warn",
                           "detail": "%s is reachable from outside; it asks for a login (%s gives HTTP %d). "
                                     "Better: not public at all (localhost + SSH tunnel or VPN)." % (name, path, code)})
        else:
            checks.append({"check": "port %d" % port, "status": "fail",
                           "detail": "%s is OPEN from outside%s" % (name, " and %s answers without a login (HTTP %s)"
                                                                   % (path, code) if code else "")})
    if url:
        code, note = http_status(url)
        ok = code == 401
        checks.append({"check": "login page", "status": "pass" if ok else "fail",
                       "detail": "%s %s without a password (%s)%s" % (
                           url, "refuses access" if ok else "does NOT ask for a password",
                           "HTTP %s" % code if code else note, ", " + note if note and code else "")})
        if login:
            code2, note2 = http_status(url, auth=login)
            checks.append({"check": "login works", "status": "pass" if code2 and code2 < 400 else "fail",
                           "detail": "with the password: HTTP %s" % (code2 or note2)})
    st22 = tcp_state(target, 22)
    checks.append({"check": "ssh", "status": "info", "detail": "SSH port 22 is %s" % st22})
    worst = "fail" if any(c["status"] == "fail" for c in checks) else (
        "warn" if any(c["status"] == "warn" for c in checks) else "pass")
    return {"target": target, "when": time.strftime("%Y-%m-%d %H:%M"), "checks": checks, "overall": worst}


def main(args):
    ports = [int(p) for p in (args.ports or "").split(",") if p.strip()]
    login = __import__("os").environ.get("AGENT_GUARD_LOGIN")
    if args.url and not login:
        import getpass
        if sys.stdin.isatty():
            login = getpass.getpass("Login for %s as user:password (Enter to skip): " % args.url) or None
    result = run(args.target, ports, args.url, login)
    icon = {"pass": "✔", "warn": "⚠", "fail": "✖", "info": "·"}
    print("agent-guard verify: %s (from this computer)\n" % args.target)
    for c in result["checks"]:
        print("  %s %-12s %s" % (icon[c["status"]], c["check"], c["detail"]))
    print("\nResult: %s" % {"pass": "PASS: nothing is reachable without a login",
                            "warn": "WARNING: a login page is reachable from the internet",
                            "fail": "FAIL: something is open"}[result["overall"]])
    if args.save:
        with open(args.save, "w") as f:
            json.dump(result, f, indent=1)
        print("Saved: %s" % args.save)
    return 1 if result["overall"] == "fail" else 0
