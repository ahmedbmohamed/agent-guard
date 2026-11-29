import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agentguard import check, facts, report, util  # noqa: E402
from agentguard.secure import rebind_cmdline  # noqa: E402

SS = """LISTEN 0 4096 0.0.0.0:9119 0.0.0.0:* users:(("python3",pid=207,fd=3))
LISTEN 0 4096 127.0.0.1:8642 0.0.0.0:* users:(("python3",pid=212,fd=3))
LISTEN 0 4096 [::]:11434 [::]:* users:(("ollama",pid=300,fd=3))
LISTEN 0 128 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=1,fd=13))
LISTEN 0 4096 *:22 *:* users:(("sshd",pid=9,fd=3))"""


def test_parse_ss():
    rows = facts.parse_ss(SS)
    assert [(r["host"], r["port"]) for r in rows] == [("0.0.0.0", 9119), ("127.0.0.1", 8642), ("::", 11434),
                                                     ("127.0.0.53", 53), ("*", 22)]
    assert rows[0]["pids"] == [207]


def test_docker_ports():
    text = ("ollama|ollama/ollama|0.0.0.0:11434->11434/tcp, :::11434->11434/tcp\n"
            "ui|ghcr.io/open-webui/open-webui:main|127.0.0.1:3000->8080/tcp\n"
            "db|postgres|5432/tcp\n")
    d = facts.parse_docker_ps(text)
    assert [(x["container"], x["host"], x["port"], x["container_port"]) for x in d] == [
        ("ollama", "0.0.0.0", 11434, 11434), ("ollama", "::", 11434, 11434), ("ui", "127.0.0.1", 3000, 8080)]


def test_ufw_parse():
    text = """Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
9119                       ALLOW IN    Anywhere
Nginx Full                 ALLOW IN    Anywhere
8000:8100/tcp              ALLOW IN    Anywhere
53/udp                     ALLOW IN    Anywhere
22/tcp (v6)                ALLOW IN    Anywhere (v6)
"""
    fw = facts.parse_ufw(text)
    assert fw["active"] and fw["default_deny"]
    assert facts.port_allowed(fw, 9119) and facts.port_allowed(fw, 443) and facts.port_allowed(fw, 8050)
    assert not facts.port_allowed(fw, 11434) and not facts.port_allowed(fw, 53)


def test_env_parse_and_set():
    text = 'export A=1\nAPI_SERVER_KEY="change-me"  \n# B=2\nC=x # note\nAPI_SERVER_KEY=dup\n'
    env = util.parse_env(text)
    assert env["A"] == "1" and env["API_SERVER_KEY"] == "dup" and env["C"] == "x" and "B" not in env
    new = util.set_env(text, "API_SERVER_KEY", "k")
    assert util.parse_env(new)["API_SERVER_KEY"] == "k"
    assert new.count("API_SERVER_KEY=k") == 1 and "# B=2" in new
    assert util.parse_env(util.set_env("", "X", "1")) == {"X": "1"}


def test_yaml_get():
    text = "model:\n  default: x\napprovals:\n  mode: off   # risky\n  timeout: 300\nterminal:\n  backend: 'docker'\n"
    assert util.yaml_get(text, "approvals", "mode") == "off"
    assert util.yaml_get(text, "terminal", "backend") == "docker"
    assert util.yaml_get(text, "terminal", "missing") is None


def test_key_strength():
    assert facts.key_strength("") == "missing"
    assert facts.key_strength("change-me-local-dev") == "weak"
    assert facts.key_strength("a" * 64) == "strong"


def test_rebind():
    assert rebind_cmdline("/x/hermes dashboard --host 0.0.0.0 --port 9119 --insecure") == \
        "/x/hermes dashboard --host 127.0.0.1 --port 9119"
    assert rebind_cmdline("/x/hermes dashboard --host=0.0.0.0") == "/x/hermes dashboard --host 127.0.0.1"
    assert rebind_cmdline("open-webui serve") == "open-webui serve --host 127.0.0.1"
    assert rebind_cmdline("/usr/bin/foo --bind 0.0.0.0") is None


def base_facts(**kw):
    f = {"listeners": [], "docker": [], "firewall": {"kind": "none", "active": False, "allowed": []},
         "agents": [], "hermes": [], "ssh": {}, "fail2ban": True, "sudo": {}}
    f.update(kw)
    return f


def proc(cmd, user="hermes", unit=None):
    return {"pid": 1, "user": user, "cmdline": cmd, "unit": unit, "unit_scope": "system"}


def test_exposed_dashboard_is_critical():
    f = base_facts(listeners=[{"host": "0.0.0.0", "port": 9119, "pids": [1],
                               "procs": [proc("python3 /home/h/.local/bin/hermes dashboard --host 0.0.0.0")]}])
    fs = check.evaluate(f)
    top = fs[0]
    assert top["severity"] == "critical" and "dashboard" in top["title"] and top["action"] == "close-9119"


def test_firewall_blocked_is_medium_and_docker_bypasses():
    fw = {"kind": "ufw", "active": True, "default_deny": True, "allowed": [[22, 22]]}
    f = base_facts(firewall=fw, listeners=[
        {"host": "0.0.0.0", "port": 9119, "pids": [1], "procs": [proc("/x/hermes dashboard --host 0.0.0.0")]},
        {"host": "0.0.0.0", "port": 11434, "pids": [2], "procs": [proc("/usr/bin/docker-proxy -host-port 11434")]}],
        docker=[{"container": "ollama", "image": "ollama/ollama", "host": "0.0.0.0", "port": 11434,
                 "container_port": 11434}])
    fs = {x["id"]: x for x in check.evaluate(f)}
    assert fs["exposed-9119"]["severity"] == "medium"
    assert fs["exposed-11434"]["severity"] == "critical"
    assert "Docker bypasses" in fs["exposed-11434"]["detail"]
    assert fs["exposed-11434"]["action"] is None
    assert "127.0.0.1:11434:11434" in fs["exposed-11434"]["fix"]


def test_localhost_only_is_ok_and_generic_port_needs_agent():
    f = base_facts(listeners=[
        {"host": "127.0.0.1", "port": 9119, "pids": [1], "procs": [proc("/x/hermes dashboard")]},
        {"host": "0.0.0.0", "port": 8080, "pids": [2], "procs": [proc("/usr/bin/java -jar app.jar")]}])
    fs = check.evaluate(f)
    assert {x["id"]: x["severity"] for x in fs}["exposed-9119"] == "ok"
    assert "exposed-8080" not in {x["id"] for x in fs}


def test_hermes_env_findings():
    env = {"path": "/h/.hermes/.env", "mode": "644", "owner": "h", "api_server_enabled": True,
           "api_server_host": "0.0.0.0", "api_server_port": 8642, "api_key": "weak", "yolo": True,
           "allow_all": ["GATEWAY_ALLOW_ALL_USERS"], "allowlists": [], "secrets": ["OPENROUTER_API_KEY"]}
    f = base_facts(hermes=[{"path": "/h/.hermes", "owner": "h", "envs": [env], "approvals_mode": "off",
                            "terminal_backend": None}])
    ids = {x["id"].split(":")[0]: x for x in check.evaluate(f)}
    assert ids["hermes-api-config"]["severity"] == "critical"
    assert ids["env-perms"]["severity"] == "high" and "2 secret" in ids["env-perms"]["detail"]
    for k in ("hermes-yolo", "hermes-allow-all", "hermes-approvals", "hermes-backend"):
        assert k in ids


def test_root_and_sudo():
    f = base_facts(agents=[dict(proc("/x/hermes gateway", user="root"), agent="hermes")],
                   sudo={"bob": ["group sudo"]})
    ids = {x["id"] for x in check.evaluate(f)}
    assert "agent-root" in ids and "agent-sudo:bob" in ids


def test_report_before_after():
    before = {"host": "srv", "os": "Ubuntu", "verdict": "critical", "findings": [
        check.finding("exposed-9119", "critical", "Dashboard open", "d", "f"),
        check.finding("hermes-yolo:x", "high", "<YOLO>", "d", "f")]}
    after = {"host": "srv", "os": "Ubuntu", "verdict": "high", "findings": [
        check.finding("exposed-9119", "ok", "Dashboard local"), check.finding("hermes-yolo:x", "high", "<YOLO>", "d", "f")]}
    doc = report.build(before, after, {"target": "1.2.3.4", "when": "now", "checks": [
        {"check": "port 9119", "status": "pass", "detail": "closed"}]}, client="ACME", provider="Ahmed")
    assert "1 fixed" in doc and "&lt;YOLO&gt;" in doc and "<YOLO>" not in doc and "Ahmed" in doc


def test_yaml_has_dashboard_auth():
    text = "model:\n  default: x\ndashboard:\n  basic_auth:\n    username: ahmed\n    password_hash: x\n"
    assert util.yaml_has(text, "dashboard", "basic_auth")
    assert not util.yaml_has(text, "model", "basic_auth")
    assert not util.yaml_has("dashboard:\n  port: 9119\n", "dashboard", "basic_auth")


def test_dashboard_with_login_is_high_not_critical():
    row = {"host": "0.0.0.0", "port": 9119, "pids": [1], "procs": [proc("/x/hermes dashboard --host 0.0.0.0")]}
    home = {"path": "/h/.hermes", "owner": "h", "envs": [], "dashboard_auth": True}
    f = {x["id"]: x for x in check.evaluate(base_facts(listeners=[row], hermes=[home]))}
    assert f["exposed-9119"]["severity"] == "high" and "login page" in f["exposed-9119"]["detail"]


def test_verify_login_page_is_warning_not_open():
    """Like the real Hermes dashboard: / redirects to /login (200), /api/config needs the password."""
    import http.server
    import threading
    from agentguard import verify

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/":
                self.send_response(302)
                self.send_header("Location", "/login")
            elif self.path == "/api/config":
                self.send_response(401)
            else:
                self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        verify.PROBES[port] = "/api/config"
        r = verify.run("127.0.0.1", [port])
        c = next(x for x in r["checks"] if x["check"] == "port %d" % port)
        assert c["status"] == "warn" and "HTTP 401" in c["detail"]
        verify.PROBES[port] = "/open"
        c = next(x for x in verify.run("127.0.0.1", [port])["checks"] if x["check"] == "port %d" % port)
        assert c["status"] == "fail"
    finally:
        srv.shutdown()
        verify.PROBES.pop(port, None)
