"""Read-only collection of facts about the server. Nothing here changes anything.

Secrets never leave this module: for .env files we keep key names, safe settings
and a strength label for the API server key, never the values.
"""
import glob
import grp
import os
import pwd
import re
import socket

from agentguard import util

# Ports that belong to AI agents and their dashboards. `strict` ports are flagged whatever
# process owns them; the others only when the process looks like an agent.
KNOWN_PORTS = {
    9119: ("hermes-dashboard", "Hermes web dashboard", True),
    8642: ("hermes-api", "Hermes API server", True),
    11434: ("ollama", "Ollama API", True),
    5678: ("n8n", "n8n editor and webhooks", True),
    3000: ("web-ui", "web UI (Open WebUI / Hermes Workspace)", False),
    8080: ("open-webui", "Open WebUI", False),
}
AGENT_CMD = re.compile(r"(^|[/\s])(hermes|ollama|n8n|open-webui|open_webui)(\s|$|[^a-z])", re.I)
WRAPPERS = {"su", "sudo", "runuser", "sh", "bash", "dash", "zsh", "setsid", "nohup", "tmux", "screen", "timeout",
            "agent-guard", "grep", "tail", "less", "journalctl", "ps"}
SECRET_NAME = re.compile(r"(_API_KEY|_TOKEN|_SECRET|_PASSWORD)$")
WEAK_KEYS = ("change-me", "changeme", "your-secret", "secret", "password", "test", "example")
SERVICE_PORTS = {"ssh": [22], "http": [80], "https": [443], "cockpit": [9090], "dhcpv6-client": []}
UFW_APPS = {"openssh": [22], "nginx full": [80, 443], "nginx http": [80], "nginx https": [443],
            "apache full": [80, 443], "apache": [80], "apache secure": [443], "www": [80], "www full": [80, 443]}


# ---------- processes ----------
def proc_info(pid):
    info = {"pid": pid, "user": None, "cmdline": "", "unit": None}
    try:
        with open("/proc/%d/status" % pid) as f:
            for line in f:
                if line.startswith("Uid:"):
                    uid = int(line.split()[1])
                    try:
                        info["user"] = pwd.getpwuid(uid).pw_name
                    except KeyError:
                        info["user"] = str(uid)
        with open("/proc/%d/cmdline" % pid, "rb") as f:
            info["cmdline"] = f.read().replace(b"\0", b" ").decode("utf-8", "replace").strip()
        with open("/proc/%d/cgroup" % pid) as f:
            cg = f.read()
        units = re.findall(r"/([^/\s]+\.service)", cg)
        if units:
            info["unit"] = units[-1]
            info["unit_scope"] = "user" if "/user@" in cg else "system"
    except (OSError, ValueError):
        pass
    return info


def proc_env(pid):
    try:
        with open("/proc/%d/environ" % pid, "rb") as f:
            pairs = f.read().split(b"\0")
    except OSError:
        return {}
    env = {}
    for p in pairs:
        k, _, v = p.decode("utf-8", "replace").partition("=")
        if k:
            env[k] = v
    return env


def agent_processes():
    found = []
    for d in glob.glob("/proc/[0-9]*"):
        pid = int(d.rsplit("/", 1)[1])
        if pid == os.getpid():
            continue
        info = proc_info(pid)
        cmd = info["cmdline"]
        first = cmd.split()[0].rsplit("/", 1)[-1] if cmd else ""
        if first in WRAPPERS or "agentguard" in cmd or "agent-guard" in cmd:
            continue
        m = AGENT_CMD.search(cmd) if cmd else None
        if m:
            info["agent"] = m.group(2).lower().replace("_", "-")
            found.append(info)
    return found


# ---------- listening sockets ----------
def parse_ss(text):
    """`ss -Hltnp` -> [{host, port, pids}]"""
    rows = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0] != "LISTEN":
            continue
        host, port = util.split_addr(parts[3])
        if port is None:
            continue
        pids = [int(p) for p in re.findall(r"pid=(\d+)", line)]
        rows.append({"host": host, "port": port, "pids": sorted(set(pids))})
    return rows


def listeners():
    rows = parse_ss(util.out(["ss", "-Hltnp"]))
    for r in rows:
        r["procs"] = [proc_info(p) for p in r["pids"]]
    return rows


# ---------- docker ----------
DOCKER_PORT = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}|\[?[0-9a-fA-F:]*\]?):(\d+)->(\d+)/(tcp|udp)")


def parse_docker_ps(text):
    """`docker ps --format '{{.Names}}|{{.Image}}|{{.Ports}}'` -> published tcp ports."""
    out = []
    for line in text.splitlines():
        if line.count("|") < 2:
            continue
        name, image, ports = line.split("|", 2)
        for host, hport, cport, proto in DOCKER_PORT.findall(ports):
            if proto != "tcp":
                continue
            out.append({"container": name, "image": image, "host": host.strip("[]"),
                        "port": int(hport), "container_port": int(cport)})
    return out


def docker_ports():
    if not util.have("docker"):
        return []
    rc, text, _ = util.run(["docker", "ps", "--format", "{{.Names}}|{{.Image}}|{{.Ports}}"])
    return parse_docker_ps(text) if rc == 0 else []


# ---------- firewall ----------
def parse_ufw(text):
    fw = {"kind": "ufw", "active": "Status: active" in text, "default_deny": None, "allowed": []}
    m = re.search(r"Default:\s*(\w+)\s*\(incoming\)", text)
    if m:
        fw["default_deny"] = m.group(1) in ("deny", "reject")
    for line in text.splitlines():
        if " ALLOW" not in line:
            continue
        target = re.split(r"\s{2,}", line.strip())[0]
        target = re.sub(r"\s*\(v6\)$", "", target).strip()
        spec = target.split(" on ")[0]
        m = re.match(r"^(\d+)(?::(\d+))?(/(tcp|udp))?$", spec)
        if m:
            if m.group(4) == "udp":
                continue
            lo = int(m.group(1))
            hi = int(m.group(2) or lo)
            fw["allowed"].append([lo, hi])
        elif spec.lower() in UFW_APPS:
            fw["allowed"] += [[p, p] for p in UFW_APPS[spec.lower()]]
    return fw


def firewalld():
    fw = {"kind": "firewalld", "active": util.out(["firewall-cmd", "--state"]).strip() == "running",
          "default_deny": True, "allowed": []}
    if not fw["active"]:
        return fw
    zones = [z.strip() for z in util.out(["firewall-cmd", "--get-active-zones"]).splitlines()
             if z.strip() and not z.startswith((" ", "\t"))]
    for zone in zones or [util.out(["firewall-cmd", "--get-default-zone"]).strip()]:
        target = util.out(["firewall-cmd", "--permanent", "--zone=" + zone, "--get-target"]).strip()
        if target.upper() == "ACCEPT":
            fw["default_deny"] = False
        for spec in util.out(["firewall-cmd", "--zone=" + zone, "--list-ports"]).split():
            m = re.match(r"^(\d+)(?:-(\d+))?/tcp$", spec)
            if m:
                fw["allowed"].append([int(m.group(1)), int(m.group(2) or m.group(1))])
        for svc in util.out(["firewall-cmd", "--zone=" + zone, "--list-services"]).split():
            ports = SERVICE_PORTS.get(svc)
            if ports is None:
                info = util.out(["firewall-cmd", "--info-service=" + svc])
                m = re.search(r"^\s*ports:\s*(.*)$", info, re.M)
                ports = [int(p.split("/")[0].split("-")[0]) for p in (m.group(1).split() if m else [])
                         if p.endswith("/tcp")]
            fw["allowed"] += [[p, p] for p in ports]
    return fw


def firewall():
    if util.have("firewall-cmd") and util.out(["firewall-cmd", "--state"]).strip() == "running":
        return firewalld()
    if util.have("ufw"):
        fw = parse_ufw(util.out(["ufw", "status", "verbose"]))
        if fw["active"]:
            return fw
    return {"kind": "none", "active": False, "default_deny": False, "allowed": []}


def port_allowed(fw, port):
    if not fw.get("active"):
        return True
    if fw.get("default_deny") is False:
        return True
    return any(lo <= port <= hi for lo, hi in fw.get("allowed", []))


# ---------- Hermes ----------
def key_strength(value):
    if not value:
        return "missing"
    low = value.lower()
    if len(value) < 24 or any(w in low for w in WEAK_KEYS):
        return "weak"
    return "strong"


def hermes_env_summary(text):
    env = util.parse_env(text)
    secrets = sorted(k for k, v in env.items() if SECRET_NAME.search(k) and v and k != "API_SERVER_KEY")
    allow_all = sorted(k for k, v in env.items() if k.endswith("ALLOW_ALL_USERS") and v.lower() in ("1", "true", "yes"))
    allowlists = sorted(k for k, v in env.items() if k.endswith("ALLOWED_USERS") and v.strip())
    return {
        "api_server_enabled": env.get("API_SERVER_ENABLED", "").lower() in ("1", "true", "yes"),
        "api_server_host": env.get("API_SERVER_HOST", "127.0.0.1"),
        "api_server_port": int(env.get("API_SERVER_PORT", "8642") or 8642),
        "api_key": key_strength(env.get("API_SERVER_KEY", "")),
        "yolo": env.get("HERMES_YOLO_MODE", "").lower() in ("1", "true", "yes"),
        "allow_all": allow_all,
        "allowlists": allowlists,
        "secrets": secrets,
    }


def hermes_homes(procs):
    homes = set()
    for pattern in ("/root/.hermes", "/home/*/.hermes", "/var/lib/*/.hermes", "/opt/*/.hermes", "/srv/*/.hermes"):
        homes.update(glob.glob(pattern))
    for p in procs:
        if "hermes" in p["cmdline"].lower():
            env = proc_env(p["pid"])
            for k in ("HERMES_HOME",):
                if env.get(k):
                    homes.add(env[k])
            if env.get("HOME") and os.path.isdir(os.path.join(env["HOME"], ".hermes")):
                homes.add(os.path.join(env["HOME"], ".hermes"))
    result = []
    for home in sorted(h for h in homes if os.path.isdir(h)):
        st = os.stat(home)
        item = {"path": home, "owner": _user(st.st_uid), "dir_mode": util.mode_str(st.st_mode), "envs": []}
        envs = [os.path.join(home, ".env")] + sorted(glob.glob(os.path.join(home, "profiles", "*", ".env")))
        for env_path in envs:
            if not os.path.isfile(env_path):
                continue
            est = os.stat(env_path)
            with open(env_path, errors="replace") as f:
                summary = hermes_env_summary(f.read())
            summary.update({"path": env_path, "mode": util.mode_str(est.st_mode), "owner": _user(est.st_uid)})
            item["envs"].append(summary)
        cfg = os.path.join(home, "config.yaml")
        if os.path.isfile(cfg):
            with open(cfg, errors="replace") as f:
                text = f.read()
            item["approvals_mode"] = util.yaml_get(text, "approvals", "mode")
            item["dashboard_auth"] = any(util.yaml_has(text, "dashboard", k) for k in ("basic_auth", "oauth", "auth"))
            item["terminal_backend"] = util.yaml_get(text, "terminal", "backend")
        result.append(item)
    return result


def _user(uid):
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


# ---------- users, ssh, fail2ban ----------
def sudo_rights(user):
    rights = []
    try:
        groups = [g.gr_name for g in grp.getgrall() if user in g.gr_mem]
        gid = pwd.getpwnam(user).pw_gid
        groups.append(grp.getgrgid(gid).gr_name)
    except KeyError:
        groups = []
    rights += ["group " + g for g in groups if g in ("sudo", "wheel", "admin")]
    for path in ["/etc/sudoers"] + glob.glob("/etc/sudoers.d/*"):
        try:
            with open(path) as f:
                for line in f:
                    s = line.strip()
                    if s and not s.startswith("#") and re.match(r"^%s\s" % re.escape(user), s):
                        rights.append("%s: %s" % (path, s[:80]))
        except OSError:
            pass
    return rights


def sshd():
    text = util.out(["sshd", "-T"]) if os.geteuid() == 0 else ""
    conf = {}
    for line in text.splitlines():
        k, _, v = line.partition(" ")
        conf.setdefault(k.lower(), v.strip())
    return {"password_auth": conf.get("passwordauthentication"), "root_login": conf.get("permitrootlogin"),
            "port": int(conf.get("port", "22") or 22)}


def service_active(name):
    return util.out(["systemctl", "is-active", name]).strip() == "active"


def collect():
    procs = agent_processes()
    facts = {
        "hostname": socket.gethostname(),
        "os": _os_name(),
        "root": os.geteuid() == 0,
        "listeners": listeners(),
        "docker": docker_ports(),
        "firewall": firewall(),
        "agents": procs,
        "hermes": hermes_homes(procs),
        "ssh": sshd(),
        "fail2ban": service_active("fail2ban"),
    }
    users = {p["user"] for p in procs if p.get("user")} | {h["owner"] for h in facts["hermes"]}
    facts["sudo"] = {u: sudo_rights(u) for u in sorted(users) if u and u != "root"}
    return facts


def _os_name():
    try:
        with open("/etc/os-release") as f:
            m = re.search(r'^PRETTY_NAME="?([^"\n]+)', f.read(), re.M)
            return m.group(1) if m else "Linux"
    except OSError:
        return "Linux"
