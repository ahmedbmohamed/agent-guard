"""Turns server facts into findings in plain English. Pure functions: easy to test."""
from agentguard import util
from agentguard.facts import AGENT_CMD, KNOWN_PORTS, port_allowed

ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "ok": 5}
AGENT_IMAGES = ("ollama", "n8n", "open-webui", "hermes")


def finding(fid, severity, title, detail="", fix="", action=None, **data):
    return {"id": fid, "severity": severity, "title": title, "detail": detail, "fix": fix, "action": action,
            "data": data}


def identify(row, docker):
    """What agent (if any) owns this listening socket? -> (kind, label, via_docker, container)"""
    port = row["port"]
    cmds = " ".join(p.get("cmdline", "") for p in row.get("procs", []))
    via_docker = "docker-proxy" in cmds
    container = next((d for d in docker if d["port"] == port), None)
    if container:
        via_docker = True
    kind = label = None
    if port in KNOWN_PORTS:
        k, lbl, strict = KNOWN_PORTS[port]
        image = (container or {}).get("image", "").lower()
        if strict or AGENT_CMD.search(cmds) or any(a in image for a in AGENT_IMAGES):
            kind, label = k, lbl
    if not kind:
        m = AGENT_CMD.search(cmds)
        image = (container or {}).get("image", "").lower()
        name = (m.group(2).lower() if m else next((a for a in AGENT_IMAGES if a in image), None))
        if name:
            kind, label = name.replace("_", "-"), "%s (port %d)" % (name.replace("_", "-"), port)
    return kind, label, via_docker, container


def exposure(facts):
    """One entry per agent port that listens beyond this machine."""
    seen = {}
    for row in facts.get("listeners", []):
        kind, label, via_docker, container = identify(row, facts.get("docker", []))
        if not kind:
            continue
        port = row["port"]
        entry = seen.setdefault(port, {"port": port, "kind": kind, "label": label, "hosts": [],
                                       "docker": via_docker, "container": container,
                                       "procs": row.get("procs", [])})
        entry["hosts"].append(row["host"])
        entry["docker"] = entry["docker"] or via_docker
    for e in seen.values():
        e["local_only"] = all(util.is_loopback(h) for h in e["hosts"])
        if e["local_only"]:
            e["reach"] = "local"
        elif e["docker"]:
            e["reach"] = "docker"          # Docker publishes ports around ufw/firewalld
        elif port_allowed(facts.get("firewall", {}), e["port"]):
            e["reach"] = "public"
        else:
            e["reach"] = "firewall"
    return sorted(seen.values(), key=lambda x: x["port"])


def hermes_api_key(facts):
    strengths = [env["api_key"] for h in facts.get("hermes", []) for env in h["envs"] if env["api_server_enabled"]]
    if not strengths:
        return None
    return "missing" if "missing" in strengths else "weak" if "weak" in strengths else "strong"


def exposure_findings(facts, ex):
    out = []
    for e in ex:
        port, label = e["port"], e["label"]
        where = ", ".join(sorted(set(e["hosts"])))
        if e["reach"] == "local":
            out.append(finding("exposed-%d" % port, "ok", "%s only listens on this server" % label,
                               "Bound to %s: not reachable from the network." % where, port=port, kind=e["kind"]))
            continue
        sev = {"hermes-dashboard": "critical", "ollama": "critical", "hermes-api": "high",
               "n8n": "high", "web-ui": "high", "open-webui": "high"}.get(e["kind"], "high")
        what = {
            "hermes-dashboard": "The dashboard manages your API keys, settings and the agent itself. Anyone who "
                                "opens it can read your keys or give the agent orders.",
            "hermes-api": "The API server gives full access to the agent's tools, including terminal commands.",
            "ollama": "Ollama has no login at all: anyone can use your server's models and resources.",
            "n8n": "n8n workflows can run code and hold credentials for your other services.",
            "web-ui": "A chat UI for your models. On Open WebUI the first account to sign up becomes admin.",
            "open-webui": "On Open WebUI the first account to sign up becomes admin.",
        }.get(e["kind"], "An AI agent service is reachable from the network.")
        if e["kind"] == "hermes-dashboard" and any(h.get("dashboard_auth") for h in facts.get("hermes", [])):
            sev = "high"
            what = ("A login page for the agent's control panel (API keys, settings, the agent itself) is reachable "
                    "from the internet. Hermes asks for a password, but the page is open to password guessing and to "
                    "any future bug; Hermes itself presents password login as meant for a trusted LAN or VPN.")
        if e["kind"] == "hermes-api":
            key = hermes_api_key(facts)
            if key in (None, "missing", "weak"):
                sev = "critical"
                what += " Its API key is %s." % ("missing" if key in (None, "missing") else "weak")
        if e["reach"] == "docker":
            c = e.get("container") or {}
            out.append(finding(
                "exposed-%d" % port, sev, "%s is open to the internet through Docker" % label,
                "%s Docker publishes port %d on %s%s, and Docker bypasses ufw/firewalld rules, so the firewall "
                "does not protect it." % (what, port, where, " (container %s)" % c["container"] if c else ""),
                "Publish it on localhost only: in docker-compose use \"127.0.0.1:%d:%d\" instead of \"%d:%d\", "
                "then reach it through an SSH tunnel or the HTTPS login page." % (port, c.get("container_port", port),
                                                                                 port, c.get("container_port", port)),
                None, port=port, kind=e["kind"]))
        elif e["reach"] == "public":
            fw = facts.get("firewall", {})
            why = "no firewall is active" if not fw.get("active") else "the firewall allows port %d" % port
            out.append(finding(
                "exposed-%d" % port, sev, "%s is open to the internet" % label,
                "%s It listens on %s and %s." % (what, where, why),
                "Make it listen on 127.0.0.1 only and reach it through an SSH tunnel or an HTTPS login page.",
                "close-%d" % port, port=port, kind=e["kind"], procs=[p["pid"] for p in e["procs"]]))
        else:
            out.append(finding(
                "exposed-%d" % port, "medium", "%s listens on the network, only the firewall blocks it" % label,
                "It listens on %s. The firewall blocks it today, but one rule change (or Docker) would expose it."
                % where,
                "Make it listen on 127.0.0.1 only.", "close-%d" % port, port=port, kind=e["kind"]))
    return out


def hermes_findings(facts, ex):
    out = []
    api_exposed = any(e["kind"] == "hermes-api" and e["reach"] != "local" for e in ex)
    for h in facts.get("hermes", []):
        for env in h["envs"]:
            path = env["path"]
            mode = int(env["mode"], 8)
            names = env["secrets"] + (["API_SERVER_KEY"] if env["api_key"] != "missing" else [])
            n = len(names)
            if mode & 0o077:
                out.append(finding(
                    "env-perms:" + path, "high" if n else "medium",
                    "Agent secrets file can be read by other users",
                    "%s has permissions %s and holds %d secret(s)%s. Any user or compromised service on this "
                    "server can read them." % (path, env["mode"], n,
                                               " (" + ", ".join(names[:4]) + ")" if names else ""),
                    "chmod 600 %s (owner only)." % path, "env-perms:" + path, path=path))
            else:
                out.append(finding("env-perms:" + path, "ok", "Agent secrets file is private",
                                   "%s is mode %s." % (path, env["mode"]), path=path))
            if env["api_server_enabled"] and not util.is_loopback(env["api_server_host"]) and not api_exposed:
                out.append(finding(
                    "hermes-api-config:" + path, "critical" if env["api_key"] != "strong" else "high",
                    "Hermes API server is set to open on the network",
                    "%s sets API_SERVER_HOST=%s with a %s API key. It is not running right now, but it will be "
                    "reachable as soon as the gateway starts." % (path, env["api_server_host"], env["api_key"]),
                    "Set API_SERVER_HOST=127.0.0.1 and a long random API_SERVER_KEY.", "hermes-api:" + path,
                    path=path))
            elif env["api_server_enabled"] and env["api_key"] != "strong" and not api_exposed:
                out.append(finding(
                    "hermes-api-key:" + path, "medium", "Hermes API key is %s" % env["api_key"],
                    "The API server is enabled in %s with a %s API_SERVER_KEY." % (path, env["api_key"]),
                    "Use a long random key (agent-guard generates one).", "hermes-api:" + path, path=path))
            if env["yolo"]:
                out.append(finding(
                    "hermes-yolo:" + path, "high", "Command approvals are switched off (YOLO mode)",
                    "HERMES_YOLO_MODE is on in %s: the agent runs commands without asking anyone." % path,
                    "Remove HERMES_YOLO_MODE unless the agent runs inside a sandbox."))
            if env["allow_all"]:
                out.append(finding(
                    "hermes-allow-all:" + path, "high", "Anyone can give the bot orders",
                    "%s sets %s: anyone who finds the bot on a chat platform can use it, and through it your "
                    "server and API credit." % (path, ", ".join(env["allow_all"])),
                    "Replace it with an allowlist of user IDs (e.g. TELEGRAM_ALLOWED_USERS)."))
        if h.get("approvals_mode") == "off":
            out.append(finding(
                "hermes-approvals:" + h["path"], "high", "Command approvals are switched off",
                "approvals.mode is 'off' in %s/config.yaml." % h["path"],
                "Use 'smart' (the default) or 'manual'."))
        if h.get("terminal_backend") in (None, "", "local") and h["envs"]:
            out.append(finding(
                "hermes-backend:" + h["path"], "medium", "Agent commands run directly on this server",
                "terminal.backend is '%s' in %s. Every command the agent runs touches the real server."
                % (h.get("terminal_backend") or "local (default)", h["path"]),
                "For a production gateway, Hermes recommends terminal.backend: docker (isolated container)."))
    return out


def process_findings(facts):
    out = []
    root_agents = [p for p in facts.get("agents", []) if p.get("user") == "root"]
    if root_agents:
        names = sorted({p.get("agent") or p["cmdline"].split()[0].rsplit("/", 1)[-1] for p in root_agents})
        out.append(finding(
            "agent-root", "high", "The agent runs as root",
            "%s %s as root. If the agent is tricked (prompt injection from a web page, e-mail or chat), "
            "it can change anything on the server." % (", ".join(names), "runs" if len(names) == 1 else "run"),
            "Run it as its own user without sudo (agent-guard install does this)."))
    for user, rights in sorted(facts.get("sudo", {}).items()):
        if rights:
            out.append(finding(
                "agent-sudo:" + user, "high", "The agent's user can become root",
                "User '%s' runs the agent and has sudo rights (%s)." % (user, "; ".join(rights[:2])),
                "Give the agent a separate user with no sudo."))
    return out


def host_findings(facts):
    out = []
    fw = facts.get("firewall", {})
    if not fw.get("active"):
        out.append(finding("firewall", "high", "No firewall is active",
                           "Every service that listens on the network is reachable from the internet.",
                           "Turn on the firewall and allow only SSH (and HTTPS if needed).", "firewall-on"))
    else:
        out.append(finding("firewall", "ok", "Firewall is active (%s)" % fw.get("kind")))
    ssh = facts.get("ssh", {})
    if ssh.get("password_auth") == "yes":
        out.append(finding("ssh-password", "medium", "SSH accepts passwords",
                           "Bots try passwords on every server all day.",
                           "Use SSH keys and set PasswordAuthentication no."))
    if ssh.get("root_login") == "yes":
        out.append(finding("ssh-root", "medium", "SSH allows root login with a password",
                           "", "Set PermitRootLogin prohibit-password (or no)."))
    if not facts.get("fail2ban"):
        out.append(finding("fail2ban", "low", "No brute-force protection (Fail2ban)",
                           "Repeated failed logins are not blocked.", "Install Fail2ban for SSH."))
    return out


def evaluate(facts):
    ex = exposure(facts)
    findings = exposure_findings(facts, ex) + hermes_findings(facts, ex) + process_findings(facts) + host_findings(facts)
    if not ex and not facts.get("agents") and not facts.get("hermes"):
        findings.insert(0, finding("no-agent", "info", "No AI agent found on this server",
                                   "No Hermes, Ollama, n8n or Open WebUI process, port or config was found."))
    findings.sort(key=lambda f: ORDER[f["severity"]])
    return findings


def verdict(findings):
    worst = min((ORDER[f["severity"]] for f in findings), default=5)
    return {0: "critical", 1: "high", 2: "medium", 3: "low"}.get(worst, "ok")


def counts(findings):
    c = {}
    for f in findings:
        c[f["severity"]] = c.get(f["severity"], 0) + 1
    return c
