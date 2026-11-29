"""Fix what `check` found. Shows a plan first; `--apply` makes the changes with backups for `undo`.

Only safe, reversible changes are automatic. Changes that alter how the agent behaves
(approval mode, who may talk to the bot, Docker files) are listed for the owner to decide.
"""
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import time

from agentguard import check, facts, state, util

NGINX_CONF = "/etc/nginx/conf.d/agent-guard.conf"
HTPASSWD = "/etc/nginx/agent-guard.htpasswd"
TLS_DIR = "/etc/agent-guard/tls"
LOGIN_FILE = "/root/agent-guard-login.txt"
DROPIN = "agent-guard.conf"


class Step:
    def __init__(self, sid, title, why, fn=None, manual=False):
        self.sid, self.title, self.why, self.fn, self.manual = sid, title, why, fn, manual


class Undo:
    """Records every change so `agent-guard undo` can put things back."""

    def __init__(self):
        self.stamp = time.strftime("%Y%m%d-%H%M%S")
        self.items = []
        self.units = set()

    def backup(self, path):
        if any(i.get("path") == path for i in self.items):
            return                       # keep the very first (original) copy
        entry = {"type": "file", "path": path, "existed": os.path.exists(path)}
        if entry["existed"]:
            dest = state.path("backups", self.stamp, path.lstrip("/"))
            os.makedirs(os.path.dirname(dest), mode=0o700, exist_ok=True)
            shutil.copy2(path, dest)
            st = os.stat(path)
            entry.update(backup=dest, mode=st.st_mode & 0o7777, uid=st.st_uid, gid=st.st_gid)
        self.items.append(entry)

    def cmd(self, argv):
        self.items.append({"type": "cmd", "argv": argv})

    def save(self):
        runs = state.load("undo.json", [])
        runs.append({"stamp": self.stamp, "items": self.items, "units": sorted(self.units)})
        state.save("undo.json", runs)


# ---------- helpers ----------
def sh(argv, timeout=600):
    rc, out, err = util.run(argv, timeout=timeout)
    if rc != 0:
        raise RuntimeError("%s: %s" % (" ".join(argv[:3]), (err or out).strip()[-300:]))
    return out


def write_file(undo, path, text, mode=0o644):
    undo.backup(path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".agent-guard-tmp"
    with open(tmp, "w") as f:
        f.write(text)
    os.chmod(tmp, mode)
    if os.path.exists(path):
        st = os.stat(path)
        os.chown(tmp, st.st_uid, st.st_gid)
    os.replace(tmp, path)


def pkg_install(*names):
    if util.have("apt-get"):
        env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
        subprocess.run(["apt-get", "update", "-qq"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        p = subprocess.run(["apt-get", "install", "-y", "-qq"] + list(names), env=env,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
    elif util.have("dnf"):
        p = subprocess.run(["dnf", "-y", "-q", "install"] + list(names), stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, universal_newlines=True)
    else:
        raise RuntimeError("no apt-get or dnf to install %s" % " ".join(names))
    if p.returncode != 0:
        raise RuntimeError("could not install %s: %s" % (" ".join(names), p.stdout.strip()[-300:]))


def unit_exec(unit):
    """ExecStart command line of a systemd unit (as a string)."""
    text = util.out(["systemctl", "show", "-p", "ExecStart", "--value", unit])
    m = re.search(r"argv\[\]=(.*?) ;", text)
    return m.group(1).strip() if m else ""


def rebind_cmdline(cmd):
    """Same command, listening on 127.0.0.1 only. None if we cannot tell how."""
    new = re.sub(r"\s--insecure\b", "", cmd)
    if re.search(r"--host[= ]\S+", new):
        new = re.sub(r"--host[= ]\S+", "--host 127.0.0.1", new)
    elif re.search(r"\b(dashboard|serve)\b", new):
        new += " --host 127.0.0.1"
    else:
        return None
    return new


def dropin(undo, unit, body):
    path = "/etc/systemd/system/%s.d/%s" % (unit, DROPIN)
    write_file(undo, path, "# Written by agent-guard. Remove this file (or run `agent-guard undo`) to go back.\n"
                           "[Service]\n" + body)
    undo.units.add(unit)


def restart(units):
    if units:
        sh(["systemctl", "daemon-reload"])
    for u in sorted(units):
        sh(["systemctl", "restart", u])


def sshd_port():
    return facts.sshd().get("port") or 22


def selinux_enforcing():
    return util.have("getenforce") and util.out(["getenforce"]).strip() == "Enforcing"


# ---------- firewall ----------
def firewall_kind():
    if util.have("firewall-cmd"):
        return "firewalld"
    if util.have("ufw"):
        return "ufw"
    return "none"


def fw_open(undo, kind, port):
    if kind == "firewalld":
        sh(["firewall-cmd", "--permanent", "--add-port=%d/tcp" % port])
        sh(["firewall-cmd", "--reload"])
        undo.cmd(["firewall-cmd", "--permanent", "--remove-port=%d/tcp" % port])
    elif kind == "ufw":
        sh(["ufw", "allow", "%d/tcp" % port])
        undo.cmd(["ufw", "delete", "allow", "%d/tcp" % port])


def fw_close(undo, fw, port):
    """Remove rules that let `port` in. Returns a short description."""
    done = []
    if fw.get("kind") == "firewalld" and fw.get("active"):
        zones = [z.strip() for z in util.out(["firewall-cmd", "--get-active-zones"]).splitlines()
                 if z.strip() and not z.startswith((" ", "\t"))]
        for zone in zones:
            ports = util.out(["firewall-cmd", "--permanent", "--zone=" + zone, "--list-ports"]).split()
            if "%d/tcp" % port in ports:
                sh(["firewall-cmd", "--permanent", "--zone=" + zone, "--remove-port=%d/tcp" % port])
                undo.cmd(["firewall-cmd", "--permanent", "--zone=" + zone, "--add-port=%d/tcp" % port])
                done.append("firewalld zone %s" % zone)
        if done:
            sh(["firewall-cmd", "--reload"])
    elif fw.get("kind") == "ufw" and fw.get("active"):
        for spec in ("%d/tcp" % port, str(port)):
            rc, _, _ = util.run(["ufw", "delete", "allow", spec])
            if rc == 0:
                undo.cmd(["ufw", "allow", spec])
                done.append("ufw rule %s" % spec)
    return ", ".join(done) or "no allow rule to remove"


def firewall_on(undo, extra_ports=()):
    kind = firewall_kind()
    if kind == "none":
        pkg_install("ufw" if util.have("apt-get") else "firewalld")
        kind = firewall_kind()
    port = sshd_port()
    if kind == "firewalld":
        if util.out(["firewall-cmd", "--state"]).strip() != "running":
            sh(["systemctl", "enable", "--now", "firewalld"])
            undo.cmd(["systemctl", "disable", "--now", "firewalld"])
        sh(["firewall-cmd", "--permanent", "--add-port=%d/tcp" % port])
        sh(["firewall-cmd", "--permanent", "--add-service=ssh"])
        sh(["firewall-cmd", "--reload"])
    else:
        sh(["ufw", "allow", "%d/tcp" % port])      # SSH first, so we never lock ourselves out
        if "Status: active" not in util.out(["ufw", "status"]):
            sh(["ufw", "--force", "enable"])
            undo.cmd(["ufw", "--force", "disable"])
    for p in extra_ports:
        fw_open(undo, kind, p)
    return "%s on, SSH port %d allowed" % (kind, port)


# ---------- fixes ----------
def fix_env_perms(undo, path):
    undo.backup(path)
    home_owner = os.stat(os.path.dirname(path))
    os.chown(path, home_owner.st_uid, home_owner.st_gid)
    os.chmod(path, 0o600)
    return "mode 600, owner %s" % facts._user(home_owner.st_uid)


def fix_hermes_api(undo, path):
    with open(path) as f:
        text = f.read()
    env = util.parse_env(text)
    notes = []
    if not util.is_loopback(env.get("API_SERVER_HOST", "127.0.0.1")):
        text = util.set_env(text, "API_SERVER_HOST", "127.0.0.1")
        notes.append("API_SERVER_HOST=127.0.0.1")
    if facts.key_strength(env.get("API_SERVER_KEY", "")) != "strong":
        text = util.set_env(text, "API_SERVER_KEY", secrets.token_hex(32))
        notes.append("new 64-character API_SERVER_KEY (in %s; update your chat front-ends)" % path)
    st = os.stat(path)
    write_file(undo, path, text, mode=0o600)
    os.chown(path, st.st_uid, st.st_gid)
    return ", ".join(notes) or "already fine"


def gateway_units(data):
    return sorted({p["unit"] for p in data["agents"] if p.get("agent") == "hermes" and "gateway" in p["cmdline"]
                   and p.get("unit") and p.get("unit_scope") == "system"})


def fix_listener(undo, entry):
    """Make one exposed agent service listen on 127.0.0.1. Returns description; raises if manual."""
    units = sorted({p["unit"] for p in entry["procs"] if p.get("unit") and p.get("unit_scope") == "system"})
    if not units:
        raise ManualStep("it was started by hand (pid %s), not by a system service: stop it and start it again "
                         "with --host 127.0.0.1, or use `agent-guard install-hermes`"
                         % ",".join(str(p["pid"]) for p in entry["procs"]))
    unit = units[0]
    kind = entry["kind"]
    if kind == "ollama":
        dropin(undo, unit, 'Environment="OLLAMA_HOST=127.0.0.1:%d"\n' % entry["port"])
    elif kind == "n8n":
        dropin(undo, unit, 'Environment="N8N_LISTEN_ADDRESS=127.0.0.1"\n')
    else:
        cmd = unit_exec(unit)
        new = rebind_cmdline(cmd) if cmd else None
        if not new:
            raise ManualStep("could not find the --host option in %s; change its listen address by hand" % unit)
        dropin(undo, unit, "ExecStart=\nExecStart=%s\n" % new)
    return "%s now listens on 127.0.0.1 (drop-in for %s)" % (entry["label"], unit)


class ManualStep(Exception):
    pass


def setup_https(undo, args, kind):
    if not util.have("nginx"):
        pkg_install("nginx")
    password = secrets.token_urlsafe(18)
    hashed = sh(["openssl", "passwd", "-apr1", password]).strip()
    write_file(undo, HTPASSWD, "%s:%s\n" % (args.login_user, hashed), mode=0o640)
    web_group = "www-data" if util.have("apt-get") else "nginx"
    try:
        os.chown(HTPASSWD, 0, __import__("grp").getgrnam(web_group).gr_gid)
    except KeyError:
        os.chmod(HTPASSWD, 0o644)
    name = args.domain or "_"
    if args.domain:
        if not util.have("certbot"):
            pkg_install("certbot", "python3-certbot-nginx")
        fw_open(undo, kind, 80)
        cmd = ["certbot", "certonly", "--nginx", "-d", args.domain, "--non-interactive", "--agree-tos"]
        cmd += ["-m", args.email] if args.email else ["--register-unsafely-without-email"]
        sh(cmd, timeout=300)
        cert = "/etc/letsencrypt/live/%s/fullchain.pem" % args.domain
        key = "/etc/letsencrypt/live/%s/privkey.pem" % args.domain
    else:
        os.makedirs(TLS_DIR, mode=0o700, exist_ok=True)
        cert, key = os.path.join(TLS_DIR, "cert.pem"), os.path.join(TLS_DIR, "key.pem")
        if not os.path.exists(cert):
            sh(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "825", "-subj",
                "/CN=%s" % socket.gethostname(), "-keyout", key, "-out", cert])
            undo.items.append({"type": "file", "path": cert, "existed": False})
            undo.items.append({"type": "file", "path": key, "existed": False})
    conf = NGINX_TEMPLATE % {"name": name, "cert": cert, "key": key, "port": args.upstream_port}
    write_file(undo, NGINX_CONF, conf)
    if selinux_enforcing():
        sh(["setsebool", "-P", "httpd_can_network_connect", "1"])
        undo.cmd(["setsebool", "-P", "httpd_can_network_connect", "0"])
    sh(["nginx", "-t"])
    sh(["systemctl", "enable", "--now", "nginx"])
    sh(["systemctl", "reload", "nginx"])
    fw_open(undo, kind, 443)
    with open(LOGIN_FILE, "w") as f:
        f.write("Agent dashboard login\nURL: https://%s/\nUser: %s\nPassword: %s\n"
                % (args.domain or "SERVER-IP", args.login_user, password))
    os.chmod(LOGIN_FILE, 0o600)
    undo.items.append({"type": "file", "path": LOGIN_FILE, "existed": False})
    return "HTTPS login page on port 443 -> 127.0.0.1:%d (user %s, password saved in %s)" % (
        args.upstream_port, args.login_user, LOGIN_FILE)


NGINX_TEMPLATE = """# Written by agent-guard: HTTPS + login in front of the agent dashboard (which listens on localhost only).
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name %(name)s;
    ssl_certificate     %(cert)s;
    ssl_certificate_key %(key)s;
    ssl_protocols TLSv1.2 TLSv1.3;
    client_max_body_size 50m;
    add_header X-Frame-Options DENY always;
    add_header X-Content-Type-Options nosniff always;
    add_header Referrer-Policy no-referrer always;

    auth_basic "Agent dashboard";
    auth_basic_user_file /etc/nginx/agent-guard.htpasswd;

    location / {
        proxy_pass http://127.0.0.1:%(port)d;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host 127.0.0.1:%(port)d;
        proxy_set_header X-Forwarded-Proto https;
        proxy_read_timeout 3600s;
        proxy_buffering off;
    }
}
"""


def fail2ban(undo, https):
    if not util.have("fail2ban-client"):
        pkg_install("fail2ban")
    jail = "[sshd]\nenabled = true\n"
    if not (os.path.exists("/var/log/auth.log") or os.path.exists("/var/log/secure")):
        jail += "backend = systemd\n"           # SSH logs only in the journal
    if https:
        jail += "\n[nginx-http-auth]\nenabled = true\nport = https\n"
    write_file(undo, "/etc/fail2ban/jail.d/agent-guard.conf", "# Written by agent-guard\n" + jail)
    sh(["systemctl", "enable", "--now", "fail2ban"])
    sh(["systemctl", "restart", "fail2ban"])
    return "Fail2ban on for SSH" + (" and the login page" if https else "")


# ---------- plan ----------
def plan(data, findings, args):
    steps = []
    by_id = {f["id"]: f for f in findings}
    ex = {e["port"]: e for e in check.exposure(data)}
    fw = data["firewall"]
    kind = firewall_kind()

    for f in findings:
        if f["severity"] == "ok":
            continue
        a = f.get("action") or ""
        if a.startswith("env-perms:"):
            p = a.split(":", 1)[1]
            steps.append(Step(a, "Make %s readable by its owner only" % p, f["title"],
                              lambda u, p=p: fix_env_perms(u, p)))
        elif a.startswith("hermes-api:"):
            p = a.split(":", 1)[1]
            steps.append(Step(a, "Hermes API server: localhost only and a strong key (%s)" % p, f["title"],
                              lambda u, p=p: fix_hermes_api(u, p)))
        elif a.startswith("close-"):
            port = int(a.split("-", 1)[1])
            e = ex.get(port)
            if not e:
                continue
            if e["kind"] == "hermes-api":
                for h in data["hermes"]:
                    for env in h["envs"]:
                        if env["api_server_enabled"] and "hermes-api:" + env["path"] not in [s.sid for s in steps]:
                            steps.append(Step("hermes-api:" + env["path"],
                                              "Hermes API server: localhost only and a strong key (%s)" % env["path"],
                                              f["title"], lambda u, p=env["path"]: fix_hermes_api(u, p)))
                units = gateway_units(data)
                if units:
                    steps.append(Step("restart-gateway", "Restart the Hermes gateway (%s)" % ", ".join(units),
                                      "to apply the new API server settings",
                                      lambda u, units=units: (u.units.update(units), "restart queued")[1]))
                else:
                    steps.append(Step("restart-gateway-manual", "Restart the Hermes gateway yourself",
                                      "it was not started by a system service", manual=True))
            elif e["reach"] == "docker":
                steps.append(Step("docker-%d" % port, f["title"], f["fix"], manual=True))
            elif not any(p.get("unit") and p.get("unit_scope") == "system" for p in e["procs"]):
                pids = ",".join(str(p["pid"]) for p in e["procs"]) or "?"
                users = ",".join(sorted({p.get("user") or "?" for p in e["procs"]}))
                how = ("As user %s: `hermes dashboard --stop`, then `hermes dashboard --no-open` (without --host it "
                       "listens on 127.0.0.1 only)." % users if e["kind"] == "hermes-dashboard" else
                       "Stop it and start it again with --host 127.0.0.1.")
                steps.append(Step("rebind-%d" % port, "%s: restart it on 127.0.0.1" % e["label"],
                                  "It was started by hand (pid %s), not by a system service. %s Or run "
                                  "`agent-guard install-hermes` to get proper services." % (pids, how), manual=True))
            else:
                steps.append(Step("rebind-%d" % port, "%s: listen on 127.0.0.1 only" % e["label"], f["title"],
                                  lambda u, e=e: fix_listener(u, e)))
            if fw.get("active") and facts.port_allowed(fw, port) and fw.get("default_deny") is not False:
                steps.append(Step("fw-close-%d" % port, "Firewall: remove the rule that allows port %d" % port,
                                  "defence in depth", lambda u, port=port: fw_close(u, fw, port)))
        elif a == "firewall-on":
            extra = [443] if args.access == "https" else []
            steps.append(Step("firewall-on", "Turn on the firewall (%s), allowing SSH%s" % (
                kind if kind != "none" else ("ufw" if util.have("apt-get") else "firewalld"),
                " and HTTPS" if extra else ""), f["title"], lambda u, extra=extra: firewall_on(u, extra)))

    if args.access == "https":
        steps.append(Step("https", "HTTPS login page for the dashboard (nginx, %s)" % (
            "Let's Encrypt for " + args.domain if args.domain else "self-signed certificate"),
            "reach the dashboard from a browser without exposing it", lambda u: setup_https(u, args, firewall_kind())))
    if "fail2ban" in by_id or (args.access == "https"):
        steps.append(Step("fail2ban", "Fail2ban for SSH%s" % (" and the login page" if args.access == "https" else ""),
                          "block password-guessing", lambda u: fail2ban(u, args.access == "https")))

    for f in findings:
        if f["severity"] in ("ok", "info") or f.get("action"):
            continue
        if f["id"] == "fail2ban":
            continue
        steps.append(Step(f["id"], f["title"], f["fix"], manual=True))
    return steps


def main(args):
    if os.geteuid() != 0:
        print("Run with sudo: agent-guard secure needs root.", file=sys.stderr)
        return 1
    data = facts.collect()
    findings = check.evaluate(data)
    if state.load("before.json") is None:
        from agentguard.cli import run_check
        run_check(save_as="before.json")
    steps = plan(data, findings, args)
    auto = [s for s in steps if not s.manual]
    manual = [s for s in steps if s.manual]
    print("agent-guard secure: %s\n" % data["hostname"])
    if not auto:
        print("Nothing to change automatically.")
    else:
        print("Automatic changes%s:" % ("" if args.apply else " (not done yet: add --apply)"))
        for i, s in enumerate(auto, 1):
            print("  %d. %s\n     why: %s" % (i, s.title, s.why))
    if manual:
        print("\nFor you to decide (agent-guard does not change these on its own):")
        for s in manual:
            print("  - %s\n    %s" % (s.title, s.why))
    if args.access == "ssh":
        user = os.environ.get("SUDO_USER") or "you"
        ips = [i for i in util.out(["hostname", "-I"]).split() if ":" not in i and not i.startswith("127.")]
        target = ips[0] if len(ips) == 1 else "SERVER-IP"
        print("\nHow to open the dashboard safely (nothing is exposed):\n"
              "  ssh -N -L 9119:127.0.0.1:9119 %s@%s\n  then open http://127.0.0.1:9119 on your computer"
              % (user, target))
        if len(ips) > 1:
            print("  (this server's addresses: %s)" % ", ".join(ips))
    if not args.apply or not auto:
        return 0

    print("\nApplying...")
    undo = Undo()
    failed = 0
    for s in auto:
        try:
            note = s.fn(undo)
            print("  ✔ %s: %s" % (s.title, note))
        except ManualStep as exc:
            print("  ⚠ %s: needs you: %s" % (s.title, exc))
        except Exception as exc:          # keep going: one failed step must not stop the others
            failed += 1
            print("  ✖ %s: %s" % (s.title, exc))
    try:
        restart(undo.units)
        if undo.units:
            print("  ✔ restarted %s" % ", ".join(sorted(undo.units)))
            time.sleep(2)
    except Exception as exc:
        failed += 1
        print("  ✖ restart: %s" % exc)
    undo.save()
    from agentguard.cli import run_check
    _, after = run_check(save_as="after.json")
    before = state.load("before.json") or {}
    print("\nBefore: %s  ->  After: %s" % (str(before.get("verdict", "?")).upper(), after["verdict"].upper()))
    print("Backups: %s   (agent-guard undo puts everything back)" % state.path("backups", undo.stamp))
    print("Next: test from another computer: agent-guard verify SERVER-IP")
    return 1 if failed else 0


def undo(args):
    if os.geteuid() != 0:
        print("Run with sudo.", file=sys.stderr)
        return 1
    runs = state.load("undo.json", [])
    if not runs:
        print("Nothing to undo.")
        return 0
    run = runs.pop()
    for item in reversed(run["items"]):
        try:
            if item["type"] == "file":
                if item["existed"]:
                    shutil.copy2(item["backup"], item["path"])
                    os.chown(item["path"], item["uid"], item["gid"])
                    os.chmod(item["path"], item["mode"])
                elif os.path.exists(item["path"]):
                    os.remove(item["path"])
                print("  restored %s" % item["path"])
            else:
                util.run(item["argv"])
                print("  ran %s" % " ".join(item["argv"]))
        except Exception as exc:
            print("  ✖ %s: %s" % (item.get("path") or item.get("argv"), exc))
    for unit in run.get("units", []):
        d = "/etc/systemd/system/%s.d" % unit
        if os.path.isdir(d) and not os.listdir(d):
            os.rmdir(d)
    if util.have("firewall-cmd") and util.out(["firewall-cmd", "--state"]).strip() == "running":
        util.run(["firewall-cmd", "--reload"])
    if run.get("units"):
        util.run(["systemctl", "daemon-reload"])
        for unit in run["units"]:
            util.run(["systemctl", "restart", unit])
    if os.path.exists(NGINX_CONF) is False and util.have("nginx"):
        util.run(["systemctl", "reload", "nginx"])
    state.save("undo.json", runs)
    print("Undone: changes from %s." % run["stamp"])
    return 0
