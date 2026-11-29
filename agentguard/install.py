"""Install Hermes Agent the safe way: its own user (no sudo), services that listen on localhost only."""
import os
import pwd
import subprocess
import sys

from agentguard import util
from agentguard.secure import Undo, sh, pkg_install, write_file

INSTALLER = os.environ.get("AGENT_GUARD_HERMES_INSTALLER", "https://hermes-agent.nousresearch.com/install.sh")

UNIT = """# Written by agent-guard
[Unit]
Description=%(desc)s
After=network-online.target
Wants=network-online.target

[Service]
User=%(user)s
Group=%(group)s
WorkingDirectory=%(home)s
Environment=HOME=%(home)s
Environment=PATH=%(home)s/.local/bin:/usr/local/bin:/usr/bin:/bin
ExecStart=%(exec)s
Restart=on-failure
RestartSec=5
# The agent may run commands; it must never become root.
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=full
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
UMask=0077

[Install]
WantedBy=multi-user.target
"""


def as_user(user, command, timeout=1800):
    return subprocess.run(["sudo", "-u", user, "-H", "bash", "-lc", command], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, timeout=timeout)


def steps(args):
    s = ["Create user '%s' with no sudo rights (the agent can never become root)" % args.user,
         "Install curl and git",
         "Run the official Hermes installer as '%s' (not as root): %s" % (args.user, INSTALLER),
         "Make ~/.hermes/.env private (mode 600) and keep the API server on 127.0.0.1",
         "Create hermes-gateway.service (hardened: NoNewPrivileges, ProtectSystem, restart on failure)"]
    if not args.no_dashboard:
        s += ["Install the dashboard extras and create hermes-dashboard.service on 127.0.0.1:9119 only"]
    s += ["Start the services and run `agent-guard check`"]
    return s


def main(args):
    if os.geteuid() != 0:
        print("Run with sudo.", file=sys.stderr)
        return 1
    print("agent-guard install-hermes%s\n" % ("" if args.apply else " (plan only: add --apply)"))
    for i, s in enumerate(steps(args), 1):
        print("  %d. %s" % (i, s))
    if not args.apply:
        return 0
    undo = Undo()
    user = args.user
    print()
    try:
        pwd.getpwnam(user)
        print("  ✔ user %s already exists" % user)
    except KeyError:
        sh(["useradd", "--create-home", "--shell", "/bin/bash", user])
        undo.cmd(["userdel", user])
        print("  ✔ created user %s" % user)
    pw = pwd.getpwnam(user)
    home, group = pw.pw_dir, __import__("grp").getgrgid(pw.pw_gid).gr_name
    from agentguard.facts import sudo_rights
    if sudo_rights(user):
        print("  ⚠ user %s has sudo rights (%s): remove them, the agent should not be able to become root"
              % (user, "; ".join(sudo_rights(user))))
    if not (util.have("curl") and util.have("git")):
        pkg_install("curl", "git")
    hermes = os.path.join(home, ".local", "bin", "hermes")
    if os.path.exists(hermes):
        print("  ✔ Hermes already installed for %s" % user)
    else:
        fetch = ("bash %s" % INSTALLER) if os.path.isfile(INSTALLER) else ("curl -fsSL %s | bash" % INSTALLER)
        p = as_user(user, fetch)
        if p.returncode != 0 or not os.path.exists(hermes):
            print("  ✖ the Hermes installer did not finish:\n%s" % p.stdout[-1500:])
            undo.save()
            return 1
        print("  ✔ Hermes installed in %s/.hermes" % home)
    hdir = os.path.join(home, ".hermes")
    os.makedirs(hdir, exist_ok=True)
    env_path = os.path.join(hdir, ".env")
    text = open(env_path).read() if os.path.exists(env_path) else ""
    env = util.parse_env(text)
    if env.get("API_SERVER_ENABLED", "").lower() in ("1", "true", "yes") and \
            not util.is_loopback(env.get("API_SERVER_HOST", "127.0.0.1")):
        text = util.set_env(text, "API_SERVER_HOST", "127.0.0.1")
    write_file(undo, env_path, text, mode=0o600)
    for path in (hdir, env_path):
        os.chown(path, pw.pw_uid, pw.pw_gid)
    os.chmod(hdir, 0o700)
    print("  ✔ %s is private (600), the folder is 700" % env_path)

    units = {"hermes-gateway.service": ("Hermes Agent gateway (agent-guard)", "%s gateway" % hermes)}
    if not args.no_dashboard:
        p = as_user(user, 'cd ~/.hermes/hermes-agent 2>/dev/null && (uv pip install -q -e ".[web,pty]" || '
                          '"$(ls -d .venv venv 2>/dev/null | head -1)/bin/pip" install -q -e ".[web,pty]")')
        print("  %s dashboard extras%s" % (("✔", "") if p.returncode == 0 else
                                           ("⚠", " not installed automatically: see the Hermes dashboard docs")))
        units["hermes-dashboard.service"] = ("Hermes web dashboard on localhost (agent-guard)",
                                             "%s dashboard --host 127.0.0.1 --port 9119 --no-open" % hermes)
    for name, (desc, cmd) in units.items():
        write_file(undo, "/etc/systemd/system/" + name,
                   UNIT % {"desc": desc, "user": user, "group": group, "home": home, "exec": cmd})
        undo.units.add(name)
    undo.save()
    sh(["systemctl", "daemon-reload"])
    for name in units:
        rc, _, err = util.run(["systemctl", "enable", "--now", name])
        print("  %s %s" % ("✔ started" if rc == 0 else "⚠ could not start", name))
    print("\nNext:\n  1. Choose the model and API key:  sudo -u %s -i hermes setup\n"
          "  2. Restart the gateway:           sudo systemctl restart hermes-gateway\n"
          "  3. Check the server:              sudo agent-guard check" % user)
    return 0
