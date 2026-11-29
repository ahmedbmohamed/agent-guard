"""Command line: check, secure, install-hermes, verify, report."""
import argparse
import json
import os
import sys

from agentguard import __version__, check, facts, state

COLORS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m",
          "info": "\033[37m", "ok": "\033[32m"}
RESET = "\033[0m"


def color(sev, text):
    return COLORS.get(sev, "") + text + RESET if sys.stdout.isatty() else text


def print_findings(findings, show_ok=False):
    for f in findings:
        if f["severity"] == "ok" and not show_ok:
            continue
        print("%s  %s" % (color(f["severity"], f["severity"].upper().ljust(8)), f["title"]))
        if f["detail"]:
            print("          " + f["detail"])
        if f["fix"]:
            print("          Fix: " + f["fix"])
        print()


def run_check(save_as=None):
    data = facts.collect()
    findings = check.evaluate(data)
    result = {"when": state.stamp(), "host": data["hostname"], "os": data["os"], "firewall": data["firewall"],
              "findings": findings, "verdict": check.verdict(findings), "counts": check.counts(findings)}
    if save_as:
        state.save(save_as, result)
    return data, result


def cmd_check(args):
    if os.geteuid() != 0:
        print("Note: run with sudo for a complete check (other users' processes and files).", file=sys.stderr)
    first = state.load("before.json") is None or args.baseline
    data, result = run_check()
    if os.geteuid() == 0:
        state.save("before.json" if first else "after.json", result)
        state.save("last.json", result)
    if args.json:
        print(json.dumps(result, indent=1))
        return 0
    print("agent-guard check: %s (%s)\n" % (result["host"], result["os"]))
    print_findings(result["findings"], show_ok=args.all)
    c = result["counts"]
    summary = ", ".join("%d %s" % (c[s], s) for s in ("critical", "high", "medium", "low") if c.get(s))
    print("Result: %s%s" % (color(result["verdict"], result["verdict"].upper()),
                           (" (" + summary + ")") if summary else ""))
    if any(f.get("action") for f in result["findings"] if f["severity"] != "ok"):
        print("Next: sudo agent-guard secure   (shows the plan; nothing changes until you add --apply)")
    return 2 if result["verdict"] in ("critical", "high") else 0


def cmd_secure(args):
    from agentguard import secure
    return secure.main(args)


def cmd_install(args):
    from agentguard import install
    return install.main(args)


def cmd_verify(args):
    from agentguard import verify
    return verify.main(args)


def cmd_report(args):
    from agentguard import report
    return report.main(args)


def cmd_undo(args):
    from agentguard import secure
    return secure.undo(args)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="agent-guard", description="Run a self-hosted AI agent safely on your own Linux server.")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("check", help="find what is exposed or risky (read-only)")
    p.add_argument("--json", action="store_true")
    p.add_argument("--all", action="store_true", help="also show what is already fine")
    p.add_argument("--baseline", action="store_true", help="save this result as the new 'before'")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("secure", help="fix what check found (shows a plan; --apply to do it)")
    p.add_argument("--apply", action="store_true", help="make the changes (backups are kept for undo)")
    p.add_argument("--access", choices=["ssh", "https"], default="ssh",
                   help="how you reach the dashboard: ssh tunnel (default, nothing exposed) or an HTTPS login page")
    p.add_argument("--domain", help="domain for the HTTPS login page (Let's Encrypt); without it a self-signed certificate")
    p.add_argument("--email", help="e-mail for Let's Encrypt")
    p.add_argument("--login-user", default="admin")
    p.add_argument("--upstream-port", type=int, default=9119, help="local port of the dashboard to publish behind the login")
    p.set_defaults(func=cmd_secure)

    p = sub.add_parser("install-hermes", help="install Hermes Agent the safe way (own user, services on localhost)")
    p.add_argument("--user", default="hermes")
    p.add_argument("--no-dashboard", action="store_true")
    p.add_argument("--apply", action="store_true")
    p.set_defaults(func=cmd_install)

    p = sub.add_parser("verify", help="test from OUTSIDE that nothing can be opened without a login")
    p.add_argument("target", help="server IP or name")
    p.add_argument("--ports", help="comma-separated extra ports to test")
    p.add_argument("--url", help="HTTPS login page to test (expects 401 without the password)")
    p.add_argument("--save", help="file to save the result (copy it to the server for the report)")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("report", help="write the before/after client report (HTML)")
    p.add_argument("--client", default="")
    p.add_argument("--provider", default="")
    p.add_argument("--verify", help="result file saved by `verify --save`")
    p.add_argument("--out", default="agent-guard-report.html")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("undo", help="put back the files changed by the last `secure --apply`")
    p.set_defaults(func=cmd_undo)

    args = ap.parse_args(argv)
    if not getattr(args, "func", None):
        ap.print_help()
        return 0
    sys.exit(args.func(args) or 0)
