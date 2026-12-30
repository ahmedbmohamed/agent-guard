# agent-guard

**Is your AI agent open to the internet? Check it from outside.**

agent-guard closes the open doors on your Linux server, then proves it: `agent-guard verify YOUR-SERVER-IP`
runs from another computer and checks that the agent's ports are closed and that the login page refuses
visitors without a password.

[![CI](https://github.com/ahmedbmohamed/agent-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/ahmedbmohamed/agent-guard/actions/workflows/ci.yml)

**Run your self-hosted AI agent safely on your own Linux server.**

More and more people install an AI agent ([Hermes Agent](https://github.com/NousResearch/hermes-agent), Ollama, n8n, Open WebUI) on a cheap VPS by following a quick tutorial. The result is often:

- the **dashboard open to the whole internet**. The Hermes dashboard manages your API keys and the agent itself.
- the **API server on `0.0.0.0` with a weak key**. It gives full access to the agent's tools, including terminal commands.
- **Ollama with no login at all**, or Docker publishing a port **around the firewall**
- the agent **running as root**, and the **secrets file readable by every user**
- **anyone on Telegram/Discord** allowed to give the bot orders

`agent-guard` finds these problems, fixes the safe ones with backups, proves from outside that nothing opens without a login, and writes a plain-English report.

![agent-guard check](docs/check.png)

## What it does

| Command | What happens | Changes anything? |
|---|---|---|
| `agent-guard check` | Finds exposed agent ports (including Docker ones), weak or missing API keys, readable secrets, root/sudo agents, risky Hermes settings (YOLO, approvals off, allow-all users), no firewall, SSH passwords | **No**, read-only |
| `agent-guard secure` | Shows the plan | No |
| `agent-guard secure --apply` | Makes agent services listen on `127.0.0.1` (systemd drop-ins), sets a 64-character API key, `chmod 600` on secrets, firewall on (SSH allowed first), Fail2ban | Yes, with backups |
| `agent-guard secure --apply --access https` | Adds an HTTPS login page (nginx + password, Let's Encrypt with `--domain`) in front of the dashboard | Yes |
| `agent-guard verify SERVER-IP` | Run from **another computer**: agent ports must be closed, the login page must answer 401 | No |
| `agent-guard report` | Before/after HTML report for the client | No |
| `agent-guard undo` | Puts back every file changed by the last `--apply` and restarts the services | Yes |
| `agent-guard install-hermes --apply` | Fresh install: its own user with **no sudo**, the official installer run **as that user** (not root), hardened systemd services on localhost only | Yes |

**What it does not change on its own:** anything that changes how the agent *behaves* (approval mode, who may talk to the bot, Docker compose files, SSH login settings). Those are listed under "For you to decide", each with the exact fix.

## How you reach the dashboard afterwards

- **SSH tunnel (default, nothing exposed):**
  `ssh -N -L 9119:127.0.0.1:9119 you@server`, then open `http://127.0.0.1:9119`
- **HTTPS login page:** `--access https [--domain agent.example.com --email you@example.com]`. The password is saved in `/root/agent-guard-login.txt` (mode 600).

## Tested with the real Hermes Agent

Hermes Agent **v0.23.5** installed with the official installer on Ubuntu 22.04, then started the way many tutorials do it (`hermes dashboard --host 0.0.0.0` and `ufw allow 9119`). The "outside" checks ran from a second (RHEL) server. Real output, shortened:

![real test with Hermes v0.23.5](docs/real-hermes-test.png)

What the real test taught the tool:
- Current Hermes **refuses to expose the dashboard without a login** (`--insecure` no longer bypasses it), so an exposed dashboard with a login is rated HIGH, not CRITICAL.
- `/` redirects to a login page that answers 200, so `verify` tests a protected path (`/api/config` must answer 401) and never follows redirects. Otherwise a login page would look like "open".
- `/api/status` is public: anyone can read the Hermes version, whether a login is required, and the install ID. `verify` reports it.
- A dashboard started by hand is not killed by agent-guard; it tells you the exact Hermes commands (`hermes dashboard --stop`, then start it without `--host`).

The client report from that run: [docs/real-hermes-report.png](docs/real-hermes-report.png)

## The client report

![report](docs/report.png)

Sample: [docs/sample-report.html](docs/sample-report.html). The demo server ran test stand-ins for the agents (see Tests), not real customer data.

## Install

```bash
git clone https://github.com/ahmedbmohamed/agent-guard.git
cd agent-guard && sudo ./install.sh
sudo agent-guard check
sudo agent-guard secure            # read the plan
sudo agent-guard secure --apply    # do it
# from your laptop or another server:
agent-guard verify YOUR-SERVER-IP --save verify.json
# back on the server (copy verify.json there first):
sudo agent-guard report --client "ACME" --verify verify.json --out report.html
```

Works on RHEL/Rocky/Alma 8+, Ubuntu 20.04+, Debian 11+. Python 3.6+ standard library only: nothing to `pip install` as root. Uses ufw or firewalld, whichever the server has. On SELinux systems it turns on `httpd_can_network_connect` for the login page.

## Safety

- `check`, `verify` and `report` never change anything.
- `secure` shows its plan first; `--apply` keeps a copy of every changed file in `/var/lib/agent-guard/backups/` and `undo` puts them back.
- The firewall is only turned on after the SSH port is allowed, so you are not locked out.
- Secrets are never printed or stored in results: only key *names* and a strength label.
- A new API key is written to the agent's `.env` (mode 600), never to the screen.

## Tests

- **Unit tests** (`pytest`): socket, Docker and ufw parsing, `.env` editing, the Hermes config reader, `--host` rewriting, the risk rules (firewall-blocked = medium, Docker = bypasses the firewall, localhost = fine) and HTML escaping in the report.
- **End-to-end test** (`sudo tests/e2e.sh`, runs in CI on a real systemd machine) with stand-ins that behave like `hermes dashboard`, `hermes gateway` and `ollama serve`, plus a real Docker container:
  1. an unsafe setup → `check` finds every problem, and `verify` sees the ports open from the network
  2. `secure --apply` → every service listens on 127.0.0.1, a 64-character key, mode 600, firewall on
  3. `verify` passes, and the report is written
  4. `undo` puts every file, port and firewall rule back exactly
  5. the HTTPS login page answers 401 without the password and 200 with it
  6. `install-hermes` → its own user without sudo, services on localhost only

## Hermes facts this tool relies on

From the [Hermes Agent docs](https://hermes-agent.nousresearch.com/docs): the dashboard listens on `127.0.0.1:9119` by default (`--host 0.0.0.0` exposes it). The API server is `API_SERVER_HOST`/`API_SERVER_PORT` (default `127.0.0.1:8642`) and needs `API_SERVER_KEY` off-loopback. Secrets live in `~/.hermes/.env`, settings in `~/.hermes/config.yaml` (`approvals.mode`, `terminal.backend`). For production gateways the docs recommend a container terminal backend.

## Related

- [server-report-card](https://github.com/ahmedbmohamed/server-report-card): weekly plain-English server health and security report
- [website-migration-kit](https://github.com/ahmedbmohamed/website-migration-kit): move a website to a new server and prove nothing was lost
- [linux-hardening-ansible](https://github.com/ahmedbmohamed/linux-hardening-ansible): full server hardening

## License

MIT
