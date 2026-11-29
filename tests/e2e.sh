#!/usr/bin/env bash
# End-to-end test on a real systemd machine (the GitHub runner or a throw-away VM). Needs root.
#  A. An unsafe "tutorial" setup: dashboard on 0.0.0.0 as root, API server on 0.0.0.0 with a weak key,
#     Ollama on 0.0.0.0, secrets file readable by everyone, a Docker container publishing an agent port.
#     check must find it, secure --apply must fix it, verify must pass, undo must put it all back.
#  B. The HTTPS login page: 401 without the password, 200 with it.
#  C. install-hermes: own user, services on localhost only.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
export AGENT_GUARD_DIR=/tmp/agent-guard-e2e
rm -rf "$AGENT_GUARD_DIR"
AG=(python3 -I /tmp/agentguard_run.py)
cat > /tmp/agentguard_run.py <<EOF
import sys; sys.path.insert(0, "$ROOT")
from agentguard.cli import main; main()
EOF
IP=$(hostname -I | awk '{print $1}')
LAST=/dev/null
fail() {
  # GitHub shows ::error:: lines as annotations, readable without logging in
  local ctx
  ctx=$(tail -n 40 "$LAST" 2>/dev/null | tr '\n' '|' | cut -c1-3500)
  echo "::error title=e2e failed::$* || last output ($LAST): $ctx"
  echo "FAIL: $*"; exit 1
}
trap '[[ $- == *e* ]] && echo "::error title=e2e crashed::line $LINENO exit $? || $(tail -n 30 "$LAST" 2>/dev/null | tr "\n" "|" | cut -c1-3000)"' ERR
listens() { ss -Hltn "sport = :$1" | awk '{print $4}' | sort -u | tr '\n' ' '; }
wait_port() { for _ in $(seq 1 30); do ss -Hltn "sport = :$1" | grep -q . && return 0; sleep 0.5; done; fail "port $1 not listening"; }

echo "== setup: fake agents =="
install -m 755 tests/fake_agent.py /usr/local/bin/hermes
install -m 755 tests/fake_agent.py /usr/local/bin/ollama
install -m 644 tests/fake_agent.py /usr/local/share/fake_agent.py
id alice >/dev/null 2>&1 || useradd -m alice
install -d -o alice -g alice /home/alice/.hermes
cat > /home/alice/.hermes/.env <<'EOF'
OPENROUTER_API_KEY=sk-or-v1-test
TELEGRAM_BOT_TOKEN=123:abc
API_SERVER_ENABLED=true
API_SERVER_HOST=0.0.0.0
API_SERVER_KEY=change-me-local-dev
EOF
chown alice: /home/alice/.hermes/.env && chmod 644 /home/alice/.hermes/.env
cp /home/alice/.hermes/.env /tmp/env.orig

cat > /etc/systemd/system/hermes-dashboard-old.service <<'EOF'
[Service]
ExecStart=/usr/local/bin/hermes dashboard --host 0.0.0.0 --port 9119 --insecure
EOF
cat > /etc/systemd/system/hermes-gateway-old.service <<'EOF'
[Service]
User=alice
Environment=HOME=/home/alice
ExecStart=/usr/local/bin/hermes gateway
EOF
cat > /etc/systemd/system/ollama.service <<'EOF'
[Service]
Environment=OLLAMA_HOST=0.0.0.0:11434
ExecStart=/usr/local/bin/ollama serve
EOF
systemctl daemon-reload
systemctl start hermes-dashboard-old hermes-gateway-old ollama
LAST=/tmp/setup.txt; systemctl status --no-pager hermes-dashboard-old hermes-gateway-old ollama > /tmp/setup.txt 2>&1 || true
docker rm -f e2e-n8n >/dev/null 2>&1 || true
docker run -d --name e2e-n8n -p 5678:80 nginx:alpine >/dev/null
for p in 9119 8642 11434 5678; do wait_port $p; done

echo "== A1: check finds the problems =="
LAST=/tmp/check1.txt; set +e; "${AG[@]}" check > /tmp/check1.txt 2>&1; rc=$?; set -e
cat /tmp/check1.txt
[ "$rc" = 2 ] || fail "check should exit 2, got $rc"
grep -q "CRITICAL  Hermes web dashboard is open to the internet" /tmp/check1.txt || fail "dashboard"
grep -q "CRITICAL  Hermes API server is open" /tmp/check1.txt || fail "api"
grep -q "CRITICAL  Ollama API is open to the internet" /tmp/check1.txt || fail "ollama"
grep -q "n8n editor and webhooks is open to the internet through Docker" /tmp/check1.txt || fail "docker"
grep -q "Agent secrets file can be read by other users" /tmp/check1.txt || fail "env perms"
grep -q "The agent runs as root" /tmp/check1.txt || fail "root"

echo "== A2: verify from the network sees them open =="
LAST=/tmp/verify1.txt; set +e; "${AG[@]}" verify "$IP" --save /tmp/verify-before.json > /tmp/verify1.txt 2>&1; rc=$?; set -e; cat /tmp/verify1.txt
[ "$rc" = 1 ] || fail "verify before should fail"

echo "== A3: secure --apply =="
LAST=/tmp/secure.txt; "${AG[@]}" secure --apply --access ssh > /tmp/secure.txt 2>&1 || true; cat /tmp/secure.txt
grep -q "✔ Hermes web dashboard: listen on 127.0.0.1 only" /tmp/secure.txt || fail "dashboard fix"
grep -q "✔ Ollama API: listen on 127.0.0.1 only" /tmp/secure.txt || fail "ollama fix"
grep -q "✔ Hermes API server: localhost only" /tmp/secure.txt || fail "api fix"
grep -q "✔ Make /home/alice/.hermes/.env readable by its owner only" /tmp/secure.txt || fail "perms fix"
grep -q "✔ Turn on the firewall" /tmp/secure.txt || fail "firewall"
for p in 9119 8642 11434; do wait_port $p; done
for p in 9119 8642 11434; do
  [ "$(listens $p)" = "127.0.0.1:$p " ] || fail "port $p still listens on: $(listens $p)"
done
[ "$(stat -c %a /home/alice/.hermes/.env)" = 600 ] || fail "env mode"
grep -q "^API_SERVER_HOST=127.0.0.1$" /home/alice/.hermes/.env || fail "api host"
grep -Eq "^API_SERVER_KEY=[0-9a-f]{64}$" /home/alice/.hermes/.env || fail "api key"
ufw status | grep -q "Status: active" || fail "ufw not active"
ufw status | grep -q "^22/tcp" || fail "ssh not allowed"

echo "== A4: the owner fixes Docker, verify passes =="
docker rm -f e2e-n8n >/dev/null
LAST=/tmp/check2.txt; "${AG[@]}" check > /tmp/check2.txt 2>&1 || true
cat /tmp/check2.txt
grep -q "CRITICAL" /tmp/check2.txt && fail "critical left after secure"
LAST=/tmp/verify2.txt; "${AG[@]}" verify "$IP" --save /tmp/verify-after.json > /tmp/verify2.txt 2>&1 || fail "verify after"; cat /tmp/verify2.txt
"${AG[@]}" report --client "E2E" --provider "agent-guard CI" --verify /tmp/verify-after.json --out /tmp/agent-guard-report.html
grep -q "What was fixed" /tmp/agent-guard-report.html || fail "report"

echo "== A5: undo puts everything back =="
LAST=/tmp/undo.txt; "${AG[@]}" undo > /tmp/undo.txt 2>&1; cat /tmp/undo.txt
for p in 9119 11434; do wait_port $p; done
sleep 2
case "$(listens 9119)" in *0.0.0.0:9119*) ;; *) fail "dashboard not restored: $(listens 9119)";; esac
case "$(listens 11434)" in *0.0.0.0:11434*) ;; *) fail "ollama not restored: $(listens 11434)";; esac
cmp /tmp/env.orig /home/alice/.hermes/.env || fail ".env not restored"
[ "$(stat -c %a /home/alice/.hermes/.env)" = 644 ] || fail "mode not restored"
ufw status | grep -q "Status: inactive" || fail "ufw not restored"
[ ! -e /etc/systemd/system/ollama.service.d/agent-guard.conf ] || fail "drop-in left"

echo "== B: HTTPS login page =="
LAST=/tmp/secure-https.txt; "${AG[@]}" secure --apply --access https > /tmp/secure-https.txt 2>&1 || true; cat /tmp/secure-https.txt
grep -q "✔ HTTPS login page" /tmp/secure-https.txt || fail "https step"
code=$(curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1/)
[ "$code" = 401 ] || fail "login page without password gave $code"
pw=$(awk '/^Password:/{print $2}' /root/agent-guard-login.txt)
code=$(curl -sk -o /dev/null -w '%{http_code}' -u "admin:$pw" https://127.0.0.1/)
[ "$code" = 200 ] || fail "login page with password gave $code"
AGENT_GUARD_LOGIN="admin:$pw" "${AG[@]}" verify "$IP" --url "https://$IP/" || fail "verify https"
"${AG[@]}" undo
[ ! -e /etc/nginx/conf.d/agent-guard.conf ] || fail "nginx conf left"

echo "== C: install-hermes =="
systemctl stop hermes-dashboard-old hermes-gateway-old ollama
rm -rf /home/alice/.hermes   # only the new install should be judged below
cat > /tmp/fake-installer.sh <<'EOF'
mkdir -p ~/.local/bin ~/.hermes/hermes-agent
cp /usr/local/share/fake_agent.py ~/.local/bin/hermes && chmod 755 ~/.local/bin/hermes
printf 'API_SERVER_ENABLED=true\nAPI_SERVER_KEY=%s\n' "$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')" > ~/.hermes/.env
EOF
chmod 644 /tmp/fake-installer.sh
LAST=/tmp/install.txt; AGENT_GUARD_HERMES_INSTALLER=/tmp/fake-installer.sh "${AG[@]}" install-hermes --apply > /tmp/install.txt 2>&1; cat /tmp/install.txt
for p in 9119 8642; do wait_port $p; [ "$(listens $p)" = "127.0.0.1:$p " ] || fail "install: $p on $(listens $p)"; done
[ "$(ps -o user= -p "$(systemctl show -p MainPID --value hermes-dashboard)")" = hermes ] || fail "not running as hermes"
sudo -l -U hermes | grep -q "not allowed" || fail "hermes user has sudo"
LAST=/tmp/check3.txt; "${AG[@]}" check --baseline > /tmp/check3.txt 2>&1 || true
cat /tmp/check3.txt
grep -Eiq "^(CRITICAL|HIGH) .*(Hermes|agent)" /tmp/check3.txt && fail "install-hermes left a high risk"
echo
echo "ALL END-TO-END TESTS PASSED"
