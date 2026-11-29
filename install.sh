#!/usr/bin/env bash
# Install agent-guard on this server (RHEL/Rocky/Alma 8+, Ubuntu 20.04+, Debian 11+).
#   sudo ./install.sh              install or upgrade
#   sudo ./install.sh --uninstall  remove the program (keeps /var/lib/agent-guard: results and backups)
# The program itself changes nothing until you run `agent-guard secure --apply`.
set -euo pipefail

PREFIX=/opt/agent-guard
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

[ "$(id -u)" -eq 0 ] || { echo "Run as root: sudo $0" >&2; exit 1; }

if [ "${1:-}" = "--uninstall" ]; then
  rm -f /usr/local/bin/agent-guard /usr/sbin/agent-guard
  rm -rf "$PREFIX"
  echo "Removed. Results and backups in /var/lib/agent-guard were kept."
  exit 0
fi

PY=$(command -v python3 || true)
[ -n "$PY" ] || { echo "python3 is required (dnf install python3 / apt install python3)" >&2; exit 1; }
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 6) else 1)' || { echo "Python 3.6 or newer is required" >&2; exit 1; }

install -d -m 755 "$PREFIX"
rm -rf "$PREFIX/agentguard"
cp -r "$SRC/agentguard" "$PREFIX/"
find "$PREFIX" -name '__pycache__' -prune -exec rm -rf {} +
cat > /usr/local/bin/agent-guard <<EOF
#!/bin/sh
# -I: never load code from the current folder or user site-packages (this runs as root)
exec $PY -I -c 'import sys; sys.path.insert(0, "$PREFIX"); from agentguard.cli import main; main()' "\$@"
EOF
chmod 755 /usr/local/bin/agent-guard
# sudo on RHEL does not search /usr/local/bin (secure_path), so also link it where sudo looks
ln -sf /usr/local/bin/agent-guard /usr/sbin/agent-guard
install -d -m 700 /var/lib/agent-guard

echo "Installed. Start with a read-only check:"
echo "  sudo agent-guard check"
