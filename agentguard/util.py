"""Small helpers: running commands, reading .env and simple YAML, addresses."""
import os
import re
import shutil
import subprocess


def run(cmd, check=False, timeout=120, input=None):
    """Run a command (list). Returns (returncode, stdout, stderr). Never raises for a missing program."""
    if not shutil.which(cmd[0]) and not os.path.isabs(cmd[0]):
        return 127, "", "%s: not installed" % cmd[0]
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                           timeout=timeout, input=input)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 126, "", str(exc)
    if check and p.returncode != 0:
        raise RuntimeError("%s failed (%d): %s" % (" ".join(cmd), p.returncode, p.stderr.strip()[-400:]))
    return p.returncode, p.stdout, p.stderr


def out(cmd):
    return run(cmd)[1]


def have(prog):
    return shutil.which(prog) is not None


# ---------- .env files ----------
ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")


def _unquote(v):
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        return v[1:-1]
    v = re.sub(r"\s+#.*$", "", v)          # inline comment after an unquoted value
    return v


def parse_env(text):
    env = {}
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        m = ENV_LINE.match(line)
        if m:
            env[m.group(1)] = _unquote(m.group(2))
    return env


def set_env(text, key, value):
    """Set KEY=value in .env text: replace the existing line(s) or append. Keeps everything else."""
    lines = text.splitlines()
    done = False
    for i, line in enumerate(lines):
        m = ENV_LINE.match(line)
        if m and m.group(1) == key and not line.lstrip().startswith("#"):
            if done:
                lines[i] = "# " + line + "  # duplicate, disabled by agent-guard"
            else:
                lines[i] = "%s=%s" % (key, value)
                done = True
    if not done:
        lines.append("%s=%s" % (key, value))
    return "\n".join(lines) + "\n"


# ---------- tiny YAML reader (two levels, enough for a few Hermes settings) ----------
def yaml_get(text, section, key):
    """Value of `key` under top-level `section:` in simple block YAML, or None."""
    in_section = False
    section_indent = None
    for raw in text.splitlines():
        line = raw.split(" #")[0].rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        stripped = line.strip()
        if indent == 0:
            in_section = stripped.rstrip(":") == section and stripped.endswith(":")
            section_indent = None
            continue
        if in_section:
            if section_indent is None:
                section_indent = indent
            if indent == section_indent and ":" in stripped:
                k, _, v = stripped.partition(":")
                if k.strip() == key:
                    return _unquote(v.strip()) if v.strip() else None
    return None


def yaml_has(text, section, key):
    """True if `key:` appears anywhere inside the top-level `section:` block."""
    in_section = False
    for raw in text.splitlines():
        line = raw.split(" #")[0].rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not raw[:1].isspace():
            in_section = line.strip() == section + ":"
            continue
        if in_section and line.strip().split(":")[0].strip() == key:
            return True
    return False


# ---------- addresses ----------
def split_addr(addr):
    """'0.0.0.0:9119' / '[::]:9119' / '*:9119' / '127.0.0.1%lo:53' -> (host, port)."""
    host, _, port = addr.rpartition(":")
    host = host.strip("[]").split("%")[0]
    try:
        return host, int(port)
    except ValueError:
        return host, None


def is_loopback(host):
    return host.startswith("127.") or host in ("::1", "localhost")


def is_all_interfaces(host):
    return host in ("0.0.0.0", "::", "*", "")


def mode_str(mode):
    return oct(mode & 0o777)[2:].rjust(3, "0")
