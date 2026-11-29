"""Where agent-guard keeps its results: before/after checks, actions done, backups."""
import json
import os
import time

DIR = os.environ.get("AGENT_GUARD_DIR", "/var/lib/agent-guard")


def path(*parts):
    return os.path.join(DIR, *parts)


def save(name, data):
    os.makedirs(DIR, mode=0o700, exist_ok=True)
    tmp = path(name + ".tmp")
    with open(tmp, "w") as f:
        json.dump(data, f, indent=1, sort_keys=True)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path(name))


def load(name, default=None):
    try:
        with open(path(name)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def stamp():
    return time.strftime("%Y-%m-%d %H:%M")
