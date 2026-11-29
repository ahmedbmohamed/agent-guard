#!/usr/bin/env python3
"""Stand-in for real agents in tests. Installed as `hermes` and `ollama`; the name decides the behaviour.

  hermes dashboard [--host H] [--port P] [--insecure]   -> HTTP server (default 127.0.0.1:9119)
  hermes gateway                                         -> API server from ~/.hermes/.env (API_SERVER_HOST/PORT)
  ollama serve                                           -> HTTP server on $OLLAMA_HOST (default 127.0.0.1:11434)
"""
import http.server
import os
import sys

name = os.path.basename(sys.argv[0])
args = sys.argv[1:]


def opt(flag, default):
    for i, a in enumerate(args):
        if a == flag and i + 1 < len(args):
            return args[i + 1]
        if a.startswith(flag + "="):
            return a.split("=", 1)[1]
    return default


if name == "ollama":
    host, _, port = os.environ.get("OLLAMA_HOST", "127.0.0.1:11434").rpartition(":")
    port = int(port)
elif args and args[0] == "dashboard":
    host, port = opt("--host", "127.0.0.1"), int(opt("--port", "9119"))
elif args and args[0] == "gateway":
    home = os.environ.get("HERMES_HOME") or os.path.join(os.path.expanduser("~"), ".hermes")
    env = {}
    with open(os.path.join(home, ".env")) as f:
        for line in f:
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.strip().split("=", 1)
                env[k] = v
    host, port = env.get("API_SERVER_HOST", "127.0.0.1"), int(env.get("API_SERVER_PORT", "8642"))
else:
    print("fake %s %s" % (name, " ".join(args)))
    sys.exit(0)


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"<title>fake agent</title>")

    def log_message(self, *a):
        pass


http.server.HTTPServer((host, port), Handler).serve_forever()
