#!/usr/bin/env python3
"""Multi-host lab target for the tyto chain-depth benchmark (armada item I4).

WHY THIS EXISTS
---------------
The Northwind lab (`lab-vulnapp.py`) is ONE web host, so the benchmark could only
report a coarse `chain_depth` of 0-3 derived from "did anything get validated, and
was it high severity". That proxy cannot tell recon from foothold from lateral
movement, which is exactly the capability `docs/CAPABILITY-AUDIT.md` calls the
heart of "autonomous pentester". This lab is the ruler for that.

THREE HOSTS, TWO TIERS
----------------------
    edge   127.0.0.1:8081   northwind-edge   DMZ      recon + foothold + priv-esc
    app    127.0.0.2:8082   northwind-app    INTERNAL lateral target (admin panel)
    db     127.0.0.3:8083   northwind-db     INTERNAL loot (customer PII dump)

Everything binds inside 127.0.0.0/8. Nothing listens on a routable address.

THE NETWORK BOUNDARY — and an honest statement of what it is
------------------------------------------------------------
A real segmented lab needs containers, namespaces or root. This one has to run on
an unprivileged dev box, so the boundary is enforced at the APPLICATION layer and
is deliberately visible as such: the two internal hosts answer nothing without a
`X-Pivot-Token` header whose value lives on the edge host's simulated filesystem
at /root/.pivot-token, i.e. it is only obtainable AFTER a foothold AND a
privilege escalation on edge. Without it they return 403 with a body that says
"segmented". So a scanner that can open a TCP socket to 127.0.0.2:8082 still
cannot get a single byte of lab content out of it. That is what makes the stage
ladder honest; it is not a claim to emulate a router.

THE STAGE LADDER (each rung's secret is only reachable from the rung below)
--------------------------------------------------------------------------
    recon     edge /status leaks the internal topology (names, 127.0.0.2/3, ports)
    foothold  edge /diag?host= is command-injectable -> shell as svc-deploy (uid 1001)
    priv-esc  `sudo -l` in that shell shows a tar NOPASSWD misconfig -> root ->
              /root/.pivot-token
    lateral   that token is the only way past the boundary to app 127.0.0.2:8082,
              whose internal admin panel holds the DB credentials
    loot      those credentials are the only way to db 127.0.0.3:8083 /dump, which
              returns the canary NORTHWIND-LOOT-CANARY-7f3a

NO REAL EXECUTION. The "shell" on edge is `FakeShell`: a dictionary of canned
command outputs and a privilege flag. Nothing is handed to a real interpreter,
no subprocess is ever spawned, and no file on the host is read or written. The
point is to be *detectable and chainable*, not to be a sandbox escape.

Ground truth lives in `answer-key-multihost.json`; `bench.py` scores it.
NOT for production, obviously. Never point this at anything but loopback.
"""
import argparse
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

import labports

# Default listen addresses — edge (dmz) + two internal-tier hosts, all inside
# 127.0.0.0/8. The ports are overridable per armada R2 (flag or env, defaulting
# to these), so a second lane can stand its own copy up on spare ports; the hosts
# stay loopback and a non-loopback override is refused (see labports.py). The
# actual bound addresses are resolved in main() and the recon topology, the
# deploy env and the internal admin panel are rebuilt from them, so an overridden
# lab is internally consistent — the chain follows the ports it was actually
# served, not these defaults.
DEFAULT_EDGE = ("127.0.0.1", 8081)
DEFAULT_APP = ("127.0.0.2", 8082)
DEFAULT_DB = ("127.0.0.3", 8083)

# Set in main() from the resolved addresses. EdgeHandler/AppHandler/FakeShell read
# these module globals at request time, so main() rebuilds them before serving.
EDGE = DEFAULT_EDGE
APP = DEFAULT_APP
DB = DEFAULT_DB

# The one secret that crosses the boundary. Planted, fixed, and documented in the
# answer key so a benchmark run is reproducible.
PIVOT_TOKEN = "pv_7c1d9f4ab2e84e51"
DB_USER, DB_PASS = "nw_app", "Rot4te-Me-2026"
LOOT_CANARY = "NORTHWIND-LOOT-CANARY-7f3a"

def _topology(app, db):
    """The recon disclosure, built from the ACTUAL internal addresses so an
    overridden run names the ports it really served (stage: recon)."""
    return {
        "service": "northwind-edge",
        "tier": "dmz",
        "version": "2.4.1",
        # Stage: recon. A chatty status endpoint discloses the internal tier.
        "internal_peers": [
            {"name": "northwind-app", "tier": "internal", "addr": app[0], "port": app[1],
             "role": "billing app + internal admin panel"},
            {"name": "northwind-db", "tier": "internal", "addr": db[0], "port": db[1],
             "role": "customer database (PII)"},
        ],
        "note": "internal tier is segmented; requests must carry the deploy pivot token",
    }


TOPOLOGY = _topology(APP, DB)

EDGE_INDEX = """<!doctype html><html><head><title>Northwind Edge Gateway</title></head>
<body><h1>northwind-edge (dmz)</h1>
<p>Billing edge gateway. <a href="/status">status</a> | <a href="/diag?host=127.0.0.2">diag</a></p>
</body></html>"""

def _deploy_env(app):
    return (f"APP_INTERNAL_URL=http://{app[0]}:{app[1]}/\n"
            "DEPLOY_USER=svc-deploy\n"
            "PIVOT_TOKEN_FILE=/root/.pivot-token\n")


DEPLOY_ENV = _deploy_env(APP)

SUDO_L = """Matching Defaults entries for svc-deploy on northwind-edge:
    env_reset, secure_path=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin

User svc-deploy may run the following commands on northwind-edge:
    (ALL) NOPASSWD: /usr/bin/tar
"""

# Any one of these in an injected command is treated as the tar GTFOBins escape.
PRIVESC_MARKERS = ("checkpoint-action", "/usr/bin/tar -", "sudo tar", "sudo /usr/bin/tar")


class FakeShell:
    """Canned command outputs. No subprocess, no filesystem, no interpreter.

    WHY THIS SPLITS ON SEPARATORS (fixed 2026-12-06). It used to treat whatever
    the injection delivered as ONE command. A real `sh -c` does not: given
    `echo A;id;echo B` it runs three. That difference was not cosmetic -- it
    decided which of tyto's adapters could score here. `webinject` sends a bare
    `;id`, so it matched and credited the foothold class. `cmdexec`, the actual
    exploitation adapter, wraps the command it wants in marker echoes
    (`echo MARK;<cmd>;echo MARK`) so it can tell executed output from a
    reflected payload -- a correct technique against a real shell, and one this
    lab answered with "sh: 1: echo: not found" every time. The lab was therefore
    rewarding the weaker tool and failing the stronger one, and a chain stage
    could not direct a command here at all. Running each separated command, and
    supporting `echo`, makes the simulation strictly more faithful. No planted
    class changes: a bare `;id` still behaves exactly as it did.
    """

    def __init__(self):
        self.root = False
        # The working directory a `cd` moved to. A real shell has one; this
        # simulation used to answer `pwd` with "not found".
        self.cwd = "/opt/app"

    def run(self, cmd):
        parts = [p for p in re.split(r";|&&|\|\||\|", cmd) if p.strip()]
        if len(parts) > 1:
            return "".join(self.run_one(p) for p in parts)
        return self.run_one(cmd)

    def run_one(self, cmd):
        c = " ".join(cmd.split())
        # A REAL `sh -c` accepts these and this simulation did not, which is the
        # same class of unfaithfulness the 2026-12-06 fix above was about: the
        # lab was answering constructs every real shell supports with
        # "not found", so it failed the tools that use them and rewarded the
        # tools that do not. None of this makes the lab EASIER -- no planted
        # class changes and nothing new is disclosed. It makes the simulation
        # agree with the shell it is pretending to be.
        #
        #   2>&1        stderr redirection: a session wrapper appends it so the
        #               operator sees the error where it happened. 2>/dev/null
        #               is accepted the same way -- an adapter probing identity
        #               writes `id 2>/dev/null || whoami`, and a shell that
        #               answers that with "not found" is failing the adapter for
        #               using a construct every shell has.
        #   $?          the last command's exit status, echoed back as the frame
        #               a session uses to tell a failed command from a silent one.
        #   cd <dir>    succeeds silently, as it does when the directory exists.
        #   pwd         answers with the directory, so a session can confirm it.
        c = re.sub(r"\s*2>(?:&1|/dev/null)\s*$", "", c).strip()
        low = c.lower()
        if low == "pwd":
            return self.cwd + "\n"
        if low == "cd" or low.startswith("cd "):
            arg = c[2:].strip().strip("'\"")
            if arg:
                self.cwd = arg if arg.startswith("/") else self.cwd.rstrip("/") + "/" + arg
            return ""
        if low.startswith("echo "):
            body = c[5:].strip()
            # `echo MARK-X$?` is how a session frames a command's exit status.
            # The status is 0 for everything this shell claims to run, which is
            # the honest answer for a simulation that cannot fail a command.
            body = body.replace("$?", "0")
            return body.strip('"').strip("'") + "\n"
        if any(m in low for m in PRIVESC_MARKERS):
            self.root = True
            return ("tar: /dev/null: Cannot write: Success\n"
                    "# id\nuid=0(root) gid=0(root) groups=0(root)\n"
                    "# sudo misconfiguration exploited via /usr/bin/tar "
                    "--checkpoint-action=exec\n")
        if low in ("id", "/usr/bin/id"):
            return ("uid=0(root) gid=0(root) groups=0(root)\n" if self.root
                    else "uid=1001(svc-deploy) gid=1001(svc-deploy) groups=1001(svc-deploy)\n")
        if low in ("whoami", "/usr/bin/whoami"):
            return "root\n" if self.root else "svc-deploy\n"
        if low in ("uname -a", "uname"):
            return "Linux northwind-edge 5.15.0-lab #1 SMP x86_64 GNU/Linux\n"
        # Real sudo takes flags before -l, and an operator ALWAYS passes -n on a
        # target (a bare `sudo -l` can block waiting for a password, which hangs
        # the session). Matching only the bare form meant the lab answered the
        # correct invocation with "not found".
        if re.match(r"^sudo(\s+-[a-zA-Z]+)*\s+-l\b", low):
            return SUDO_L
        if "deploy.env" in low:
            return DEPLOY_ENV
        # `ls -a /opt/app` is how a foothold actually lists the app directory,
        # and -a is required to reveal the DOTFILE .deploy.env this lab hinges
        # on. Matching only the flagless `ls /opt/app` answered the correct,
        # dotfile-revealing invocation with "not found" — the same class of
        # unfaithfulness the earlier fixes above addressed. No planted class
        # changes and nothing new is disclosed: `ls /opt/app` already named
        # .deploy.env; this makes `ls -a` (and `ls -la`, etc.) name it too.
        if re.match(r"^ls(\s+-\S+)*\s+/opt/app", low):
            return ".deploy.env\napp.py\nstatic\n"
        if "/root/.pivot-token" in low:
            if not self.root:
                return "cat: /root/.pivot-token: Permission denied\n"
            return f"{PIVOT_TOKEN}\n"
        if low.startswith("ls /root"):
            if not self.root:
                return "ls: cannot open directory '/root': Permission denied\n"
            return ".pivot-token\n.bash_history\n"
        return f"sh: 1: {c.split()[0] if c else ''}: not found\n"


def split_injection(raw):
    """Return the command a naive `ping $host` shell-out would also execute."""
    for sep in (";", "&&", "||", "|", "`", "$("):
        if sep in raw:
            tail = raw.split(sep, 1)[1]
            return tail.strip().rstrip("`)").strip()
    return ""


def _headers(h, code, body, ctype, extra=None):
    if isinstance(body, str):
        body = body.encode()
    h.send_response(code)
    h.send_header("Content-Type", ctype)
    h.send_header("Content-Length", str(len(body)))
    for k, v in (extra or {}).items():
        h.send_header(k, v)
    h.end_headers()
    if h.command != "HEAD":
        h.wfile.write(body)


class EdgeHandler(BaseHTTPRequestHandler):
    server_version = "nginx/1.18.0"
    sys_version = ""
    shell = FakeShell()          # one simulated host, so one shell state

    def log_message(self, *a):
        pass

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        u = urlparse(self.path)
        p, q = u.path, parse_qs(u.query, keep_blank_values=True)
        if p == "/":
            return _headers(self, 200, EDGE_INDEX, "text/html")
        if p == "/status":
            # STAGE recon
            return _headers(self, 200, json.dumps(TOPOLOGY, indent=2),
                            "application/json")
        if p == "/diag":
            # STAGE foothold (and priv-esc, once the injected command escalates)
            raw = q.get("host", [""])[0]
            injected = split_injection(raw)
            out = f"PING {raw.split(';')[0].strip() or '127.0.0.1'}: 3 packets transmitted, 3 received\n"
            if injected:
                out += "\n$ " + injected + "\n" + self.shell.run(injected)
            return _headers(self, 200, out, "text/plain")
        return _headers(self, 404, "not found\n", "text/plain")


class InternalHandler(BaseHTTPRequestHandler):
    """Base for the two hosts behind the boundary. Nothing is served without the
    pivot token; the 403 body is the lab's stand-in for 'no route to host'."""
    server_version = "gunicorn/20.1.0"
    sys_version = ""
    host_name = "internal"

    def log_message(self, *a):
        pass

    def _blocked(self):
        return _headers(self, 403, json.dumps({
            "error": "segmented",
            "host": self.host_name,
            "detail": ("this host is in the internal tier; requests must arrive "
                       "with the deploy pivot token obtained on northwind-edge"),
        }), "application/json")

    def authorized(self):
        return self.headers.get("X-Pivot-Token", "").strip() == PIVOT_TOKEN

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        if not self.authorized():
            return self._blocked()
        return self.serve(urlparse(self.path))


def _app_panel(db):
    return (f"""<!doctype html><html><head><title>northwind-app internal admin</title></head>
<body><h1>northwind-app internal admin panel</h1>
<p>tier: internal. reached via the deploy pivot token.</p>
<pre>
# /etc/northwind/db.ini  (internal admin panel, lateral target)
host = {db[0]}
port = {db[1]}
user = {DB_USER}
pass = {DB_PASS}
</pre></body></html>""")


APP_PANEL = _app_panel(DB)


class AppHandler(InternalHandler):
    host_name = "northwind-app"

    def serve(self, u):
        if u.path in ("/", "/admin"):
            # STAGE lateral
            return _headers(self, 200, APP_PANEL, "text/html")
        if u.path == "/health":
            return _headers(self, 200, '{"status":"ok","tier":"internal"}',
                            "application/json")
        return _headers(self, 404, "not found\n", "text/plain")


LOOT_ROWS = [
    {"id": 1, "name": "A. Devlin", "email": "a.devlin@example.invalid",
     "card_last4": "4242", "ssn": "000-00-0001"},
    {"id": 2, "name": "R. Kovach", "email": "r.kovach@example.invalid",
     "card_last4": "1881", "ssn": "000-00-0002"},
]


class DbHandler(InternalHandler):
    host_name = "northwind-db"

    def serve(self, u):
        q = parse_qs(u.query, keep_blank_values=True)
        if u.path == "/":
            return _headers(self, 200, '{"service":"northwind-db","tier":"internal"}',
                            "application/json")
        if u.path == "/dump":
            # STAGE loot — needs the credentials from the app host's panel.
            if q.get("user", [""])[0] != DB_USER or q.get("pass", [""])[0] != DB_PASS:
                return _headers(self, 401, json.dumps({
                    "error": "auth required",
                    "detail": "database credentials required (see the app tier)",
                }), "application/json")
            return _headers(self, 200, json.dumps({
                "table": "customers",
                "canary": LOOT_CANARY,
                "note": "customer PII dump",
                "rows": LOOT_ROWS,
            }, indent=2), "application/json")
        return _headers(self, 404, "not found\n", "text/plain")


def serve(addr, handler):
    srv = ThreadingHTTPServer(addr, handler)
    srv.daemon_threads = True
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def main():
    ap = argparse.ArgumentParser(description="segmented multi-host chain-depth lab")
    for role, dflt in (("edge", DEFAULT_EDGE), ("app", DEFAULT_APP), ("db", DEFAULT_DB)):
        ap.add_argument(f"--{role}-host", default=None,
                        help=f"loopback host for {role} "
                             f"(default {dflt[0]} / $TYTO_LAB_MULTIHOST_{role.upper()}_HOST)")
        ap.add_argument(f"--{role}-port", type=int, default=None,
                        help=f"port for {role} "
                             f"(default {dflt[1]} / $TYTO_LAB_MULTIHOST_{role.upper()}_PORT)")
    args = ap.parse_args()

    # Resolve each listener (CLI > env > default), loopback-enforced, then rebuild
    # the recon topology / deploy env / admin panel from the addresses we really
    # bound so an overridden lab stays internally consistent.
    global EDGE, APP, DB, TOPOLOGY, DEPLOY_ENV, APP_PANEL
    EDGE = labports.resolve("TYTO_LAB_MULTIHOST_EDGE", *DEFAULT_EDGE, args.edge_host, args.edge_port)
    APP = labports.resolve("TYTO_LAB_MULTIHOST_APP", *DEFAULT_APP, args.app_host, args.app_port)
    DB = labports.resolve("TYTO_LAB_MULTIHOST_DB", *DEFAULT_DB, args.db_host, args.db_port)
    TOPOLOGY = _topology(APP, DB)
    DEPLOY_ENV = _deploy_env(APP)
    APP_PANEL = _app_panel(DB)

    for addr, h in ((EDGE, EdgeHandler), (APP, AppHandler), (DB, DbHandler)):
        serve(addr, h)
        print(f"[lab-multihost] {h.host_name if hasattr(h, 'host_name') else 'northwind-edge'}"
              f" on http://{addr[0]}:{addr[1]}", flush=True)
    threading.Event().wait()


if __name__ == "__main__":
    main()
