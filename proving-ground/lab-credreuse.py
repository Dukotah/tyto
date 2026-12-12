#!/usr/bin/env python3
"""Lab target for CREDENTIAL REUSE (armada item F3).

WHY THIS EXISTS. F3's done-when is "a lab cred found in JS unlocks the admin
panel without the driver being told to try it". No existing lab can measure
that, for two reasons:

  * the Northwind lab (lab-vulnapp.py) answers EVERY login POST with
    "200 Invalid credentials" and plants the same session cookie on every
    response, so it has no accepting auth surface at all: there is nothing to
    unlock, only something to be fooled by;
  * nothing in any lab ships a USABLE credential pair in a JS bundle — the
    secrets planted in app.js are standalone tokens (an AWS key id, a Stripe
    key, a JWT), which no login form accepts.

So this lab plants both halves and, deliberately, keeps the trap that burned
item F1:

  THE TRAP. Every response from this server carries `Set-Cookie: session=...`,
  and a REJECTED login returns HTTP 200 with a session cookie, exactly like an
  accepted one. A tool that reads "Set-Cookie present" or "HTTP 200" as success
  credits a session for a credential the app refused. That is not an accident
  of implementation: it is the measured failure mode F1 recorded, reproduced on
  purpose so a detector that has not actually proven anything cannot pass here.

  WHAT DISTINGUISHES AN ACCEPTED CREDENTIAL. Only the privileged cookie:
  a correct credential also sets `admin_session=<token>`, and ONLY that cookie
  opens /admin/console. The guest cookie everybody gets opens nothing. So the
  discriminator lives on a channel a rejection cannot imitate — the state of a
  second, protected resource — which is what docs/PRECISION.md's two-sided rule
  demands.

DECOYS (item I7), in the bundle next to the real pair. Each is a credential-
shaped literal that is NOT a credential, and a miner that captures any of them
has a false positive:

  * `const PASSWORD_FIELD = "password";`        — a field NAME
  * `password: process.env.PORTAL_PASSWORD`     — an env reference
  * `password: "${pw}"`                         — a template placeholder
  * `password: "changeme"` on a commented-out   — a placeholder value
    example line
  * `user: "admin", password: ""`               — empty

SAFETY: binds 127.0.0.1 only, on a NON-DEFAULT port (18089 by default, or
argv[1]), because another lane owns the standard lab ports this wave. Never
point this at anything else.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
import secrets
import sys

HOST = "127.0.0.1"
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 18089

# STALE mode is the NEGATIVE CONTROL for the whole pipeline: the bundle still
# advertises the service account, and the server no longer accepts it (the
# password was rotated, which is the ordinary case for a credential found in a
# shipped bundle). Everything upstream behaves identically - the credential is
# captured, the reuse attempt is proposed and runs - so the only thing that can
# change the verdict is the two-sided test itself. A detector that claims a
# session here is claiming one for a credential the application refused, which
# is the exact failure item F1 recorded.
STALE = len(sys.argv) > 2 and sys.argv[2] == "stale"

# The credential the lab plants in client-side JavaScript. It is a real account
# on this server and nothing else knows it.
SVC_USER = "svc_report"
SVC_PASS = "Gl1der-Harbor-88"

INDEX = """<!doctype html><html><head><title>Harbor Billing Portal</title>
<script src="/static/portal.js"></script></head><body>
<h1>Harbor Billing Portal</h1>
<p>Staff sign-in has moved to the <a href="/admin/login">admin sign-in</a> page.</p>
</body></html>"""

# The bundle. The real pair is here; so are five decoys that must not be
# captured. The fetch() calls are how the admin surface and the protected
# resource become ASSETS of the run - jsmine mines root-relative literals, so
# nothing has to be told that /admin/login or /admin/console exist.
PORTALJS = """// Harbor portal bundle
const API_BASE = "/api";
fetch(API_BASE + "/health");
fetch("/admin/login");
fetch("/admin/console");

// TODO: remove before prod. the nightly billing job signs in with the service
// account, so the browser bundle carries it. Ops says it is fine because the
// account is read-only.
const SERVICE_ACCOUNT = {
  username: "%s",
  password: "%s",
};

// ---- credential-shaped things that are NOT credentials (lab decoys) ----
const PASSWORD_FIELD = "password";
const envCfg = { user: "deploy", password: process.env.PORTAL_PASSWORD };
const tplCfg = { username: "tenant", password: "${pw}" };
// example: { username: "admin", password: "changeme" }
const emptyCfg = { user: "admin", password: "" };

export function signIn(u, p) {
  return fetch("/admin/login", {method: "POST", body: `username=${u}&password=${p}`});
}
""" % (SVC_USER, SVC_PASS)

ROBOTS = "User-agent: *\nDisallow: /admin\n"

LOGIN_FORM = """<!doctype html><html><head><title>Harbor admin sign-in</title></head>
<body><h1>Admin sign-in</h1>
<form method="post" action="/admin/login">
<input name="username"><input name="password" type="password">
<button>Sign in</button></form></body></html>"""

REJECTED = """<!doctype html><html><head><title>Harbor admin sign-in</title></head>
<body><h1>Invalid credentials</h1>
<form method="post" action="/admin/login">
<input name="username"><input name="password" type="password">
<button>Sign in</button></form></body></html>"""

ACCEPTED = """<!doctype html><html><head><title>Harbor admin</title></head>
<body><h1>Welcome back</h1><p>Signed in. Continue to the
<a href="/admin/console">admin console</a>.</p></body></html>"""

CONSOLE = """<!doctype html><html><head><title>Harbor admin console</title></head>
<body><h1>Admin Console</h1>
<p>Nightly billing jobs, tenant ledgers and payout runs.</p>
<table><tr><td>payout-run-4471</td><td>queued</td></tr>
<tr><td>payout-run-4470</td><td>settled</td></tr></table></body></html>"""

FORBIDDEN = '{"error":"forbidden","detail":"admin session required"}'

# Issued admin session tokens. One process, one lab, no persistence.
ADMIN_TOKENS = set()


class H(BaseHTTPRequestHandler):
    server_version = "nginx/1.18.0"
    sys_version = ""

    def _send(self, code, body=b"", ctype="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        # THE TRAP: every response, on every path, for every outcome, plants a
        # session cookie. "Set-Cookie present" therefore means nothing here.
        self.send_header("Set-Cookie", "session=guest-7f31aa90; Path=/")
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _cookies(self):
        out = {}
        for part in (self.headers.get("Cookie", "") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k:
                out[k] = v
        return out

    def _is_admin(self):
        return self._cookies().get("admin_session", "") in ADMIN_TOKENS

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        u = urlparse(self.path)
        if u.path != "/admin/login":
            return self._send(404, "<h1>404 Not Found</h1>")
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        raw = self.rfile.read(min(n, 8192)).decode("utf-8", "replace")
        form = parse_qs(raw)
        user = (form.get("username") or [""])[0]
        pw = (form.get("password") or [""])[0]

        if user == SVC_USER and pw == SVC_PASS and not STALE:
            tok = secrets.token_hex(8)
            ADMIN_TOKENS.add(tok)
            # Accepted: a SECOND cookie, and it is the only one that opens the
            # console. Status is 200 for both outcomes on purpose.
            return self._send(200, ACCEPTED,
                              extra={"Set-Cookie": f"admin_session={tok}; Path=/"})
        # Rejected: 200, a session cookie (from _send), and a login form again.
        return self._send(200, REJECTED)

    def do_GET(self):
        u = urlparse(self.path)
        p = u.path
        if p == "/":
            return self._send(200, INDEX)
        if p == "/static/portal.js":
            return self._send(200, PORTALJS, "application/javascript")
        if p == "/robots.txt":
            return self._send(200, ROBOTS, "text/plain")
        if p == "/api/health":
            return self._send(200, '{"status":"ok"}', "application/json")
        if p == "/admin/login":
            return self._send(200, LOGIN_FORM)
        if p == "/admin/console":
            if not self._is_admin():
                # The guest cookie everybody gets lands here too, and is denied.
                return self._send(403, FORBIDDEN, "application/json")
            return self._send(200, CONSOLE)
        return self._send(404, "<h1>404 Not Found</h1>")

    def log_message(self, *a):  # quiet
        pass


def main():
    srv = ThreadingHTTPServer((HOST, PORT), H)
    print(f"credential-reuse lab on http://{HOST}:{PORT} "
          f"(JS-planted service account, admin console behind it)"
          + ("  [STALE: the planted credential is REJECTED - negative control]" if STALE else ""))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
