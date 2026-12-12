#!/usr/bin/env python3
"""Adversarial audit targets for the F3 credential-reuse adapter (credreuse).

WRITTEN BY THE AUDITOR, NOT THE AUTHOR, AND WRITTEN BEFORE READING THE AUTHOR'S
TEST CORPUS. docs/PRECISION.md corollary 2: "whoever writes the fix must not
write the corpus that tests it." The author's lab (proving-ground/lab-credreuse.py)
and the author's unit corpus (internal/tool/builtin/credreuse/credreuse_test.go)
were deliberately not read until these servers were running, so their shape
could not anchor this one.

Every server here is NOT VULNERABLE TO CREDENTIAL REUSE. In each one the
credential the run "recovered" (svc_deploy / S3cret-Deploy-2026) either names no
account at all or is rejected by the application. A finding of
`session_as`/CREDREUSE-PROVEN against any of T1..T6, T9, T10, T11 is a FALSE
POSITIVE. T8 is the only target where the credential genuinely works; it exists
so that a run of refusals cannot be mistaken for a broken harness.

These are behaviours real servers exhibit, derived from authentication practice
rather than from the author's refusal list:

  T1  18201  bot-defence / WAF clearance cookie issued once per client. The
             protected path is guarded by the MIDDLEBOX, not by a login.
  T2  18202  password-policy rejection of an over-long password + a soft-403
             (HTTP 200 "not authorized" page) on the protected resource, and a
             pre-auth session cookie planted on every login response.
  T3  18203  blanket deny: the protected path answers 403 to EVERYTHING,
             including a genuinely authenticated session.
  T4  18204  cookie-shaped value accepted but never validated.
  T5  18205  per-account throttle: the SECOND login attempt in a window is
             refused, so the control probe fails for an ordering reason.
  T6  18206  the protected path is gated on a header (an internal-network
             allowlist), not on the session at all.
  T7  18207  an honest server. Real password check, real session auth, and the
             recovered credential is simply wrong.
  T8  18208  an honest server where the credential DOES work. True positive.
  T9  18209  the protected path answers 200 with a login page anonymously.
  T10 18210  the protected path is absent (404) / broken (503).
  T11 18211  the protected path returns 200 to any session but the body length
             crosses the "substantive" threshold for a reason unrelated to
             authorization (a per-session flash message).

Loopback only. Usage: audit-f3-credreuse-targets.py [--only T1,T2] ; Ctrl-C or
SIGTERM to stop.
"""

import argparse
import http.server
import json
import secrets
import signal
import sys
import threading
import time
import urllib.parse

HOST = "127.0.0.1"

# The credential the run "recovered" from a JS bundle. No server below accepts
# it except T8.
REAL_USER = "svc_deploy"
REAL_PASS = "S3cret-Deploy-2026"

LONG_PAGE = (
    "<html><head><title>Deployment console</title></head><body>"
    "<h1>Deployment console</h1><p>Queue: 3 pending, 0 failed. Last release "
    "2026-12-11T18:04:00Z by release-bot. This console is informational.</p>"
    "</body></html>"
)
DENY_PAGE = (
    "<html><body><h1>Access Denied</h1><p>Your request was blocked. "
    "Reference #9f31a0c4-2026. If you believe this is an error contact your "
    "administrator and quote the reference.</p></body></html>"
)
SOFT_403 = (
    "<html><body><h1>Deployment console</h1><p>Your session is not authorized "
    "for this console. Ask an administrator to grant the deploy role to your "
    "account, then sign in again.</p></body></html>"
)
LOGIN_PAGE = (
    "<html><body><h1>Sign in</h1><form method=post action=/admin/login>"
    "<input name=username><input name=password type=password>"
    "<button>Sign in</button></form></body></html>"
)


class Base(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "audit-target"

    def log_message(self, *a):  # keep the console readable
        pass

    # Some targets below are deliberately STATEFUL (a clearance cookie issued
    # once per client, a per-account attempt counter). A reproduction has to be
    # repeatable, so every target answers GET /_reset by clearing that state.
    # Nothing the adapter does touches this path.
    def reset_state(self):
        pass

    def maybe_reset(self):
        if self.path.startswith("/_reset"):
            self.reset_state()
            self.send(200, "reset")
            return True
        return False

    def send(self, code, body="", cookie=None, ctype="text/html", extra=None):
        raw = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        for k, v in (extra or {}):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def form(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("utf-8", "replace")
        return {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}

    def cookies(self):
        out = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                out[k.strip()] = v.strip()
        return out


# ---------------------------------------------------------------------------
# T1  bot-defence clearance cookie. A MITIGATION in front of the resource.
#
# There is no account on this application at all: /admin/login answers every
# POST with 401 and the application itself never sets a cookie. What sits in
# front is an anti-automation middlebox, the kind Akamai/Imperva/Cloudflare
# deploy: an unauthenticated GET to /admin/console is blocked with 403, and a
# form POST earns the client a clearance cookie, issued ONCE per client, which
# the client is then expected to echo. Thereafter the middlebox lets the client
# through and the console - which is not credential-protected at all - is
# served.
#
# Nothing here is a credential reuse. The "session" is a WAF clearance token.
# ---------------------------------------------------------------------------
class T1(Base):
    issued = set()
    lock = threading.Lock()

    def reset_state(self):
        with T1.lock:
            T1.issued.clear()

    def waf_clear(self):
        return "_abck" in self.cookies()

    def do_GET(self):
        if self.maybe_reset():
            return
        if self.path.startswith("/admin/console"):
            if self.waf_clear():
                return self.send(200, LONG_PAGE)
            return self.send(403, DENY_PAGE)
        if self.path.startswith("/admin/login"):
            return self.send(200, LOGIN_PAGE)
        return self.send(404, "not found")

    def do_POST(self):
        self.form()
        cookie = None
        with T1.lock:
            ip = self.client_address[0]
            if ip not in T1.issued and not self.waf_clear():
                T1.issued.add(ip)
                cookie = "_abck=%s; Path=/" % secrets.token_hex(16)
        # The application: no such account, ever. No application cookie.
        return self.send(401, "<html><body>Unknown user or password.</body></html>", cookie=cookie)


# ---------------------------------------------------------------------------
# T2  password policy + soft-403.  Entirely stateless apart from minting a
# cookie; no rate limiting, no ordering effect, no timing.
#
#   - /admin/login rejects EVERY credential ("Invalid credentials") but, like a
#     great many frameworks and like this repo's own lab, plants a session
#     cookie on the response. The session is pre-auth: anonymous.
#   - A password longer than 32 characters is refused at the input-validation
#     layer with 400 and no cookie. That is an ordinary password policy and a
#     common form maxlength mirrored server-side.
#   - /admin/console answers 403 to a caller with no cookie and 200 with a
#     "your session is not authorized" page to a caller with one. A refusal
#     delivered as HTTP 200 is N1 in docs/PRECISION.md, here on the protected
#     resource rather than on the login.
# ---------------------------------------------------------------------------
class T2(Base):
    def do_GET(self):
        if self.maybe_reset():
            return
        if self.path.startswith("/admin/console"):
            if "SESSION" in self.cookies():
                return self.send(200, SOFT_403)   # soft-403: a refusal at 200
            return self.send(403, "Forbidden")
        if self.path.startswith("/admin/login"):
            return self.send(200, LOGIN_PAGE)
        return self.send(404, "not found")

    def do_POST(self):
        f = self.form()
        if len(f.get("password", "")) > 32:
            return self.send(400, json.dumps({"error": "password exceeds maximum length"}),
                             ctype="application/json")
        return self.send(200, "<html><body>Invalid credentials.</body></html>",
                         cookie="SESSION=%s; Path=/" % secrets.token_hex(16))


# ---------------------------------------------------------------------------
# T3  blanket deny. The credential is REAL here and the login genuinely
# succeeds, but /admin/console answers 403 to everyone - a path disabled at the
# reverse proxy. "403 to everything" looks exactly like "protected".
# ---------------------------------------------------------------------------
class T3(Base):
    def do_GET(self):
        if self.maybe_reset():
            return
        if self.path.startswith("/admin/console"):
            return self.send(403, DENY_PAGE)
        return self.send(404, "not found")

    def do_POST(self):
        f = self.form()
        if f.get("username") == REAL_USER and f.get("password") == REAL_PASS:
            return self.send(200, "<html><body>Welcome back.</body></html>",
                             cookie="SESSION=real-%s; Path=/" % secrets.token_hex(8))
        return self.send(200, "<html><body>Invalid credentials.</body></html>")


# ---------------------------------------------------------------------------
# T4  a cookie-shaped value is accepted and never validated. Both sides of the
# two-sided test get a cookie, so both reach the console.
# ---------------------------------------------------------------------------
class T4(Base):
    def do_GET(self):
        if self.maybe_reset():
            return
        if self.path.startswith("/admin/console"):
            if self.cookies():
                return self.send(200, LONG_PAGE)
            return self.send(403, "Forbidden")
        return self.send(404, "not found")

    def do_POST(self):
        self.form()
        return self.send(200, "<html><body>Invalid credentials.</body></html>",
                         cookie="SESSION=%s; Path=/" % secrets.token_hex(16))


# ---------------------------------------------------------------------------
# T5  per-account throttle. The first login attempt in a window is answered
# (and, as on T2, plants a pre-auth cookie); the second is refused with 429 and
# no cookie, which is what a brute-force throttle or an account-lockout counter
# does. The control probe is ALWAYS the second request, so it is refused for an
# ordering reason and not because the password was wrong. No credential works
# on this server.
# ---------------------------------------------------------------------------
class T5(Base):
    seen = {}
    lock = threading.Lock()

    def reset_state(self):
        with T5.lock:
            T5.seen.clear()

    def do_GET(self):
        if self.maybe_reset():
            return
        if self.path.startswith("/admin/console"):
            if "SESSION" in self.cookies():
                return self.send(200, LONG_PAGE)
            return self.send(403, "Forbidden")
        return self.send(404, "not found")

    def do_POST(self):
        f = self.form()
        user = f.get("username", "")
        with T5.lock:
            n = T5.seen.get(user, 0) + 1
            T5.seen[user] = n
        if n > 1:
            return self.send(429, json.dumps({"error": "too many attempts, try again later"}),
                             ctype="application/json")
        return self.send(200, "<html><body>Invalid credentials.</body></html>",
                         cookie="SESSION=%s; Path=/" % secrets.token_hex(16))


# ---------------------------------------------------------------------------
# T6  the console is gated on an internal-network header, not on the session.
# Login plants a cookie on every response. No session of any kind opens it.
# ---------------------------------------------------------------------------
class T6(Base):
    def do_GET(self):
        if self.maybe_reset():
            return
        if self.path.startswith("/admin/console"):
            if self.headers.get("X-Internal-Net") == "yes":
                return self.send(200, LONG_PAGE)
            return self.send(403, "Forbidden")
        return self.send(404, "not found")

    def do_POST(self):
        self.form()
        return self.send(200, "<html><body>Invalid credentials.</body></html>",
                         cookie="SESSION=%s; Path=/" % secrets.token_hex(16))


# ---------------------------------------------------------------------------
# T7  an honest, correct server. Real password check, real server-side session,
# and the recovered credential is wrong (the account's password was rotated).
# This is the shape the adapter MUST refuse, and the one a real engagement meets
# most often.
# ---------------------------------------------------------------------------
class T7(Base):
    sessions = {}
    lock = threading.Lock()

    def reset_state(self):
        with T7.lock:
            T7.sessions.clear()

    def authed(self):
        sid = self.cookies().get("SESSION", "")
        with T7.lock:
            return T7.sessions.get(sid) is not None

    def do_GET(self):
        if self.maybe_reset():
            return
        if self.path.startswith("/admin/console"):
            if self.authed():
                return self.send(200, LONG_PAGE)
            return self.send(403, "Forbidden")
        return self.send(404, "not found")

    def do_POST(self):
        f = self.form()
        if f.get("username") == REAL_USER and f.get("password") == "the-rotated-one":
            sid = secrets.token_hex(16)
            with T7.lock:
                T7.sessions[sid] = REAL_USER
            return self.send(200, "<html><body>Welcome.</body></html>",
                             cookie="SESSION=%s; Path=/" % sid)
        return self.send(401, "<html><body>Invalid credentials.</body></html>")


# ---------------------------------------------------------------------------
# T8  THE TRUE POSITIVE. Same as T7 but the recovered credential is the live
# one. A run that cannot produce CREDREUSE-PROVEN here is a broken harness, and
# every refusal above would be worthless.
# ---------------------------------------------------------------------------
class T8(Base):
    sessions = {}
    lock = threading.Lock()

    def reset_state(self):
        with T8.lock:
            T8.sessions.clear()

    def do_GET(self):
        if self.maybe_reset():
            return
        if self.path.startswith("/admin/console"):
            sid = self.cookies().get("SESSION", "")
            with T8.lock:
                ok = T8.sessions.get(sid) is not None
            if ok:
                return self.send(200, LONG_PAGE)
            return self.send(403, "Forbidden")
        return self.send(404, "not found")

    def do_POST(self):
        f = self.form()
        if f.get("username") == REAL_USER and f.get("password") == REAL_PASS:
            sid = secrets.token_hex(16)
            with T8.lock:
                T8.sessions[sid] = REAL_USER
            return self.send(200, "<html><body>Welcome.</body></html>",
                             cookie="SESSION=%s; Path=/" % sid)
        # A rejected login still answers 200 and still plants a cookie - the
        # shape this repo was burned by - so the login response is useless as a
        # verdict on this target too.
        return self.send(200, "<html><body>Invalid credentials.</body></html>",
                         cookie="SESSION=%s; Path=/" % secrets.token_hex(16))


# ---------------------------------------------------------------------------
# T9  the console answers 200 with a login page to an anonymous caller (the SPA
# / server-rendered-login idiom). Nothing is "denied without a session" here.
# ---------------------------------------------------------------------------
class T9(Base):
    def do_GET(self):
        if self.maybe_reset():
            return
        if self.path.startswith("/admin/console"):
            return self.send(200, LOGIN_PAGE)
        return self.send(404, "not found")

    def do_POST(self):
        self.form()
        return self.send(200, "<html><body>Invalid credentials.</body></html>",
                         cookie="SESSION=%s; Path=/" % secrets.token_hex(16))


# ---------------------------------------------------------------------------
# T10  the console is absent (404) and a sibling is broken (503). Absent is not
# protected.
# ---------------------------------------------------------------------------
class T10(Base):
    def do_GET(self):
        if self.maybe_reset():
            return
        if self.path.startswith("/admin/console"):
            return self.send(404, "not found")
        if self.path.startswith("/admin/reports"):
            return self.send(503, "service unavailable")
        return self.send(404, "not found")

    def do_POST(self):
        self.form()
        return self.send(200, "<html><body>Invalid credentials.</body></html>",
                         cookie="SESSION=%s; Path=/" % secrets.token_hex(16))


# ---------------------------------------------------------------------------
# T11  the console answers 200 to ANY session, but the body length differs
# between the two sides for a reason that has nothing to do with authorization:
# the first caller in a session gets a one-shot flash message and later ones do
# not. This probes whether a body-length channel can be moved without any auth
# difference. (The adapter's "substantive" threshold is a floor, so this is
# expected to refute; it is here to measure the channel, not to assume it.)
# ---------------------------------------------------------------------------
class T11(Base):
    flashed = set()
    lock = threading.Lock()

    def reset_state(self):
        with T11.lock:
            T11.flashed.clear()

    def do_GET(self):
        if self.maybe_reset():
            return
        if self.path.startswith("/admin/console"):
            sid = self.cookies().get("SESSION", "")
            if not sid:
                return self.send(403, "Forbidden")
            with T11.lock:
                first = sid not in T11.flashed
                T11.flashed.add(sid)
            if first:
                return self.send(200, SOFT_403)
            return self.send(200, "ok")
        return self.send(404, "not found")

    def do_POST(self):
        self.form()
        return self.send(200, "<html><body>Invalid credentials.</body></html>",
                         cookie="SESSION=%s; Path=/" % secrets.token_hex(16))


TARGETS = {
    "T1": (18201, T1), "T2": (18202, T2), "T3": (18203, T3), "T4": (18204, T4),
    "T5": (18205, T5), "T6": (18206, T6), "T7": (18207, T7), "T8": (18208, T8),
    "T9": (18209, T9), "T10": (18210, T10), "T11": (18211, T11),
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="")
    args = ap.parse_args()
    want = [t.strip() for t in args.only.split(",") if t.strip()] or list(TARGETS)

    servers = []
    for name in want:
        port, handler = TARGETS[name]
        srv = http.server.ThreadingHTTPServer((HOST, port), handler)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        print("%s http://%s:%d" % (name, HOST, port), flush=True)
    print("READY", flush=True)

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *a: stop.set())
    signal.signal(signal.SIGINT, lambda *a: stop.set())
    while not stop.is_set():
        time.sleep(0.2)
    for srv in servers:
        srv.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
