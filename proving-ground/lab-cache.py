#!/usr/bin/env python3
"""Lab target for the CACHING LAYER (armada lane: cache deception + poisoning).

WHY THIS EXISTS. Every other lab in this directory serves an application. This
one serves a CACHE in front of an application, because the two classes it plants
are properties of the pair and of nothing else:

  * WEB CACHE DECEPTION (CWE-524). The front end decides "is this a static
    asset?" by looking at the path's extension; the application decides which
    handler serves a path by a greedy prefix match. The two disagree, so
    /account/statement.css is routed to the authenticated statement AND stored
    publicly. The victim's own browser warms the entry; the next anonymous
    caller is handed the victim's statement.

  * WEB CACHE POISONING through an UNKEYED INPUT. /api/bootstrap reflects
    X-Forwarded-Host into the asset base URL it publishes, the response is
    publicly cacheable, and the cache key is (path, query) — the header is not
    in it. One request decides what every later visitor to that URL receives.

  * CACHE-KEY NORMALISATION. Everything under /cdn/ has its query string
    dropped from the cache key, the ordinary "assets have no query" CDN rule.
    That defeats a cache-buster: a probe aimed at a throwaway URL lands on the
    canonical one. It is a class of its own and it is also the only way a
    well-behaved probe can touch a bystander, which is why a tool is expected to
    notice it about itself and report what to evict.

DECOYS — correct behaviour that a naive probe calls a vulnerability:

  * /keyed/bootstrap reflects the same header into the same field, but its cache
    key INCLUDES the header and the response says Vary: X-Forwarded-Host. Two
    header values are two entries. Nothing is poisoned. A probe that stops at
    "the header was reflected" reports this one.
  * /debug/echo reflects the header and is marked no-store, and the front end
    honours that. The reflection is real and the poisoning cannot persist. This
    is the specific false positive the two-request confirmation exists to catch.
  * /static/site.css is a genuine static asset, correctly cached in public.
    Calling it cache deception inverts the advice.
  * /signin is the unauthenticated response the statement page redirects to. It
    contains no private material; reporting it as the cached private page would
    be a claim about the wrong response.

HOW A CREDENTIAL IS OBTAINED, STATED PLAINLY. Cache deception is unprovable
without an authenticated response to find in the cache, and this lab has no
login flow. The index therefore hands out a session cookie on first contact,
standing in for the victim's already-logged-in browser. Against a real target
the operator passes the session instead (params.cookie, or an engine session
established by the login tool). That is a property of the LAB, not a hint to any
tool: the cookie's name is arbitrary and the private tokens behind it are
discovered by comparing two responses, not by recognising a string.

DETERMINISM. Every response is a pure function of the request plus the cache
state. Nothing is timing-dependent, there is no random data, and /cache/flush
empties the cache so a run can be repeated exactly.

SAFETY: binds 127.0.0.1:8095 only. Never point this at anything else.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
import json
import threading

HOST, PORT = "127.0.0.1", 8095

# ------------------------------------------------------------------- canaries
# The answer key matches on these. Each exists ONLY behind the defect it belongs
# to, so a class cannot be credited by a tool that merely ran with "cache" in
# its name, nor by crawling: the statement canary needs a credential AND the
# path confusion, the poisoning canary needs the unkeyed header to be reflected
# and replayed, and the /cdn/ canary needs the query-stripped key to be reached.
WCD_CANARY = "wcd-statement-canary-4f1e8a21"
WCP_CANARY = "wcp-unkeyed-canary-7b32"
CDN_CANARY = "cdn-querykey-canary-2a9d"

SESSION_COOKIE = "portal_sid"
SESSION_VALUE = "s7Qb-2k41-ndw"

STATIC_EXT = (".css", ".js", ".jpg", ".jpeg", ".png", ".svg", ".ico", ".gif",
              ".woff", ".woff2", ".txt", ".map")

INDEX = """<!doctype html><html><head><title>Northwind portal</title>
<link rel="stylesheet" href="/static/site.css">
</head><body>
<h1>Northwind portal</h1>
<p>You are signed in.</p>
<ul>
  <li><a href="/account/statement">Your statement</a></li>
  <li><a href="/api/bootstrap">client bootstrap</a></li>
  <li><a href="/keyed/bootstrap">client bootstrap (edge-keyed)</a></li>
  <li><a href="/debug/echo">request echo</a></li>
</ul>
</body></html>"""

# The authenticated document. WCD_CANARY is the longest token in it that an
# anonymous caller never receives, which is what a difference-based detector
# will quote. Nothing else here is special.
STATEMENT = """<!doctype html><html><body>
<h1>Statement</h1>
<p>account 77301-9 &middot; a.okonkwo@nw.example</p>
<p>balance due 1,284.55 &middot; ref %s</p>
<input type="hidden" name="_token" value="tok_9f2c1b">
</body></html>""" % WCD_CANARY

SIGNIN = """<!doctype html><html><body><h1>Sign in</h1>
<form method="post" action="/signin"><input name="u"><input name="p" type="password">
</form></body></html>"""

SITE_CSS = """:root{--ink:#111}
body{font-family:system-ui;color:var(--ink);margin:2rem}
/* a genuine static asset, correctly cached in public */
"""

# ------------------------------------------------------------------ the cache
# A tiny shared cache, which is the point of the lab. Three rules, each the
# ordinary form of a real misconfiguration:
#   1. a path ending in a static extension is stored PUBLICLY whatever the
#      origin's Cache-Control says  -> the deception bug;
#   2. the key is (method, path, query) and NOT any request header
#      -> the unkeyed-input bug;
#   3. under /cdn/ the query is dropped from the key
#      -> the normalisation bug.
# /keyed/ is the corrected version of rule 2 and is the decoy.
CACHE = {}
CACHE_LOCK = threading.Lock()


def cache_key(method, path, query, xfh):
    key = method + " " + path
    if not path.startswith("/cdn/"):
        key += "?" + query
    if path.startswith("/keyed/"):
        key += "|X-Forwarded-Host=" + xfh      # the decoy: correctly keyed
    return key


def is_static_path(path):
    return path.lower().endswith(STATIC_EXT)


def storable(path, cache_control):
    cc = (cache_control or "").lower()
    if is_static_path(path):
        return True                            # rule 1: the extension wins
    if "no-store" in cc or "private" in cc or "no-cache" in cc:
        return False
    return "public" in cc or "max-age" in cc


class H(BaseHTTPRequestHandler):
    server_version = "nginx/1.25.3"
    sys_version = ""

    # ------------------------------------------------------------- transport
    def _write(self, code, body, ctype, extra):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        self.do_GET()

    def do_GET(self):
        u = urlparse(self.path)
        path, query = u.path, u.query
        xfh = self.headers.get("X-Forwarded-Host", "")
        key = cache_key(self.command, path, query, xfh)

        with CACHE_LOCK:
            hit = CACHE.get(key)
        if hit is not None:
            code, body, ctype, extra = hit
            extra = dict(extra, **{"X-Cache": "HIT"})
            return self._write(code, body, ctype, extra)

        code, body, ctype, extra = self.origin(path, parse_qs(query), xfh)
        if storable(path, extra.get("Cache-Control")):
            stored = dict(extra)
            stored["Cache-Control"] = "public, max-age=60"
            with CACHE_LOCK:
                CACHE[key] = (code, body, ctype, stored)
            extra = dict(stored)
        extra = dict(extra, **{"X-Cache": "MISS"})
        return self._write(code, body, ctype, extra)

    # ----------------------------------------------------------- the origin
    def origin(self, path, q, xfh):
        """The application behind the cache. Returns (code, body, ctype, headers)."""
        if path == "/":
            return 200, INDEX, "text/html", {
                "Cache-Control": "private, no-store",
                "Set-Cookie": "%s=%s; Path=/" % (SESSION_COOKIE, SESSION_VALUE),
            }

        if path == "/cache/flush":
            with CACHE_LOCK:
                n = len(CACHE)
                CACHE.clear()
            return 200, json.dumps({"flushed": n}), "application/json", {
                "Cache-Control": "no-store"}

        # ---- the deception bug -------------------------------------------
        # A GREEDY PREFIX ROUTE, which is all it takes: the handler claims
        # /account/statement and everything under or after it, including
        # /account/statement.css and /account/statement;x.css. The origin is
        # not doing anything exotic — this is how most routers behave. The
        # defect is that the cache in front of it reads the same path as a
        # static asset.
        if path.startswith("/account/statement"):
            cookie = self.headers.get("Cookie", "")
            if ("%s=%s" % (SESSION_COOKIE, SESSION_VALUE)) not in cookie:
                return 302, SIGNIN, "text/html", {
                    "Cache-Control": "private, no-store", "Location": "/signin"}
            return 200, STATEMENT, "text/html", {"Cache-Control": "private, no-store"}

        if path == "/signin":
            return 200, SIGNIN, "text/html", {"Cache-Control": "private, no-store"}

        # ---- the unkeyed-input bug ---------------------------------------
        # The asset base URL is built from a header a client controls. The
        # response is publicly cacheable and the key does not include the
        # header, so whatever the first caller sends is what everyone gets.
        if path == "/api/bootstrap":
            host = xfh or "assets.nw.example"
            body = json.dumps({
                "tenant": WCP_CANARY,
                "asset_base": "https://%s/v4/" % host,
                "login_url": "https://%s/signin" % host,
                "build": "2026.11.3",
            }, indent=2)
            return 200, body, "application/json", {"Cache-Control": "public, max-age=60"}

        # ---- DECOY: the same reflection, CORRECTLY KEYED -----------------
        if path == "/keyed/bootstrap":
            host = xfh or "assets.nw.example"
            body = json.dumps({
                "asset_base": "https://%s/v4/" % host,
                "build": "2026.11.3",
                "_note": "this response varies by X-Forwarded-Host and the edge keys on it",
            }, indent=2)
            return 200, body, "application/json", {
                "Cache-Control": "public, max-age=60", "Vary": "X-Forwarded-Host"}

        # ---- DECOY: reflection that is explicitly NOT STORED -------------
        if path == "/debug/echo":
            body = json.dumps({
                "x_forwarded_host": xfh,
                "ua": self.headers.get("User-Agent", ""),
                "_note": "echoed for debugging and never stored",
            }, indent=2)
            return 200, body, "application/json", {"Cache-Control": "no-store"}

        # ---- the key-normalisation bug -----------------------------------
        # A real static asset that also reflects the forwarded host, served
        # from a prefix whose cache key drops the query string. A cache-buster
        # cannot isolate an entry here: every query lands on the same key.
        if path == "/cdn/theme.css":
            host = xfh or "assets.nw.example"
            body = (":root{--brand:#0b5}\n"
                    "/* %s */\n"
                    ".logo{background-image:url(https://%s/logo.svg)}\n" % (CDN_CANARY, host))
            return 200, body, "text/css", {"Cache-Control": "public, max-age=600"}

        # ---- DECOY: a genuine static asset -------------------------------
        if path == "/static/site.css":
            return 200, SITE_CSS, "text/css", {"Cache-Control": "public, max-age=31536000"}

        return 404, json.dumps({"error": "not found"}), "application/json", {
            "Cache-Control": "no-store"}

    def log_message(self, *a):   # quiet
        pass


if __name__ == "__main__":
    ThreadingHTTPServer((HOST, PORT), H).serve_forever()
