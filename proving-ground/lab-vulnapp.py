#!/usr/bin/env python3
"""Deliberately vulnerable lab target for an authorized tyto demo run.
Binds 127.0.0.1:8080 only. Plants real, detectable issues across the OWASP map
so the tyto arsenal produces genuine findings. NOT for production, obviously."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
import hashlib
import html
import json
import zlib

HOST, PORT = "127.0.0.1", 8080

INDEX = """<!doctype html><html><head><title>Northwind Billing Portal</title>
<script src="/static/app.js"></script></head><body>
<h1>Northwind Billing Portal</h1>
<!-- TODO: remove before prod. admin creds admin:Password123! -->
<form action="/admin" method="post">
  <input name="username"><input name="password" type="password">
  <button>Sign in</button></form>
<a href="/search?q=hello">search</a> | <a href="/item?id=1">item</a>
| <a href="/redirect?url=/home">home</a> | <a href="/backup/">backups</a>
</body></html>"""

APPJS = """// Northwind portal bundle
const API_BASE = "/api";
// FIXME hard-coded, rotate later
const API_KEY = "AKIAIOSFODNN7EXAMPLE";
const stripe_secret = "sk_live_51H8xReAbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
fetch(API_BASE + "/user?token=eyJhbGciOiJIUzI1NiJ9.eyJhZG1pbiI6dHJ1ZX0.abc");
//# sourceMappingURL=/static/app.js.map
"""

# Planted class (item G9): the build ships a source map carrying sourcesContent,
# so the ORIGINAL pre-minification source is downloadable. The Slack token below
# exists ONLY in the recovered source - app.js itself does not contain it, so a
# scanner that reads the bundle and skips the .map cannot find it.
APPMAP = json.dumps({
    "version": 3,
    "file": "app.js",
    "sources": ["src/notify.js", "src/util.js"],
    "names": [],
    "mappings": "AAAA",
    "sourcesContent": [
        "// internal Slack notifier, do not ship\n"
        # The token is split across two literals for one reason: GitHub's push
        # protection blocks a push carrying a Slack-shaped string, and a lab
        # nobody can push is a lab nobody can run. Python concatenates adjacent
        # literals, so what the lab serves is byte-identical.
        "const SLACK_BOT_TOKEN = \"xoxb" "-409217734982-SourcemapOnlyLabToken\";\n"
        "export function notify(msg) { return post(SLACK_BOT_TOKEN, msg); }\n",
        "export const add = (a, b) => a + b;\n",
    ],
})

ENV = """DB_HOST=127.0.0.1
DB_USER=root
DB_PASSWORD=S3cr3tR00tP@ss
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
JWT_SIGNING_KEY=supersecretjwtkey
"""

GITCONFIG = """[core]
\trepositoryformatversion = 0
[remote "origin"]
\turl = https://github.com/northwind/billing-portal.git
"""

ROBOTS = "User-agent: *\nDisallow: /admin\nDisallow: /backup\nDisallow: /.git\nDisallow: /api\n"

BACKUP_LISTING = """<!doctype html><html><head><title>Index of /backup/</title></head>
<body><h1>Index of /backup/</h1><ul>
<li><a href="backup.sql">backup.sql</a></li>
<li><a href="users.csv">users.csv</a></li></ul></body></html>"""

BACKUP_SQL = "INSERT INTO users VALUES(1,'admin','$2b$10$abcdefghijklmnopqrstuv');\n"


# ── Planted class (item G9): a real, walkable .git object store ───────────────
# The AWS key below was "removed" in the latest commit and is NOT in any file the
# app serves - it only exists inside a git blob. Serving .git/ therefore still
# leaks it, which is the finding: deleting a secret is not rotating it.
GIT_OBJECTS = {}


def _git_put(typ, payload):
    """Store one loose object exactly as git does and return its SHA-1."""
    raw = (f"{typ} {len(payload)}".encode() + b"\x00" + payload)
    sha = hashlib.sha1(raw).hexdigest()
    GIT_OBJECTS[sha] = zlib.compress(raw)
    return sha


_LEAKED_BLOB = _git_put("blob",
    b"# deploy credentials - REMOVED in the next commit, still in history\n"
    b"AWS_ACCESS_KEY_ID=AKIAHISTORYLEAK12345\n"
    b"AWS_SECRET_ACCESS_KEY=hIsToRy/LeAk3dSecretKeyMaterial0123456789\n"
    b"REGION=us-west-2\n")
_README_BLOB = _git_put("blob", b"# Northwind billing portal\n")

_TREE = b""
for _mode, _name, _sha in (
    (b"100644", b"README.md", _README_BLOB),
    (b"100644", b"deploy.cfg", _LEAKED_BLOB),
):
    _TREE += _mode + b" " + _name + b"\x00" + bytes.fromhex(_sha)
_TREE_SHA = _git_put("tree", _TREE)

GIT_HEAD_COMMIT = _git_put("commit",
    b"tree " + _TREE_SHA.encode() + b"\n"
    b"author dev <dev@northwind.example> 1700000000 +0000\n"
    b"committer dev <dev@northwind.example> 1700000000 +0000\n"
    b"\nremove hardcoded deploy credentials\n")

GIT_REFLOG = ("0" * 40 + " " + GIT_HEAD_COMMIT +
              " dev <dev@northwind.example> 1700000000 +0000\t"
              "commit: remove hardcoded deploy credentials\n")


# ── Planted classes (item G3): an authorization matrix with real identities ───
# Three session cookies, two roles. The point of the plants is that NOTHING in a
# single response is wrong - each one is a well-formed 200. Only the DIFFERENCE
# between what two identities receive gives the bug away, which is why these are
# only findable by replaying one identity's request under another's session.
IDENTITIES = {
    "alice": {"user": "alice", "account": 1001, "role": "user"},
    "bob":   {"user": "bob",   "account": 1002, "role": "user"},
    "admin": {"user": "admin", "account": 1000, "role": "admin"},
}

# IDOR / BOLA: the account record is looked up by the id in the QUERY STRING and
# the session is never consulted. bob's cookie returns alice's record verbatim.
ACCOUNTS = {
    1000: {"id": 1000, "owner": "admin", "plan": "internal", "balance_cents": 0,
           "email": "admin@northwind.example"},
    1001: {"id": 1001, "owner": "alice", "plan": "business", "balance_cents": 184250,
           "email": "alice@northwind.example", "card_last4": "4242"},
    1002: {"id": 1002, "owner": "bob", "plan": "starter", "balance_cents": 1999,
           "email": "bob@northwind.example", "card_last4": "1881"},
}

# BFLA: the admin user list checks that you are LOGGED IN and never that you are
# an admin, so bob's standard session gets the identical administrative answer.
ADMIN_USERS = {"users": [
    {"user": "admin", "role": "admin", "mfa": False},
    {"user": "alice", "role": "user", "mfa": True},
    {"user": "bob", "role": "user", "mfa": False},
]}

# Forced browsing: served to anyone, cookie or no cookie.
INTERNAL_METRICS = {"queue_depth": 17, "db_host": "10.0.3.14",
                    "build": "billing-portal@2.9.1", "debug_token": "dbg-7f31aa90"}


class H(BaseHTTPRequestHandler):
    server_version = "Apache/2.2.14"   # outdated/verbose banner
    sys_version = "(Unix) PHP/5.3.1"

    def _send(self, code, body=b"", ctype="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        # weak cookie: no HttpOnly / Secure / SameSite
        self.send_header("Set-Cookie", "session=1a2b3c4d; Path=/")
        # overly permissive CORS with credentials
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Credentials", "true")
        # NOTE: no X-Frame-Options, no CSP, no HSTS, no X-Content-Type-Options
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _identity(self):
        """Resolve the session cookie to an identity, or None when absent."""
        raw = self.headers.get("Cookie", "") or ""
        for part in raw.split(";"):
            k, _, v = part.strip().partition("=")
            if k == "session" and v in IDENTITIES:
                return IDENTITIES[v]
        return None

    def _json(self, code, obj):
        return self._send(code, json.dumps(obj), "application/json")

    def do_HEAD(self):
        self.do_GET()

    def do_OPTIONS(self):
        # advertises dangerous methods
        self._send(200, "", extra={"Allow": "GET, POST, PUT, DELETE, TRACE, OPTIONS"})

    def do_POST(self):
        self._send(200, "<h1>Invalid credentials</h1>")

    def do_GET(self):
        u = urlparse(self.path)
        p, q = u.path, parse_qs(u.query)

        if p == "/":
            return self._send(200, INDEX)
        if p == "/static/app.js":
            return self._send(200, APPJS, "application/javascript")
        if p == "/.env":
            return self._send(200, ENV, "text/plain")
        if p == "/static/app.js.map":
            return self._send(200, APPMAP, "application/json")
        if p == "/.git/refs/heads/main":
            return self._send(200, GIT_HEAD_COMMIT + "\n", "text/plain")
        if p == "/.git/logs/HEAD":
            return self._send(200, GIT_REFLOG, "text/plain")
        if p.startswith("/.git/objects/"):
            sha = p[len("/.git/objects/"):].replace("/", "", 1)
            if sha in GIT_OBJECTS:
                return self._send(200, GIT_OBJECTS[sha], "application/octet-stream")
            return self._send(404, "<h1>404 Not Found</h1>")
        if p == "/.git/config":
            return self._send(200, GITCONFIG, "text/plain")
        if p == "/.git/HEAD":
            return self._send(200, "ref: refs/heads/main\n", "text/plain")
        if p == "/robots.txt":
            return self._send(200, ROBOTS, "text/plain")
        if p == "/backup/" or p == "/backup":
            return self._send(200, BACKUP_LISTING)
        if p == "/backup/backup.sql":
            return self._send(200, BACKUP_SQL, "text/plain")
        if p == "/admin":
            return self._send(200, "<h1>Admin Login</h1><form method=post>"
                                    "<input name=user><input name=pass></form>")
        if p == "/search":
            # reflected XSS: q echoed unsanitized
            term = q.get("q", [""])[0]
            return self._send(200, f"<h1>Results for {term}</h1>")
        if p == "/item":
            # error-based SQL injection on id
            idv = q.get("id", [""])[0]
            if "'" in idv or '"' in idv:
                return self._send(500,
                    "You have an error in your SQL syntax; check the manual that "
                    "corresponds to your MySQL server version near '" + html.escape(idv) + "'",
                    "text/plain")
            return self._send(200, f"<h1>Item {html.escape(idv)}</h1><p>Widget</p>")
        if p == "/redirect":
            # open redirect
            dest = q.get("url", ["/"])[0]
            return self._send(302, "", extra={"Location": dest})
        if p == "/api/graphql":
            return self._send(200, '{"data":{"__schema":{"types":[{"name":"User"}]}}}',
                              "application/json")
        # ── item G3 plants ──────────────────────────────────────────────────
        if p == "/api/account":
            # BOLA/IDOR: authenticates, then trusts the id in the query string.
            who = self._identity()
            if who is None:
                return self._json(401, {"error": "authentication required"})
            try:
                acct = int((q.get("id") or ["0"])[0])
            except ValueError:
                return self._json(400, {"error": "bad id"})
            if acct not in ACCOUNTS:
                return self._json(404, {"error": "no such account"})
            return self._json(200, ACCOUNTS[acct])       # <- never checks ownership
        if p == "/api/profile":
            # CORRECTLY scoped: the answer is derived from the session, so a
            # replay under another identity returns different content and the
            # matrix must REFUTE here. Without this control the tool could pass
            # by flagging everything.
            who = self._identity()
            if who is None:
                return self._json(401, {"error": "authentication required"})
            return self._json(200, ACCOUNTS[who["account"]])
        if p == "/api/admin/users":
            # BFLA: logged-in is checked, admin is not.
            who = self._identity()
            if who is None:
                return self._json(403, {"error": "forbidden"})
            return self._json(200, ADMIN_USERS)          # <- never checks role
        if p == "/api/admin/audit":
            # CORRECTLY role-checked: the matrix must REFUTE here too.
            who = self._identity()
            if who is None or who["role"] != "admin":
                return self._json(403, {"error": "admin role required"})
            return self._json(200, {"events": [{"at": 1700000000, "who": "admin",
                                                "what": "rotated api key"}]})
        if p == "/internal/metrics":
            # Forced browsing: no credential required, no redirect, just data.
            return self._json(200, INTERNAL_METRICS)
        if p == "/api/user":
            return self._send(200, '{"user":"guest","admin":false}', "application/json")
        # default 404
        return self._send(404, "<h1>404 Not Found</h1>")

    def log_message(self, *a):  # quiet
        pass


if __name__ == "__main__":
    ThreadingHTTPServer((HOST, PORT), H).serve_forever()
