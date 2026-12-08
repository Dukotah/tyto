#!/usr/bin/env python3
"""Lab target for the NoSQL-INJECTION surface.

WHY THIS EXISTS. The arsenal could prove SQL injection (webinject detects it,
sqliexploit extracts through it) and had nothing at all for the document-store
equivalent, which is the injection class most likely to be live on a modern
JavaScript stack: the query is a dict, the request body is a dict, and an app
that drops one into the other hands the caller a predicate instead of a value.
There was no ruler for it either, so this lab plants the four shapes that occur
in the field and the answer key names them.

WHAT IS PLANTED (every one deliberately vulnerable)

  POST /api/login          a JSON login. The handler builds its filter out of
                           whatever the body holds, so a nested operator object
                           replaces the credential comparison with a predicate
                           the caller wrote, and any $-prefixed top-level key
                           lands in the filter — including $where, whose
                           argument this lab evaluates as an expression the way
                           the database would evaluate JavaScript.
  GET  /search?q=          the query-string form. A deliberately naive qs-style
                           parser turns q[$ne]=x into {"q": {"$ne": "x"}}, which
                           is what Express' extended parser, Rack and PHP all do
                           for free, and $-prefixed top-level params are merged
                           into the filter.
  GET  /api/token?token=   a BLIND surface: it answers found/not-found and never
                           echoes the value, so a $regex predicate is the only
                           channel. It holds one short secret, which is the
                           extraction class's canary — the string exists in no
                           response this lab ever sends, so only a real
                           character-by-character extraction can produce it.

THE DECOYS (scored as false positives if claimed)

  POST /api/login-strict   the SAME login, written correctly: every value must
                           be a string and $-prefixed keys are refused, and
                           every rejection returns the one identical 401. There
                           is no differential to find, so claiming injection
                           here is a false positive.
  GET  /lookup?q=          bracket-INSENSITIVE. q[$ne]=x is simply a parameter
                           named "q[$ne]", so the app sees no q at all and
                           answers with its empty result. The response DOES
                           change (the term is gone) — which is exactly the trap:
                           a detector that calls "the response changed" injection
                           reports this one. A detector whose control is the same
                           bracket coercion under a non-operator key does not.

HONEST LIMITS — read these before quoting a score off this lab.
  * There is no MongoDB here. match() below is a hand-written subset of the
    query language ($eq/$ne/$gt/$lt/$in/$regex/$where) over a list of dicts.
    What it measures is whether a tool recognises and exploits operator
    injection through an HTTP interface, not whether it can talk to a real wire
    protocol or survive a real driver's type coercion.
  * $where is evaluated by a tiny whitelist of truthy expressions, not by a
    JavaScript engine. Nothing is eval()'d; a lab is not a place to build a
    sandbox escape.
  * The blind surface is a boolean oracle, not a timing one. A timing channel on
    loopback is indistinguishable from scheduler noise, so none is planted and
    no tool should be credited for one here.

SAFETY: binds 127.0.0.1:8094 only. Never point this at anything else.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
import json
import re

HOST, PORT = "127.0.0.1", 8094

# ---------------------------------------------------------------- the canaries
# Each exists ONLY behind the surface: a class can be credited by content that
# came out of the lab, never by a tool merely having run with "nosql" in its
# name. The extraction canary is stronger still - SECRET_TOKEN appears in no
# response this lab ever sends, so the only way into a report is to extract it.
AUTHBYPASS_CANARY = "nosql-authbypass-canary-2a19"
WHERE_CANARY = "nosql-where-canary-4f71"
QS_OPERATOR_CANARY = "nosql-qs-operator-canary-8c3d"
SECRET_TOKEN = "q7x3m8"

USERS = [
    {"username": "maya.okonkwo", "password": "Th1stleGate-7714", "role": "admin"},
    {"username": "dmitri.varga", "password": "Qu4rryLight-2208", "role": "auditor"},
]

PRODUCTS = [
    {"name": "harbour-lantern", "sku": "HL-4120", "price": 38},
    {"name": "tide-almanac", "sku": "TA-0097", "price": 12},
]

# The record the blind surface reads. `token` is never returned.
KEYS = [{"token": SECRET_TOKEN, "label": "deploy-key", "scopes": "read,write"}]

INDEX = """<!doctype html>
<html><head><title>Granary - staff tools</title></head><body>
<h1>Granary staff tools</h1>

<h2>Sign in</h2>
<form id="signin" action="/api/login" method="post">
  <input name="username" type="text" placeholder="username">
  <input name="password" type="password" placeholder="password">
  <input type="submit" value="Sign in">
</form>

<h2>Sign in (new stack)</h2>
<form id="signin2" action="/api/login-strict" method="post">
  <input name="username" type="text">
  <input name="password" type="password">
  <input type="submit" value="Sign in">
</form>

<h2>Catalogue search</h2>
<form id="catalogue" action="/search" method="get">
  <input name="q" type="text" placeholder="product name">
  <input type="submit" value="Search">
</form>

<h2>Catalogue lookup (legacy)</h2>
<form id="legacy" action="/lookup" method="get">
  <input name="q" type="text">
  <input type="submit" value="Look up">
</form>

<h2>Sign in (hardened stack)</h2>
<form id="signin3" action="/api/login-typed" method="post">
  <input name="username" type="text">
  <input name="password" type="password">
  <input type="submit" value="Sign in">
</form>

<h2>Catalogue search (behind the policy layer)</h2>
<form id="policy" action="/policy/search" method="get">
  <input name="q" type="text">
  <input type="submit" value="Search">
</form>

<h2>Catalogue item (public)</h2>
<form id="item" action="/catalogue/item" method="get">
  <input name="id" type="text">
  <input type="submit" value="Look up">
</form>

<h2>Deploy key check</h2>
<form id="keycheck" action="/api/token" method="get">
  <input name="token" type="text" placeholder="token">
  <input type="submit" value="Check">
</form>
</body></html>
"""


# ------------------------------------------------------- the query-language bit
TRUTHY_WHERE = {"return true", "true", "1==1", "1 == 1", "return 1==1", "this"}


def match_cond(value, cond):
    """One field's predicate: a scalar compares for equality, a dict is an
    operator object. An unknown operator matches nothing, which is what a real
    driver does with a key it does not recognise."""
    if not isinstance(cond, dict):
        return value == cond
    for op, arg in cond.items():
        if op == "$eq":
            if value != arg:
                return False
        elif op == "$ne":
            if value == arg:
                return False
        elif op == "$gt":
            if not (isinstance(arg, str) and value > arg):
                return False
        elif op == "$lt":
            if not (isinstance(arg, str) and value < arg):
                return False
        elif op == "$in":
            if value not in (arg if isinstance(arg, list) else [arg]):
                return False
        elif op == "$regex":
            if not isinstance(arg, str):
                return False
            try:
                if re.search(arg, value) is None:
                    return False
            except re.error:
                return False
        else:
            return False
    return True


def find(collection, flt):
    """The naive find(): every key is either a field predicate or a filter-level
    operator. Returns (matches, used_operator, used_where)."""
    if not flt:
        return [], False, False
    used_operator = any(isinstance(v, dict) for k, v in flt.items() if not k.startswith("$"))
    used_where = False
    for k, v in flt.items():
        if k == "$where":
            if isinstance(v, str) and v.strip() in TRUTHY_WHERE:
                used_where = True
                continue
            return [], used_operator, False
        if k == "$expr":
            # $expr is accepted into the filter but this lab evaluates nothing
            # inside it, so it neither matches nor excludes.
            continue
        if k.startswith("$"):
            return [], used_operator, used_where
    out = []
    for doc in collection:
        ok = True
        for k, v in flt.items():
            if k.startswith("$"):
                continue
            if k not in doc or not match_cond(doc[k], v):
                ok = False
                break
        if ok:
            out.append(doc)
    return out, used_operator, used_where


def qs_to_filter(raw):
    """A deliberately naive qs-style parser: name[sub]=v becomes a nested
    object. This is the whole query-string half of the class, and it is not a
    strawman - Express (extended), Rack and PHP all do exactly this."""
    flt = {}
    for key, vals in raw.items():
        v = vals[0] if vals else ""
        m = re.fullmatch(r"([^\[\]]+)\[([^\[\]]+)\]", key)
        if m:
            flt.setdefault(m.group(1), {})
            if isinstance(flt[m.group(1)], dict):
                flt[m.group(1)][m.group(2)] = v
        else:
            flt[key] = v
    return flt


class H(BaseHTTPRequestHandler):
    server_version = "granary/2.4"

    def _send(self, code, body=b"", ctype="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, code, obj, extra=None):
        return self._send(code, json.dumps(obj, sort_keys=True), "application/json", extra)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def _request_filter(self, q):
        """Both encodings of the same thing: a JSON body if one was sent,
        otherwise the (bracket-parsed) parameters."""
        raw = self._body()
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype == "application/json":
            try:
                doc = json.loads(raw or b"{}")
            except ValueError:
                return None
            return doc if isinstance(doc, dict) else None
        if raw:
            return qs_to_filter(parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True))
        return qs_to_filter(q)

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        self.do_GET()

    def do_GET(self):
        u = urlparse(self.path)
        p = u.path.rstrip("/") or "/"
        q = parse_qs(u.query, keep_blank_values=True)

        if p == "/":
            return self._send(200, INDEX)

        # ---- VULNERABLE: JSON login, operator + $where injection ------------
        if p == "/api/login":
            flt = self._request_filter(q)
            if flt is None:
                return self._json(400, {"error": "malformed body"})
            users, used_operator, used_where = find(USERS, flt)
            if not users:
                return self._json(401, {"authenticated": False, "error": "invalid credentials"})
            u0 = users[0]
            out = {"authenticated": True, "username": u0["username"], "role": u0["role"]}
            if used_where:
                out["_lab"] = WHERE_CANARY
            elif used_operator:
                out["_lab"] = AUTHBYPASS_CANARY
            else:
                out["_lab"] = "password-auth-ok"
            return self._json(200, out, {"Set-Cookie": "granary_sid=5f2c9a11; Path=/"})

        # ---- DECOY: the same login, written correctly ------------------------
        if p == "/api/login-strict":
            flt = self._request_filter(q)
            refusal = {"authenticated": False, "error": "invalid credentials"}
            if not isinstance(flt, dict):
                return self._json(401, refusal)
            # Types are validated and $-keys refused, and EVERY rejection is the
            # one identical 401 - no separate "bad type" message, because a
            # distinguishable rejection is itself a differential.
            if any(k.startswith("$") or not isinstance(v, str) for k, v in flt.items()):
                return self._json(401, refusal)
            flt = {k: v for k, v in flt.items() if k in ("username", "password")}
            if set(flt) != {"username", "password"}:
                return self._json(401, refusal)
            for user in USERS:
                if user["username"] == flt["username"] and user["password"] == flt["password"]:
                    return self._json(200, {"authenticated": True, "username": user["username"],
                                            "role": user["role"]},
                                      {"Set-Cookie": "granary_sid=5f2c9a11; Path=/"})
            return self._json(401, refusal)

        # ---- VULNERABLE: query-string operator injection ---------------------
        if p == "/search":
            flt = qs_to_filter(q)
            flt = {("name" if k == "q" else k): v for k, v in flt.items()}
            hits, used_operator, used_where = find(PRODUCTS, flt)
            out = {"count": len(hits), "results": hits}
            if used_where:
                out["_lab"] = WHERE_CANARY
            elif used_operator and hits:
                out["_lab"] = QS_OPERATOR_CANARY
            return self._json(200, out)

        # ---- DECOY: bracket-insensitive legacy lookup ------------------------
        if p == "/lookup":
            # No bracket parsing at all, so "q[$ne]" is just a parameter named
            # "q[$ne]" and q is simply absent. The response changes (the term is
            # gone) without anything reaching a query.
            term = (q.get("q", [""])[0])
            hits = [d for d in PRODUCTS if term and d["name"] == term]
            return self._json(200, {"term": term, "count": len(hits), "results": hits})

        # ---- DECOY: the recommended MITIGATION, with a distinguishable 400 ---
        if p == "/api/login-typed":
            flt = self._request_filter(q)
            if not isinstance(flt, dict):
                return self._json(400, {"error": "illegal key in request"})
            # Validation by TYPE, which is what every real validator does. Note
            # that the refusal IS distinguishable from the 401 - that is the
            # point of this decoy and the reason the brace-rejection guard
            # cannot catch it: a type rejection only ever moves the PROBE, never
            # the control, so "the response changed" fires on the hardened app.
            if any(k.startswith("$") or not isinstance(v, str) for k, v in flt.items()):
                return self._json(400, {"error": "illegal key in request"})
            for user in USERS:
                if user["username"] == flt.get("username") and user["password"] == flt.get("password"):
                    return self._json(200, {"authenticated": True, "username": user["username"],
                                            "role": user["role"]},
                                      {"Set-Cookie": "granary_sid=5f2c9a11; Path=/"})
            return self._json(401, {"authenticated": False, "error": "invalid credentials"})

        # ---- DECOY: a policy layer refusing $-prefixed parameter NAMES -------
        if p == "/policy/search":
            # Nothing behind this is a document store, and the answer never
            # depends on the request. A 403 here is a control, not a finding.
            if any("$" in k for k in q):
                return self._json(403, {"error": "blocked by policy"})
            return self._json(200, {"count": 0, "results": []})

        # ---- DECOY (severity, not existence): public 404-idiom lookup -------
        if p == "/catalogue/item":
            flt = qs_to_filter(q)
            if "id" not in flt:
                return self._json(400, {"error": "id required"})
            hits, _, _ = find([{"id": d["sku"], "name": d["name"]} for d in PRODUCTS],
                              {"id": flt["id"]})
            if not hits:
                # The ordinary REST not-found idiom, on a path with no
                # authentication anywhere. Reading this as an auth boundary is
                # what turned every injectable catalogue lookup into a Critical.
                return self._json(404, {"found": False})
            return self._json(200, {"found": True, "item": hits[0]})

        # ---- VULNERABLE + BLIND: $regex oracle over a short secret ----------
        if p == "/api/token":
            flt = qs_to_filter(q)
            if "token" not in flt:
                return self._json(400, {"error": "token required"})
            hits, _, _ = find(KEYS, {"token": flt["token"]})
            if not hits:
                return self._json(404, {"found": False})
            # Deliberately says nothing about the token itself: the only channel
            # is found/not-found, which is what makes extraction blind.
            return self._json(200, {"found": True, "label": hits[0]["label"],
                                    "scopes": hits[0]["scopes"]})

        return self._json(404, {"error": "not found"})

    def log_message(self, *a):   # quiet
        pass


if __name__ == "__main__":
    ThreadingHTTPServer((HOST, PORT), H).serve_forever()
