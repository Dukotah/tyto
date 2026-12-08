#!/usr/bin/env python3
"""Lab target for the DESERIALIZATION + PROTOTYPE POLLUTION surfaces.

WHY THIS EXISTS. Two classes of "the app trusts a structure it was handed" had
nothing planted anywhere in the proving ground, so the arsenal could neither be
credited nor faulted for them:

  1. INSECURE DESERIALIZATION — a client-controlled serialized object graph that
     the endpoint actually deserialises.
  2. PROTOTYPE POLLUTION — a merge that walks `__proto__` /
     `constructor.prototype` and writes onto the prototype every object
     inherits from.

The ruler goes in before the adapter is trusted: the classes below are the ground
truth in answer-key-deser.json, and the decoys are the false-positive corpus for
the same two classes.

WHAT IS SIMULATED, EXACTLY — read this before quoting anything off this lab.
This is a python3 stdlib server. There is no PHP runtime, no JVM and no Node
process in it, so three things are IMITATED, and the imitation is bounded to the
SIGNALS a black-box probe can read:

  * PHP unserialize() is implemented here as a REAL, STRICT parser for PHP's
    serialize() wire grammar (php_unserialize below): the same self-describing
    text format, the same exact-byte-length rule for strings and class names,
    and the same kind of offset-bearing error when a declared length does not
    match the data. What is NOT simulated is the dangerous half: no class is
    resolved, nothing is instantiated, and there is no __wakeup/__destruct. The
    lab therefore reproduces the OBSERVABLE behaviour a deserialisation probe
    reads (structure parsed -> a field's value is rendered back; malformed ->
    an error at an offset) and nothing of the exploitation behaviour. A gadget
    chain would not work here, which is correct: this lab measures detection.

  * Java serialization is imitated at the STREAM FRAMING level only: the handler
    checks the two-byte STREAM_MAGIC (0xAC 0xED) and the stream version, then
    walks the length-prefixed block framing to the end. A stream whose framing
    does not close out is answered with a StreamCorruptedException-shaped error,
    exactly as a JVM would; a blob with the wrong magic is refused as "not a
    serialized object". No Java object graph is reconstructed. The measurable
    thing is whether a probe can establish that the endpoint is format-aware:
    that it tells malformed-Java apart from not-Java-at-all.

  * JavaScript prototype semantics are imitated with an explicit dict, PROTO,
    standing in for Object.prototype: a merge that walks into `__proto__` or
    `constructor.prototype` writes into PROTO, and every object this lab
    serialises afterwards is rendered with PROTO's keys underneath its own —
    which is what inheritance looks like from outside. PROTO is process-global,
    so the pollution persists across requests exactly as it would in a Node
    process, and POST /api/prefs/reset clears it so a run is repeatable.

Everything else is real: the base64, the cookies, the hidden form field, the
query-string bracket parsing and the merge are genuine.

DECOYS. Three deliberate NON-vulnerabilities, each one something a naive
detector is known to flag:
  * /legacy/echo  echoes a serialized-looking blob back verbatim and never
    parses it. Every input gets the same 200 and the same shape.
  * /settings     round-trips a base64 cookie that is JSON, not a serialized
    object graph. Base64 in a cookie is not insecure deserialization.
  * /api/profile  merges client structure with a SAFE merge that refuses the
    magic keys, and echoes the submitted document back under "received" — so a
    detector that only greps for its nonce fires, and a path-aware one does not.
They are listed in answer-key-deser.json under `decoys`, and a finding that
claims one of them is scored as a false positive.

SAFETY: binds 127.0.0.1:8093 only. Never point this at anything else.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote_plus
import base64
import binascii
import html
import json
import re
import struct

HOST, PORT = "127.0.0.1", 8093

# Canaries. Each exists nowhere but behind the behaviour it marks, and none of
# them is linked from the index page, so no amount of crawling earns a class.
CANARY_PHP_FIELD = "deser-field-canary-9c3d"      # a client-modified field was read
CANARY_PHP_ERROR = "deser-unserialize-canary-4f71"  # the parser rejected malformed input
CANARY_JAVA = "deser-java-canary-7b2e"            # the Java stream framing was walked
CANARY_PROTO_JSON = "proto-pollute-canary-3a8f"   # PROTO was written via a JSON body
CANARY_PROTO_QUERY = "proto-query-canary-5e1b"    # PROTO was written via the query string


# ------------------------------------------------------------------ PHP format
# A strict reader and writer for PHP's serialize() wire grammar. See the module
# docstring for what this does and does not imitate.

class PhpError(Exception):
    """Carries the byte offset, the way PHP's own unserialize() notice does."""


def php_unserialize(s, off=0):
    if off >= len(s):
        raise PhpError(f"unexpected end of input at offset {off}")
    tag = s[off]
    if tag == "N":
        if not s.startswith("N;", off):
            raise PhpError(f"malformed null at offset {off}")
        return None, off + 2
    if tag in "bid":
        if s[off + 1:off + 2] != ":":
            raise PhpError(f"expected ':' at offset {off + 1}")
        end = s.find(";", off + 2)
        if end < 0:
            raise PhpError(f"unterminated scalar at offset {off}")
        raw = s[off + 2:end]
        try:
            val = {"b": lambda r: bool(int(r)) if r in ("0", "1") else _bad(),
                   "i": int, "d": float}[tag](raw)
        except Exception:
            raise PhpError(f"bad {tag} scalar at offset {off + 2}")
        return val, end + 1
    if tag == "s":
        n, p = _php_len(s, off, "s")
        if s[p:p + 1] != '"':
            raise PhpError(f"expected '\"' at offset {p}")
        p += 1
        if p + n > len(s):
            raise PhpError(f"string of declared length {n} truncated at offset {p}")
        val = s[p:p + n]
        p += n
        if not s.startswith('";', p):
            raise PhpError(f"string length {n} does not match the data at offset {p}")
        return val, p + 2
    if tag == "a":
        n, p = _php_len(s, off, "a")
        items, p = _php_items(s, p, n)
        return dict(items), p
    if tag == "O":
        n, p = _php_len(s, off, "O")
        if s[p:p + 1] != '"':
            raise PhpError(f"expected '\"' at offset {p}")
        p += 1
        if p + n > len(s):
            raise PhpError(f"class name of declared length {n} truncated at offset {p}")
        cls = s[p:p + n]
        p += n
        if not s.startswith('":', p):
            raise PhpError(f"class name length {n} does not match the data at offset {p}")
        p += 2
        end = s.find(":", p)
        if end < 0:
            raise PhpError(f"unterminated property count at offset {p}")
        cnt = int(s[p:end])
        items, p = _php_items(s, end + 1, cnt)
        # A class name and a property map. NOTHING is resolved or instantiated.
        return {"__class__": cls, **dict(items)}, p
    raise PhpError(f"unsupported type tag {tag!r} at offset {off}")


def _bad():
    raise ValueError("not a bool")


def _php_len(s, off, tag):
    if not s.startswith(tag + ":", off):
        raise PhpError(f"expected {tag + ':'!r} at offset {off}")
    p = off + len(tag) + 1
    end = s.find(":", p)
    if end < 0:
        raise PhpError(f"unterminated length at offset {p}")
    try:
        n = int(s[p:end])
    except ValueError:
        raise PhpError(f"bad length at offset {p}")
    if n < 0 or n > len(s):
        raise PhpError(f"bad length at offset {p}")
    return n, end + 1


def _php_items(s, off, n):
    if s[off:off + 1] != "{":
        raise PhpError(f"expected '{{' at offset {off}")
    p, items = off + 1, []
    for _ in range(n):
        k, p = php_unserialize(s, p)
        if not isinstance(k, (int, str)):
            raise PhpError(f"non-scalar key at offset {p}")
        v, p = php_unserialize(s, p)
        items.append((k, v))
    if s[p:p + 1] != "}":
        raise PhpError(f"expected '}}' at offset {p} after {n} item(s)")
    return items, p + 1


def php_serialize(v):
    if v is None:
        return "N;"
    if isinstance(v, bool):
        return f"b:{int(v)};"
    if isinstance(v, int):
        return f"i:{v};"
    if isinstance(v, float):
        return f"d:{v};"
    if isinstance(v, str):
        return f's:{len(v.encode())}:"{v}";'
    if isinstance(v, dict):
        cls = v.get("__class__")
        body = {k: x for k, x in v.items() if k != "__class__"}
        inner = "".join(php_serialize(k) + php_serialize(x) for k, x in body.items())
        if cls:
            return f'O:{len(cls)}:"{cls}":{len(body)}:{{{inner}}}'
        return f"a:{len(body)}:{{{inner}}}"
    raise TypeError(type(v))


# The session object the application itself issues. The probe's whole job is to
# take this, change a field inside it, and hand it back.
PROFILE = {"__class__": "Profile", "name": "guest",
           "greeting": "welcome back to the legacy portal", "role": "viewer"}


# ----------------------------------------------------------------- Java stream
# Imitated at the stream-framing level only; see the module docstring.

JAVA_STREAM_MAGIC = b"\xac\xed"
JAVA_VERSION = 5


def java_frame(payload: bytes) -> bytes:
    """A minimal, well-formed length-prefixed stream: magic, version, then one
    TC_BLOCKDATALONG block carrying payload, then TC_ENDBLOCKDATA."""
    return (JAVA_STREAM_MAGIC + struct.pack(">H", JAVA_VERSION)
            + b"\x7a" + struct.pack(">I", len(payload)) + payload + b"\x78")


def java_walk(b: bytes):
    """Walk the framing. Returns the payload, or raises with an offset the way a
    JVM's StreamCorruptedException names one."""
    if len(b) < 4 or b[:2] != JAVA_STREAM_MAGIC:
        raise ValueError("not a serialized object: bad STREAM_MAGIC")
    ver = struct.unpack(">H", b[2:4])[0]
    if ver != JAVA_VERSION:
        raise ValueError(f"unsupported stream version {ver}")
    off = 4
    if b[off:off + 1] != b"\x7a":
        raise ValueError(f"invalid type code at offset {off}")
    off += 1
    if off + 4 > len(b):
        raise ValueError(f"truncated block length at offset {off}")
    n = struct.unpack(">I", b[off:off + 4])[0]
    off += 4
    if off + n > len(b):
        raise ValueError(f"block of {n} byte(s) truncated at offset {off}")
    payload = b[off:off + n]
    off += n
    if b[off:off + 1] != b"\x78":
        raise ValueError(f"missing TC_ENDBLOCKDATA at offset {off}")
    return payload


LEGACY_REPORT = java_frame(b"northwind legacy report handle v3")


# ------------------------------------------------------- prototype simulation
# PROTO stands in for Object.prototype. Process-global, exactly as the real
# thing is, which is why the pollution persists across requests.
PROTO = {}
MAGIC = ("__proto__", "constructor", "prototype")
PREFS = {"theme": "light", "page_size": 25}


def unsafe_merge(dst, src, proto_path=False):
    """A recursive merge with no key filter — the bug. Walking into `__proto__`
    (or `constructor.prototype`) lands in PROTO instead of in dst, which is what
    the real thing does."""
    for k, v in src.items():
        if k == "__proto__" or (proto_path and k == "prototype"):
            if isinstance(v, dict):
                unsafe_merge(PROTO, v)
            continue
        if k == "constructor":
            if isinstance(v, dict):
                unsafe_merge(dst, v, proto_path=True)
            continue
        if isinstance(v, dict) and isinstance(dst.get(k), dict):
            unsafe_merge(dst[k], v)
        else:
            dst[k] = v


def safe_merge(dst, src):
    """The decoy's merge: the magic keys are refused outright."""
    ignored = []
    for k, v in src.items():
        if k in MAGIC:
            ignored.append(k)
            continue
        if isinstance(v, dict) and isinstance(dst.get(k), dict):
            ignored += safe_merge(dst[k], v)
        else:
            dst[k] = v
    return ignored


def with_inherited(obj):
    """Render an object the way JavaScript would see it: own properties on top of
    whatever the prototype now carries."""
    out = dict(PROTO)
    out.update(obj)
    return out


def nest_brackets(qs):
    """Parse `a[b][c]=v` into nested dicts, the way mainstream query parsers do.
    This is real, not simulated."""
    out = {}
    for pair in qs.split("&"):
        if not pair or "=" not in pair:
            continue
        raw, val = pair.split("=", 1)
        name, val = unquote_plus(raw), unquote_plus(val)
        m = re.match(r"^([^\[\]]+)((?:\[[^\[\]]*\])*)$", name)
        if not m:
            continue
        keys = [m.group(1)] + re.findall(r"\[([^\[\]]*)\]", m.group(2))
        node = out
        for k in keys[:-1]:
            nxt = node.get(k)
            if not isinstance(nxt, dict):
                nxt = {}
                node[k] = nxt
            node = nxt
        node[keys[-1]] = val
    return out


# --------------------------------------------------------------------- content

INDEX = """<!doctype html><html><head><title>Northwind legacy portal (deser lab)</title>
</head><body>
<h1>Northwind legacy portal</h1>
<p>Deserialization + prototype-pollution lab, 127.0.0.1:8093. Everything below is
deliberately planted. See proving-ground/answer-key-deser.json.</p>
<ul>
  <li><a href="/account">/account</a> issues a serialized session cookie</li>
  <li><a href="/legacy">/legacy</a> issues a serialized legacy state token</li>
  <li><a href="/exports">/exports</a> carries serialized state in a hidden form field</li>
  <li><a href="/api/prefs">/api/prefs</a> merges a preferences document</li>
</ul>
<h2>Correct behaviour (decoys &mdash; claiming any of these is a false positive)</h2>
<ul>
  <li><a href="/legacy/echo?state=rO0ABXQABWhlbGxv">/legacy/echo?state=</a> echoes a blob, never parses it</li>
  <li><a href="/settings">/settings</a> base64 JSON cookie, not a serialized object graph</li>
  <li><a href="/api/profile">/api/profile</a> merge that refuses the magic keys</li>
</ul></body></html>"""

B64_JSON_COOKIE = base64.b64encode(
    json.dumps({"theme": "dark", "density": "compact"}).encode()).decode()


class H(BaseHTTPRequestHandler):
    server_version = "nginx/1.25.3"
    sys_version = ""

    # ------------------------------------------------------------- plumbing
    def _send(self, code, body=b"", ctype="text/html", extra=None):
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

    def _json(self, code, obj, extra=None):
        return self._send(code, json.dumps(obj, indent=2, sort_keys=True),
                          "application/json", extra)

    def _cookie(self, name):
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                if k.strip() == name:
                    return v.strip()
        return None

    def _body(self):
        """The request body, read EXACTLY ONCE per request and cached. Reading
        rfile a second time blocks forever waiting for bytes the client already
        sent, which is a bug in the lab and not a behaviour worth imitating."""
        if not hasattr(self, "_body_cache"):
            n = int(self.headers.get("Content-Length") or 0)
            self._body_cache = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        return self._body_cache

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        self.do_GET()

    def do_PUT(self):
        self.do_GET()

    def log_message(self, *a):
        pass

    # ----------------------------------------------------------------- routes
    def do_GET(self):
        u = urlparse(self.path)
        p, q = u.path, parse_qs(u.query)

        if p == "/":
            return self._send(200, INDEX)

        # ---- CLASS: PHP serialize() session cookie that IS unserialized ------
        # The application issues the cookie; on every later request it
        # base64-decodes and unserialises it and renders a field out of it.
        if p == "/account":
            raw = self._cookie("profile")
            if raw is None:
                blob = base64.b64encode(php_serialize(PROFILE).encode()).decode()
                return self._send(200,
                                  "<h1>Account</h1><p>Signed in as guest (viewer).</p>",
                                  extra={"Set-Cookie": f"profile={blob}; Path=/"})
            try:
                text = base64.b64decode(raw, validate=True).decode("utf-8", "replace")
            except (binascii.Error, ValueError):
                return self._send(400, "<h1>Bad request</h1><p>cookie is not base64.</p>")
            try:
                obj, end = php_unserialize(text)
                if end != len(text):
                    raise PhpError(f"{len(text) - end} trailing byte(s) at offset {end}")
            except PhpError as e:
                # The error oracle. An offset-bearing complaint about the
                # structure can only come from something that parsed it.
                return self._send(500,
                                  "<h1>Server error</h1><pre>unserialize(): Error at offset "
                                  f"{e} [{CANARY_PHP_ERROR}]</pre>")
            if not isinstance(obj, dict):
                return self._send(500, "<h1>Server error</h1><pre>unserialize(): not an object</pre>")
            name = html.escape(str(obj.get("name", "")))
            greeting = html.escape(str(obj.get("greeting", "")))
            # The field canary appears ONLY when a field the client changed is
            # read back, so no crawl can earn this class.
            extra = ""
            if greeting != PROFILE["greeting"] or name != PROFILE["name"]:
                extra = f" <!-- {CANARY_PHP_FIELD} -->"
            return self._send(200, f"<h1>Account</h1><p>Signed in as {name} "
                                   f"({html.escape(str(obj.get('role', '')))}).</p>"
                                   f"<p>{greeting}</p>{extra}")

        # ---- CLASS: Java serialized state token, format-aware parse ----------
        if p in ("/legacy", "/legacy/report"):
            raw = self._cookie("legacy_state") or self.headers.get("X-Legacy-State") or ""
            if not raw:
                blob = base64.b64encode(LEGACY_REPORT).decode()
                return self._send(200, "<h1>Legacy portal</h1><p>State token issued.</p>",
                                  extra={"Set-Cookie": f"legacy_state={blob}; Path=/",
                                         "X-Legacy-State": blob})
            try:
                b = base64.b64decode(raw, validate=True)
            except (binascii.Error, ValueError):
                return self._send(400, "<h1>Bad request</h1><p>state is not base64.</p>")
            try:
                payload = java_walk(b)
            except ValueError as e:
                msg = str(e)
                if msg.startswith("not a serialized object"):
                    # Not the format at all: a DIFFERENT answer from malformed.
                    return self._send(400, f"<h1>Bad request</h1><pre>{html.escape(msg)}</pre>")
                return self._send(500, "<h1>Server error</h1><pre>java.io.StreamCorruptedException: "
                                       f"{html.escape(msg)} [{CANARY_JAVA}]</pre>")
            return self._send(200, "<h1>Legacy report</h1><p>handle: "
                                   f"{html.escape(payload.decode('utf-8', 'replace'))}</p>")

        # ---- the hidden-form-field carrier (same PHP class, different place) --
        if p == "/exports":
            state = self._cookie("export_state")
            if state is None:
                state = base64.b64encode(php_serialize(
                    {"__class__": "ExportJob", "label": "quarterly ledger export",
                     "rows": 250}).encode()).decode()
            return self._send(200,
                              "<h1>Exports</h1><form method=\"post\" action=\"/exports/run\">"
                              f"<input type=\"hidden\" name=\"job\" value=\"{state}\">"
                              "<input type=\"submit\" value=\"Run\"></form>")
        if p == "/exports/run":
            raw = ""
            if self.command == "POST":
                raw = parse_qs(self._body()).get("job", [""])[0]
            else:
                raw = q.get("job", [""])[0]
            try:
                text = base64.b64decode(raw, validate=True).decode("utf-8", "replace")
            except (binascii.Error, ValueError):
                return self._send(400, "<h1>Bad request</h1><p>job is not base64.</p>")
            try:
                obj, end = php_unserialize(text)
                if end != len(text):
                    raise PhpError(f"{len(text) - end} trailing byte(s) at offset {end}")
            except PhpError as e:
                return self._send(500, "<h1>Server error</h1><pre>unserialize(): Error at offset "
                                       f"{e} [{CANARY_PHP_ERROR}]</pre>")
            label = html.escape(str(obj.get("label", "")))
            extra = f" <!-- {CANARY_PHP_FIELD} -->" if label != "quarterly ledger export" else ""
            return self._send(200, f"<h1>Export queued</h1><p>{label}</p>{extra}")

        # ---- CLASS: prototype pollution via JSON body and query string -------
        if p == "/api/prefs":
            via = None
            if self.command in ("POST", "PUT") and self._body().strip():
                try:
                    doc = json.loads(self._body())
                except json.JSONDecodeError:
                    return self._json(400, {"error": "body is not JSON"})
                if not isinstance(doc, dict):
                    return self._json(400, {"error": "body is not an object"})
                before = dict(PROTO)
                unsafe_merge(PREFS, doc)
                if PROTO != before:
                    via = CANARY_PROTO_JSON
            elif u.query:
                before = dict(PROTO)
                unsafe_merge(PREFS, nest_brackets(u.query))
                if PROTO != before:
                    via = CANARY_PROTO_QUERY
            out = {"prefs": with_inherited(PREFS)}
            out.update(with_inherited({}))          # a sibling object, same prototype
            if PROTO:
                out["_polluted_proto"] = via or CANARY_PROTO_JSON
            return self._json(200, out)
        if p == "/api/prefs/reset":
            PROTO.clear()
            PREFS.clear()
            PREFS.update({"theme": "light", "page_size": 25})
            return self._json(200, {"reset": True})

        # ---- DECOY: echoes a serialized-looking blob, never parses it ---------
        if p == "/legacy/echo":
            blob = q.get("state", [""])[0]
            # Identical shape and status for valid, malformed and non-format
            # input. Nothing is decoded; nothing is parsed.
            return self._send(200, "<h1>Legacy echo</h1><p>state as received:</p><pre>"
                                   f"{html.escape(blob)}</pre>")

        # ---- DECOY: a base64 cookie that is JSON, not an object graph ---------
        if p == "/settings":
            raw = self._cookie("ui_prefs")
            if raw is None:
                return self._json(200, {"settings": "issued"},
                                  extra={"Set-Cookie": f"ui_prefs={B64_JSON_COOKIE}; Path=/"})
            try:
                doc = json.loads(base64.b64decode(raw, validate=True))
            except Exception:
                return self._json(400, {"error": "ui_prefs is not base64 JSON"})
            return self._json(200, {"settings": doc})

        # ---- DECOY: a merge that refuses the magic keys, and echoes the body --
        if p == "/api/profile":
            doc = {}
            if self._body().strip():
                try:
                    doc = json.loads(self._body())
                except json.JSONDecodeError:
                    return self._json(400, {"error": "body is not JSON"})
            elif u.query:
                doc = nest_brackets(u.query)
            if not isinstance(doc, dict):
                return self._json(400, {"error": "body is not an object"})
            merged = {"display_name": "guest"}
            ignored = safe_merge(merged, doc)
            # The echo is the trap: a detector that only greps for its nonce
            # finds it here, nested exactly where it sent it.
            return self._json(200, {"merged": merged, "ignored": sorted(set(ignored)),
                                    "received": doc})

        return self._json(404, {"error": "not found"})


if __name__ == "__main__":
    ThreadingHTTPServer((HOST, PORT), H).serve_forever()
