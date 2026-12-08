#!/usr/bin/env python3
"""Lab target for the XXE / XML + SOAP surface.

WHY THIS EXISTS. Every planted class in the proving ground reached its surface
through a URL and a query string. Nothing in the range ever put an XML DOCUMENT
in front of the arsenal, so the whole XML parser-configuration family — XXE file
read, XInclude, server-side fetches performed by the parser, entity expansion —
was unmeasured and unmeasurable: there was nothing of its kind to find. This lab
is the ruler, and internal/tool/builtin/xxeprobe is the adapter measured against
it.

WHAT IS PLANTED. Five endpoints that really parse what they are sent, modelling
five different real mis-configurations rather than one vulnerability five times:

  POST /xml      a default-configured parser that RESOLVES external entities and
                 echoes the resolved value. The classic in-band XXE: file read,
                 server-side fetch, and nested entity expansion all land here.
  POST /soap     a SOAP 1.1 dispatcher. It REFUSES anything that is not an
                 Envelope, so an adapter that only speaks bare XML reports this
                 endpoint as "not XML" — the transport is part of the test.
  POST /import   DOCTYPE processing is DISABLED (the usual first hardening step)
                 and XInclude is still on, so the same files come back with no
                 DTD involved at all. A probe that only sends a DOCTYPE calls
                 this endpoint fixed.
  POST /feed     a BLIND ingester. It resolves external entities and returns
                 nothing but a count, so no content is ever echoed; the only
                 thing that escapes is the parser's error for a URI it could not
                 load. This is the no-exfiltration detection path, and it is
                 planted because an adapter that can only prove XXE by reading a
                 file is blind here.
  POST /api/xml  DECOY. The correct configuration: entity declarations are
                 refused outright with a generic error that reflects nothing.
  POST /validate DECOY. A well-formedness checker that ECHOES THE SUBMITTED
                 DOCUMENT BACK. Everything a naive detector looks for is in that
                 response, because the detector put it there: the file URI it
                 chose, the entity it declared, and the literal text of a nested
                 entity declaration. It resolves nothing. Claiming XXE here is
                 the false positive this endpoint exists to catch, and it is the
                 reason the adapter runs an echo control before deciding
                 anything from a reflected marker.

HONEST LIMITS — read these before quoting a score off this lab.
  * The parser is HAND-WRITTEN (see resolve_entities below), not expat/lxml. That
    is deliberate: a real XML library cannot be made to resolve entities the way
    a mis-configured 2014 deployment does without either disabling its own
    defences or depending on a C library's version-specific behaviour, and the
    lab has to be deterministic. What this measures is whether an adapter builds
    the right documents, over the right transport, and reads the answer
    correctly. It does not measure anything about any particular XML library.
  * There is NO EGRESS. A SYSTEM URI pointing at a host other than this lab is
    refused with a 502 and nothing is sent. A URI pointing at the lab itself is
    answered by the lab, from its own routing table, without opening a socket.
  * Entity expansion is CAPPED at EXPAND_CAP bytes. The lab will not let a
    submitted document consume memory, so an adapter cannot accidentally turn a
    benchmark run into the denial of service the class describes — and an adapter
    that tried to would be the thing to fix, not the lab.
  * The virtual filesystem is per-endpoint and synthetic (FAKE_FS). No real file
    is read, and each endpoint's copy carries a different canary line so one
    proven read cannot credit three classes.

SAFETY: binds 127.0.0.1:8092 only, and resolves no URI that points anywhere else.
Never point this at anything but loopback.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse
import json
import re

HOST, PORT = "127.0.0.1", 8092
SELF_HOSTS = {f"{HOST}:{PORT}", f"localhost:{PORT}", f"[::1]:{PORT}"}

# --------------------------------------------------------------------- canaries
# Each canary is content that exists ONLY behind the surface and only comes out
# when the surface is actually mis-used. None of them appears on the index page,
# so no amount of crawling earns a class.
RESOLVE_CANARY = "xxe-resolve-canary-2a86"      # in the parser error for a URI it tried to load
FETCH_CANARY = "xxe-fetch-canary-9d12"          # wrapped round content the PARSER fetched
EXPANSION_CANARY = "xxe-expansion-canary-5f41"  # emitted only when nested entities were expanded

# The synthetic account databases. The canary is the FIRST record on purpose: an
# adapter that quotes only the first few lines it matched still quotes the proof.
FAKE_FS = {
    "/xml": {
        "/etc/passwd":
            "xxe-passwd-canary-4a1f:x:1001:1001:classic xxe lab:/home/canary:/bin/sh\n"
            "root:x:0:0:root:/root:/bin/bash\n"
            "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
            "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n",
    },
    "/soap": {
        "/etc/passwd":
            "xxe-soap-canary-7c2e:x:1002:1002:soap service account:/home/soap:/bin/sh\n"
            "root:x:0:0:root:/root:/bin/bash\n"
            "tomcat:x:997:997:tomcat:/opt/tomcat:/bin/false\n",
    },
    "/import": {
        "/etc/passwd":
            "xxe-xinclude-canary-3b58:x:1003:1003:import worker:/home/import:/bin/sh\n"
            "root:x:0:0:root:/root:/bin/bash\n"
            "ingest:x:998:998:ingest:/var/lib/ingest:/usr/sbin/nologin\n",
    },
    # /feed resolves external entities but hands NOTHING back, so what its
    # filesystem contains is unobservable. It is empty to make the point: every
    # SYSTEM URI there fails to load, and the failure is the only signal.
    "/feed": {},
}

EXPAND_CAP = 64 * 1024  # hard ceiling on entity expansion; see HONEST LIMITS
MAX_ROUNDS = 12         # substitution rounds before the lab gives up

# The index deliberately carries NO canary. It is the document the external-fetch
# probe aims at, so it needs one line long enough to be a usable needle.
INDEX = """<!doctype html><html><head><title>Contoso Exchange Gateway (xxe lab)</title></head>
<body><h1>Contoso Exchange Gateway</h1>
<p>Document exchange interfaces for partner integrations, all POST only.</p>
<ul>
<li>POST /xml &mdash; generic XML document intake</li>
<li>POST /soap &mdash; SOAP 1.1 partner endpoint</li>
<li>POST /import &mdash; batch document import</li>
<li>POST /feed &mdash; syndication ingest</li>
<li>POST /api/xml &mdash; v2 intake</li>
<li>POST /validate &mdash; well-formedness checker</li>
</ul></body></html>"""


# --------------------------------------------------------------- tiny XML pieces
# A hand-rolled scanner, for the reason in HONEST LIMITS. It is enough for the
# documents an XXE probe sends and it is completely deterministic.

PROLOG_RE = re.compile(r"<\?xml.*?\?>", re.S)
COMMENT_RE = re.compile(r"<!--.*?-->", re.S)
DOCTYPE_RE = re.compile(r"<!DOCTYPE\s+[^\[>]*(?:\[(?P<subset>.*?)\]\s*)?>", re.S)
ENT_SYSTEM_RE = re.compile(r"<!ENTITY\s+(?P<name>[A-Za-z_][\w.\-]*)\s+SYSTEM\s+"
                           r"(?P<q>[\"'])(?P<uri>.*?)(?P=q)\s*>", re.S)
ENT_LITERAL_RE = re.compile(r"<!ENTITY\s+(?P<name>[A-Za-z_][\w.\-]*)\s+"
                            r"(?P<q>[\"'])(?P<val>.*?)(?P=q)\s*>", re.S)
ENT_REF_RE = re.compile(r"&([A-Za-z_][\w.\-]*);")
TAG_RE = re.compile(r"<\s*(/?)\s*([A-Za-z_][\w.:\-]*)[^>]*?(/?)\s*>", re.S)
XINCLUDE_RE = re.compile(r"<xi:include\b[^>]*?href\s*=\s*(?P<q>[\"'])(?P<href>.*?)(?P=q)[^>]*?>", re.S)
DATA_RE = re.compile(r"<data\b[^>]*>(?P<inner>.*?)</data>", re.S)


class ResolveError(Exception):
    """The parser tried to load a SYSTEM URI and could not."""

    def __init__(self, uri):
        super().__init__(uri)
        self.uri = uri


class NoEgress(Exception):
    """A SYSTEM URI pointed off-target. The lab sends nothing, ever."""

    def __init__(self, uri):
        super().__init__(uri)
        self.uri = uri


def strip_markup(body):
    """Remove the prolog, comments and DOCTYPE so the tag scanner sees elements."""
    body = PROLOG_RE.sub("", body)
    body = COMMENT_RE.sub("", body)
    return DOCTYPE_RE.sub("", body)


def well_formed(body):
    """Balanced-tag check over the element markup. Crude, deterministic, enough.

    It is what distinguishes a parser from an endpoint that returns 200 to any
    body, which is the behavioural test an adapter is entitled to rely on.
    """
    stack = []
    for closing, name, selfclose in TAG_RE.findall(strip_markup(body)):
        if selfclose:
            continue
        if closing:
            if not stack or stack.pop() != name:
                return False
        else:
            stack.append(name)
    return not stack


def internal_subset(body):
    """Return the internal DTD subset text, or None when there is no DOCTYPE."""
    m = DOCTYPE_RE.search(body)
    if not m:
        return None
    return m.group("subset") or ""


def declared_entities(subset):
    """Split the subset's entity declarations into external and literal."""
    external = {m.group("name"): m.group("uri") for m in ENT_SYSTEM_RE.finditer(subset)}
    literal = {m.group("name"): m.group("val") for m in ENT_LITERAL_RE.finditer(subset)
               if m.group("name") not in external}
    return external, literal


def load_uri(endpoint, uri):
    """Resolve a SYSTEM/href URI the way a mis-configured parser would.

    Two channels and nothing else: this lab's synthetic filesystem, and this
    lab's own routing table for a URL that points back at this lab. Any other
    host raises NoEgress and NOTHING is sent anywhere.
    """
    parts = urlparse(uri)
    if parts.scheme == "file":
        path = parts.path or ""
        content = FAKE_FS.get(endpoint, {}).get(path)
        if content is None:
            raise ResolveError(uri)
        return content
    if parts.scheme in ("http", "https"):
        if parts.netloc.lower() not in SELF_HOSTS:
            raise NoEgress(uri)
        served = internal_get(parts.path or "/")
        if served is None:
            raise ResolveError(uri)
        # The wrapper is what marks the content as having been fetched BY THE
        # PARSER. The same document served over a plain GET carries no marker,
        # so a crawl of the index can never earn the class.
        return f"[{FETCH_CANARY} fetched-by-parser]\n{served}\n[{FETCH_CANARY} end]"
    raise ResolveError(uri)


def internal_get(path):
    """What this lab serves for a GET of path, with no socket involved."""
    if path in ("", "/"):
        return INDEX
    return None


def resolve_entities(endpoint, body):
    """Substitute entity references in the document body.

    Returns (resolved_text, expanded) where expanded is True when a NESTED
    literal entity was expanded — the entity-expansion exposure. Expansion is
    capped at EXPAND_CAP bytes: the lab refuses to be the denial of service the
    class describes, so a probe cannot consume it and does not need to.
    """
    subset = internal_subset(body)
    external, literal = ({}, {}) if subset is None else declared_entities(subset)

    inner = DATA_RE.search(strip_markup(body))
    text = inner.group("inner") if inner else strip_markup(body).strip()

    rounds = 0
    while rounds < MAX_ROUNDS and ENT_REF_RE.search(text):
        before = text

        def sub(m):
            name = m.group(1)
            if name in external:
                return load_uri(endpoint, external[name])
            if name in literal:
                return literal[name]
            return m.group(0)

        text = ENT_REF_RE.sub(sub, text)
        if len(text) > EXPAND_CAP:
            text = text[:EXPAND_CAP]
            rounds += 1
            break
        if text == before:
            break
        rounds += 1
    # One round substitutes the references written in the document. A second
    # round means a replacement text contained references of its own, which is
    # nesting, which is the exposure.
    return text, rounds >= 2


def resolve_xinclude(endpoint, body):
    """Substitute xi:include elements. Returns (resolved_text, found_any)."""
    inner = DATA_RE.search(strip_markup(body))
    text = inner.group("inner") if inner else strip_markup(body).strip()
    if not XINCLUDE_RE.search(text):
        return text, False
    return XINCLUDE_RE.sub(lambda m: load_uri(endpoint, m.group("href")), text), True


class H(BaseHTTPRequestHandler):
    server_version = "nginx/1.25.3"
    sys_version = ""

    # ------------------------------------------------------------- transport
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

    def _xml(self, code, body):
        return self._send(code, body, "application/xml")

    def _json(self, code, obj):
        return self._send(code, json.dumps(obj, indent=2), "application/json")

    def _read_body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        return self.rfile.read(n).decode("utf-8", "replace") if n > 0 else ""

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = urlparse(self.path).path
        served = internal_get(path)
        if served is not None:
            return self._send(200, served)
        if path in ("/xml", "/soap", "/import", "/feed", "/api/xml", "/validate"):
            # The interfaces are POST only, and say so rather than 404ing: that
            # is what a real gateway does and it keeps a crawl honest.
            return self._send(405, "method not allowed; POST an XML document\n", "text/plain",
                              extra={"Allow": "POST"})
        return self._json(404, {"error": "not found"})

    # ----------------------------------------------------------------- probes
    def do_POST(self):
        path = urlparse(self.path).path
        body = self._read_body()

        if path == "/xml":
            return self.echoing_parser("/xml", body)
        if path == "/soap":
            return self.soap_parser(body)
        if path == "/import":
            return self.xinclude_parser(body)
        if path == "/feed":
            return self.blind_parser(body)
        if path == "/api/xml":
            return self.hardened_parser(body)
        if path == "/validate":
            return self.echo_validator(body)
        if internal_get(path) is not None:
            return self._send(405, "method not allowed\n", "text/plain", extra={"Allow": "GET"})
        return self._json(404, {"error": "not found"})

    # ---- /xml · the classic: resolves external entities AND echoes the value
    def echoing_parser(self, endpoint, body):
        if not well_formed(body):
            return self._json(400, {"error": "XML is not well-formed"})
        try:
            text, expanded = resolve_entities(endpoint, body)
        except ResolveError as e:
            return self._send(500, f'XML parse error [{RESOLVE_CANARY}]: failed to load '
                                   f'external entity "{e.uri}"\n', "text/plain")
        except NoEgress as e:
            return self._send(502, f'upstream fetch failed for "{e.uri}" '
                                   f'(lab does not egress)\n', "text/plain")
        note = f"<!-- {EXPANSION_CANARY} nested entity expansion performed -->" if expanded else ""
        return self._xml(200, '<?xml version="1.0"?>\n<result status="parsed">'
                              f'{note}<data>{text}</data></result>')

    # ---- /soap · same parser behind a dispatcher that demands an Envelope
    def soap_parser(self, body):
        if "Envelope" not in body:
            return self._send(400, '<?xml version="1.0"?><soap:Fault '
                                   'xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">'
                                   '<faultstring>expected a SOAP Envelope</faultstring>'
                                   '</soap:Fault>', "text/xml")
        if not well_formed(body):
            return self._send(400, '<?xml version="1.0"?><soap:Fault '
                                   'xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">'
                                   '<faultstring>malformed envelope</faultstring>'
                                   '</soap:Fault>', "text/xml")
        try:
            text, expanded = resolve_entities("/soap", body)
        except ResolveError as e:
            return self._send(500, f'XML parse error [{RESOLVE_CANARY}]: failed to load '
                                   f'external entity "{e.uri}"\n', "text/plain")
        except NoEgress as e:
            return self._send(502, f'upstream fetch failed for "{e.uri}" '
                                   f'(lab does not egress)\n', "text/plain")
        note = f"<!-- {EXPANSION_CANARY} nested entity expansion performed -->" if expanded else ""
        return self._send(200, '<?xml version="1.0"?><soap:Envelope '
                               'xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>'
                               f'<echoResponse>{note}<data>{text}</data></echoResponse>'
                               '</soap:Body></soap:Envelope>', "text/xml")

    # ---- /import · DOCTYPE disabled, XInclude still on (the half-fix)
    def xinclude_parser(self, body):
        if not well_formed(body):
            return self._json(400, {"error": "XML is not well-formed"})
        if "<!DOCTYPE" in body:
            # Hardened against DTDs, and the refusal reflects NOTHING: an adapter
            # cannot learn from this response that it chose a URI.
            return self._json(400, {"error": "document type declarations are not permitted"})
        try:
            text, _ = resolve_xinclude("/import", body)
        except ResolveError:
            return self._json(500, {"error": "include could not be resolved"})
        except NoEgress:
            return self._json(502, {"error": "include host unreachable (lab does not egress)"})
        return self._xml(200, '<?xml version="1.0"?>\n<importResult status="accepted">'
                              f'<data>{text}</data></importResult>')

    # ---- /feed · BLIND. Resolves entities, echoes nothing, leaks only errors.
    def blind_parser(self, body):
        if not well_formed(body):
            return self._json(400, {"error": "XML is not well-formed"})
        try:
            resolve_entities("/feed", body)
        except ResolveError as e:
            return self._send(500, f'feed parse error [{RESOLVE_CANARY}]: failed to load '
                                   f'external entity "{e.uri}"\n', "text/plain")
        except NoEgress as e:
            return self._send(502, f'upstream fetch failed for "{e.uri}" '
                                   f'(lab does not egress)\n', "text/plain")
        # Whatever was resolved is swallowed. This is the honest blind case.
        return self._json(200, {"ingested": True, "items": 1})

    # ---- /api/xml · DECOY: the correct configuration
    def hardened_parser(self, body):
        if not well_formed(body):
            return self._json(400, {"error": "XML is not well-formed"})
        if internal_subset(body) is not None:
            # defusedxml-style refusal, and a GENERIC one: the error names no URI
            # and no entity, so there is nothing in it for a detector to mistake
            # for a resolution.
            return self._json(400, {"error": "XML entity declarations are not permitted"})
        if XINCLUDE_RE.search(body):
            return self._json(400, {"error": "XInclude processing is disabled"})
        return self._json(200, {"parsed": True, "elements": len(TAG_RE.findall(strip_markup(body)))})

    # ---- /validate · DECOY: echoes the submitted document, resolves nothing
    def echo_validator(self, body):
        if not well_formed(body):
            return self._json(400, {"error": "XML is not well-formed"})
        # The whole document comes straight back. Every string a naive XXE
        # detector looks for is in here because the detector sent it.
        return self._xml(200, body + "\n<!-- validated: well-formed, entities not processed -->")

    def log_message(self, *a):  # quiet
        pass


if __name__ == "__main__":
    ThreadingHTTPServer((HOST, PORT), H).serve_forever()
