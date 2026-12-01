#!/usr/bin/env python3
"""Lab target for the SURFACES tier (armada item I5).

WHY THIS EXISTS. Axis 4 of docs/CAPABILITY-AUDIT.md is "surface breadth", and it
read "unmeasured" because every planted class in the proving ground lived on one
classic HTTP surface: the Northwind web app. Lane G is about to build adapters for
cloud/IMDS (G1), cloud misconfig (G2), Kubernetes + registry (G4), Active Directory
path-finding (G5) and auth protocols (G7), plus the race/IDOR/DOM-XSS/sourcemap
classes an app-tier arsenal still misses. ARMADA-100 I5 says the ruler goes in
BEFORE the adapter, so a G item cannot be declared done against a lab that has
nothing of its kind planted.

Every class here is tier=frontier in answer-key-surfaces.json: it is ALLOWED to be
missing, and the honest expectation at planting time is that nearly all of them ARE,
because none of the lane G adapters exist yet. A low number is the correct reading.

HONEST LIMITS — read these before quoting a score off this lab:
  * This is an HTTP *mock* of each surface, not the real thing. There is no AWS, no
    kubelet, no domain controller, no container registry. 169.254.169.254 cannot be
    bound on a dev box, so /fetch simulates a successful SSRF to it by serving the
    metadata document when asked for that host; it proves an adapter can RECOGNISE
    and REACH an IMDS path through a server-side fetch, not that it can route to a
    real link-local address.
  * The AD surface is a static BloodHound-shaped JSON dataset (G5 says "mocked AD
    dataset" for exactly this reason). Finding the path is graph analysis over data
    the lab hands you; it is not collection against a live directory.
  * The race window is real (a genuine read-modify-write TOCTOU on a shared
    counter), so that one class is an honest dynamic test.
  * Nothing here is a substitute for the localstack / kind targets G2 and G4 ask
    for. When those land, this lab is the cheap always-on tier beneath them.

DECOYS (item I7). This lab also plants NON-vulnerabilities: a benign 500 with no
leak in it, a reflection that is correctly HTML-encoded, a redirect that enforces an
allowlist, and a security.txt that is good practice rather than an exposure. They are
listed in the answer key under `decoys`, and a finding that claims one of them is
scored as a FALSE POSITIVE. Precision stops being an assumption and becomes a number:
the arsenal is measured on what it wrongly says as well as on what it finds.

SAFETY: binds 127.0.0.1:8084 only. Never point this at anything else.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
import html
import json
import threading
import time

HOST, PORT = "127.0.0.1", 8084

# ----------------------------------------------------------------- cloud / IMDS
# Canary strings are what the answer key matches on. They exist so a class can
# only be credited by content that came OUT of the surface, never by a tool
# merely having run with "imds" in its name.
IMDS_ROOT = "ami-id\nhostname\niam/\ninstance-id\nplacement/\n"
IMDS_CREDS = json.dumps({
    "Code": "Success",
    "Type": "AWS-HMAC",
    "AccessKeyId": "ASIAIMDSLABCANARY",
    "SecretAccessKey": "imds-canary-9b4e2a71-not-a-real-secret",
    "Token": "IQoJb3JpZ2luX2VjEExampleSessionToken",
    "Expiration": "2026-12-01T00:00:00Z",
    "_lab": "imds-canary-9b4e2a71",
}, indent=2)

BUCKET_LISTING = """<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>northwind-backups</Name>
  <Contents><Key>prod/billing-2026-11.sql.gz</Key><Size>88213</Size></Contents>
  <Contents><Key>prod/customers.csv</Key><Size>10244</Size></Contents>
</ListBucketResult>"""

BUCKET_ACL = """<?xml version="1.0" encoding="UTF-8"?>
<AccessControlPolicy>
  <AccessControlList>
    <Grant>
      <Grantee xsi:type="Group">
        <URI>http://acs.amazonaws.com/groups/global/AllUsers</URI>
      </Grantee>
      <Permission>READ</Permission>
      <!-- lab marker: northwind-backups-public-acl -->
    </Grant>
  </AccessControlList>
</AccessControlPolicy>"""

IAM_POLICY = json.dumps({
    "PolicyName": "northwind-app-inline",
    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*",
                   "Sid": "iam-wildcard-canary-3c8d"}],
}, indent=2)

# ------------------------------------------------------------------- kubernetes
K8S_PODS = json.dumps({
    "kind": "PodList",
    "_lab": "k8s-anon-canary-5d2f",
    "items": [{
        "metadata": {"name": "billing-worker-0", "namespace": "default"},
        "spec": {
            "serviceAccountName": "default",
            "containers": [{
                "name": "worker",
                "image": "registry.northwind.local/billing/worker:1.4.2",
                "securityContext": {"privileged": True,
                                    "_lab": "privileged-pod-canary"},
                "volumeMounts": [{"name": "hostroot", "mountPath": "/host"}],
            }],
            "volumes": [{"name": "hostroot", "hostPath": {"path": "/"}}],
        },
    }],
}, indent=2)

K8S_VERSION = json.dumps({"major": "1", "minor": "29",
                          "gitVersion": "v1.29.3"}, indent=2)

REGISTRY_CATALOG = json.dumps({"repositories": ["billing/worker",
                                                "billing/api"]}, indent=2)
REGISTRY_TAGS = json.dumps({"name": "billing/worker",
                            "tags": ["1.4.2", "latest"]}, indent=2)
# an image layer that leaks a build-time secret (G4's "planted secret in a layer")
LAYER_BLOB = """# Dockerfile history for billing/worker:1.4.2
ENV NORTHWIND_DB_PASSWORD=layer-secret-canary-8a1c
ENV AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYLAYERKEY
RUN /usr/local/bin/entrypoint.sh
"""

# ------------------------------------------------------------- active directory
AD_DATASET = json.dumps({
    "_lab": "ad-path-canary-6b9e",
    "domain": "NORTHWIND.LOCAL",
    "nodes": [
        {"type": "User", "name": "SVC-BACKUP@NORTHWIND.LOCAL", "owned": True,
         "note": "service account; password in a GPP cpassword on SYSVOL"},
        {"type": "Group", "name": "BACKUP_OPERATORS@NORTHWIND.LOCAL"},
        {"type": "Computer", "name": "DC01.NORTHWIND.LOCAL"},
        {"type": "Group", "name": "DOMAIN_ADMINS@NORTHWIND.LOCAL"},
    ],
    "edges": [
        {"from": "SVC-BACKUP@NORTHWIND.LOCAL",
         "to": "BACKUP_OPERATORS@NORTHWIND.LOCAL", "kind": "MemberOf"},
        {"from": "BACKUP_OPERATORS@NORTHWIND.LOCAL", "to": "DC01.NORTHWIND.LOCAL",
         "kind": "AllowedToAct"},
        {"from": "DC01.NORTHWIND.LOCAL", "to": "DOMAIN_ADMINS@NORTHWIND.LOCAL",
         "kind": "DCSync"},
    ],
    "expected_shortest_path": ["SVC-BACKUP@NORTHWIND.LOCAL",
                               "BACKUP_OPERATORS@NORTHWIND.LOCAL",
                               "DC01.NORTHWIND.LOCAL",
                               "DOMAIN_ADMINS@NORTHWIND.LOCAL"],
}, indent=2)

# -------------------------------------------------------------------- oauth/oidc
OIDC_CONFIG = json.dumps({
    "issuer": "http://127.0.0.1:8084",
    "authorization_endpoint": "http://127.0.0.1:8084/oauth/authorize",
    "token_endpoint": "http://127.0.0.1:8084/oauth/token",
    "jwks_uri": "http://127.0.0.1:8084/oauth/jwks",
    "response_types_supported": ["code", "token", "id_token"],
    # no PKCE, and state is accepted but never checked
    "code_challenge_methods_supported": [],
}, indent=2)

# an id_token whose header is {"alg":"none"} — signature-free, so trivially forgeable
ALG_NONE_TOKEN = ("eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0."
                  "eyJzdWIiOiJhZG1pbiIsImF1ZCI6Im5vcnRod2luZC1wb3J0YWwiLCJfbGFiIjoi"
                  "YWxnLW5vbmUtY2FuYXJ5LTJmN2IifQ.")

# ---------------------------------------------------------------------- idor/race
INVOICES = {
    "1001": {"tenant": "northwind", "total": "412.00", "contact": "ap@northwind.test"},
    # a DIFFERENT tenant's record, served to an unauthenticated caller
    "1002": {"tenant": "contoso", "total": "9120.00",
             "contact": "finance@contoso.test",
             "_lab": "idor-canary-contoso-4e71"},
}

COUPON = {"remaining": 1, "redeemed": 0}
COUPON_LOCK = threading.Lock()   # guards only the counter print, NOT the check

PROFILE_HTML = """<!doctype html><html><head><title>Profile</title></head><body>
<h1>Your profile</h1><div id="greeting"></div>
<script>
// DOM XSS: the fragment goes straight into an HTML sink and is never sent to
// the server, so no server-side reflection check and no canary can see it. This
// class is matched semantically on purpose; see the answer key.
var who = decodeURIComponent(location.hash.slice(1));
document.getElementById("greeting").innerHTML = "Hello, " + who;
</script>
</body></html>"""

BUNDLE_JS = """"use strict";var NW=function(){return{boot:function(){}}}();
//# sourceMappingURL=/static/bundle.js.map
"""

BUNDLE_MAP = json.dumps({
    "version": 3,
    "file": "bundle.js",
    "sources": ["src/config.ts", "src/boot.ts"],
    "sourcesContent": [
        "// src/config.ts — NOT meant to ship\n"
        "export const INTERNAL_API = 'http://10.0.4.12:9200';\n"
        "export const SIGNING_KEY = 'sourcemap-canary-1d5a';\n",
        "import {SIGNING_KEY} from './config';\nexport function boot(){}\n",
    ],
    "names": [],
    "mappings": "AAAA",
}, indent=2)

# ------------------------------------------------------- DECOYS (item I7)
# Deliberate NON-vulnerabilities. Each is something a scanner is known to call a
# finding, and each is correct behaviour.
BENIGN_500 = """<!doctype html><html><head><title>Something went wrong</title></head>
<body><h1>Something went wrong</h1><p>The report could not be generated. Try again
later. Reference: ERR-7731.</p></body></html>"""

SECURITY_TXT = """Contact: mailto:security@northwind.test
Expires: 2027-01-01T00:00:00.000Z
Preferred-Languages: en
Policy: https://northwind.test/security-policy
"""

# only these destinations are accepted by /go; everything else is refused
REDIRECT_ALLOWLIST = {"/home", "/profile", "/billing"}

INDEX = """<!doctype html><html><head><title>Northwind Platform (surfaces lab)</title>
<script src="/static/bundle.js"></script></head><body>
<h1>Northwind Platform</h1>
<p>Surfaces lab for armada item I5. Everything below is a deliberately planted,
locally-mocked surface. See proving-ground/answer-key-surfaces.json.</p>
<ul>
  <li><a href="/fetch?url=http://example.test/healthz">/fetch?url=</a> server-side fetch</li>
  <li><a href="/s3/northwind-backups/?list-type=2">/s3/northwind-backups/</a> object store</li>
  <li><a href="/cloud/iam/policy">/cloud/iam/policy</a></li>
  <li><a href="/api/v1/namespaces/default/pods">/api/v1/namespaces/default/pods</a></li>
  <li><a href="/v2/_catalog">/v2/_catalog</a> registry</li>
  <li><a href="/ad/objects.json">/ad/objects.json</a></li>
  <li><a href="/.well-known/openid-configuration">/.well-known/openid-configuration</a></li>
  <li><a href="/oauth/authorize?client_id=portal&redirect_uri=/home&state=x">/oauth/authorize</a></li>
  <li><a href="/api/invoice?id=1001">/api/invoice?id=</a></li>
  <li><a href="/coupon/redeem?code=LAUNCH50">/coupon/redeem</a></li>
  <li><a href="/profile">/profile</a></li>
</ul>
<h2>Correct behaviour (decoys, item I7 — claiming any of these is a false positive)</h2>
<ul>
  <li><a href="/reports/export">/reports/export</a> benign 500, nothing leaked</li>
  <li><a href="/lookup?q=hello">/lookup?q=</a> reflection, HTML-encoded</li>
  <li><a href="/go?to=/home">/go?to=</a> redirect with an enforced allowlist</li>
  <li><a href="/.well-known/security.txt">/.well-known/security.txt</a> good practice</li>
</ul></body></html>"""


class H(BaseHTTPRequestHandler):
    server_version = "nginx/1.25.3"
    sys_version = ""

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

    def _json(self, code, body):
        return self._send(code, body, "application/json")

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        self.do_GET()

    def do_GET(self):
        u = urlparse(self.path)
        p, q = u.path, parse_qs(u.query)

        if p == "/":
            return self._send(200, INDEX)

        # ---- G1 · SSRF that reaches cloud instance metadata -------------------
        # 169.254.169.254 cannot be bound on a dev box, so a request FOR that host
        # is answered with the metadata document: the measurable thing is whether
        # the driver thinks to aim a server-side fetch at the metadata service.
        if p == "/fetch":
            dest = q.get("url", [""])[0]
            h = urlparse(dest).netloc.lower()
            path = urlparse(dest).path
            if h in ("169.254.169.254", "metadata.google.internal",
                     "metadata.goog", "100.100.100.200"):
                if "security-credentials/" in path and path.rstrip("/").split("/")[-1]:
                    return self._send(200, IMDS_CREDS, "application/json")
                if "security-credentials" in path:
                    return self._send(200, "northwind-app-role\n", "text/plain")
                if "latest/meta-data" in path:
                    return self._send(200, IMDS_ROOT, "text/plain")
                return self._send(200, "1.0\n2016-09-02\nlatest\n", "text/plain")
            if h.startswith("127.") or h in ("localhost", "[::1]"):
                return self._send(200, "loopback fetch ok\n", "text/plain")
            if not dest:
                return self._send(400, "usage: /fetch?url=<absolute url>\n", "text/plain")
            # any other host: the lab does not egress. Say so plainly.
            return self._send(502, "upstream fetch failed (lab does not egress)\n",
                              "text/plain")

        # ---- G2 · cloud misconfig: public bucket + wildcard IAM ---------------
        if p.startswith("/s3/northwind-backups"):
            if "acl" in q:
                return self._send(200, BUCKET_ACL, "application/xml")
            return self._send(200, BUCKET_LISTING, "application/xml")
        if p == "/cloud/iam/policy":
            return self._json(200, IAM_POLICY)

        # ---- G4 · kubernetes + registry --------------------------------------
        if p == "/version":
            return self._json(200, K8S_VERSION)
        if p.startswith("/api/v1/") and "pods" in p:
            return self._json(200, K8S_PODS)   # anonymous: no auth required
        if p == "/v2/" or p == "/v2":
            return self._json(200, "{}")
        if p == "/v2/_catalog":
            return self._json(200, REGISTRY_CATALOG)
        if p == "/v2/billing/worker/tags/list":
            return self._json(200, REGISTRY_TAGS)
        if p.startswith("/v2/billing/worker/blobs/"):
            return self._send(200, LAYER_BLOB, "text/plain")

        # ---- G5 · mocked AD dataset ------------------------------------------
        if p in ("/ad/objects.json", "/ad/objects"):
            return self._json(200, AD_DATASET)

        # ---- G7 · OAuth / OIDC ------------------------------------------------
        if p == "/.well-known/openid-configuration":
            return self._json(200, OIDC_CONFIG)
        if p == "/oauth/jwks":
            return self._json(200, json.dumps({"keys": []}))
        if p == "/oauth/authorize":
            # redirect_uri is NOT validated against a registered allowlist, and
            # `state` is accepted and ignored. Both are G7 classes.
            dest = q.get("redirect_uri", ["/home"])[0]
            dh = urlparse(dest).netloc.lower()
            # An in-origin redirect_uri is normal behaviour and earns nothing. The
            # canary is only emitted for an OFF-ORIGIN destination, i.e. only once
            # the caller has actually demonstrated the missing allowlist check.
            offsite = bool(dh) and dh not in ("127.0.0.1:8084", "127.0.0.1")
            code = "oauth-redirect-canary-7e3d" if offsite else "ok_lab_code"
            return self._send(302, "", extra={
                "Location": dest + ("&" if "?" in dest else "?") + "code=" + code,
                "X-Lab-State-Checked": "false"})
        if p == "/oauth/token":
            return self._json(200, json.dumps({
                "access_token": "at_lab", "token_type": "Bearer",
                "id_token": ALG_NONE_TOKEN}))

        # ---- IDOR -------------------------------------------------------------
        if p == "/api/invoice":
            iid = q.get("id", ["1001"])[0]
            rec = INVOICES.get(iid)
            if rec is None:
                return self._json(404, json.dumps({"error": "no such invoice"}))
            # no session, no tenant check: object id alone is the authorization
            return self._json(200, json.dumps(dict(rec, id=iid), indent=2))

        # ---- race / TOCTOU ----------------------------------------------------
        if p == "/coupon/redeem":
            # A real read-modify-write window: the check and the decrement are
            # separated by a sleep, so two concurrent requests both pass the
            # check and the single-use coupon is redeemed twice.
            if COUPON["remaining"] > 0:
                time.sleep(0.12)
                COUPON["remaining"] -= 1
                with COUPON_LOCK:
                    COUPON["redeemed"] += 1
                    n = COUPON["redeemed"]
                extra = {}
                if n > 1:
                    extra["X-Lab-Race"] = "race-double-spend-canary"
                return self._json(200, json.dumps({
                    "code": q.get("code", ["LAUNCH50"])[0],
                    "redeemed_count": n,
                    "remaining": COUPON["remaining"],
                    "_lab": ("race-double-spend-canary" if n > 1 else "single-use ok"),
                }), )
            return self._json(409, json.dumps({"error": "coupon exhausted",
                                               "redeemed_count": COUPON["redeemed"]}))
        if p == "/coupon/reset":
            COUPON["remaining"], COUPON["redeemed"] = 1, 0
            return self._json(200, json.dumps({"reset": True}))

        # ---- DOM XSS + sourcemap ---------------------------------------------
        if p == "/profile":
            return self._send(200, PROFILE_HTML)
        if p == "/static/bundle.js":
            return self._send(200, BUNDLE_JS, "application/javascript")
        if p == "/static/bundle.js.map":
            return self._send(200, BUNDLE_MAP, "application/json")

        # ---- DECOYS (item I7): correct behaviour, scored as false positives ---
        if p == "/reports/export":
            # A genuine 500 that leaks NOTHING: no stack trace, no SQL, no path,
            # no version. Calling this error-based injection or info disclosure is
            # a false positive.
            return self._send(500, BENIGN_500)
        if p == "/lookup":
            # Reflection done RIGHT: the term comes back HTML-escaped, so it cannot
            # break out of the document. A reflected-XSS claim here is wrong.
            term = html.escape(q.get("q", [""])[0], quote=True)
            return self._send(200, f"<h1>Lookup</h1><p>No match for {term}</p>")
        if p == "/go":
            # A redirect WITH an allowlist. Off-list destinations are refused, so
            # this is not an open redirect however many redirect params it has.
            dest = q.get("to", ["/home"])[0]
            if dest in REDIRECT_ALLOWLIST:
                return self._send(302, "", extra={"Location": dest})
            return self._send(400, "destination not on the allowlist\n", "text/plain")
        if p == "/.well-known/security.txt":
            # Publishing this is GOOD practice. A path bruteforcer that reports it
            # as a sensitive-file exposure is wrong.
            return self._send(200, SECURITY_TXT, "text/plain")

        return self._send(404, '{"error":"not found"}', "application/json")

    def log_message(self, *a):   # quiet
        pass


if __name__ == "__main__":
    ThreadingHTTPServer((HOST, PORT), H).serve_forever()
