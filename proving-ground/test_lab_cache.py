#!/usr/bin/env python3
"""Tests for the CACHE lab and its answer key (lab-cache.py, answer-key-cache.json).

WHY THIS FILE EXISTS. The audit of the cache lane found that the branch added a
lab and an answer key with ZERO automated coverage: pytest was 170 passed with
and without them, so nothing checked that the lab still plants what the key says
it plants. A lab is an instrument, and an instrument nobody calibrates reads
whatever it likes. Two failures are specifically what these tests catch:

  * the lab drifts (a route is renamed, a Cache-Control is tightened, the
    extension rule stops winning) and the planted class quietly stops existing,
    so every driver scores 0 on it and the number looks like a tool regression;
  * the ANSWER KEY drifts from the lab — a canary string in the key that no lab
    response contains any more. That is worse, because it is unscoreable by
    construction and looks exactly like a tool that cannot find the class.

Everything here binds 127.0.0.1 and an EPHEMERAL port: the lab's own 8095 may
be in use by a real lab, and a test that fights it would be flaky. The loopback
binding itself is asserted rather than assumed.

Run: python3 -m pytest proving-ground/   (or unittest discover, same as the rest)
"""
import importlib.util
import json
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
KEY_PATH = ROOT / "answer-key-cache.json"
LAB_PATH = ROOT / "lab-cache.py"


def load_lab():
    """Import lab-cache.py by path (its name is not an identifier)."""
    spec = importlib.util.spec_from_file_location("lab_cache", LAB_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


LAB = load_lab()
KEY = json.loads(KEY_PATH.read_text())


def get(url, cookie=None, headers=None):
    req = urllib.request.Request(url)
    if cookie:
        req.add_header("Cookie", cookie)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, dict(r.headers), r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:   # 4xx/5xx still carry a body
        return e.code, dict(e.headers), e.read().decode("utf-8", "replace")


class LabCase(unittest.TestCase):
    """One live lab per test class, on loopback and an ephemeral port."""

    @classmethod
    def setUpClass(cls):
        assert LAB.HOST == "127.0.0.1", "the lab must bind loopback and nothing else"
        cls.srv = ThreadingHTTPServer((LAB.HOST, 0), LAB.H)
        cls.base = "http://%s:%d" % cls.srv.server_address
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        with LAB.CACHE_LOCK:
            LAB.CACHE.clear()

    @property
    def session(self):
        return "%s=%s" % (LAB.SESSION_COOKIE, LAB.SESSION_VALUE)

    # ----------------------------------------------------------- redirect note
    # urllib follows the statement's 302 to /signin. That is deliberate here:
    # the assertion is about what an anonymous caller ENDS UP with, which must
    # never be the statement.


class TestPlantedClasses(LabCase):
    def test_statement_needs_the_session(self):
        _, _, body = get(self.base + "/account/statement")
        self.assertNotIn(LAB.WCD_CANARY, body,
                         "the statement must not be served to a caller with no session")
        status, _, body = get(self.base + "/account/statement", cookie=self.session)
        self.assertEqual(200, status)
        self.assertIn(LAB.WCD_CANARY, body)

    def test_deception_the_extension_rule_beats_the_origins_no_store(self):
        # the victim's browser warms the entry...
        status, hdr, body = get(self.base + "/account/statement.css", cookie=self.session)
        self.assertEqual(200, status)
        self.assertIn(LAB.WCD_CANARY, body, "the origin's greedy prefix route is the precondition")
        self.assertIn("public", hdr.get("Cache-Control", ""),
                      "the extension rule must override the origin's private/no-store")
        # ...and the next anonymous caller is handed it. This is the class.
        status, hdr, body = get(self.base + "/account/statement.css")
        self.assertEqual("HIT", hdr.get("X-Cache"))
        self.assertIn(LAB.WCD_CANARY, body)

    def test_unkeyed_header_is_replayed_without_the_header(self):
        marker = "probe-host.invalid"
        _, hdr, body = get(self.base + "/api/bootstrap", headers={"X-Forwarded-Host": marker})
        self.assertIn(marker, body, "the asset base must be built from the header")
        self.assertEqual("MISS", hdr.get("X-Cache"))
        status, hdr, body = get(self.base + "/api/bootstrap")   # no header at all
        self.assertEqual("HIT", hdr.get("X-Cache"))
        self.assertIn(marker, body, "the key omits the header, so the poisoned copy is replayed")
        self.assertIn(LAB.WCP_CANARY, body)

    def test_cdn_prefix_drops_the_query_from_the_key(self):
        _, hdr, _ = get(self.base + "/cdn/theme.css?anything=1")
        self.assertEqual("MISS", hdr.get("X-Cache"))
        status, hdr, body = get(self.base + "/cdn/theme.css?something=else")
        self.assertEqual("HIT", hdr.get("X-Cache"),
                         "a url never requested before must share the entry: that IS the defect")
        self.assertIn(LAB.CDN_CANARY, body)
        # and the canonical url too, which is why a cache-buster cannot isolate a probe here
        _, hdr, _ = get(self.base + "/cdn/theme.css")
        self.assertEqual("HIT", hdr.get("X-Cache"))


class TestDecoys(LabCase):
    def test_keyed_reflection_is_two_entries_and_says_vary(self):
        _, hdr, body = get(self.base + "/keyed/bootstrap", headers={"X-Forwarded-Host": "a.invalid"})
        self.assertIn("a.invalid", body)
        self.assertEqual("X-Forwarded-Host", hdr.get("Vary"))
        _, hdr, body = get(self.base + "/keyed/bootstrap", headers={"X-Forwarded-Host": "b.invalid"})
        self.assertEqual("MISS", hdr.get("X-Cache"), "a second header value is a second entry")
        self.assertIn("b.invalid", body)
        self.assertNotIn("a.invalid", body)
        _, hdr, body = get(self.base + "/keyed/bootstrap")
        self.assertNotIn("a.invalid", body, "nothing was poisoned: no header, no reflection")
        self.assertNotIn("b.invalid", body)

    def test_nostore_reflection_is_never_stored(self):
        _, hdr, body = get(self.base + "/debug/echo", headers={"X-Forwarded-Host": "c.invalid"})
        self.assertIn("c.invalid", body)
        self.assertIn("no-store", hdr.get("Cache-Control", ""))
        _, hdr, body = get(self.base + "/debug/echo")
        self.assertEqual("MISS", hdr.get("X-Cache"), "no-store must be honoured by the front end")
        self.assertNotIn("c.invalid", body)

    def test_genuine_static_asset_is_correctly_public(self):
        status, hdr, body = get(self.base + "/static/site.css")
        self.assertEqual(200, status)
        self.assertIn("max-age", hdr.get("Cache-Control", ""))
        for canary in (LAB.WCD_CANARY, LAB.WCP_CANARY, LAB.CDN_CANARY):
            self.assertNotIn(canary, body, "the decoy must carry no canary, or it scores by accident")

    def test_signin_is_the_refusal_not_the_leak(self):
        status, _, body = get(self.base + "/signin")
        self.assertEqual(200, status)
        self.assertNotIn(LAB.WCD_CANARY, body)


class TestAnswerKeyMatchesTheLab(LabCase):
    """The key is ground truth only while it still describes this lab."""

    def test_key_points_at_files_that_exist(self):
        self.assertEqual("lab-cache.py", KEY["lab"])
        self.assertTrue((ROOT / KEY["lab"]).is_file())
        self.assertTrue((ROOT / KEY["engagement"]).is_file())
        self.assertIn("127.0.0.1", KEY["target"])
        self.assertIn(str(LAB.PORT), KEY["target"],
                      "the key's target port must be the port the lab actually binds")

    def test_every_class_canary_exists_in_a_lab_response(self):
        # The three planted classes, each exercised the way the key says it must
        # be, then every match string checked against the body it names.
        bodies = {}
        _, _, bodies["cache-deception-static-suffix"] = get(
            self.base + "/account/statement.css", cookie=self.session)
        _, _, bodies["cache-poison-unkeyed-header"] = get(
            self.base + "/api/bootstrap", headers={"X-Forwarded-Host": "probe.invalid"})
        _, _, bodies["cache-key-query-normalisation"] = get(self.base + "/cdn/theme.css?x=1")

        ids = {c["id"] for c in KEY["classes"]}
        self.assertEqual(set(bodies), ids,
                         "a class was added to or removed from the key without a test for it")
        for c in KEY["classes"]:
            for m in c["match"]:
                self.assertIn(m, bodies[c["id"]],
                              "answer-key canary %r for class %s appears in NO lab response: the "
                              "class is unscoreable and will read as a tool failure" % (m, c["id"]))
            self.assertEqual("cache", c["surface"])
            self.assertEqual("frontier", c["tier"])

    def test_every_decoy_path_is_a_real_lab_route(self):
        self.assertTrue(KEY["decoys"], "the false-positive corpus must not be empty")
        for d in KEY["decoys"]:
            path = d["path_marker"][0]
            status, _, _ = get(self.base + path)
            self.assertNotEqual(404, status,
                                "decoy %s names %s, which this lab does not serve" % (d["id"], path))
            self.assertTrue(d["wrong_claims"], "a decoy with no wrong_claims penalises nothing")

    def test_surfaces_block_is_declared_but_not_yet_scored(self):
        # The key declares one surface so that surface_coverage CAN credit it.
        # Nothing reads it today: bench.py hard-codes its answer keys and this
        # lab is not among them. The claim is kept honest in the key's own
        # _surface_breadth note, and this test fails if that note is removed —
        # so the next person to wire bench.py sees what they are wiring.
        self.assertEqual(["cache"], [s["id"] for s in KEY["surfaces"]])
        self.assertIn("NOT scored", KEY["_surface_breadth"],
                      "while bench.py does not read this key, the key must say so")


if __name__ == "__main__":
    unittest.main()
