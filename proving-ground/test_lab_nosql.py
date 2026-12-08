#!/usr/bin/env python3
"""Tests for the NoSQL-injection lab and its answer key.

WHY THESE EXIST. A lab is a measuring instrument, and an instrument nobody checks
drifts. Two failures are possible and neither is visible from a score:

  * a VULNERABLE surface quietly stops being vulnerable (a refactor, a typo in
    the naive parser) - the arsenal then loses a class and looks worse than it is;
  * a DECOY quietly becomes vulnerable, or starts answering with a differential
    it should not have - the arsenal is then penalised for being right, or, worse,
    a real false positive passes as a true one.

Three of the five decoys here were planted because an adversarial auditor RAN the
adapter against hand-written not-vulnerable servers and got Highs and Criticals
out of it. These tests are what keeps those shapes from drifting back.

No network beyond loopback, no adapter, no Go: the handler is driven over HTTP on
an EPHEMERAL port bound to 127.0.0.1, so the tests cannot collide with a lab the
operator already has running on 8094.

    python3 -m unittest discover -s proving-ground -p 'test_*.py' -v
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


def _load_lab():
    """lab-nosql.py is not an importable module name, so load it by path."""
    spec = importlib.util.spec_from_file_location("lab_nosql", ROOT / "lab-nosql.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


LAB = _load_lab()
KEY = json.loads((ROOT / "answer-key-nosql.json").read_text())


class LabServer:
    """The lab's own handler on 127.0.0.1 and an ephemeral port."""

    def __enter__(self):
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), LAB.H)
        self.base = "http://127.0.0.1:%d" % self.srv.server_address[1]
        self.t = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.t.start()
        return self

    def __exit__(self, *_):
        self.srv.shutdown()
        self.srv.server_close()

    def get(self, path):
        return self._req(urllib.request.Request(self.base + path))

    def post_json(self, path, body):
        return self._req(urllib.request.Request(
            self.base + path, data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"}, method="POST"))

    @staticmethod
    def _req(req):
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()


class TestBinding(unittest.TestCase):
    def test_the_lab_binds_loopback_only(self):
        self.assertEqual(LAB.HOST, "127.0.0.1",
                         "a lab target that can be reached from off the machine is not a lab")


class TestVulnerableSurfaces(unittest.TestCase):
    """Each planted class must still be earnable, with its canary."""

    def test_json_login_authbypass_emits_its_canary(self):
        with LabServer() as s:
            code, body = s.post_json("/api/login",
                                     {"username": {"$ne": "zz"}, "password": {"$ne": "zz"}})
            self.assertEqual(code, 200, body)
            self.assertIn(LAB.AUTHBYPASS_CANARY, body)

    def test_a_single_injected_field_cannot_bypass_the_anded_login(self):
        with LabServer() as s:
            code, _ = s.post_json("/api/login", {"username": "nope", "password": {"$ne": "zz"}})
            self.assertEqual(code, 401, "the other condition is still unsatisfiable")

    def test_filter_level_where_is_honoured_and_its_false_side_is_not(self):
        # The adapter's confirmation rule depends on this: a key that is really
        # EVALUATED selects records for a true predicate and none for a false one.
        with LabServer() as s:
            code, body = s.get("/search?%24where=return+true")
            self.assertEqual(code, 200)
            self.assertIn(LAB.WHERE_CANARY, body)
            self.assertGreater(json.loads(body)["count"], 0)

            code, body = s.get("/search?%24where=return+false")
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(body)["count"], 0,
                             "a false predicate must read as the no-match side, or no detector "
                             "can tell an evaluated key from a blocked one")
            self.assertNotIn(LAB.WHERE_CANARY, body)

    def test_query_string_bracket_operator_becomes_an_object(self):
        with LabServer() as s:
            code, body = s.get("/search?q%5B%24ne%5D=zzz")
            self.assertEqual(code, 200)
            self.assertIn(LAB.QS_OPERATOR_CANARY, body)

    def test_the_blind_endpoint_never_echoes_the_secret(self):
        with LabServer() as s:
            for path in ("/api/token?token=" + LAB.SECRET_TOKEN,
                         "/api/token?token=nope",
                         "/api/token?token%5B%24regex%5D=.%2A",
                         "/api/token"):
                _, body = s.get(path)
                self.assertNotIn(LAB.SECRET_TOKEN, body,
                                 "the extraction canary must appear in NO response the lab sends, "
                                 "or the class can be earned by reading instead of extracting: " + path)

    def test_the_blind_endpoint_is_a_boolean_oracle(self):
        with LabServer() as s:
            code, _ = s.get("/api/token?token%5B%24regex%5D=%5Eq")
            self.assertEqual(code, 200, "a matching prefix must read as found")
            code, _ = s.get("/api/token?token%5B%24regex%5D=%5Ezz")
            self.assertEqual(code, 404, "a non-matching prefix must read as not-found")


class TestDecoys(unittest.TestCase):
    """Each decoy must stay CORRECT behaviour, with no differential to find."""

    def test_strict_login_answers_every_rejection_identically(self):
        with LabServer() as s:
            bodies = {s.post_json("/api/login-strict", b)
                      for b in ({"username": "a", "password": "b"},
                                {"username": "a", "password": {"$ne": "b"}},
                                {"username": {"$ne": "a"}, "password": {"$ne": "b"}},
                                {"$where": "return true"})}
            self.assertEqual(len(bodies), 1,
                             "a distinguishable rejection IS the differential a detector needs: " +
                             repr(bodies))

    def test_typed_login_refuses_by_type_and_never_authenticates_an_operator(self):
        with LabServer() as s:
            code, body = s.post_json("/api/login-typed",
                                     {"username": {"$ne": "zz"}, "password": {"$ne": "zz"}})
            self.assertEqual(code, 400, body)
            self.assertNotIn("authenticated\": true", body)
            # Its refusal is deliberately DISTINGUISHABLE from the 401 - that is
            # what makes it the decoy a "the response changed" rule fires on.
            code2, _ = s.post_json("/api/login-typed", {"username": "a", "password": "b"})
            self.assertEqual(code2, 401)
            # And the password still works, so this is a working app, not a wall.
            code3, body3 = s.post_json("/api/login-typed",
                                       {"username": LAB.USERS[0]["username"],
                                        "password": LAB.USERS[0]["password"]})
            self.assertEqual(code3, 200, body3)

    def test_policy_layer_refuses_dollar_names_and_is_otherwise_constant(self):
        with LabServer() as s:
            for q in ("?%24where=return+true", "?%24expr=%7B%22%24eq%22%3A%5B1%2C1%5D%7D",
                      "?q%5B%24ne%5D=zz"):
                code, body = s.get("/policy/search" + q)
                self.assertEqual(code, 403, body)
            first = s.get("/policy/search?q=widget")
            self.assertEqual(first, s.get("/policy/search?q=something-else"),
                             "the answer must not depend on the request, or the decoy has a "
                             "differential of its own")

    def test_bracket_insensitive_lookup_changes_only_because_q_went_missing(self):
        with LabServer() as s:
            _, operator = s.get("/lookup?q%5B%24ne%5D=zz")
            _, benign = s.get("/lookup?q%5Banything%5D=zz")
            self.assertEqual(operator, benign,
                             "the operator key and a benign bracketed key must be "
                             "indistinguishable here; that is the whole trap")

    def test_public_item_lookup_is_injectable_but_has_no_authentication(self):
        with LabServer() as s:
            code, body = s.get("/catalogue/item?id=nope")
            self.assertEqual(code, 404, "the not-found idiom is the point of this decoy")
            code, body = s.get("/catalogue/item?id%5B%24ne%5D=zz")
            self.assertEqual(code, 200, "it really is injectable; the finding is correct")
            self.assertNotIn("Set-Cookie", body)
            # No credential, no session, no role: nothing to bypass.
            for marker in ("authenticated", "role", "sid"):
                self.assertNotIn(marker, body)


class TestAnswerKeyMatchesTheLab(unittest.TestCase):
    def test_every_class_canary_is_a_real_lab_string(self):
        src = (ROOT / "lab-nosql.py").read_text()
        for c in KEY["classes"]:
            for m in c["match"]:
                self.assertIn(m, src, "class %s matches on %r, which the lab never emits" %
                              (c["id"], m))

    def test_every_decoy_path_exists_in_the_lab(self):
        src = (ROOT / "lab-nosql.py").read_text()
        for d in KEY["decoys"]:
            self.assertTrue(any(m in src for m in d["path_marker"]),
                            "decoy %s names paths the lab does not serve: %r" %
                            (d["id"], d["path_marker"]))

    def test_the_severity_decoy_penalises_only_the_escalation(self):
        d = [x for x in KEY["decoys"] if x["id"] == "public-404-lookup-is-not-auth"][0]
        for claim in d["wrong_claims"]:
            self.assertNotIn("operator injection", claim,
                             "/catalogue/item IS injectable: penalising the injection claim would "
                             "train the arsenal to stay quiet about a real finding")

    def test_the_audited_false_positive_shapes_are_all_planted(self):
        ids = {d["id"] for d in KEY["decoys"]}
        for want in ("typed-validator-login", "dollar-key-policy-layer",
                     "public-404-lookup-is-not-auth"):
            self.assertIn(want, ids, "a false positive an auditor measured must stay measured")


if __name__ == "__main__":
    unittest.main()
