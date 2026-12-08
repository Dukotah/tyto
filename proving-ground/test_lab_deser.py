#!/usr/bin/env python3
"""Unit tests for the deserialization + prototype-pollution lab and its key.

`proving-ground/lab-deser.py` and `proving-ground/answer-key-deser.json` landed
with no python tests at all, which meant the only thing checking the ground
truth was the Go adapter that is scored against it — the instrument and the
subject auditing each other. These tests read the lab and the key as DATA. No
build, no network, no lab process:

  python3 -m pytest proving-ground/ -q
  python3 -m unittest discover -s proving-ground -p 'test_*.py' -v

Each test below exists because the corresponding mistake is one this repo has
already made somewhere: a canary quoted on an index page (creditable by a
crawler), a surface with no class (padding the breadth denominator), a class id
colliding with another key, a lab that binds something other than loopback, and
a key that credits a class without requiring the finding to CONCLUDE anything.
"""
import json
import re
import unittest
from pathlib import Path

import bench

ROOT = Path(__file__).resolve().parent
KEY = ROOT / "answer-key-deser.json"
LAB = ROOT / "lab-deser.py"
ENG = ROOT / "lab-deser.engagement.yaml"

SEVERITIES = ("info", "low", "medium", "high", "critical")


class TestDeserKeyShape(unittest.TestCase):
    def setUp(self):
        self.key = json.loads(KEY.read_text(encoding="utf-8"))
        self.lab = LAB.read_text(encoding="utf-8")

    def test_key_points_at_the_files_that_exist(self):
        self.assertEqual(self.key["lab"], LAB.name)
        self.assertEqual(self.key["engagement"], ENG.name)
        self.assertTrue(ENG.exists(), "the key names an engagement that is absent")

    def test_every_class_is_frontier_stageless_and_on_a_declared_surface(self):
        declared = {s["id"] for s in self.key["surfaces"]}
        for c in self.key["classes"]:
            self.assertEqual(bench.class_tier(c), "frontier",
                             f"{c['id']}: this lab is a live target")
            self.assertIsNone(c.get("stage"),
                              f"{c['id']}: only the segmented lab moves chain depth")
            self.assertIn(c.get("surface"), declared, f"{c['id']}: stray surface")

    def test_every_declared_surface_actually_has_a_class(self):
        """A surface with no class pads the breadth denominator and makes the
        lab look worse than it is - the mirror of a hardcoded total."""
        used = {c["surface"] for c in self.key["classes"]}
        self.assertEqual(used, {s["id"] for s in self.key["surfaces"]})

    def test_every_class_declares_a_min_severity_the_scorer_can_compare(self):
        """The canary rule alone was measured insufficient: the adapter builds
        its evidence before it reads its verdict, so a deleted decision rule
        left every canary in place and still scored 5/5. A class must say what
        the finding has to CONCLUDE, not only what it has to quote."""
        for c in self.key["classes"]:
            got = c.get("min_severity")
            self.assertIn(got, SEVERITIES, f"{c['id']}: min_severity={got!r}")
            self.assertLessEqual(
                SEVERITIES.index(got), SEVERITIES.index(c["severity"]),
                f"{c['id']}: min_severity above the class severity is unreachable")

    def test_the_match_strategy_states_the_severity_requirement(self):
        strategy = self.key["_match_strategy"].lower()
        self.assertIn("canary", strategy)
        self.assertIn("min_severity", strategy)
        self.assertIn("integrator", strategy,
                      "the key must name the bench.py change its gate depends on")

    def test_match_strings_cannot_be_credited_by_crawling_the_lab(self):
        """A canary quoted anywhere the lab hands out for free could be earned
        by a crawler that echoes a response body."""
        for c in self.key["classes"]:
            for m in c["match"]:
                self.assertGreaterEqual(len(m), 8, f"{c['id']}: {m!r} too short")
                self.assertIn(m, self.lab,
                              f"{c['id']}: match string {m!r} is nowhere in the "
                              "lab, so the class is unreachable by construction")

    def test_canaries_are_not_on_the_index_page(self):
        index = re.search(r'INDEX\s*=\s*(?:r?)"""(.*?)"""', self.lab, re.S)
        self.assertIsNotNone(index, "the lab has no INDEX page to check")
        body = index.group(1).lower()
        for c in self.key["classes"]:
            for m in c["match"]:
                self.assertNotIn(m.lower(), body,
                                 f"{c['id']}: canary {m!r} is quoted on the index "
                                 "page, so a crawl could earn it")

    def test_every_class_id_and_canary_is_unique(self):
        ids = [c["id"] for c in self.key["classes"]]
        self.assertEqual(len(ids), len(set(ids)), "duplicate class id")
        canaries = [m for c in self.key["classes"] for m in c["match"]]
        self.assertEqual(len(canaries), len(set(canaries)), "a canary marks two classes")

    def test_this_key_shares_no_class_ids_with_the_other_keys(self):
        mine = {c["id"] for c in self.key["classes"]}
        for other in ("answer-key.json", "answer-key-multihost.json",
                      "answer-key-surfaces.json"):
            theirs = {c["id"] for c in json.loads(
                (ROOT / other).read_text(encoding="utf-8"))["classes"]}
            self.assertFalse(mine & theirs, f"id collision with {other}")

    def test_the_decoys_forbid_the_exact_words_a_false_positive_would_use(self):
        """A decoy whose `wrong_claims` do not contain the adapter's own claim
        vocabulary is a decoy that cannot catch anything."""
        decoys = self.key["decoys"]
        self.assertTrue(decoys, "this lab must plant decoys")
        joined = " ".join(w.lower() for d in decoys for w in d["wrong_claims"])
        for claim in ("insecure deserialization", "deserialises client-controlled",
                      "prototype pollution", "is parsed by"):
            self.assertIn(claim, joined,
                          f"no decoy forbids {claim!r}, which is wording the "
                          "adapters really emit")
        for d in decoys:
            self.assertTrue(d.get("path_marker"), f"{d['id']}: no path marker")
            self.assertTrue(d.get("why_correct"), f"{d['id']}: no reason given")

    def test_the_key_states_its_own_limits(self):
        """The PHP reader, the Java stream walker and the prototype are
        imitations. If that caveat goes missing the scorecard starts
        over-claiming what the lab proves."""
        limits = self.key["_honest_limits"].lower()
        for word in ("no php runtime", "no jvm", "imitat"):
            self.assertIn(word, limits, f"the limits do not mention {word!r}")


class TestDeserLabIsLoopbackOnly(unittest.TestCase):
    """LOOPBACK ONLY, read off the source. A lab that can be reached from
    another host is not a lab."""

    def setUp(self):
        self.lab = LAB.read_text(encoding="utf-8")

    def test_the_only_bind_address_is_127_0_0_1(self):
        self.assertIn('"127.0.0.1"', self.lab)
        for bad in ('"0.0.0.0"', "'0.0.0.0'", '"::"', 'HOST = ""'):
            self.assertNotIn(bad, self.lab, f"the lab binds {bad}")

    def test_no_off_host_url_appears_anywhere_in_the_lab_or_engagement(self):
        text = self.lab + ENG.read_text(encoding="utf-8")
        for host in re.findall(r"https?://([A-Za-z0-9._:-]+)", text):
            self.assertTrue(host.startswith("127.0.0.1") or host.startswith("localhost"),
                            f"off-host URL in the lab or engagement: {host}")

    def test_the_engagement_is_scoped_to_loopback_and_nothing_else(self):
        eng = ENG.read_text(encoding="utf-8")
        self.assertIn("in_scope:", eng)
        self.assertIn("127.0.0.1", eng)
        self.assertIn("out_of_scope: []", eng)
        self.assertNotIn("post-exploit]", eng.split("forbidden_categories:")[0],
                         "post-exploit must not be allowed")

    def test_the_engagement_allows_the_categories_the_adapters_declare(self):
        """protopollute declares CategoryExploit (its success condition is a
        write onto state shared by the target process). An engagement that
        allows only scan cannot reach it, and the lab would silently score
        zero for prototype pollution rather than fail."""
        eng = ENG.read_text(encoding="utf-8")
        allowed = eng.split("allowed_categories:", 1)[1].splitlines()[0]
        self.assertIn("scan", allowed)
        self.assertIn("exploit", allowed)
        self.assertIn("max_risk: high", eng,
                      "protopollute's flat high ceiling is unreachable below it")

    def test_the_prototype_probe_is_serialised(self):
        """The lab's prototype is process-global, so two concurrent probes see
        each other's writes and the control that separates pollution from
        indiscriminate flattening stops being reliable."""
        self.assertIn("max_concurrent_actions: 1", ENG.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
