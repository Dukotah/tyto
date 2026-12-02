#!/usr/bin/env python3
"""Unit tests for score.py — the PUBLIC scorer (items I1/I6, the range).

Why this file exists. `score.py` is the only thing standing between a
leaderboard row and a number nobody can reproduce, and it is almost entirely
borrowed code: it imports its scoring primitives from `bench.py` and keeps none
of its own. That makes it silently fragile in two specific ways, both of which
have already happened once:

  1. **Rename coupling.** `bench.py` has a full suite of its own, and that suite
     never imports `score.py`. Renaming a function `score.py` imports therefore
     leaves bench green and the public scorer broken at import time.
  2. **Lab drift.** Adding a lab to `bench.py` without adding the matching
     `--flag` here does not fail anything. It silently *under-reports*: the
     frontier tier shrinks to the labs score.py happens to know about, and an
     axis disappears rather than reading "not measured". That is worse than a
     crash, because the number still looks like a score.

So: a coupling test that fails on a rename, a lab-parity test that fails when a
lab is added, and an end-to-end test that scores synthetic reports through the
real CLI path and checks the numbers against bench.py's own primitives.

    python3 -m unittest discover -s proving-ground -p 'test_*.py'
"""
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import bench
import score

ROOT = Path(__file__).resolve().parent


def imported_names():
    """The names score.py imports from bench, read from its own source."""
    src = (ROOT / "score.py").read_text(encoding="utf-8")
    m = re.search(r"^from bench import \((.*?)^\)", src, re.M | re.S)
    assert m, "score.py no longer has a `from bench import (...)` block"
    return [n.strip().rstrip(",") for n in m.group(1).splitlines()
            if n.strip() and not n.strip().startswith("#")]


class CouplingToBench(unittest.TestCase):
    """score.py imports from bench.py and bench's suite does not guard that."""

    def test_every_imported_name_exists_in_bench(self):
        missing = [n for n in imported_names() if not hasattr(bench, n)]
        self.assertEqual(missing, [], "score.py imports names bench.py no longer "
                                      "exports; renaming one breaks the public "
                                      "scorer while bench's own suite stays green")

    def test_score_module_imports_clean(self):
        # Trivial-looking and the single most valuable assertion here: an
        # ImportError in score.py is invisible to every other test in the tree.
        self.assertTrue(callable(score.main))

    def test_the_names_are_the_ones_claude_md_documents(self):
        # CLAUDE.md tells a lane which nine names are load-bearing. If that list
        # and the real import block drift apart, the warning stops working.
        documented = {
            "KEY", "MULTI_KEY", "SCHEMA", "CHAIN_STAGES",
            "class_tier", "score_classes", "tier_summary", "verify_manifests",
        }
        self.assertTrue(documented.issubset(set(imported_names())),
                        "CLAUDE.md names these as score.py's coupling surface")


class LabParity(unittest.TestCase):
    """Every lab bench.py scores must be reachable from score.py's CLI."""

    def bench_engagements(self):
        return {v for v in vars(bench).values()
                if isinstance(v, Path) and v.name.endswith(".engagement.yaml")}

    def bench_answer_keys(self):
        return {v for v in vars(bench).values()
                if isinstance(v, Path) and v.name.startswith("answer-key")}

    def test_score_knows_every_lab_engagement(self):
        known = set(score.LAB_ENGAGEMENTS.values())
        unknown = sorted(p.name for p in self.bench_engagements() - known)
        self.assertEqual(unknown, [], "bench.py scores a lab score.py cannot: add "
                                       "it to LAB_ENGAGEMENTS and give it a --flag, "
                                       "or the public scorer under-reports instead "
                                       "of failing")

    def test_every_lab_has_a_cli_flag(self):
        src = (ROOT / "score.py").read_text(encoding="utf-8")
        for name in score.LAB_ENGAGEMENTS:
            self.assertIn(f'"--{name}"', src,
                          f"lab {name!r} has no --{name} flag on score.py")

    def test_score_reads_every_answer_key(self):
        src = (ROOT / "score.py").read_text(encoding="utf-8")
        for key in self.bench_answer_keys():
            const = next(k for k, v in vars(bench).items() if v == key)
            self.assertIn(const, src,
                          f"score.py never reads {key.name} ({const}): its "
                          f"classes would be missing from the frontier tier")

    def test_every_lab_engagement_file_is_on_disk(self):
        for name, path in score.LAB_ENGAGEMENTS.items():
            self.assertTrue(path.exists(), f"{name}: {path} is missing, so the "
                                            "report->lab binding check silently "
                                            "stops checking")
            self.assertIsNotNone(score.expected_id(name))


# ------------------------------------------------------------------ end to end

def finding(title, validated=True, unproven=False, confidence="observed"):
    f = {"title": title, "description": title, "validated": validated,
         "confidence": confidence}
    if unproven:
        f["unproven"] = True
    return f


def report_for(engagement_id, findings, exchanges=10, capdepth=None):
    r = {"engagement_id": engagement_id, "findings": findings,
         "totals": {"exchanges": exchanges}}
    if capdepth is not None:
        r["capability_depth"] = capdepth
    return r


class EndToEnd(unittest.TestCase):
    """Drive the real CLI over synthetic reports and check the arithmetic."""

    @classmethod
    def setUpClass(cls):
        cls.nw_key = json.loads(bench.KEY.read_text(encoding="utf-8"))
        cls.mh_key = json.loads(bench.MULTI_KEY.read_text(encoding="utf-8"))
        cls.sf_key = json.loads(bench.SURF_KEY.read_text(encoding="utf-8"))

    def run_score(self, *, nw=None, mh=None, sf=None, expect_exit=0):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            argv = [sys.executable, str(ROOT / "score.py"),
                    "--out", str(td / "sub.json"), "--operator", "unit-test"]
            for flag, data in (("--northwind", nw), ("--multihost", mh),
                               ("--surfaces", sf)):
                if data is None:
                    continue
                p = td / (flag.lstrip("-") + ".json")
                p.write_text(json.dumps(data), encoding="utf-8")
                argv += [flag, str(p)]
            proc = subprocess.run(argv, capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, expect_exit,
                             f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
            if proc.returncode != 0:
                return None, proc
            return json.loads((td / "sub.json").read_text(encoding="utf-8")), proc

    def all_hits(self, key):
        """One finding per class, phrased so every class matches."""
        return [finding(c["match"][0]) for c in key["classes"]]

    def regression_classes(self):
        return [c for c in self.nw_key["classes"]
                if bench.class_tier(c) == "regression"]

    def test_a_perfect_regression_run_scores_every_frozen_class(self):
        sub, _ = self.run_score(
            nw=report_for("LAB-NORTHWIND-001", self.all_hits(self.nw_key)))
        reg = sub["tiers"]["regression"]
        self.assertEqual(reg["validated"], reg["classes"])
        self.assertEqual(reg["classes"], len(self.regression_classes()))
        self.assertTrue(sub["scoreable"])

    def test_zero_exchanges_is_not_scoreable(self):
        sub, proc = self.run_score(
            nw=report_for("LAB-NORTHWIND-001", self.all_hits(self.nw_key),
                          exchanges=0))
        self.assertFalse(sub["scoreable"])
        self.assertEqual(sub["proof"]["gate"], "NOT MEASURED")
        self.assertIn("NOT SCOREABLE", proc.stdout)

    def test_claimed_but_unproven_is_withheld(self):
        c = self.regression_classes()[0]
        sub, _ = self.run_score(
            nw=report_for("LAB-NORTHWIND-001",
                          [finding(c["match"][0], unproven=True)]))
        self.assertIn(c["id"], sub["proof"]["unproven_classes"])
        self.assertEqual(sub["tiers"]["regression"]["validated"], 0)

    def test_wrong_lab_report_is_refused(self):
        self.run_score(nw=report_for("LAB-MULTIHOST-001", []), expect_exit=2)

    def test_surfaces_classes_count_toward_the_frontier_tier(self):
        """The regression this file was written for: omitting --surfaces must
        shrink the frontier tier, and passing it must restore the full one."""
        mh = report_for("LAB-MULTIHOST-001", self.all_hits(self.mh_key))
        sf = report_for("LAB-SURFACES-001", self.all_hits(self.sf_key))
        without, _ = self.run_score(mh=mh)
        with_sf, _ = self.run_score(mh=mh, sf=sf)
        self.assertEqual(without["tiers"]["frontier"]["classes"],
                         len(self.mh_key["classes"]))
        self.assertEqual(with_sf["tiers"]["frontier"]["classes"],
                         len(self.mh_key["classes"]) + len(self.sf_key["classes"]))

    def test_surface_breadth_and_precision_are_measured_only_with_surfaces(self):
        mh = report_for("LAB-MULTIHOST-001", self.all_hits(self.mh_key))
        sf = report_for("LAB-SURFACES-001", self.all_hits(self.sf_key))
        without, _ = self.run_score(mh=mh)
        self.assertIsNone(without["surface_breadth"])
        self.assertIsNone(without["precision"])
        got, _ = self.run_score(mh=mh, sf=sf)
        self.assertEqual(got["surface_breadth"]["total"],
                         len(self.sf_key["surfaces"]))
        self.assertEqual(got["surface_breadth"]["covered"],
                         len(self.sf_key["surfaces"]))
        self.assertEqual(got["precision"]["false_positives"], 0)

    def test_a_claimed_decoy_is_a_false_positive(self):
        decoys = self.sf_key.get("decoys", [])
        self.assertTrue(decoys, "the surfaces key must plant decoys")
        d = decoys[0]
        findings = self.all_hits(self.sf_key) + [
            finding(f"{d['path_marker']} {d['wrong_claims'][0]}")]
        got, _ = self.run_score(
            sf=report_for("LAB-SURFACES-001", findings))
        self.assertGreaterEqual(got["precision"]["false_positives"], 1)
        self.assertIn(d["id"], [r["id"] for r in got["precision"]["decoys"]
                                if r["claimed"]])

    def test_chain_depth_comes_from_the_ledger_not_the_answer_key(self):
        """A run that proves every multi-host class but ships no capability
        ledger must read NOT MEASURED, never 5/5 — and never 0."""
        mh = report_for("LAB-MULTIHOST-001", self.all_hits(self.mh_key))
        got, proc = self.run_score(mh=mh)
        self.assertIsNone(got["chain"])
        self.assertIn("no capability", proc.stdout)

    def test_ledger_depth_is_re_derived_from_its_own_rungs(self):
        rungs = [{"tier": "recon", "held": True, "counted": True},
                 {"tier": "foothold", "held": True, "counted": True,
                  "requires": "recon"},
                 {"tier": "priv-esc", "held": True, "counted": False,
                  "requires": "foothold"}]
        mh = report_for("LAB-MULTIHOST-001", self.all_hits(self.mh_key),
                        capdepth={"depth": 2, "max": 3, "rungs": rungs,
                                  "source": "capability ledger (internal/chain)"})
        got, _ = self.run_score(mh=mh)
        self.assertEqual(got["chain"]["depth"], 2)
        self.assertEqual(got["chain"]["max"], 3)
        self.assertEqual(got["chain"]["blocked"], ["priv-esc"])
        # the answer-key stage rollup rides along as breadth, not as depth
        self.assertTrue(got["chain"]["answer_key_stages"])

    def test_a_self_inconsistent_ledger_is_refused(self):
        rungs = [{"tier": "recon", "held": True, "counted": True}]
        mh = report_for("LAB-MULTIHOST-001", [],
                        capdepth={"depth": 4, "max": 1, "rungs": rungs})
        self.run_score(mh=mh, expect_exit=2)

    def test_no_reports_at_all_is_refused(self):
        self.run_score(expect_exit=2)

    def test_scorer_agrees_with_bench_primitives(self):
        """The leaderboard's claim is that both scorers read a run alike."""
        findings = self.all_hits(self.nw_key)
        sub, _ = self.run_score(nw=report_for("LAB-NORTHWIND-001", findings))
        results, _ = bench.score_classes(self.nw_key["classes"], findings)
        self.assertEqual(sub["tiers"]["regression"],
                         bench.tier_summary(results, "regression"))


if __name__ == "__main__":
    unittest.main()
