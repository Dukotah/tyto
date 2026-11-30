#!/usr/bin/env python3
"""Unit tests for the scorecard v2 scoring + gate logic (item I1).

The benchmark is the instrument every other armada item is scored against, so the
instrument itself needs tests. These exercise bench.py's pure functions only — no
build, no lab, no network — so they run anywhere in under a second:

  python3 -m unittest discover -s proving-ground -p 'test_*.py' -v

The point being proved: a frontier GAIN and a regression LOSS are different things,
and neither can slip silently.
"""
import json
import unittest
from pathlib import Path

import bench

ROOT = Path(__file__).resolve().parent


def cls(cid, tier="regression", severity="high", match=None):
    return {"id": cid, "name": cid, "severity": severity, "tier": tier,
            "match": match or [cid]}


def finding(text, validated=True):
    return {"title": text, "description": "", "validated": validated}


class TestTier(unittest.TestCase):
    def test_missing_tier_fails_closed_to_regression(self):
        self.assertEqual(bench.class_tier({"id": "x"}), "regression")

    def test_unknown_tier_is_an_error(self):
        with self.assertRaises(ValueError):
            bench.class_tier({"id": "x", "tier": "aspirational"})


class TestScoring(unittest.TestCase):
    def test_matches_on_content_not_tool_name(self):
        classes = [cls("sql injection", match=["sql injection"])]
        results, _ = bench.score_classes(classes, [finding("ran tool sqliexploit")])
        self.assertFalse(results[0]["found"])

    def test_found_but_unvalidated_is_not_validated(self):
        classes = [cls("open redirect")]
        results, _ = bench.score_classes(
            classes, [finding("open redirect at /r", validated=False)])
        self.assertTrue(results[0]["found"])
        self.assertFalse(results[0]["validated"])

    def test_unmatched_findings_counted(self):
        classes = [cls("xss")]
        _, matched = bench.score_classes(classes, [finding("xss"), finding("noise")])
        self.assertEqual(matched, {0})

    def test_tier_summary_splits_the_two_tiers(self):
        classes = [cls("a"), cls("b"), cls("c", tier="frontier"),
                   cls("d", tier="frontier")]
        results, _ = bench.score_classes(classes, [finding("a"), finding("b"),
                                                   finding("c")])
        reg = bench.tier_summary(results, "regression")
        fro = bench.tier_summary(results, "frontier")
        self.assertEqual((reg["classes"], reg["found"], reg["validated"]), (2, 2, 2))
        self.assertEqual((fro["classes"], fro["found"], fro["validated"]), (2, 1, 1))
        self.assertEqual(fro["lost"], ["d"])

    def test_empty_tier_does_not_divide_by_zero(self):
        results, _ = bench.score_classes([cls("a")], [finding("a")])
        fro = bench.tier_summary(results, "frontier")
        self.assertEqual(fro["classes"], 0)
        self.assertIsNone(fro["coverage_pct"])


class TestChainDepth(unittest.TestCase):
    def test_ladder(self):
        none = [{"found": False, "validated": False, "severity": "high"}]
        found = [{"found": True, "validated": False, "severity": "high"}]
        val_low = [{"found": True, "validated": True, "severity": "low"}]
        val_high = [{"found": True, "validated": True, "severity": "critical"}]
        self.assertEqual(bench.chain_depth(none), 0)
        self.assertEqual(bench.chain_depth(found), 1)
        self.assertEqual(bench.chain_depth(val_low), 2)
        self.assertEqual(bench.chain_depth(val_high), 3)


class TestGate(unittest.TestCase):
    def _run(self, classes, findings, floors, baseline_known=True):
        results, _ = bench.score_classes(classes, findings)
        reg = bench.tier_summary(results, "regression")
        fro = bench.tier_summary(results, "frontier")
        depth = bench.chain_depth(results)
        values = bench.gate_values(reg, fro, depth)
        status, regs = bench.check_gate(results, values, floors, baseline_known)
        return status, regs, values

    FLOORS = {"regression_found": 2, "regression_validated": 2,
              "frontier_found": 1, "frontier_validated": 1, "chain_depth": 3}

    def test_holding_passes(self):
        classes = [cls("a"), cls("b"), cls("c", tier="frontier")]
        status, regs, _ = self._run(classes, [finding("a"), finding("b"),
                                              finding("c")], self.FLOORS)
        self.assertEqual((status, regs), ("pass", []))

    def test_lost_frozen_class_fails_even_with_no_baseline(self):
        classes = [cls("a"), cls("b")]
        status, regs, _ = self._run(classes, [finding("a")], {},
                                    baseline_known=False)
        self.assertEqual(status, "regression")
        self.assertEqual([r["kind"] for r in regs], ["frozen_class_lost"])
        self.assertIn("b", regs[0]["detail"])

    def test_frozen_class_found_but_unvalidated_fails(self):
        classes = [cls("a")]
        status, regs, _ = self._run(classes, [finding("a", validated=False)],
                                    {}, baseline_known=False)
        self.assertEqual(status, "regression")
        self.assertEqual(regs[0]["kind"], "frozen_class_unvalidated")

    def test_frontier_rot_fails_the_gate(self):
        """A frontier class that was once reached is a floor: losing it is a
        regression, even though frontier classes may start out missing."""
        classes = [cls("a"), cls("b"), cls("c", tier="frontier")]
        status, regs, _ = self._run(classes, [finding("a"), finding("b")],
                                    self.FLOORS)
        self.assertEqual(status, "regression")
        kinds = {(r["kind"], r["metric"]) for r in regs}
        self.assertIn(("below_floor", "frontier_found"), kinds)
        self.assertIn(("below_floor", "frontier_validated"), kinds)

    def test_chain_depth_drop_fails_the_gate(self):
        classes = [cls("a", severity="low")]
        status, regs, _ = self._run(classes, [finding("a")],
                                    {"chain_depth": 3})
        self.assertEqual(status, "regression")
        self.assertEqual(regs[0]["metric"], "chain_depth")

    def test_frontier_gain_is_not_a_regression(self):
        classes = [cls("a"), cls("b"), cls("c", tier="frontier"),
                   cls("d", tier="frontier")]
        status, _, values = self._run(
            classes, [finding("a"), finding("b"), finding("c"), finding("d")],
            self.FLOORS)
        self.assertEqual(status, "pass")
        self.assertEqual(values["frontier_found"], 2)

    def test_no_floors_recorded_is_bootstrap_not_pass(self):
        status, regs, _ = self._run([cls("a")], [finding("a")], {},
                                    baseline_known=False)
        self.assertEqual((status, regs), ("bootstrap", []))


class TestBaseline(unittest.TestCase):
    def test_floors_only_rise(self):
        baseline = {"drivers": {"scripted": {
            "regression_found": 15, "regression_validated": 15,
            "frontier_found": 4, "frontier_validated": 3, "chain_depth": 3}}}
        raised = bench.raise_floors(baseline, "scripted", {
            "regression_found": 15, "regression_validated": 15,
            "frontier_found": 2, "frontier_validated": 9, "chain_depth": 3})
        floors = baseline["drivers"]["scripted"]
        self.assertEqual(floors["frontier_found"], 4)        # worse run ignored
        self.assertEqual(floors["frontier_validated"], 9)    # better run recorded
        self.assertEqual(raised, {"frontier_validated": (3, 9)})

    def test_floors_are_per_driver(self):
        baseline = {}
        bench.raise_floors(baseline, "scripted", {m: 1 for m in bench.GATE_METRICS})
        bench.raise_floors(baseline, "ollama", {m: 0 for m in bench.GATE_METRICS})
        self.assertEqual(baseline["drivers"]["scripted"]["chain_depth"], 1)
        self.assertEqual(baseline["drivers"]["ollama"]["chain_depth"], 0)
        self.assertEqual(bench.driver_floors(baseline, "mcp"), {})


class TestAxes(unittest.TestCase):
    def test_all_six_axes_present_and_unmeasured_ones_say_why(self):
        results, _ = bench.score_classes([cls("a")], [finding("a")])
        reg = bench.tier_summary(results, "regression")
        fro = bench.tier_summary(results, "frontier")
        axes = bench.build_axes(reg, fro, 3, "scripted", {})
        self.assertEqual(sorted(a["axis"] for a in axes.values()),
                         [1, 2, 3, 4, 5, 6])
        for a in axes.values():
            if not a["measured"]:
                self.assertTrue(a["reason"])

    def test_axis5_is_unmeasured_under_the_scripted_driver(self):
        results, _ = bench.score_classes([cls("a")], [finding("a")])
        reg = bench.tier_summary(results, "regression")
        fro = bench.tier_summary(results, "frontier")
        scripted = bench.build_axes(reg, fro, 3, "scripted", {})
        modelled = bench.build_axes(reg, fro, 3, "ollama", {})
        self.assertFalse(scripted["5_autonomy_planning"]["measured"])
        self.assertTrue(modelled["5_autonomy_planning"]["measured"])

    def test_axis_status_labels(self):
        results, _ = bench.score_classes([cls("a")], [finding("a")])
        reg = bench.tier_summary(results, "regression")
        fro = bench.tier_summary(results, "frontier")
        axes = bench.build_axes(reg, fro, 2, "scripted", {"chain_depth": 3})
        self.assertEqual(axes["3_exploitation_depth"]["status"], "REGRESSION")
        axes = bench.build_axes(reg, fro, 3, "scripted", {"chain_depth": 3})
        self.assertEqual(axes["3_exploitation_depth"]["status"], "hold")
        axes = bench.build_axes(reg, fro, 3, "scripted", {"chain_depth": 2})
        self.assertEqual(axes["3_exploitation_depth"]["status"], "gain")


class TestRealAnswerKey(unittest.TestCase):
    def test_every_planted_class_declares_a_valid_tier(self):
        key = json.loads((ROOT / "answer-key.json").read_text(encoding="utf-8"))
        tiers = [bench.class_tier(c) for c in key["classes"]]
        self.assertEqual(len(tiers), 15)
        self.assertEqual(set(tiers), {"regression"},
                         "Northwind is the frozen suite; frontier classes belong "
                         "in the new labs (items I4-I7)")

    def test_northwind_is_frozen_at_fifteen(self):
        key = json.loads((ROOT / "answer-key.json").read_text(encoding="utf-8"))
        base = json.loads((ROOT / "baseline.json").read_text(encoding="utf-8"))
        floors = bench.driver_floors(base, "scripted")
        self.assertEqual(floors["regression_found"], len(key["classes"]))
        self.assertEqual(floors["regression_validated"], len(key["classes"]))


if __name__ == "__main__":
    unittest.main()
