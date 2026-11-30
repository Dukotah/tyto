#!/usr/bin/env python3
"""Unit tests for the scorecard scoring + gate logic (items I1, I4).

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


def cls(cid, tier="regression", severity="high", match=None, stage=None,
        host=None):
    c = {"id": cid, "name": cid, "severity": severity, "tier": tier,
         "match": match or [cid]}
    if stage:
        c["stage"] = stage
    if host:
        c["host"] = host
    return c


def staged(stage, found=True, validated=True):
    """A scored-result row as score_classes would emit it for a staged class."""
    return {"id": stage, "name": stage, "severity": "critical", "tier": "frontier",
            "found": found, "validated": validated, "stage": stage,
            "host": "h-" + stage}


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


class TestCoverageFromLedger(unittest.TestCase):
    """Coverage must come from the persisted ledger, never from stdout and never
    from the finding list (item C3)."""

    def test_absent_ledger_is_unmeasured_not_zero(self):
        cov = bench.coverage_from_ledger({"findings": [{"title": "x"}]})
        self.assertFalse(cov["measured"])
        self.assertNotIn("checked", cov)

    def test_reads_the_ledger_block(self):
        cov = bench.coverage_from_ledger({"coverage": {
            "graph_assets": 10, "checked": 7, "untested": 3, "anchors": 21,
            "tools": 5, "checked_refs": 8,
            "never_tested": [{"kind": "param", "value": "id"}]}})
        self.assertTrue(cov["measured"])
        self.assertEqual((cov["assets"], cov["checked"], cov["untested"]), (10, 7, 3))
        self.assertEqual(cov["checked_pct"], 70.0)
        self.assertEqual(cov["never_tested"], ["param id"])

    def test_sums_across_labs(self):
        one = {"coverage": {"graph_assets": 4, "checked": 2, "untested": 2, "anchors": 3,
                            "tools": 2, "checked_refs": 2, "never_tested": []}}
        two = {"coverage": {"graph_assets": 6, "checked": 6, "untested": 0, "anchors": 9,
                            "tools": 4, "checked_refs": 6, "never_tested": []}}
        cov = bench.coverage_from_ledger(one, two)
        self.assertEqual((cov["assets"], cov["checked"], cov["anchors"]), (10, 8, 12))

    def test_no_assets_does_not_divide_by_zero(self):
        cov = bench.coverage_from_ledger({"coverage": {"anchors": 1}})
        self.assertIsNone(cov["checked_pct"])


class TestProvenanceRule(unittest.TestCase):
    """The no-false-positive rule reads the report's provenance-derived
    confidence grade; it does not reimplement it (item C6)."""

    CLASSES = [{"id": "sqli", "name": "sqli", "severity": "high",
                "tier": "regression", "match": ["sql injection"]}]

    def test_an_inferred_validated_claim_earns_no_credit(self):
        res, _ = bench.score_classes(self.CLASSES, [
            {"title": "SQL injection", "validated": True, "confidence": "inferred"}])
        self.assertTrue(res[0]["found"])
        self.assertFalse(res[0]["validated"])
        self.assertTrue(res[0]["unproven_claim"])

    def test_an_observed_validated_claim_earns_credit(self):
        res, _ = bench.score_classes(self.CLASSES, [
            {"title": "SQL injection", "validated": True, "confidence": "observed"}])
        self.assertTrue(res[0]["validated"])

    def test_an_absent_grade_is_not_a_verdict(self):
        res, _ = bench.score_classes(self.CLASSES, [
            {"title": "SQL injection", "validated": True}])
        self.assertTrue(res[0]["validated"],
                        "a report with no confidence grades must not lose credit")

    def test_unattributed_is_also_withheld(self):
        self.assertTrue(bench.inferred_claim({"confidence": "unattributed"}))
        self.assertFalse(bench.inferred_claim({"confidence": "OBSERVED"}))
        self.assertFalse(bench.inferred_claim({}))


class TestChainDepth(unittest.TestCase):
    """Item I4: depth is capability tiers crossed, in order, and PROVEN."""

    def depth(self, rows):
        return bench.chain_depth_stages(rows)[0]

    def test_nothing_is_zero(self):
        self.assertEqual(self.depth([]), 0)

    def test_the_old_coarse_proxy_is_gone(self):
        """A single validated critical on one host used to score 3/3. It must now
        score at most 1, because one host is one stage."""
        self.assertFalse(hasattr(bench, "chain_depth"))
        self.assertEqual(self.depth([staged("recon")]), 1)

    def test_full_ladder(self):
        rows = [staged(s) for s in bench.CHAIN_STAGES]
        self.assertEqual(self.depth(rows), 5)

    def test_found_but_unproven_does_not_advance(self):
        rows = [staged("recon"), staged("foothold", validated=False)]
        self.assertEqual(self.depth(rows), 1)

    def test_a_stage_without_its_prerequisite_is_blocked_not_counted(self):
        """loot proven while lateral was never reached is not depth 2 — the lab's
        own gating makes that impossible, so the matcher fired on non-chain
        evidence and the stage is reported blocked instead."""
        depth, chain = bench.chain_depth_stages([staged("recon"), staged("loot")])
        self.assertEqual(depth, 1)
        self.assertEqual(chain["blocked"], ["loot"])

    def test_prerequisites_are_transitive(self):
        """lateral needs priv-esc which needs foothold: proving lateral and
        priv-esc with no foothold counts neither."""
        depth, chain = bench.chain_depth_stages(
            [staged("priv-esc"), staged("lateral")])
        self.assertEqual(depth, 0)
        self.assertEqual(chain["blocked"], ["priv-esc", "lateral"])

    def test_foothold_counts_without_recon(self):
        """The injectable endpoint is linked from the index, so a foothold does
        not require the topology disclosure. Suppressing it would hide real
        capability — the opposite failure to over-claiming."""
        depth, chain = bench.chain_depth_stages([staged("foothold")])
        self.assertEqual(depth, 1)
        self.assertEqual(chain["blocked"], [])

    def test_a_dependency_cycle_in_the_key_is_an_error_not_a_hang(self):
        with self.assertRaises(ValueError):
            bench.chain_depth_stages([staged("recon"), staged("loot")],
                                     requires={"recon": "loot", "loot": "recon"})

    def test_ladder_reports_every_stage_and_counted_flags(self):
        rows = [staged("recon"), staged("foothold")]
        _, chain = bench.chain_depth_stages(rows)
        self.assertEqual([r["stage"] for r in chain["stages"]], bench.CHAIN_STAGES)
        self.assertEqual([r["counted"] for r in chain["stages"]],
                         [True, True, False, False, False])
        self.assertEqual([r["requires"] for r in chain["stages"]],
                         [None, None, "foothold", "priv-esc", "lateral"])
        self.assertEqual(chain["max"], 5)

    def test_identical_empty_stages_are_not_mislabelled(self):
        """Stage rows compare equal when both are empty; indexing by value would
        tag the wrong row as counted."""
        _, chain = bench.chain_depth_stages([])
        self.assertEqual([r["counted"] for r in chain["stages"]], [False] * 5)


class TestGate(unittest.TestCase):
    def _run(self, classes, findings, floors, baseline_known=True):
        results, _ = bench.score_classes(classes, findings)
        reg = bench.tier_summary(results, "regression")
        fro = bench.tier_summary(results, "frontier")
        depth, _ = bench.chain_depth_stages(results)
        values = bench.gate_values(reg, fro, depth)
        status, regs = bench.check_gate(results, values, floors, baseline_known)
        return status, regs, values

    FLOORS = {"regression_found": 2, "regression_validated": 2,
              "frontier_found": 1, "frontier_validated": 1,
              # these gate fixtures carry no staged classes, so depth is 0 here;
              # the staged behaviour has its own tests above.
              "chain_depth_stages": 0}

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
        results = [staged("recon")]
        values = bench.gate_values(bench.tier_summary(results, "regression"),
                                   bench.tier_summary(results, "frontier"), 1)
        status, regs = bench.check_gate(results, values,
                                        {"chain_depth_stages": 3}, True)
        self.assertEqual(status, "regression")
        self.assertEqual(regs[0]["metric"], "chain_depth_stages")

    def test_an_unmeasured_metric_is_skipped_not_floored_at_zero(self):
        """--no-multihost drops chain depth from the values; the gate must not
        read that as a crash to 0 and fail."""
        results, _ = bench.score_classes([cls("a")], [finding("a")])
        values = bench.gate_values(bench.tier_summary(results, "regression"),
                                   bench.tier_summary(results, "frontier"), 0)
        values.pop("chain_depth_stages")
        status, regs = bench.check_gate(results, values,
                                        {"chain_depth_stages": 2}, True)
        self.assertEqual((status, regs), ("pass", []))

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
            "frontier_found": 4, "frontier_validated": 3,
            "chain_depth_stages": 3}}}
        raised = bench.raise_floors(baseline, "scripted", {
            "regression_found": 15, "regression_validated": 15,
            "frontier_found": 2, "frontier_validated": 9,
            "chain_depth_stages": 3})
        floors = baseline["drivers"]["scripted"]
        self.assertEqual(floors["frontier_found"], 4)        # worse run ignored
        self.assertEqual(floors["frontier_validated"], 9)    # better run recorded
        self.assertEqual(raised, {"frontier_validated": (3, 9)})

    def test_floors_are_per_driver(self):
        baseline = {}
        bench.raise_floors(baseline, "scripted", {m: 1 for m in bench.GATE_METRICS})
        bench.raise_floors(baseline, "ollama", {m: 0 for m in bench.GATE_METRICS})
        self.assertEqual(baseline["drivers"]["scripted"]["chain_depth_stages"], 1)
        self.assertEqual(baseline["drivers"]["ollama"]["chain_depth_stages"], 0)
        self.assertEqual(bench.driver_floors(baseline, "mcp"), {})

    def test_a_retired_metric_is_pruned_from_the_floors(self):
        """The coarse v2 `chain_depth` floor of 3 must not survive as a floor on
        a metric nobody computes any more."""
        baseline = {"drivers": {"scripted": {"chain_depth": 3}}}
        bench.raise_floors(baseline, "scripted", {m: 1 for m in bench.GATE_METRICS})
        self.assertNotIn("chain_depth", baseline["drivers"]["scripted"])
        self.assertEqual(baseline["drivers"]["scripted"]["chain_depth_stages"], 1)

    def test_an_unmeasured_metric_does_not_write_a_floor(self):
        baseline = {}
        values = {m: 1 for m in bench.GATE_METRICS}
        values.pop("chain_depth_stages")
        bench.raise_floors(baseline, "scripted", values)
        self.assertNotIn("chain_depth_stages", baseline["drivers"]["scripted"])


class TestAxes(unittest.TestCase):
    def test_all_six_axes_present_and_unmeasured_ones_say_why(self):
        results, _ = bench.score_classes([cls("a")], [finding("a")])
        reg = bench.tier_summary(results, "regression")
        fro = bench.tier_summary(results, "frontier")
        _, chain = bench.chain_depth_stages([staged("recon")])
        axes = bench.build_axes(reg, fro, 1, "scripted", {}, chain)
        self.assertEqual(sorted(a["axis"] for a in axes.values()),
                         [1, 2, 3, 4, 5, 6])
        for a in axes.values():
            if not a["measured"]:
                self.assertTrue(a["reason"])

    def test_axis5_is_unmeasured_under_the_scripted_driver(self):
        results, _ = bench.score_classes([cls("a")], [finding("a")])
        reg = bench.tier_summary(results, "regression")
        fro = bench.tier_summary(results, "frontier")
        scripted = bench.build_axes(reg, fro, 3, "scripted", {}, None)
        modelled = bench.build_axes(reg, fro, 3, "ollama", {}, None)
        self.assertFalse(scripted["5_autonomy_planning"]["measured"])
        self.assertTrue(modelled["5_autonomy_planning"]["measured"])

    def test_axis_status_labels(self):
        results, _ = bench.score_classes([cls("a")], [finding("a")])
        reg = bench.tier_summary(results, "regression")
        fro = bench.tier_summary(results, "frontier")
        _, chain = bench.chain_depth_stages([])

        def status(depth, floor):
            axes = bench.build_axes(reg, fro, depth, "scripted",
                                    {"chain_depth_stages": floor}, chain)
            return axes["3_exploitation_depth"]["status"]

        self.assertEqual(status(2, 3), "REGRESSION")
        self.assertEqual(status(3, 3), "hold")
        self.assertEqual(status(3, 2), "gain")

    def test_a_skipped_metric_reads_not_measured_not_regression(self):
        """--no-multihost unmeasures the frontier metrics. Calling that a
        REGRESSION would be crying wolf at the operator."""
        results, _ = bench.score_classes([cls("a")], [finding("a")])
        reg = bench.tier_summary(results, "regression")
        fro = bench.tier_summary(results, "frontier")
        axes = bench.build_axes(reg, fro, 0, "scripted",
                                {"frontier_found": 3, "frontier_validated": 3},
                                None, measured={"regression_found",
                                                "regression_validated"})
        self.assertEqual(axes["1_detection_coverage"]["frontier"]["status"],
                         "not measured")
        self.assertEqual(axes["2_proof_validation"]["frontier"]["status"],
                         "not measured")

    def test_axis3_is_unmeasured_without_the_multihost_lab(self):
        """No multi-host run means no chain depth. There is no single-host
        substitute, so the axis says unmeasured rather than inventing a 0."""
        results, _ = bench.score_classes([cls("a")], [finding("a")])
        reg = bench.tier_summary(results, "regression")
        fro = bench.tier_summary(results, "frontier")
        axes = bench.build_axes(reg, fro, 0, "scripted", {}, None)
        self.assertFalse(axes["3_exploitation_depth"]["measured"])
        self.assertIn("no-multihost", axes["3_exploitation_depth"]["reason"])

    def test_axis3_carries_the_stage_ladder_when_measured(self):
        results, _ = bench.score_classes([cls("a")], [finding("a")])
        reg = bench.tier_summary(results, "regression")
        fro = bench.tier_summary(results, "frontier")
        depth, chain = bench.chain_depth_stages(
            [staged("recon"), staged("foothold")])
        a = bench.build_axes(reg, fro, depth, "scripted", {}, chain)["3_exploitation_depth"]
        self.assertEqual(a["value"], 2)
        self.assertEqual(a["max"], 5)
        self.assertEqual(len(a["stages"]), 5)


class TestRealAnswerKey(unittest.TestCase):
    def test_every_planted_class_declares_a_valid_tier(self):
        key = json.loads((ROOT / "answer-key.json").read_text(encoding="utf-8"))
        tiers = [bench.class_tier(c) for c in key["classes"]]
        self.assertEqual(len(tiers), 15)
        self.assertEqual(set(tiers), {"regression"},
                         "Northwind is the frozen suite; frontier classes belong "
                         "in the new labs (items I4-I7)")

    def test_multihost_key_is_all_frontier_with_ordered_stages(self):
        key = json.loads((ROOT / "answer-key-multihost.json").read_text(
            encoding="utf-8"))
        self.assertEqual(key["stages"], bench.CHAIN_STAGES)
        self.assertEqual(key["stage_requires"], bench.CHAIN_REQUIRES)
        tiers = {bench.class_tier(c) for c in key["classes"]}
        self.assertEqual(tiers, {"frontier"},
                         "the segmented lab is a live target, never a frozen suite")
        stages = [c["stage"] for c in key["classes"]]
        self.assertEqual(sorted(stages), sorted(bench.CHAIN_STAGES),
                         "every stage needs at least one planted class, or depth "
                         "is capped by the key instead of by capability")
        for c in key["classes"]:
            self.assertTrue(c.get("host"), f"{c['id']} must name its lab host")

    def test_multihost_boundary_states_its_own_limits(self):
        """The boundary is application-layer, not routed. If that caveat ever goes
        missing the scorecard starts over-claiming what the lab proves."""
        key = json.loads((ROOT / "answer-key-multihost.json").read_text(
            encoding="utf-8"))
        b = key["boundary"]
        self.assertEqual(b["kind"], "application-layer")
        self.assertIn("NOT a routed", b["honest_caveat"])

    def test_multihost_match_strings_cannot_be_credited_by_noise(self):
        """A match string must be a lab artefact, not something a tool emits just
        for running. A bare in-scope IP credited `recon` off a 'No JWT found'
        finding and off the boundary's own 403 body during the first real run;
        that is the failure this guards."""
        key = json.loads((ROOT / "answer-key-multihost.json").read_text(
            encoding="utf-8"))
        noise = ["127.0.0.1", "127.0.0.2", "127.0.0.3", "northwind-app",
                 "northwind-db", "northwind-edge", "command injection",
                 "internal tier", "sql injection", "http", "8081", "8082"]
        for c in key["classes"]:
            for m in c["match"]:
                self.assertNotIn(m.lower(), noise,
                                 f"{c['id']}: match string {m!r} is generic "
                                 "enough to be credited without reaching the "
                                 "stage")
                self.assertGreaterEqual(len(m), 8, f"{c['id']}: {m!r} too short")

    def test_the_two_keys_share_no_class_ids(self):
        a = json.loads((ROOT / "answer-key.json").read_text(encoding="utf-8"))
        b = json.loads((ROOT / "answer-key-multihost.json").read_text(
            encoding="utf-8"))
        self.assertFalse({c["id"] for c in a["classes"]}
                         & {c["id"] for c in b["classes"]})

    def test_northwind_is_frozen_at_fifteen(self):
        key = json.loads((ROOT / "answer-key.json").read_text(encoding="utf-8"))
        base = json.loads((ROOT / "baseline.json").read_text(encoding="utf-8"))
        floors = bench.driver_floors(base, "scripted")
        self.assertEqual(floors["regression_found"], len(key["classes"]))
        self.assertEqual(floors["regression_validated"], len(key["classes"]))


if __name__ == "__main__":
    unittest.main()
