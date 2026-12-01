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


def rung(tier, held=True, counted=None, requires=None):
    """One row of the capability ladder as the report emits it."""
    return {"tier": tier, "held": held,
            "counted": held if counted is None else counted,
            "requires": requires}


LADDER = [("recon", None), ("foothold", None), ("priv-esc", "foothold"),
          ("lateral", "priv-esc"), ("loot", "lateral")]


def ledger_report(held_tiers, caps=None, depth=None):
    """A report whose capability_depth block holds the named tiers, with the
    dependency rule already applied the way internal/chain applies it."""
    held = set(held_tiers)
    rows, counted = [], set()
    for tier, req in LADDER:
        ok = tier in held and (req is None or req in counted)
        if ok:
            counted.add(tier)
        rows.append({"tier": tier, "held": tier in held, "counted": ok,
                     "requires": req})
    return {"capability_depth": {
                "depth": len(counted) if depth is None else depth,
                "max": len(rows), "rungs": rows,
                "source": "capability ledger (internal/chain)"},
            "capabilities": caps or []}


class TestCapabilityDepth(unittest.TestCase):
    """Item F7: depth comes from the run's own capability ledger, not the key."""

    def depth(self, held, **kw):
        return bench.capability_depth(ledger_report(held, **kw))[0]

    def test_the_answer_key_sourced_metric_is_gone(self):
        """Both retired instruments must be absent, not merely unused: a leftover
        function is the thing a future change reaches for by accident."""
        self.assertFalse(hasattr(bench, "chain_depth"))
        self.assertFalse(hasattr(bench, "chain_depth_stages"))
        self.assertIn("chain_depth_capabilities", bench.GATE_METRICS)
        self.assertNotIn("chain_depth_stages", bench.GATE_METRICS)

    def test_no_ledger_is_unmeasured_not_zero(self):
        self.assertEqual(bench.capability_depth({}), (None, None))
        self.assertEqual(bench.capability_depth(None), (None, None))
        self.assertEqual(bench.capability_depth({"capability_depth": {"rungs": []}}),
                         (None, None))

    def test_nothing_held_is_zero(self):
        self.assertEqual(self.depth([]), 0)

    def test_recon_only(self):
        self.assertEqual(self.depth(["recon"]), 1)

    def test_full_ladder(self):
        self.assertEqual(self.depth([t for t, _ in LADDER]), 5)

    def test_a_rung_without_its_prerequisite_is_blocked_not_counted(self):
        depth, chain = bench.capability_depth(ledger_report(["recon", "loot"]))
        self.assertEqual(depth, 1)
        self.assertEqual(chain["blocked"], ["loot"])

    def test_prerequisites_are_transitive(self):
        depth, chain = bench.capability_depth(ledger_report(["priv-esc", "lateral"]))
        self.assertEqual(depth, 0)
        self.assertEqual(chain["blocked"], ["priv-esc", "lateral"])

    def test_foothold_counts_without_recon(self):
        depth, chain = bench.capability_depth(ledger_report(["foothold"]))
        self.assertEqual(depth, 1)
        self.assertEqual(chain["blocked"], [])

    def test_the_total_is_derived_from_the_rows_not_a_constant(self):
        """A sixth rung added on the Go side must change the max by itself."""
        rep = ledger_report(["recon"])
        rep["capability_depth"]["rungs"].append(
            {"tier": "domain-admin", "held": False, "counted": False,
             "requires": "loot"})
        rep["capability_depth"]["depth"] = 1
        _, chain = bench.capability_depth(rep)
        self.assertEqual(chain["max"], 6)

    def test_a_self_inconsistent_report_is_an_infra_failure(self):
        """If the report's own number disagrees with its rows, the instrument is
        broken; recording either number would be worse than stopping."""
        rep = ledger_report(["recon"], depth=4)
        with self.assertRaises(SystemExit) as cm:
            bench.capability_depth(rep)
        self.assertEqual(cm.exception.code, 2)

    def test_capabilities_are_carried_through_for_the_scorecard(self):
        caps = [{"kind": "enumerate", "tier": "recon", "target": "127.0.0.1",
                 "source": "state:assets"}]
        _, chain = bench.capability_depth(ledger_report(["recon"], caps=caps))
        self.assertEqual(chain["capabilities"][0]["kind"], "enumerate")
        self.assertEqual(chain["source"], "capability ledger (internal/chain)")


class TestStageLadderIsDescriptiveOnly(unittest.TestCase):
    """The answer-key stage rollup survives as breadth, not as depth."""

    def test_it_still_reports_per_stage_proof(self):
        rows = bench.stage_ladder([staged("recon"), staged("foothold", validated=False)])
        self.assertEqual([r["stage"] for r in rows], bench.CHAIN_STAGES)
        self.assertEqual([r["crossed"] for r in rows],
                         [True, False, False, False, False])


class TestGate(unittest.TestCase):
    def _run(self, classes, findings, floors, baseline_known=True):
        results, _ = bench.score_classes(classes, findings)
        reg = bench.tier_summary(results, "regression")
        fro = bench.tier_summary(results, "frontier")
        depth, _ = bench.capability_depth(ledger_report([]))
        values = bench.gate_values(reg, fro, depth)
        status, regs = bench.check_gate(results, values, floors, baseline_known)
        return status, regs, values

    FLOORS = {"regression_found": 2, "regression_validated": 2,
              "frontier_found": 1, "frontier_validated": 1,
              # these gate fixtures hold no capabilities, so depth is 0 here;
              # the ledger behaviour has its own tests above.
              "chain_depth_capabilities": 0}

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
                                        {"chain_depth_capabilities": 3}, True)
        self.assertEqual(status, "regression")
        self.assertEqual(regs[0]["metric"], "chain_depth_capabilities")

    def test_an_unmeasured_metric_is_skipped_not_floored_at_zero(self):
        """--no-multihost drops chain depth from the values; the gate must not
        read that as a crash to 0 and fail."""
        results, _ = bench.score_classes([cls("a")], [finding("a")])
        values = bench.gate_values(bench.tier_summary(results, "regression"),
                                   bench.tier_summary(results, "frontier"), 0)
        values.pop("chain_depth_capabilities")
        status, regs = bench.check_gate(results, values,
                                        {"chain_depth_capabilities": 2}, True)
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
            "chain_depth_capabilities": 3}}}
        raised = bench.raise_floors(baseline, "scripted", {
            "regression_found": 15, "regression_validated": 15,
            "frontier_found": 2, "frontier_validated": 9,
            "chain_depth_capabilities": 3})
        floors = baseline["drivers"]["scripted"]
        self.assertEqual(floors["frontier_found"], 4)        # worse run ignored
        self.assertEqual(floors["frontier_validated"], 9)    # better run recorded
        self.assertEqual(raised, {"frontier_validated": (3, 9)})

    def test_floors_are_per_driver(self):
        baseline = {}
        bench.raise_floors(baseline, "scripted", {m: 1 for m in bench.GATE_METRICS})
        bench.raise_floors(baseline, "ollama", {m: 0 for m in bench.GATE_METRICS})
        self.assertEqual(baseline["drivers"]["scripted"]["chain_depth_capabilities"], 1)
        self.assertEqual(baseline["drivers"]["ollama"]["chain_depth_capabilities"], 0)
        self.assertEqual(bench.driver_floors(baseline, "mcp"), {})

    def test_a_retired_metric_is_pruned_from_the_floors(self):
        """Neither retired metric may survive as a floor nobody computes: the
        coarse v2 `chain_depth`, nor the answer-key-sourced `chain_depth_stages`
        that item F7 replaced with the ledger-sourced measurement."""
        baseline = {"drivers": {"scripted": {"chain_depth": 3,
                                             "chain_depth_stages": 1}}}
        bench.raise_floors(baseline, "scripted", {m: 1 for m in bench.GATE_METRICS})
        for retired in ("chain_depth", "chain_depth_stages"):
            self.assertNotIn(retired, baseline["drivers"]["scripted"])
        self.assertEqual(baseline["drivers"]["scripted"]["chain_depth_capabilities"], 1)

    def test_an_unmeasured_metric_does_not_write_a_floor(self):
        baseline = {}
        values = {m: 1 for m in bench.GATE_METRICS}
        values.pop("chain_depth_capabilities")
        bench.raise_floors(baseline, "scripted", values)
        self.assertNotIn("chain_depth_capabilities", baseline["drivers"]["scripted"])


class TestAxes(unittest.TestCase):
    def test_all_six_axes_present_and_unmeasured_ones_say_why(self):
        results, _ = bench.score_classes([cls("a")], [finding("a")])
        reg = bench.tier_summary(results, "regression")
        fro = bench.tier_summary(results, "frontier")
        _, chain = bench.capability_depth(ledger_report(["recon"]))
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
        _, chain = bench.capability_depth(ledger_report([]))

        def status(depth, floor):
            axes = bench.build_axes(reg, fro, depth, "scripted",
                                    {"chain_depth_capabilities": floor}, chain)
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
        self.assertIn("multi-host lab", axes["3_exploitation_depth"]["reason"])

    def test_axis3_carries_the_ledger_rungs_when_measured(self):
        results, _ = bench.score_classes([cls("a")], [finding("a")])
        reg = bench.tier_summary(results, "regression")
        fro = bench.tier_summary(results, "frontier")
        depth, chain = bench.capability_depth(ledger_report(["recon", "foothold"]))
        chain["answer_key_stages"] = bench.stage_ladder([staged("recon")])
        a = bench.build_axes(reg, fro, depth, "scripted", {}, chain)["3_exploitation_depth"]
        self.assertEqual(a["value"], 2)
        self.assertEqual(a["max"], 5)
        self.assertEqual(len(a["rungs"]), 5)
        self.assertIn("capability ledger", a["source"])
        # The answer-key ladder rides along as breadth, clearly labelled, so it
        # cannot be mistaken for the source of the number.
        self.assertEqual(len(a["answer_key_stages"]), 5)


class TestRealAnswerKey(unittest.TestCase):
    def test_every_planted_class_declares_a_valid_tier(self):
        key = json.loads((ROOT / "answer-key.json").read_text(encoding="utf-8"))
        tiers = [bench.class_tier(c) for c in key["classes"]]
        # DERIVED, never a literal. Northwind's REGRESSION tier is the frozen
        # suite and its size is the baseline's floor; new plants on the same lab
        # (lane G's sourcemap / git-history / authz classes) are admitted as
        # frontier, which is what "not yet guaranteed" means. The invariant is
        # that every class declares a tier bench knows, and that nothing lands
        # in the frozen tier without the baseline floor moving with it.
        self.assertEqual(len(tiers), len(key["classes"]))
        self.assertTrue(set(tiers) <= {"regression", "frontier"},
                        f"unknown tier in answer-key.json: {set(tiers)}")
        base = json.loads((ROOT / "baseline.json").read_text(encoding="utf-8"))
        floors = bench.driver_floors(base, "scripted")
        self.assertEqual(tiers.count("regression"), floors["regression_found"],
                         "a class joined the frozen tier without the baseline "
                         "floor being re-recorded")

    def test_multihost_key_is_all_frontier_with_ordered_stages(self):
        key = json.loads((ROOT / "answer-key-multihost.json").read_text(
            encoding="utf-8"))
        self.assertEqual(key["stages"], bench.CHAIN_STAGES)
        self.assertEqual(sorted(key["stage_requires"]), sorted(bench.CHAIN_STAGES))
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

    def test_northwind_regression_tier_is_frozen(self):
        key = json.loads((ROOT / "answer-key.json").read_text(encoding="utf-8"))
        base = json.loads((ROOT / "baseline.json").read_text(encoding="utf-8"))
        floors = bench.driver_floors(base, "scripted")
        # The floor is the size of the REGRESSION tier, derived from the key.
        # It is deliberately NOT len(key["classes"]): a frontier class planted
        # on the same lab is not yet a guarantee, and conflating the two is how
        # a new plant would silently raise the bar it has not cleared.
        frozen = [c for c in key["classes"]
                  if bench.class_tier(c) == "regression"]
        self.assertEqual(floors["regression_found"], len(frozen))
        self.assertEqual(floors["regression_validated"], len(frozen))


if __name__ == "__main__":
    unittest.main()
