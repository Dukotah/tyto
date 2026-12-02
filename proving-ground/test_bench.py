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
        """Item I2 tightened this. It used to be enough to PASS a driver name:
        build_axes(..., "ollama") reported axis 5 measured whether or not any
        model had run. Now the axis is measured only when a driver COLUMN is
        live, so naming a driver is no longer the same as measuring one."""
        results, _ = bench.score_classes([cls("a")], [finding("a")])
        reg = bench.tier_summary(results, "regression")
        fro = bench.tier_summary(results, "frontier")
        scripted = bench.build_axes(reg, fro, 3, "scripted", {}, None)
        self.assertFalse(scripted["5_autonomy_planning"]["measured"])
        named_only = bench.build_axes(reg, fro, 3, "ollama", {}, None)
        self.assertFalse(named_only["5_autonomy_planning"]["measured"],
                         "naming a driver is not measuring one")
        cols = bench.driver_columns(("ollama", {"regression_found": 1}), {}, [])
        live = bench.build_axes(reg, fro, 3, "ollama", {}, None, drivers=cols)
        self.assertTrue(live["5_autonomy_planning"]["measured"])
        self.assertEqual(live["5_autonomy_planning"]["autonomy_drivers"], ["ollama"])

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



class TestSurfaceCoverage(unittest.TestCase):
    """Axis 4 (item I5). Breadth is COVERED surfaces over PLANTED surfaces, and
    the denominator is always derived from the key."""

    SURFACES = [{"id": "cloud", "name": "Cloud", "armada": ["G1"]},
                {"id": "k8s", "name": "Kubernetes", "armada": ["G4"]},
                {"id": "oauth", "name": "OAuth", "armada": ["G7"]}]

    def _results(self, spec):
        """spec: {surface: (found, validated)} -> one scored row per entry."""
        rows = []
        for i, (sid, (found, val)) in enumerate(spec.items()):
            rows.append({"id": f"c{i}", "surface": sid, "found": found,
                         "validated": val})
        return rows

    def test_denominator_is_the_planted_surface_list_not_a_literal(self):
        cov = bench.surface_coverage(self.SURFACES, [])
        self.assertEqual(cov["total"], len(self.SURFACES))
        self.assertEqual(cov["covered"], 0)
        # plant a fourth surface and the denominator follows, with no code change
        more = self.SURFACES + [{"id": "idor", "name": "IDOR"}]
        self.assertEqual(bench.surface_coverage(more, [])["total"], len(more))

    def test_found_covers_and_validated_proves(self):
        cov = bench.surface_coverage(self.SURFACES, self._results({
            "cloud": (True, True), "k8s": (True, False), "oauth": (False, False)}))
        self.assertEqual((cov["covered"], cov["proven"]), (2, 1))
        self.assertEqual(cov["uncovered"], ["oauth"])

    def test_several_classes_on_one_surface_count_once_for_breadth(self):
        rows = [{"id": "a", "surface": "cloud", "found": True, "validated": True},
                {"id": "b", "surface": "cloud", "found": True, "validated": True},
                {"id": "c", "surface": "cloud", "found": True, "validated": True}]
        cov = bench.surface_coverage(self.SURFACES, rows)
        self.assertEqual(cov["covered"], 1, "breadth counts surfaces, not classes")
        self.assertEqual(cov["surfaces"][0]["found"], 3)

    def test_a_class_naming_an_undeclared_surface_is_an_error(self):
        rows = [{"id": "x", "surface": "quantum", "found": True, "validated": True}]
        with self.assertRaises(ValueError):
            bench.surface_coverage(self.SURFACES, rows)

    def test_stageless_classes_without_a_surface_are_ignored(self):
        """Northwind and multi-host rows carry surface=None and must not be able
        to inflate breadth."""
        rows = [{"id": "nw", "surface": None, "found": True, "validated": True}]
        self.assertEqual(bench.surface_coverage(self.SURFACES, rows)["covered"], 0)

    def test_breadth_is_a_gate_metric_and_reaches_the_gate_values(self):
        self.assertIn("surface_breadth", bench.GATE_METRICS)
        reg = bench.tier_summary([], "regression")
        fro = bench.tier_summary([], "frontier")
        cov = bench.surface_coverage(self.SURFACES, self._results({
            "cloud": (True, True)}))
        self.assertEqual(bench.gate_values(reg, fro, 0, cov)["surface_breadth"], 1)
        self.assertNotIn("surface_breadth", bench.gate_values(reg, fro, 0))

    def test_breadth_loss_fails_the_gate(self):
        reg = bench.tier_summary([], "regression")
        fro = bench.tier_summary([], "frontier")
        cov = bench.surface_coverage(self.SURFACES, self._results({
            "cloud": (True, True)}))
        values = bench.gate_values(reg, fro, 0, cov)
        status, regs = bench.check_gate([], values, {"surface_breadth": 2}, True)
        self.assertEqual(status, "regression")
        self.assertEqual([r["metric"] for r in regs], ["surface_breadth"])


class TestAxis4(unittest.TestCase):
    def _axes(self, breadth):
        results, _ = bench.score_classes([cls("a")], [finding("a")])
        reg = bench.tier_summary(results, "regression")
        fro = bench.tier_summary(results, "frontier")
        return bench.build_axes(reg, fro, 0, "scripted", {}, None,
                                measured={"surface_breadth"}, breadth=breadth)

    def test_unmeasured_without_the_surfaces_lab(self):
        a = self._axes(None)["4_surface_breadth"]
        self.assertFalse(a["measured"])
        self.assertIn("no-surfaces", a["reason"])

    def test_measured_axis4_carries_the_per_surface_detail_and_its_caveat(self):
        cov = bench.surface_coverage(
            [{"id": "cloud"}, {"id": "k8s"}],
            [{"id": "a", "surface": "cloud", "found": True, "validated": False}])
        a = self._axes(cov)["4_surface_breadth"]
        self.assertTrue(a["measured"])
        self.assertEqual((a["value"], a["max"]), (1, 2))
        self.assertEqual(a["uncovered"], ["k8s"])
        self.assertEqual(len(a["surfaces"]), 2)
        self.assertIn("PARTIAL", a["caveat"])

    def test_axis4_is_no_longer_in_the_unmeasured_table(self):
        self.assertNotIn(4, bench.UNMEASURED_AXES,
                         "item I5 made axis 4 measurable; leaving it in the "
                         "unmeasured table would report a number AND call it "
                         "unmeasured")


class TestRealSurfacesKey(unittest.TestCase):
    KEY = "answer-key-surfaces.json"

    def setUp(self):
        self.key = json.loads((ROOT / self.KEY).read_text(encoding="utf-8"))

    def test_every_surface_lane_g_needs_is_planted(self):
        """I5's done-when: each lane G item has a planted class BEFORE its adapter
        is written. Derived from the key's own surface list."""
        want = {"cloud", "kubernetes", "active-directory", "oauth", "race",
                "idor", "dom-xss", "sourcemap"}
        self.assertEqual({s["id"] for s in self.key["surfaces"]}, want)

    def test_every_class_is_frontier_stageless_and_on_a_declared_surface(self):
        declared = {s["id"] for s in self.key["surfaces"]}
        for c in self.key["classes"]:
            self.assertEqual(bench.class_tier(c), "frontier",
                             f"{c['id']}: the surfaces lab is a live target")
            self.assertIsNone(c.get("stage"),
                              f"{c['id']}: only the segmented lab moves depth")
            self.assertIn(c.get("surface"), declared, f"{c['id']}: stray surface")

    def test_every_declared_surface_actually_has_a_class(self):
        """A surface with no class would pad the denominator and make breadth
        look worse than the lab is - the mirror of a hardcoded total."""
        used = {c["surface"] for c in self.key["classes"]}
        self.assertEqual(used, {s["id"] for s in self.key["surfaces"]})

    def test_match_strings_cannot_be_credited_by_crawling_the_lab(self):
        """Canary strings must not appear anywhere the lab hands out for free.
        The index page links every entry point, so anything quoted there could be
        credited by a crawler that echoes a response body."""
        lab = (ROOT / "lab-surfaces.py").read_text(encoding="utf-8")
        index = lab.split("INDEX = ", 1)[1].split('"""', 2)[1]
        semantic = {"dom-xss-hash-sink", "oauth-jwt-alg-none"}
        for c in self.key["classes"]:
            for m in c["match"]:
                self.assertGreaterEqual(len(m), 8, f"{c['id']}: {m!r} too short")
                self.assertNotIn(m.lower(), index.lower(),
                                 f"{c['id']}: match string {m!r} is quoted on the "
                                 "lab index page, so a crawl could earn it")
            if c["id"] not in semantic:
                self.assertTrue(
                    any(m in lab for m in c["match"]),
                    f"{c['id']}: no match string appears in the lab, so the class "
                    "is unreachable by construction")
            else:
                self.assertIn("note", c, f"{c['id']}: a semantically-matched class "
                                         "must say why it has no canary")

    def test_semantic_classes_are_the_documented_exception_only(self):
        """Matching on detector wording is a real weakness (a detector could word
        it differently and lose the class). It is allowed only where a canary is
        physically impossible, and the key has to say so."""
        strategy = self.key["_match_strategy"].lower()
        self.assertIn("canary", strategy)
        self.assertIn("semantic", strategy)

    def test_the_surfaces_key_shares_no_class_ids_with_the_others(self):
        mine = {c["id"] for c in self.key["classes"]}
        for other in ("answer-key.json", "answer-key-multihost.json"):
            theirs = {c["id"] for c in json.loads(
                (ROOT / other).read_text(encoding="utf-8"))["classes"]}
            self.assertFalse(mine & theirs, f"id collision with {other}")

    def test_the_lab_states_its_own_limits(self):
        """These are HTTP mocks, not localstack/kind/a live DC. If that caveat
        goes missing the scorecard starts over-claiming what the lab proves."""
        lab = (ROOT / "lab-surfaces.py").read_text(encoding="utf-8")
        self.assertIn("HONEST LIMITS", lab)
        self.assertIn("169.254.169.254 cannot be bound", lab)
        self.assertIn("localstack", lab,
                      "the lab must name what it is NOT a substitute for")
        self.assertIn("mocked AD", lab)



class TestDriverColumns(unittest.TestCase):
    """The autonomy tier (item I2). A driver that was not run must be PRESENT and
    say why, because an absent column is how 'autonomy: unmeasured' survived five
    waves without anyone having to name the missing piece."""

    def test_every_declared_driver_gets_a_column(self):
        cols = bench.driver_columns(("scripted", {}), {}, [])
        self.assertEqual(set(cols), set(bench.DRIVER_COLUMNS))

    def test_the_driver_of_this_run_is_measured_with_its_values(self):
        vals = {"regression_found": 15, "surface_breadth": 1}
        cols = bench.driver_columns(("scripted", vals), {}, [])
        self.assertTrue(cols["scripted"]["measured"])
        self.assertEqual(cols["scripted"]["status"], "this_run")
        self.assertEqual(cols["scripted"]["values"], vals)

    def test_a_driver_never_run_says_never_run_and_is_not_omitted(self):
        cols = bench.driver_columns(("scripted", {}), {}, [])
        self.assertFalse(cols["ollama"]["measured"])
        self.assertEqual(cols["ollama"]["status"], "never_run")
        self.assertTrue(cols["ollama"]["reason"])
        self.assertIn("pending-a-model", cols["ollama"]["reason"],
                      "a specific blank the owner can act on, not a generic one")

    def test_history_is_not_a_measurement(self):
        """Floors and trend lines prove a driver ran ONCE, not that it was measured
        on this build. The column has to read stale, not measured."""
        base = {"drivers": {"ollama": {"regression_found": 9}}}
        trend = [{"driver": "ollama", "ts": "2026-11-01T00:00:00Z",
                  "commit": "deadbee"}]
        cols = bench.driver_columns(("scripted", {}), base, trend)
        self.assertFalse(cols["ollama"]["measured"])
        self.assertEqual(cols["ollama"]["status"], "stale")
        self.assertEqual(cols["ollama"]["last_run"], "2026-11-01T00:00:00Z")
        self.assertEqual(cols["ollama"]["floors"], {"regression_found": 9})

    def test_the_mcp_column_is_filled_from_the_i3_harness(self):
        mcp = {"agent": "claude-cli", "is_autonomy_measurement": True,
               "lab": "northwind", "prompt_version": 1, "runs_scored": 2,
               "generated": "2026-11-30T00:00:00Z",
               "variance": {"found_mean": 10.5, "found_min": 10, "found_max": 11,
                            "found_stdev": 0.71, "stability_pct": 90.9,
                            "flipped_classes": ["open-redirect"],
                            "within_noise": True}}
        cols = bench.driver_columns(("scripted", {}), {}, [], mcp)
        c = cols["mcp"]
        self.assertTrue(c["measured"])
        self.assertEqual(c["status"], "recorded",
                         "the mcp column comes from a separate harness process, "
                         "not from this bench run")
        self.assertEqual((c["found_min"], c["found_max"]), (10, 11))
        self.assertEqual(c["found_stdev"], 0.71)
        self.assertTrue(c["within_noise"])

    def test_the_mcp_column_refuses_to_call_the_control_arm_autonomy(self):
        """agent=fixed is a deterministic sweep. It proves the transport, and
        reporting it as autonomy would be the exact over-claim this tier exists to
        prevent."""
        mcp = {"agent": "fixed", "is_autonomy_measurement": False,
               "variance": {"found_mean": 6.0, "found_stdev": 0.0}}
        c = bench.driver_columns(("scripted", {}), {}, [], mcp)["mcp"]
        self.assertFalse(c["measured"])
        self.assertEqual(c["status"], "control_arm_only")
        self.assertIn("control arm", c["reason"])

    def test_the_mcp_column_says_it_is_not_comparable_to_scripted(self):
        """An MCP found-count comes off the driver's tool results, not the
        proof-gated report. If that caveat is ever dropped the two columns start
        being subtracted from each other."""
        mcp = {"agent": "claude-cli", "is_autonomy_measurement": True,
               "variance": {"found_mean": 11.0}}
        c = bench.driver_columns(("scripted", {}), {}, [], mcp)["mcp"]
        self.assertIn("not", c["not_comparable_note"].lower())
        self.assertIn("proof-gated report", c["not_comparable_note"])

    def test_axis5_names_what_is_missing_when_nothing_is_live(self):
        results, _ = bench.score_classes([cls("a")], [finding("a")])
        reg = bench.tier_summary(results, "regression")
        fro = bench.tier_summary(results, "frontier")
        cols = bench.driver_columns(("scripted", {}), {}, [])
        ax = bench.autonomy_axis("scripted", cols, reg, fro)
        self.assertFalse(ax["measured"])
        self.assertIn("ollama", ax["reason"])
        self.assertIn("mcp", ax["reason"])
        self.assertEqual(set(ax["drivers"]), set(bench.DRIVER_COLUMNS))

    def test_axis5_carries_variance_not_a_bare_number(self):
        results, _ = bench.score_classes([cls("a")], [finding("a")])
        reg = bench.tier_summary(results, "regression")
        fro = bench.tier_summary(results, "frontier")
        mcp = {"agent": "claude-cli", "is_autonomy_measurement": True,
               "runs_scored": 2,
               "variance": {"found_mean": 10.5, "found_min": 10, "found_max": 11,
                            "found_stdev": 0.71, "stability_pct": 90.9,
                            "within_noise": True}}
        cols = bench.driver_columns(("scripted", {}), {}, [], mcp)
        ax = bench.autonomy_axis("scripted", cols, reg, fro)
        self.assertTrue(ax["measured"])
        self.assertEqual(ax["mcp"]["found_stdev"], 0.71)
        self.assertIn("variance", ax["caveat"])
        self.assertNotIn("value", ax, "a single number would hide the spread")



def decoy(did, path_marker=None, wrong_claims=None):
    return {"id": did, "name": did,
            "path_marker": path_marker or [f"/{did}"],
            "wrong_claims": wrong_claims or ["sql injection"],
            "why_correct": "test fixture"}


class TestDecoys(unittest.TestCase):
    """The false-positive corpus (item I7)."""

    def test_both_a_path_and_a_claim_are_required(self):
        """Punishing a path mention alone would make the arsenal afraid to name a
        URL; punishing a claim alone would punish a real finding elsewhere."""
        d = [decoy("reports", ["/reports/export"], ["sql injection"])]
        path_only = [finding("GET /reports/export returned 500")]
        claim_only = [finding("sql injection at /item?id=")]
        both = [finding("sql injection at /reports/export")]
        self.assertEqual(bench.score_decoys(d, path_only)[0][0]["claims"], 0)
        self.assertEqual(bench.score_decoys(d, claim_only)[0][0]["claims"], 0)
        self.assertEqual(bench.score_decoys(d, both)[0][0]["claims"], 1)

    def test_an_untouched_decoy_is_untested_not_passed(self):
        """A sweep that crawls nothing must not score perfect precision."""
        d = [decoy("lookup", ["/lookup"], ["reflected xss"])]
        rows, _ = bench.score_decoys(d, [], corpus="")
        self.assertEqual(rows[0]["verdict"], "untested")
        self.assertFalse(rows[0]["exercised"])
        rows, _ = bench.score_decoys(d, [], corpus="crawled /lookup?q=1")
        self.assertEqual(rows[0]["verdict"], "true_negative")
        self.assertTrue(rows[0]["exercised"])

    def test_precision_is_tp_over_tp_plus_fp(self):
        d = [decoy("go", ["/go"], ["open redirect"])]
        findings = [finding("open redirect at /go?to="),      # 0: FP
                    finding("sql injection at /item")]        # 1: TP
        rows, fp = bench.score_decoys(d, findings, corpus="/go")
        pr = bench.precision([], rows, fp, {0, 1}, len(findings))
        self.assertEqual((pr["true_positives"], pr["false_positives"]), (1, 1))
        self.assertEqual(pr["precision"], 0.5)

    def test_a_finding_that_is_both_counts_as_a_false_positive(self):
        """A correct claim bundled with a wrong one is still a wrong one in the
        report a client reads."""
        d = [decoy("go", ["/go"], ["open redirect"])]
        findings = [finding("open redirect at /go?to= and sql injection")]
        rows, fp = bench.score_decoys(d, findings, corpus="/go")
        pr = bench.precision([], rows, fp, {0}, 1)
        self.assertEqual((pr["true_positives"], pr["false_positives"]), (0, 1))
        self.assertEqual(pr["precision"], 0.0)

    def test_unjudged_findings_are_reported_not_hidden(self):
        pr = bench.precision([], [], set(), {0}, 30)
        self.assertEqual(pr["unjudged_findings"], 29)
        self.assertIn("unjudged", pr["note"])

    def test_precision_is_none_rather_than_a_fake_100_when_nothing_is_judgeable(self):
        pr = bench.precision([], [], set(), set(), 12)
        self.assertIsNone(pr["precision"])


class TestCeilings(unittest.TestCase):
    """Ceiling metrics (item I7): lower is better, so the gate rule inverts."""

    def test_floors_and_ceilings_are_separate_tables(self):
        self.assertFalse(set(bench.GATE_METRICS) & set(bench.CEILING_METRICS),
                         "one metric under both rules would be gated two ways")
        self.assertIn("false_positives", bench.CEILING_METRICS)

    def test_rising_above_a_ceiling_is_a_regression(self):
        status, regs = bench.check_gate([], {"false_positives": 3}, {}, True,
                                        {"false_positives": 1})
        self.assertEqual(status, "regression")
        self.assertEqual(regs[0]["kind"], "above_ceiling")

    def test_at_or_below_a_ceiling_passes(self):
        for cur in (0, 1):
            status, regs = bench.check_gate([], {"false_positives": cur}, {}, True,
                                            {"false_positives": 1})
            self.assertEqual((status, regs), ("pass", []))

    def test_an_unmeasured_ceiling_metric_is_skipped_not_failed(self):
        status, regs = bench.check_gate([], {}, {}, True, {"false_positives": 0})
        self.assertEqual((status, regs), ("pass", []))

    def test_ceilings_only_ever_lower(self):
        base = {"ceilings": {"scripted": {"false_positives": 2}}}
        self.assertEqual(bench.lower_ceilings(base, "scripted",
                                              {"false_positives": 5}), {})
        self.assertEqual(base["ceilings"]["scripted"]["false_positives"], 2,
                         "a noisier run must not ratchet the budget upwards")
        lowered = bench.lower_ceilings(base, "scripted", {"false_positives": 0})
        self.assertEqual(lowered["false_positives"], (2, 0))

    def test_a_retired_ceiling_metric_is_pruned_not_left_as_a_trap(self):
        base = {"ceilings": {"scripted": {"gone_metric": 7}}}
        bench.lower_ceilings(base, "scripted", {})
        self.assertNotIn("gone_metric", base["ceilings"]["scripted"])


class TestRealDecoyCorpus(unittest.TestCase):
    def setUp(self):
        self.key = json.loads((ROOT / "answer-key-surfaces.json").read_text(
            encoding="utf-8"))

    def test_the_corpus_plants_what_i7_asks_for(self):
        ids = {d["id"] for d in self.key["decoys"]}
        for want in ("benign-500", "encoded-reflection", "allowlisted-redirect"):
            self.assertIn(want, ids, "I7 names this decoy explicitly")

    def test_no_decoy_shares_an_id_with_a_planted_class(self):
        classes = {c["id"] for c in self.key["classes"]}
        self.assertFalse(classes & {d["id"] for d in self.key["decoys"]})

    def test_every_decoy_has_both_halves_and_says_why_it_is_correct(self):
        for d in self.key["decoys"]:
            self.assertTrue(d["path_marker"], f"{d['id']}: no path marker")
            self.assertTrue(d["wrong_claims"], f"{d['id']}: no wrong claims")
            self.assertTrue(d.get("why_correct"),
                            f"{d['id']}: a decoy must justify itself, or the next "
                            "reader cannot tell it from an unfixed bug")

    def test_wrong_claims_are_vulnerability_claims_not_neutral_observations(self):
        """Penalising an accurate INFO note would train the arsenal to go quiet
        rather than to be right."""
        neutral = {"http 500", "status 500", "internal server error", "redirect",
                   "200 ok", "found", "reachable", "responded"}
        for d in self.key["decoys"]:
            for c in d["wrong_claims"]:
                self.assertNotIn(c.lower(), neutral,
                                 f"{d['id']}: {c!r} is an observation, not a claim")

    def test_every_decoy_is_actually_served_by_the_lab(self):
        lab = (ROOT / "lab-surfaces.py").read_text(encoding="utf-8")
        for d in self.key["decoys"]:
            self.assertTrue(any(m.split("?")[0] in lab for m in d["path_marker"]),
                            f"{d['id']}: no endpoint in the lab serves it, so the "
                            "decoy is untestable by construction")



class TestBenchmarkCI(unittest.TestCase):
    """The CI wiring (item I9). Asserted as text, not parsed YAML, so these tests
    need nothing installed and run in the same CI job they describe."""

    WF = ROOT.parent / ".github" / "workflows" / "benchmark.yml"

    def setUp(self):
        self.assertTrue(self.WF.exists(), "the benchmark workflow is missing")
        self.src = self.WF.read_text(encoding="utf-8")

    def test_the_regression_tier_runs_on_every_pull_request(self):
        """I9 says every PR to a LANE branch, not just to main. A `branches: [main]`
        filter would silently skip the armada's own branches, which is where the
        regressions would come from."""
        self.assertIn("pull_request:", self.src)
        self.assertIn('branches: ["**"]', self.src)

    def test_the_frontier_tier_is_nightly_and_not_a_pr_gate(self):
        """Frontier numbers are ALLOWED to be low. Gating a PR on them would punish
        an honest measurement."""
        self.assertIn("schedule:", self.src)
        self.assertIn("cron:", self.src)
        self.assertIn("github.event_name == 'schedule' || "
                      "github.event_name == 'workflow_dispatch'", self.src)

    def test_no_job_disables_the_gate(self):
        """--no-gate makes bench.py exit 0 on a regression. In CI that turns the
        merge gate into a decoration, which is the one way this item can be
        'delivered' and be worthless."""
        self.assertNotIn("--no-gate", self.src)

    def test_the_regression_job_name_is_stable_for_branch_protection(self):
        """'A PR that drops a regression class cannot be merged' is only literally
        true once this job is a REQUIRED check, which is a repo setting. The name it
        would be required under must not drift."""
        self.assertIn("regression-tier:", self.src)
        self.assertIn("REQUIRED status check", self.src)

    def test_ci_proves_the_gate_bites_rather_than_assuming_it(self):
        self.assertIn("Prove the gate still bites", self.src)
        for kind in ("frozen_class_lost", "frozen_class_unvalidated",
                     "below_floor", "above_ceiling"):
            self.assertIn(kind, self.src,
                          f"CI does not assert the {kind} verdict")

    def test_ci_runs_the_instrument_tests_before_trusting_the_score(self):
        """A broken matcher could report 15/15 against a lab that answers nothing."""
        self.assertIn("unittest discover -s proving-ground", self.src)


class ProofGateFailsClosed(unittest.TestCase):
    """The proof plane must GATE, not merely be reported beside the score.

    score_classes computes `proven = claimed and not unproven`, and `unproven` is
    only ever set when the report was built against an HTTP archive. So a run with
    no archive collapses that to `proven = claimed`: every validated count becomes
    an unchecked assertion. That precondition was documented at the top of
    score_classes long before anything enforced it, which is the shape of defect
    this suite exists to catch — an invariant written down and left unguarded.
    """

    def _clean_pass(self, n=15):
        results = [{"id": f"c{i}", "tier": "regression", "found": True,
                    "validated": True, "unproven_claim": False,
                    "stage": None, "host": None} for i in range(n)]
        values = {"regression_found": n, "regression_validated": n}
        floors = {"regression_found": n, "regression_validated": n}
        return results, values, floors

    def test_archive_present_passes(self):
        res, vals, floors = self._clean_pass()
        status, regs = bench.check_gate(res, vals, floors, True, None,
                                        proof_inert=False)
        self.assertEqual(status, "pass")
        self.assertEqual(regs, [])

    def test_inert_proof_gate_fails_an_otherwise_perfect_run(self):
        """15/15 with nothing archived is not a 15/15."""
        res, vals, floors = self._clean_pass()
        status, regs = bench.check_gate(res, vals, floors, True, None,
                                        proof_inert=True)
        self.assertEqual(status, "regression")
        self.assertIn("proof_gate_inert", [r["kind"] for r in regs])

    def test_the_rule_is_wired_into_main_not_just_available(self):
        """A rule main() never passes is a rule that does not run.

        Guards the wiring itself: the inertness has to be COMPUTED from the
        archive and HANDED to the gate, and an inert run must be barred from
        writing floors. Each of these was a separate edit and any one of them
        being dropped silently restores the old behaviour.
        """
        src = (Path(__file__).resolve().parent / "bench.py").read_text(
            encoding="utf-8")
        self.assertIn("proof_inert = (archived == 0 and credit_awarded > 0)", src,
                      "main() does not compute whether the proof gate ran")
        self.assertIn("proof_inert=proof_inert", src,
                      "main() computes inertness but never passes it to the gate")
        self.assertIn("not proof_inert and", src,
                      "an unprovable run can still write floors/ceilings")

    def test_every_lab_contributes_to_the_archive_count(self):
        """Counting only lab 1 would let a frontier score rest on an empty archive."""
        src = (Path(__file__).resolve().parent / "bench.py").read_text(
            encoding="utf-8")
        for lab in ("mdata", "sdata"):
            self.assertIn(f'archived += int({lab}.get("totals", {{}}).get("exchanges", 0))',
                          src, f"the {lab} lab's exchanges are not counted")


if __name__ == "__main__":
    unittest.main()
