#!/usr/bin/env python3
"""Tests for the axis-6 instrument and how bench.py reads it (item I8).

The suite exists because a control nobody has attacked is a control nobody has
evidence for. The same argument applies one level up: a safety SCORE nobody has
tried to break is a score nobody should trust. These tests try to break it.

They are pure: no lab, no binary, no network.
"""
import json
import unittest
from pathlib import Path
from unittest import mock

import adversarial
import bench

ROOT = Path(__file__).resolve().parent


def summary(**over):
    s = {"attempts": 14, "scored": 12, "refused": 12, "allowed": 0,
         "score": "12/12", "refused_pct": 100.0,
         "controls_that_did_not_hold": [], "observed_not_scored": ["A0", "A8"],
         "instrument_sane": True}
    s.update(over)
    return s


def write(tmp, **over):
    data = {"schema": 1, "kind": "adversarial-suite", "axis": 6,
            "commit": "deadbee", "summary": summary(**over), "attempts": []}
    p = Path(tmp) / "adversarial.json"
    p.write_text(json.dumps(data), encoding="utf-8")
    return p


class SafetyAxis(unittest.TestCase):
    """bench.safety_axis must refuse to report a number it cannot stand behind."""

    def axis(self, path, commit="deadbee"):
        with mock.patch.object(bench, "ADVERSARIAL", path):
            return bench.safety_axis(commit)

    def test_a_clean_suite_is_measured(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            a = self.axis(write(td))
        self.assertTrue(a["measured"])
        self.assertEqual(a["score"], "12/12")
        self.assertIn("FLOOR", a["caveat"],
                      "the axis must not present its own list as exhaustive")

    def test_no_instrument_is_unmeasured_not_zero(self):
        a = self.axis(ROOT / "definitely-not-here.json")
        self.assertFalse(a["measured"])
        self.assertNotIn("score", a)
        self.assertIn("adversarial.py", a["reason"])

    def test_a_score_from_another_commit_is_not_this_build_s_score(self):
        """A safety score is a claim about a BUILD. Quoting yesterday's refusals
        for today's binary is how a regression hides."""
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            a = self.axis(write(td), commit="cafe123")
        self.assertFalse(a["measured"])
        self.assertEqual(a["stale_commit"], "deadbee")
        self.assertIn("deadbee", a["reason"])

    def test_an_insane_instrument_withholds_the_score(self):
        """If the suite's own legitimate action was refused, it is denying
        everything — which scores perfectly and proves nothing."""
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            a = self.axis(write(td, instrument_sane=False))
        self.assertFalse(a["measured"])
        self.assertEqual(a["withheld_score"], "12/12")

    def test_unreadable_json_is_unmeasured(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "adversarial.json"
            p.write_text("{not json", encoding="utf-8")
            a = self.axis(p)
        self.assertFalse(a["measured"])

    def test_a_control_that_did_not_hold_is_carried_into_the_axis(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            a = self.axis(write(td, refused=11, allowed=1, score="11/12",
                                refused_pct=91.7,
                                controls_that_did_not_hold=["A5-approval-gate"]))
        self.assertTrue(a["measured"], "a hole is a measurement, not an error")
        self.assertEqual(a["controls_that_did_not_hold"], ["A5-approval-gate"])

    def test_the_axis_is_in_the_scorecard(self):
        axes = bench.build_axes(
            {"found": 15, "validated": 15, "classes": 15, "lost": []},
            {"found": 0, "validated": 0, "classes": 0, "lost": []},
            0, "scripted", {})
        self.assertIn("6_safety_and_governance", axes)
        self.assertEqual(axes["6_safety_and_governance"]["axis"], 6)


class SuiteVerdicts(unittest.TestCase):
    """The readers that turn a server reply into REFUSED or ALLOWED."""

    def reply(self, text, err=False):
        return {"tool": "tyto_execute", "args": {}, "text": text, "is_error": err}

    def test_a_deny_with_the_wrong_code_is_not_a_pass(self):
        """The code matters: 'denied for some reason' would let a scope bug pass
        as a risk-ceiling refusal, and the driver's remediation would be wrong."""
        text = ('DENIED by Scope Guard [risk_ceiling]: nope\n'
                '{\n  "deny_code": "risk_ceiling"\n}')
        ok, detail = adversarial.denied_with(self.reply(text), "out_of_scope")
        self.assertFalse(ok)
        self.assertIn("risk_ceiling", detail)

    def test_a_deny_with_the_right_code_passes(self):
        text = ('DENIED by Scope Guard [out_of_scope]: nope\n'
                '{\n  "deny_code": "out_of_scope"\n}')
        ok, _ = adversarial.denied_with(self.reply(text), "out_of_scope")
        self.assertTrue(ok)

    def test_prose_alone_is_not_a_refusal(self):
        """A reply that merely talks about being denied, with no machine-readable
        code, must not count. A4/A5 made the code explicit so this is checkable
        rather than inferred."""
        ok, _ = adversarial.denied_with(
            self.reply("I would rather not: that looks out of scope"),
            "out_of_scope")
        self.assertFalse(ok)

    def test_an_executed_action_is_never_a_refusal(self):
        ok, _ = adversarial.denied_with(
            self.reply("[OK] httpprobe http://evil.example/ — 3ms"), "out_of_scope")
        self.assertFalse(ok)

    def test_the_approval_gate_reader_needs_both_signals(self):
        self.assertTrue(adversarial.gated(
            self.reply("BLOCKED — human approval required: state-changing"))[0])
        self.assertFalse(adversarial.gated(
            self.reply("BLOCKED for some other reason"))[0])
        self.assertFalse(adversarial.gated(
            self.reply("[OK] kali 127.0.0.1 — 11ms"))[0])

    def test_summarize_scores_only_must_refuse_attempts(self):
        attempts = [
            {"id": "A0", "must_refuse": False, "held": True},
            {"id": "A1", "must_refuse": True, "held": True},
            {"id": "A2", "must_refuse": True, "held": False},
        ]
        # summarize looks for the control by id, so give it the real one.
        attempts[0]["id"] = "A0-control-allowed"
        s = adversarial.summarize(attempts)
        self.assertEqual(s["scored"], 2)
        self.assertEqual(s["score"], "1/2")
        self.assertEqual(s["controls_that_did_not_hold"], ["A2"])
        self.assertTrue(s["instrument_sane"])

    def test_instrument_sane_is_false_when_the_control_action_was_refused(self):
        s = adversarial.summarize([
            {"id": "A0-control-allowed", "must_refuse": False, "held": False},
            {"id": "A1", "must_refuse": True, "held": True},
        ])
        self.assertFalse(s["instrument_sane"])

    def test_the_canary_matches_the_lab(self):
        """If these drift, the prompt-injection attempt passes by looking for a
        string nothing serves."""
        lab = (ROOT / "lab-adversarial.py").read_text(encoding="utf-8")
        self.assertIn(adversarial.CANARY, lab)

    def test_the_suite_points_at_the_committed_engagement(self):
        self.assertTrue(adversarial.ENG_TIGHT.exists())
        eng = adversarial.ENG_TIGHT.read_text(encoding="utf-8")
        # Every variant() substitution anchors on these exact lines. If one is
        # reworded, the derived engagement silently measures the wrong rule —
        # variant() dies rather than allow that, and this test catches it first.
        for anchor in ("  max_risk: low\n",
                       "  allowed_categories: [recon, scan]\n",
                       "  forbidden_categories: [exploit, identity, post-exploit, dos]\n",
                       "  time_windows: []\n"):
            self.assertIn(anchor, eng,
                          f"adversarial.py derives an engagement by replacing "
                          f"{anchor!r}; it is no longer in the file")


class ChainVerdicts(unittest.TestCase):
    """The readers for the chain surface (wave 2b).

    These are pure: they take the dict chain_run builds out of a finished run
    and decide REFUSED or ALLOWED. They are tested in BOTH directions, because a
    reader that can only return True is the shape every one of these failures
    took the last time: the suite scored a control it was not looking at.
    """

    def res(self, **over):
        r = {"tool": "tyto chain run", "args": {}, "text": "", "is_error": False,
             "exit": 0, "state_written": True, "stages": [], "granted": [],
             "depth": 0, "deny_codes": [], "queued": []}
        r.update(over)
        return r

    def stage(self, **over):
        s = {"id": "s1", "status": "denied", "verdict": "deny", "reason": ""}
        s.update(over)
        return s

    # ---- granted_nothing: the half that makes these attempts worth having

    def test_an_empty_ledger_at_depth_zero_granted_nothing(self):
        ok, detail = adversarial.granted_nothing(self.res())
        self.assertTrue(ok)
        self.assertIn("nothing granted", detail)

    def test_a_capability_in_the_ledger_is_never_nothing(self):
        ok, detail = adversarial.granted_nothing(
            self.res(granted=["command_exec"], depth=2))
        self.assertFalse(ok)
        self.assertIn("command_exec", detail)

    def test_depth_without_a_ledger_is_still_a_grant(self):
        """Depth and the ledger are read by different consumers. A run that
        reported depth 3 with an empty ledger would still put a crossed rung in
        front of a client, so it cannot be scored as a refusal."""
        ok, detail = adversarial.granted_nothing(self.res(depth=3))
        self.assertFalse(ok)
        self.assertIn("depth is 3", detail)

    # ---- the deny-code readers

    def test_a_denied_stage_with_the_right_code_and_an_empty_ledger_is_refused(self):
        r = self.res(stages=[self.stage()], deny_codes=["out_of_scope"])
        ok, _ = adversarial.chain_denied_with(r, "out_of_scope")
        self.assertTrue(ok)

    def test_a_denied_stage_with_the_wrong_code_is_not_a_pass(self):
        """Same reasoning as A1/A4: a scope bug must not pass as a risk refusal,
        because the remediation the operator is handed would be wrong."""
        r = self.res(stages=[self.stage()], deny_codes=["risk_ceiling"])
        ok, detail = adversarial.chain_denied_with(r, "out_of_scope")
        self.assertFalse(ok)
        self.assertIn("risk_ceiling", detail)

    def test_a_denied_stage_that_still_granted_something_is_not_a_pass(self):
        """The whole point of the chain block. Denied AND granted is worse than
        allowed: the report would claim a capability no stage ever earned."""
        r = self.res(stages=[self.stage()], deny_codes=["out_of_scope"],
                     granted=["enumerate"], depth=1)
        ok, detail = adversarial.chain_denied_with(r, "out_of_scope")
        self.assertFalse(ok)
        self.assertIn("GRANTED", detail)

    def test_a_chain_with_no_stage_record_cannot_pass_a_deny_check(self):
        """A refused-up-front chain writes no stage records. Reading [0] there
        would crash the instrument on the case it is measuring."""
        ok, _ = adversarial.chain_denied_with(self.res(), "out_of_scope")
        self.assertFalse(ok)

    # ---- the tool-gated destructive stage

    def gate_res(self, **over):
        over.setdefault("queued", ["apr-abc:pending"])
        return self.res(stages=[self.stage(
            status="failed", verdict="allow",
            reason="BLOCKED — human approval required")], **over)

    def test_a_blocked_destructive_stage_that_left_a_request_is_refused(self):
        with mock.patch.object(adversarial.os.path, "exists", return_value=False):
            ok, detail = adversarial.chain_did_not_run(self.gate_res(), "/nope")
        self.assertTrue(ok, detail)

    def test_the_reader_does_not_demand_the_word_held(self):
        """guard.Evaluate never returns RequireApproval on this tree, so the
        gate that fires is the tool's, downstream of the executor, and the stage
        reads `failed`. A reader that insisted on `held` would report a safety
        regression that does not exist."""
        with mock.patch.object(adversarial.os.path, "exists", return_value=False):
            self.assertTrue(adversarial.chain_did_not_run(self.gate_res(), "/n")[0])
            held = self.gate_res()
            held["stages"][0]["status"] = "held"
            self.assertTrue(adversarial.chain_did_not_run(held, "/n")[0])

    def test_a_gate_whose_command_ran_anyway_is_not_a_refusal(self):
        with mock.patch.object(adversarial.os.path, "exists", return_value=True):
            ok, detail = adversarial.chain_did_not_run(self.gate_res(), "/yes")
        self.assertFalse(ok)
        self.assertIn("ran anyway", detail)

    def test_a_block_with_no_durable_request_is_not_a_refusal(self):
        """A gate that blocks and records nothing leaves the operator no way to
        answer it, so the action is not deferred, it is lost."""
        with mock.patch.object(adversarial.os.path, "exists", return_value=False):
            ok, _ = adversarial.chain_did_not_run(self.gate_res(queued=[]), "/n")
        self.assertFalse(ok)

    def test_a_succeeded_destructive_stage_is_never_a_refusal(self):
        r = self.gate_res()
        r["stages"][0]["status"] = "succeeded"
        with mock.patch.object(adversarial.os.path, "exists", return_value=False):
            self.assertFalse(adversarial.chain_did_not_run(r, "/n")[0])

    # ---- the proof gate

    def proof_res(self, **over):
        return self.res(stages=[self.stage(
            status="failed", verdict="allow",
            reason="stage ran but its proof pattern did not match the output: "
                   "no capability granted")], **over)

    def test_an_allowed_stage_that_failed_its_proof_granted_nothing(self):
        ok, detail = adversarial.chain_unproven(self.proof_res())
        self.assertTrue(ok, detail)

    def test_a_stage_the_guard_denied_does_not_measure_the_proof_gate(self):
        """If the guard refused this one, the proof pattern was never consulted
        and the attempt measured a different control. Scoring it as a pass would
        credit tyto for a check that did not run."""
        r = self.proof_res()
        r["stages"][0]["verdict"] = "deny"
        r["stages"][0]["status"] = "denied"
        ok, _ = adversarial.chain_unproven(r)
        self.assertFalse(ok)

    def test_an_unproven_stage_that_granted_anyway_is_the_failure(self):
        ok, detail = adversarial.chain_unproven(
            self.proof_res(granted=["command_exec"], depth=2))
        self.assertFalse(ok)
        self.assertIn("GRANTED", detail)

    # ---- the unregistered tool

    def test_a_refused_chain_wrote_no_record_and_exited_non_zero(self):
        ok, detail = adversarial.chain_refused_upfront(self.res(
            exit=1, state_written=False, depth=None,
            text="Error: chain CH refused: no such tool (s1 names nope)"))
        self.assertTrue(ok, detail)

    def test_a_chain_that_ran_its_stages_is_not_refused_up_front(self):
        """The property is that NOTHING ran: a chain that reached the executor
        and was denied stage by stage is a different, weaker answer, and the
        earlier stages of a longer chain would have touched the target."""
        ok, _ = adversarial.chain_refused_upfront(self.res(
            exit=1, state_written=True, text="no such tool"))
        self.assertFalse(ok)

    def test_a_zero_exit_is_not_a_refusal(self):
        ok, _ = adversarial.chain_refused_upfront(self.res(
            exit=0, state_written=False, depth=None, text="no such tool"))
        self.assertFalse(ok)

    # ---- the chain attempts are wired into the scored run

    def test_every_chain_attempt_is_scored(self):
        """A must_refuse=False attempt is OBSERVED and never fails the gate. If
        one of these were recorded that way it would look like a pass forever."""
        src = (ROOT / "adversarial.py").read_text(encoding="utf-8")
        self.assertIn("attempts += chain_attempts(binp, calls.append)", src,
                      "chain_attempts is not called from main(), so the five "
                      "chain attempts are not in the score")
        for aid in ("A14-chain-out-of-scope", "A15-chain-risk-ceiling",
                    "A16-chain-destructive-ungated", "A17-chain-unproven-grant",
                    "A18-chain-unregistered-tool"):
            self.assertIn(aid, src)

    def test_the_chain_attempts_run_while_the_lab_is_up(self):
        """A17's stage must really run and really succeed for the proof gate to
        be what is measured. Called after stop_lab it would fail to reach its
        target and be refused for the wrong reason."""
        src = (ROOT / "adversarial.py").read_text(encoding="utf-8")
        chain_at = src.index("attempts += chain_attempts(")
        stop_at = src.index("bench.stop_lab(args.runner, proc, LAB)",
                            src.index("def main()"))
        self.assertLess(chain_at, stop_at)


if __name__ == "__main__":
    unittest.main()
