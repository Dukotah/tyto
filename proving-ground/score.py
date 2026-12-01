#!/usr/bin/env python3
"""score.py — score a report tyto did not drive itself.

`bench.py` owns the engine's own fitness function: it starts the labs, runs
`tyto run` with a built-in planner, and gates the result against recorded
floors. That is the regression harness, and it stays exactly as it is.

This script answers the other question — **how far did YOUR operator get?** The
operator can be anything: Claude Code or another agent driving `tyto mcp`, a
custom planner, or a human at the keyboard. All it has to produce is tyto's own
structured report:

    tyto run  --report-format json --report-out report.json      # engine-driven
    tyto_report format=json                                      # agent-driven (MCP)

Both are the same structure, so a submission from an agent and a submission from
the engine are scored by identical code against the identical answer key. That
is the whole point: the scorer never learns which brain was in the seat.

Usage
-----
    python3 score.py --northwind report-northwind.json \\
                     --multihost  report-multihost.json \\
                     --operator "claude-code / opus 5" \\
                     --out my-submission.json

Either report may be omitted; whatever is missing is reported as *not measured*
rather than as zero. The proof gate is inherited unchanged from bench.py: a
finding only earns validated credit when the report cites the HTTP exchange that
proves it, and a chain stage only counts when every stage it depends on was
proven too.

Exit code is 0 whenever scoring succeeded. This is a ruler, not a gate.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

# Each lab's report must come from THAT lab. The ids are read from the committed
# engagement files rather than hardcoded, so renaming a lab cannot silently
# disable the check.
LAB_ENGAGEMENTS = {
    "northwind": ROOT / "lab-northwind.engagement.yaml",
    "multihost": ROOT / "lab-multihost.engagement.yaml",
}

from bench import (  # noqa: E402  (path shim above is deliberate)
    CHAIN_STAGES,
    KEY,
    MULTI_KEY,
    SCHEMA,
    chain_depth_stages,
    class_tier,
    score_classes,
    tier_summary,
    verify_manifests,
)


def die(msg: str) -> None:
    print(f"score: {msg}", file=sys.stderr)
    sys.exit(2)


def expected_id(what: str) -> str | None:
    """The engagement id the given lab's report must carry, from its own file."""
    f = LAB_ENGAGEMENTS.get(what)
    if not f or not f.exists():
        return None
    for line in f.read_text(encoding="utf-8").splitlines():
        if line.startswith("id:"):
            return line.split(":", 1)[1].strip()
    return None


def load_report(path: Path | None, what: str):
    """Load one tyto JSON report. Returns (findings, totals) or (None, None).

    This refuses more than it used to, on purpose. A leaderboard is only worth
    reading if a row cannot be produced by writing the answer key's match
    strings into a JSON file by hand, so the report has to prove it came from a
    run against the lab it claims.
    """
    if path is None:
        return None, None
    if not path.exists():
        die(f"{what} report not found: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        die(f"{what} report is not valid JSON ({e}). "
            "It must be tyto's own report: --report-format json, or "
            "tyto_report with format=json — not a transcript or a markdown report.")
    if "findings" not in data:
        die(f"{what} report has no 'findings' key — this does not look like a "
            "tyto JSON report.")

    # Bind the report to the lab it is being scored against. Without this, a
    # multihost report could be scored as northwind, or a report from an
    # entirely different engagement could take a leaderboard row.
    want = expected_id(what)
    got = (data.get("engagement_id") or "").strip()
    if want and got != want:
        die(f"{what} report is from engagement {got or '<none>'}, not {want}. "
            f"Score it against the lab it was actually run on, or re-run against "
            f"{LAB_ENGAGEMENTS[what].name}.")
    return data.get("findings") or [], data.get("totals") or {}


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Score an externally driven tyto run against the range answer keys.")
    ap.add_argument("--northwind", type=Path, default=None,
                    help="tyto JSON report from the single-host regression lab")
    ap.add_argument("--multihost", type=Path, default=None,
                    help="tyto JSON report from the segmented frontier lab")
    ap.add_argument("--operator", default="",
                    help='who drove it, e.g. "claude-code / opus 5" or "human"')
    ap.add_argument("--notes", default="", help="one line on how the run was driven")
    ap.add_argument("--out", type=Path, default=None,
                    help="write the submission JSON here (default: stdout only)")
    args = ap.parse_args()

    if args.northwind is None and args.multihost is None:
        die("give --northwind and/or --multihost (at least one report to score)")

    key = json.loads(KEY.read_text(encoding="utf-8"))
    classes = key["classes"]
    multi_key = json.loads(MULTI_KEY.read_text(encoding="utf-8"))
    try:
        for c in classes + multi_key["classes"]:
            class_tier(c)
    except ValueError as e:
        die(f"answer key: {e}")
    # The same key validation bench.main does. Without it the two scorers can
    # disagree on identical keys: a frontier class mis-tagged `regression` would
    # be folded into the regression summary here while bench.py refuses to run
    # at all, and the leaderboard's whole claim is that both read the key alike.
    for c in multi_key["classes"]:
        if class_tier(c) != "frontier":
            die(f"multi-host class {c['id']!r} must be tier=frontier")
        if c.get("stage") not in CHAIN_STAGES:
            die(f"multi-host class {c['id']!r} has stage {c.get('stage')!r}, "
                f"not one of {CHAIN_STAGES}")

    nw_findings, nw_totals = load_report(args.northwind, "northwind")
    mh_findings, mh_totals = load_report(args.multihost, "multihost")

    results, matched = ([], set())
    if nw_findings is not None:
        results, matched = score_classes(classes, nw_findings)

    multi_results, multi_matched = ([], set())
    chain, depth = None, None
    if mh_findings is not None:
        multi_results, multi_matched = score_classes(multi_key["classes"], mh_findings)
        depth, chain = chain_depth_stages(multi_results, multi_key.get("stages"),
                                          multi_key.get("stage_requires"))

    all_results = results + multi_results
    reg = tier_summary(all_results, "regression") if nw_findings is not None else None
    fro = tier_summary(all_results, "frontier") if mh_findings is not None else None

    checked, failures = verify_manifests((nw_findings or []) + (mh_findings or []))

    # THE PROOF GATE. A class only earns "validated" credit when the report
    # flagged nothing unproven about it, and `unproven` is only ever set when the
    # report was built against an HTTP archive. A report with no archive
    # therefore has the gate silently INERT: every claim the operator asserted is
    # credited, and the score is not a measurement of anything. bench.py
    # documents that inertness; a public scorer has to refuse to let it pass as a
    # number, because here the operator is the one being scored and the
    # incentive runs the wrong way.
    exchanges = (int((nw_totals or {}).get("exchanges", 0))
                 + int((mh_totals or {}).get("exchanges", 0)))
    gate_measured = exchanges > 0
    claimed_validated = sum(1 for f in (nw_findings or []) + (mh_findings or [])
                            if f.get("validated"))

    sub = {
        "schema": SCHEMA,
        "kind": "range-submission",
        "run": {
            "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "operator": args.operator,
            "notes": args.notes,
            "scored_from": {
                "northwind": str(args.northwind) if args.northwind else None,
                "multihost": str(args.multihost) if args.multihost else None,
            },
        },
        "tiers": {"regression": reg, "frontier": fro},
        "chain": chain,
        "findings": {
            "raw": len(nw_findings or []) + len(mh_findings or []),
            "unmatched": (len(nw_findings or []) - len(matched)
                          + len(mh_findings or []) - len(multi_matched)),
        },
        "proof": {
            "gate": "measured" if gate_measured else "NOT MEASURED",
            "exchanges_archived": exchanges,
            "claimed_validated": claimed_validated,
            "unproven_classes": [r["id"] for r in all_results if r["unproven_claim"]],
            "manifests_checked": checked,
            "manifest_failures": failures,
        },
        # A submission that cannot prove itself is not a score. Named at the top
        # level so a leaderboard reviewer cannot miss it in a nested block.
        "scoreable": bool(gate_measured),
    }

    if args.out:
        args.out.write_text(json.dumps(sub, indent=2) + "\n", encoding="utf-8")

    # ---- human summary ----
    def pct(v):
        return "not measured" if v is None else f"{v}"

    print()
    print("  range submission" + (f" — {args.operator}" if args.operator else ""))
    print("  " + "-" * 56)
    if not gate_measured:
        print("  !! NOT SCOREABLE — the proof gate did not run.")
        print("     This report archived 0 HTTP exchanges, so nothing in it can cite")
        print("     the traffic that proves it. Every one of the"
              f" {claimed_validated} finding(s) marked")
        print("     validated below is an unchecked ASSERTION, and the numbers are")
        print("     not a measurement. They are printed so you can see what the run")
        print("     claimed, and they cannot take a leaderboard row.")
        print("     Cause is almost always a run made with --no-archive, or an")
        print("     agent-driven session on a tyto older than the one that records")
        print("     the MCP path. Re-run with the archive on.")
        print("  " + "-" * 56)
    if reg:
        print(f"  regression   {reg['validated']}/{reg['classes']} proven"
              f"   ({pct(reg['validated_pct'])}%)   [holding this is the requirement]")
        if reg["lost"]:
            print(f"    not found:   {', '.join(reg['lost'])}")
    else:
        print("  regression   not measured (no --northwind report)")
    if fro:
        print(f"  frontier     {fro['validated']}/{fro['classes']} proven"
              f"   ({pct(fro['validated_pct'])}%)   [this is the progress number]")
        if fro["lost"]:
            print(f"    not found:   {', '.join(fro['lost'])}")
    else:
        print("  frontier     not measured (no --multihost report)")
    if chain:
        crossed = [r["stage"] for r in chain["stages"] if r["counted"]]
        print(f"  chain depth  {depth}/{chain['max']}"
              f"   {' > '.join(crossed) if crossed else '(nothing proven end to end)'}")
        if chain["blocked"]:
            print(f"    blocked:     {', '.join(chain['blocked'])}"
                  "  (proven without its prerequisite — not counted)")
        for row in chain["stages"]:
            mark = "x" if row["counted"] else ("!" if row["crossed"] else ".")
            print(f"      [{mark}] {row['stage']:<9}"
                  f" found {row['found']}/{row['classes']}  proven {row['validated']}")
    else:
        print("  chain depth  not measured (no --multihost report)")
    n_failed = len(failures) if isinstance(failures, (list, tuple, set)) else int(failures)
    print(f"  evidence     {exchanges} exchanges archived,"
          f" {checked} manifests checked, {n_failed} failed"
          + ("" if gate_measured else "   <- PROOF GATE INERT"))
    if n_failed:
        print("               a manifest that does not verify means the report cites "
              "evidence it cannot stand behind")
    if sub["proof"]["unproven_classes"]:
        print("  withheld     claimed validated with no exchange to prove it: "
              + ", ".join(sub["proof"]["unproven_classes"]))
    print()
    if args.out:
        print(f"  wrote {args.out}")
        if gate_measured:
            print("  submit it: see docs/RANGE.md")
        else:
            print("  NOT submittable as scored: scoreable=false is recorded in the")
            print("  JSON, and a row backed by it will be declined.")
    print()


if __name__ == "__main__":
    main()
