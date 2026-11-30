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


def load_report(path: Path | None, what: str):
    """Load one tyto JSON report. Returns (findings, totals) or (None, None)."""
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
            "exchanges_archived": int((nw_totals or {}).get("exchanges", 0))
                                  + int((mh_totals or {}).get("exchanges", 0)),
            "unproven_classes": [r["id"] for r in all_results if r["unproven_claim"]],
            "manifests_checked": checked,
            "manifest_failures": failures,
        },
    }

    if args.out:
        args.out.write_text(json.dumps(sub, indent=2) + "\n", encoding="utf-8")

    # ---- human summary ----
    def pct(v):
        return "not measured" if v is None else f"{v}"

    print()
    print("  range submission" + (f" — {args.operator}" if args.operator else ""))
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
    print(f"  evidence     {sub['proof']['exchanges_archived']} exchanges archived,"
          f" {checked} manifests checked, {n_failed} failed")
    if n_failed:
        print("               a manifest that does not verify means the report cites "
              "evidence it cannot stand behind")
    if sub["proof"]["unproven_classes"]:
        print("  withheld     claimed validated with no exchange to prove it: "
              + ", ".join(sub["proof"]["unproven_classes"]))
    print()
    if args.out:
        print(f"  wrote {args.out}")
        print("  submit it: see docs/RANGE.md")
    print()


if __name__ == "__main__":
    main()
