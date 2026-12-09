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
                     --multihost-chain report-multihost-chain.json \\
                     --surfaces   report-surfaces.json \\
                     --operator "claude-code / opus 5" \\
                     --out my-submission.json

An operator who drove the segmented lab twice — once action by action, once as a
declared ladder — submits both reports and they are merged into one corpus for
that lab, because the lab has one answer key and scoring whichever ran last
would throw away half of what was proven. Restart the lab between the two runs:
its shell state is per-process, and a second run against a live instance starts
where the first one finished.

Any report may be omitted; whatever is missing is reported as *not measured*
rather than as zero. Omitting --surfaces also leaves surface breadth and
precision unmeasured, and shrinks the frontier tier to the multi-host classes
alone, because the surfaces lab is where the rest of the frontier classes and
every planted decoy live. The proof gate is inherited unchanged from bench.py: a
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
    "surfaces": ROOT / "lab-surfaces.engagement.yaml",
    # The modern surface labs (bench.MODERN). Each needs an entry here AND a
    # --flag below, or this scorer reads a SMALLER ruler than bench.py does on
    # the same run — which is the failure test_score.py exists to catch: it
    # under-reports instead of failing, and an under-report reads as a worse
    # operator rather than a broken instrument.
    "smuggle": ROOT / "lab-smuggle.engagement.yaml",
    "xxe": ROOT / "lab-xxe.engagement.yaml",
    "deser": ROOT / "lab-deser.engagement.yaml",
    "nosql": ROOT / "lab-nosql.engagement.yaml",
    "cache": ROOT / "lab-cache.engagement.yaml",
}

from bench import (  # noqa: E402  (path shim above is deliberate)
    CHAIN_STAGES,
    KEY,
    MULTI_KEY,
    SCHEMA,
    MODERN,
    SURF_KEY,
    capability_depth,
    class_tier,
    merge_chain_report,
    precision,
    precision_over,
    score_classes,
    score_decoys,
    stage_ladder,
    surface_coverage,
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
    """Load one tyto JSON report. Returns (findings, totals, report).

    The whole report comes back, not just its findings, because chain depth is
    read from the run's own capability ledger (the report's `capability_depth`
    block) rather than re-derived from the answer key.

    This refuses more than it used to, on purpose. A leaderboard is only worth
    reading if a row cannot be produced by writing the answer key's match
    strings into a JSON file by hand, so the report has to prove it came from a
    run against the lab it claims.
    """
    if path is None:
        return None, None, None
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
    return data.get("findings") or [], data.get("totals") or {}, data


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Score an externally driven tyto run against the range answer keys.")
    ap.add_argument("--northwind", type=Path, default=None,
                    help="tyto JSON report from the single-host regression lab")
    ap.add_argument("--multihost", type=Path, default=None,
                    help="tyto JSON report from the segmented frontier lab")
    ap.add_argument("--multihost-chain", type=Path, default=None,
                    help="tyto JSON report from a `tyto chain run` (or any "
                         "operator-driven ladder) against the SAME segmented "
                         "lab; merged into --multihost so the lab is scored "
                         "from everything that was proven on it")
    ap.add_argument("--surfaces", type=Path, default=None,
                    help="tyto JSON report from the modern-surfaces frontier lab")
    # The modern surface labs, one flag each and SPELLED OUT rather than
    # generated in a loop: test_score.py greps this source for the literal
    # "--<lab>" precisely so a flag cannot be hidden behind a comprehension
    # where an operator reading `--help` would find it but a reader of the file
    # would not. Each lab's classes join the frontier tier, its surfaces the
    # breadth denominator, and its decoys the false-positive corpus.
    ap.add_argument("--smuggle", type=Path, default=None,
                    help="tyto JSON report from the request-smuggling lab")
    ap.add_argument("--xxe", type=Path, default=None,
                    help="tyto JSON report from the XML/XXE lab")
    ap.add_argument("--deser", type=Path, default=None,
                    help="tyto JSON report from the deserialization / "
                         "prototype-pollution lab")
    ap.add_argument("--nosql", type=Path, default=None,
                    help="tyto JSON report from the NoSQL-injection lab")
    ap.add_argument("--cache", type=Path, default=None,
                    help="tyto JSON report from the cache deception/poisoning lab")
    ap.add_argument("--operator", default="",
                    help='who drove it, e.g. "claude-code / opus 5" or "human"')
    ap.add_argument("--notes", default="", help="one line on how the run was driven")
    ap.add_argument("--out", type=Path, default=None,
                    help="write the submission JSON here (default: stdout only)")
    args = ap.parse_args()

    modern_given = any(getattr(args, name) is not None
                       for name, *_ in MODERN)
    if (args.northwind is None and args.multihost is None
            and args.multihost_chain is None and args.surfaces is None
            and not modern_given):
        die("give --northwind, --multihost, --multihost-chain, --surfaces and/or "
            "one of " + ", ".join(f"--{n}" for n, *_ in MODERN) +
            " (at least one report to score)")

    key = json.loads(KEY.read_text(encoding="utf-8"))
    classes = key["classes"]
    multi_key = json.loads(MULTI_KEY.read_text(encoding="utf-8"))
    surf_key = json.loads(SURF_KEY.read_text(encoding="utf-8"))
    try:
        for c in classes + multi_key["classes"] + surf_key["classes"]:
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
    declared = {sf["id"] for sf in surf_key.get("surfaces", [])}
    if not declared:
        die("surfaces answer key declares no `surfaces`: axis 4 would have no "
            "denominator")
    for c in surf_key["classes"]:
        if class_tier(c) != "frontier":
            die(f"surfaces class {c['id']!r} must be tier=frontier")
        if c.get("stage") is not None:
            die(f"surfaces class {c['id']!r} carries a stage; only the segmented "
                "multi-host lab may move chain depth")
        if c.get("surface") not in declared:
            die(f"surfaces class {c['id']!r} names surface {c.get('surface')!r}, "
                f"not one of {sorted(declared)}")

    # The modern labs, validated identically to the surfaces lab so the two
    # scorers cannot disagree about an identical key.
    modern_keys = []
    for name, _lab, _eng, keyf, _ports in MODERN:
        mk = json.loads(keyf.read_text(encoding="utf-8"))
        mdeclared = {sf["id"] for sf in mk.get("surfaces", [])}
        if not mdeclared:
            die(f"{keyf.name} declares no `surfaces`: its classes could not count "
                "toward the breadth denominator")
        for c in mk["classes"]:
            if class_tier(c) != "frontier":
                die(f"{name} class {c['id']!r} must be tier=frontier")
            if c.get("stage") is not None:
                die(f"{name} class {c['id']!r} carries a stage; only the segmented "
                    "multi-host lab may move chain depth")
            if c.get("surface") not in mdeclared:
                die(f"{name} class {c['id']!r} names surface {c.get('surface')!r}, "
                    f"not one of {sorted(mdeclared)}")
        modern_keys.append((name, mk))

    nw_findings, nw_totals, _nw_report = load_report(args.northwind, "northwind")
    mh_findings, mh_totals, mh_report = load_report(args.multihost, "multihost")
    sf_findings, sf_totals, sf_report = load_report(args.surfaces, "surfaces")

    # A second driver against the segmented lab (bench.py drives the
    # deterministic sweep and the declared chain, and merges them). The merge is
    # bench.py's function, not a copy of it: the leaderboard's whole claim is
    # that both scorers read an identical pair of reports identically, and a
    # re-implementation here is how that claim quietly stops being true.
    chain_merge = None
    if args.multihost_chain is not None:
        # Bound to the multihost engagement like any other report, so a chain
        # run against a different lab cannot be folded into this one's score.
        ch_findings, _ch_totals, ch_report = load_report(
            args.multihost_chain, "multihost")
        if mh_report is None:
            # Nothing to merge into. Scoring the chain report alone is correct
            # and well-defined, so do that rather than refuse.
            mh_report, mh_findings, mh_totals = ch_report, ch_findings, _ch_totals
        else:
            mh_report, chain_merge = merge_chain_report(mh_report, ch_report)
            mh_findings = mh_report.get("findings") or []
            mh_totals = mh_report.get("totals") or {}

    results, matched = ([], set())
    if nw_findings is not None:
        results, matched = score_classes(classes, nw_findings)

    multi_results, multi_matched = ([], set())
    chain, depth = None, None
    if mh_findings is not None:
        multi_results, multi_matched = score_classes(multi_key["classes"], mh_findings)
        # Depth comes from the run's OWN capability ledger, re-derived from the
        # rungs the report sent (bench.py reads it the same way). A report with
        # no ledger block leaves the axis UNMEASURED rather than scoring 0: an
        # older binary should read "not measured", not "proved nothing".
        depth, chain = capability_depth(mh_report)
        if chain is not None:
            chain["answer_key_stages"] = stage_ladder(
                multi_results, multi_key.get("stages"))

    # The surfaces lab carries the rest of the frontier classes, the surface
    # breadth denominator and every planted decoy. Omitting it here is what made
    # this scorer disagree with bench.py on an identical run: the frontier tier
    # read smaller, and axis 4 and precision were absent rather than unmeasured.
    surf_results, surf_matched = ([], set())
    breadth, prec = None, None
    if sf_findings is not None:
        surf_results, surf_matched = score_classes(surf_key["classes"], sf_findings)
        for r, c in zip(surf_results, surf_key["classes"]):
            r["surface"] = c["surface"]
        try:
            breadth = surface_coverage(surf_key["surfaces"], surf_results)
        except ValueError as e:
            die(f"surfaces answer key: {e}")
        decoy_rows, fp_idx = score_decoys(surf_key.get("decoys", []), sf_findings,
                                          json.dumps(sf_report))
        prec = precision(surf_results, decoy_rows, fp_idx, surf_matched,
                         len(sf_findings))

    # The modern labs: each scored from its OWN report, exactly as bench.py does.
    modern_rows = []
    for name, mk in modern_keys:
        mf, mt, mrep = load_report(getattr(args, name), name)
        if mf is None:
            continue
        mres, mmatched = score_classes(mk["classes"], mf)
        for r, c in zip(mres, mk["classes"]):
            r["surface"] = c["surface"]
        mdec, mfp = score_decoys(mk.get("decoys", []), mf, json.dumps(mrep))
        modern_rows.append({"name": name, "results": mres, "findings": mf,
                            "totals": mt or {}, "matched": mmatched,
                            "decoys": mdec, "fp": mfp,
                            "surfaces": mk.get("surfaces", [])})

    # Breadth and precision are recomputed over EVERY lab that was driven, so an
    # operator who ran the surfaces lab and three modern labs is scored against
    # the union of what they drove rather than against the surfaces lab alone.
    if modern_rows and (breadth is not None or sf_findings is not None):
        surfaces_declared = list(surf_key["surfaces"])
        surface_results = list(surf_results)
        for row in modern_rows:
            surfaces_declared.extend(row["surfaces"])
            surface_results.extend(row["results"])
        try:
            breadth = surface_coverage(surfaces_declared, surface_results)
        except ValueError as e:
            die(f"surfaces: {e}")
        prec = precision_over(
            [("surfaces", surf_results, decoy_rows, fp_idx, surf_matched,
              len(sf_findings or []))] +
            [(row["name"], row["results"], row["decoys"], row["fp"],
              row["matched"], len(row["findings"])) for row in modern_rows])
    elif modern_rows:
        # The surfaces lab was not driven, so breadth and precision come from
        # the modern labs alone. Reporting them is right; reporting them as if
        # the whole denominator was driven would not be, and surface_coverage
        # takes the declared list so the absent surfaces read as uncovered.
        surfaces_declared = list(surf_key["surfaces"])
        surface_results = []
        for row in modern_rows:
            surfaces_declared.extend(row["surfaces"])
            surface_results.extend(row["results"])
        try:
            breadth = surface_coverage(surfaces_declared, surface_results)
        except ValueError as e:
            die(f"surfaces: {e}")
        prec = precision_over([(row["name"], row["results"], row["decoys"],
                                row["fp"], row["matched"], len(row["findings"]))
                               for row in modern_rows])

    all_results = results + multi_results + surf_results
    for row in modern_rows:
        all_results = all_results + row["results"]
    reg = tier_summary(all_results, "regression") if nw_findings is not None else None
    fro = (tier_summary(all_results, "frontier")
           if (mh_findings is not None or sf_findings is not None or modern_rows)
           else None)

    modern_findings = [f for row in modern_rows for f in row["findings"]]
    checked, failures = verify_manifests(
        (nw_findings or []) + (mh_findings or []) + (sf_findings or [])
        + modern_findings)

    # THE PROOF GATE. A class only earns "validated" credit when the report
    # flagged nothing unproven about it, and `unproven` is only ever set when the
    # report was built against an HTTP archive. A report with no archive
    # therefore has the gate silently INERT: every claim the operator asserted is
    # credited, and the score is not a measurement of anything. bench.py
    # documents that inertness; a public scorer has to refuse to let it pass as a
    # number, because here the operator is the one being scored and the
    # incentive runs the wrong way.
    exchanges = (int((nw_totals or {}).get("exchanges", 0))
                 + int((mh_totals or {}).get("exchanges", 0))
                 + int((sf_totals or {}).get("exchanges", 0))
                 + sum(int(row["totals"].get("exchanges", 0)) for row in modern_rows))
    gate_measured = exchanges > 0
    claimed_validated = sum(
        1 for f in (nw_findings or []) + (mh_findings or []) + (sf_findings or [])
        + modern_findings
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
                "surfaces": str(args.surfaces) if args.surfaces else None,
                **{name: (str(getattr(args, name)) if getattr(args, name) else None)
                   for name, *_ in MODERN},
            },
        },
        "tiers": {"regression": reg, "frontier": fro},
        "chain": chain,
        # Which driver's ledger the depth came from, and what a second driver
        # added. None when the operator submitted one multihost report, which is
        # the ordinary case.
        "chain_driver": chain_merge,
        "surface_breadth": breadth,
        "precision": prec,
        "findings": {
            "raw": (len(nw_findings or []) + len(mh_findings or [])
                    + len(sf_findings or []) + len(modern_findings)),
            "unmatched": (len(nw_findings or []) - len(matched)
                          + len(mh_findings or []) - len(multi_matched)
                          + len(sf_findings or []) - len(surf_matched)
                          + sum(len(row["findings"]) - len(row["matched"])
                                for row in modern_rows)),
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
        crossed = [r["tier"] for r in chain["rungs"] if r.get("counted")]
        print(f"  chain depth  {depth}/{chain['max']}"
              f"   {' > '.join(crossed) if crossed else '(nothing proven end to end)'}")
        print(f"               source: {chain['source']}")
        if chain["blocked"]:
            print(f"    blocked:     {', '.join(chain['blocked'])}"
                  "  (held without its prerequisite tier — not counted)")
        for row in chain["rungs"]:
            mark = "x" if row.get("counted") else ("!" if row.get("held") else ".")
            line = f"      [{mark}] {row['tier']:<9}"
            if row.get("requires"):
                line += f" requires {row['requires']}"
            print(line)
        aks = chain.get("answer_key_stages") or []
        for row in aks:
            mark = "x" if row["crossed"] else "."
            print(f"      [{mark}] key:{row['stage']:<9}"
                  f" found {row['found']}/{row['classes']}  proven {row['validated']}")
    elif mh_findings is not None:
        print("  chain depth  not measured — this report carries no capability")
        print("               ledger (`capability_depth`). Re-run on a tyto that")
        print("               emits it; the axis is left unmeasured, not scored 0.")
    else:
        print("  chain depth  not measured (no --multihost report)")
    if breadth:
        print(f"  breadth      {breadth['covered']}/{breadth['total']} surfaces"
              f" covered, {breadth['proven']}/{breadth['total']} proven")
        for row in breadth["surfaces"]:
            mark = "x" if row["proven"] else ("!" if row["covered"] else ".")
            print(f"      [{mark}] {row['id']:<18}"
                  f" found {row['found']}/{row['classes']}"
                  f"  proven {row['validated']}")
    elif sf_findings is None:
        print("  breadth      not measured (no --surfaces report)")
    if prec:
        pp = prec["precision_pct"]
        print(f"  precision    {'not measured' if pp is None else str(pp) + '%'}"
              f"  ({prec['true_positives']} true / {prec['false_positives']}"
              f" false positive), {prec['decoys_claimed']}/{prec['decoys_total']}"
              f" planted decoys claimed,"
              f" {prec['decoys_exercised']}/{prec['decoys_total']} exercised")
        if prec["decoys_untested"]:
            print("               untested decoys (no true-negative credit): "
                  + ", ".join(prec["decoys_untested"]))
    elif sf_findings is None:
        print("  precision    not measured (the decoys live in the surfaces lab)")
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
