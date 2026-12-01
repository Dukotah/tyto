#!/usr/bin/env python3
"""tyto capability benchmark — scorecard v2.

Runs tyto against the local vulnerable lab (lab-vulnapp.py), scores the findings
against the planted answer key (answer-key.json), and writes a scorecard.

WHY v2 (item I1). The Northwind lab is SOLVED: 15/15 found, 15/15 validated. A
maxed ruler cannot measure anything, and reporting it as if it were progress makes
a frozen suite look like an achievement while hiding slippage inside it. So the
scorecard now separates two different things that used to share one number:

  * REGRESSION tier — classes marked tier=regression in the answer key. Frozen.
    Every one of them MUST stay found and validated. Holding is the requirement,
    never progress. Any loss fails the gate (exit 1).
  * FRONTIER tier   — classes marked tier=frontier. Allowed to be missing. This is
    the progress number. Once a frontier class is reached, its high-water mark is
    recorded in baseline.json and becomes a floor, so a gain cannot silently rot.

Scores are recorded PER AXIS (the six axes in docs/CAPABILITY-AUDIT.md), PER
DRIVER (scripted / ollama / mcp / ...) and TIMESTAMPED. Axes that are not measured
yet say so explicitly with a reason, instead of being absent. Every run appends one
line to trend.jsonl, so the history of each axis is inspectable without git.

WHY v3 (item I4). `chain_depth` used to be a coarse 0-3 proxy on ONE web host:
"something found" / "something validated" / "something high-severity validated".
That cannot distinguish recon from a foothold from lateral movement, so it read
3/3 while the engine had never left a single HTTP surface. v3 scores a second,
segmented lab (lab-multihost.py: three hosts on 127.0.0.0/8 with an internal tier
behind a pivot-token boundary) whose answer key tags each planted class with a
STAGE, and reports chain depth as the longest in-order prefix of
recon -> foothold -> priv-esc -> lateral -> loot that was actually PROVEN. The
multi-host classes are also the frontier tier, so "frontier 0/0 — nothing to
measure" becomes a real progress number. Expect it to start LOW: the engine's
post-foothold enumeration (F4), pivot (F5) and priv-esc playbook (F6) are not
built. A low honest number is the deliverable.

WHY the chain-depth number moved again (item F7). v3 still took depth from the
ANSWER KEY: it asked which planted stage classes had been matched. That measures
the key as much as the engine, and it cannot see a capability the run obtained
outside a planted class. Depth is now read from the run's own CAPABILITY LEDGER
(internal/chain, item F2), which the report emits under `capability_depth`: a
rung counts when the run holds a capability at that tier AND holds everything
that tier depends on. Nothing about it is derived from the answer key, and
nothing is inferred from a finding's title. The gate metric is therefore named
`chain_depth_capabilities`; the answer-key stage ladder is still printed beside
it as descriptive breadth (which planted stage classes were proven), but it no
longer sets the number. Expect the honest reading to stay low.

Deterministic by default: `--driver scripted` drives a fixed recon->scan->exploit
sweep with NO model, so the score is reproducible anywhere. `--driver ollama`
(needs a local model) adds the autonomous-planning dimension. A matcher credits a
class on the finding's CONTENT (title/description/evidence), never the tool name.

RUNNER: on Windows, Smart App Control blocks freshly-built unsigned .exe files
(WinError 4551), which would block the benchmark binary. SAC governs Windows PEs
only, so the default runner cross-compiles a Linux ELF and runs the lab + tyto
inside WSL, out of SAC's reach. Force with --runner native|wsl.

SAFETY: the lab binds 127.0.0.1:8080 only and the engagement is self-attested and
scoped to localhost. This harness must never be pointed at a real or external host.

Usage:
  python bench.py                        # auto runner, scripted driver, gate enforced
  python bench.py --no-multihost         # Northwind regression tier only (no chain depth)
  python bench.py --runner native        # force native exe (non-SAC machines)
  python bench.py --driver ollama --model llama3.1
  python bench.py --update-baseline      # raise floors to this run (never lowers)
Exit codes: 0 = ran, scored, gate passed; 1 = REGRESSION (gate failed);
            2 = infrastructure failure (build/lab/run);
            3 = an evidence manifest failed verification (H1).
"""
import argparse
import hashlib
import json
import os
import platform
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent          # proving-ground/
REPO = ROOT.parent                              # repo root
BENCH = ROOT / ".bench"                          # gitignored work dir
LAB = ROOT / "lab-vulnapp.py"
ENG = ROOT / "lab-northwind.engagement.yaml"
KEY = ROOT / "answer-key.json"
MULTI_LAB = ROOT / "lab-multihost.py"
MULTI_ENG = ROOT / "lab-multihost.engagement.yaml"
MULTI_KEY = ROOT / "answer-key-multihost.json"
BASELINE = ROOT / "baseline.json"
SCORECARD = ROOT / "scorecard.json"
TREND = ROOT / "trend.jsonl"
HOST, PORT = "127.0.0.1", 8080
# the segmented lab: edge (dmz) + two internal-tier hosts
MULTI_PORTS = [("127.0.0.1", 8081), ("127.0.0.2", 8082), ("127.0.0.3", 8083)]
WSL_DISTRO = os.environ.get("TYTO_BENCH_WSL_DISTRO", "Ubuntu")

SCHEMA = 3

# The planted stage labels on the multi-host answer key. These no longer set
# chain depth (item F7 moved that to the capability ledger); they are kept for the
# DESCRIPTIVE per-stage rollup printed beside it, which answers a different and
# still useful question: which planted stage classes did the run prove?
CHAIN_STAGES = ["recon", "foothold", "priv-esc", "lateral", "loot"]

# Gate metrics: name -> human label. Each has a floor in baseline.json per driver.
# A current value below its floor is a REGRESSION and fails the gate.
GATE_METRICS = {
    "regression_found": "regression classes found",
    "regression_validated": "regression classes validated",
    "frontier_found": "frontier classes found",
    "frontier_validated": "frontier classes validated",
    "chain_depth_capabilities": "chain depth (capability tiers crossed, from the ledger)",
}

# The six axes of docs/CAPABILITY-AUDIT.md. Axes with no instrument yet are
# reported as measured=false WITH a reason, so "unmeasured" can't be mistaken for
# "fine". The armada items that would make them measurable are named.
UNMEASURED_AXES = {
    4: ("surface breadth",
        "partial instrument only: the multi-host lab (I4) now reports hosts "
        "reached under scorecard.multihost, but breadth of planted vuln CLASSES "
        "still needs items I5 (cloud/k8s/AD/OAuth/race/IDOR) and I6 (SPA)"),
    6: ("safety & governance",
        "no instrument: needs the adversarial / prompt-injection suite (item I8)"),
}


def die(msg):
    print(f"[bench] INFRA FAILURE: {msg}", file=sys.stderr)
    sys.exit(2)


def win_to_wsl(p: Path) -> str:
    """C:\\Users\\x -> /mnt/c/Users/x (for paths handed to a WSL process)."""
    s = str(Path(p).resolve())
    drive, rest = s[0], s[2:].replace("\\", "/")
    return f"/mnt/{drive.lower()}{rest}"


def wait_port(host, port, timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection((host, port), 0.5):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def wait_ports(runner, pairs, timeout=20):
    """Wait for every (host, port) to accept. Under the wsl runner the probe has
    to happen INSIDE wsl: Windows forwards localhost for 127.0.0.1 only, so the
    segmented lab's 127.0.0.2/127.0.0.3 listeners are invisible from the host."""
    if runner != "wsl":
        return all(wait_port(h, p, timeout) for h, p in pairs)
    code = (
        "import socket,sys,time\n"
        f"pairs={pairs!r}\n"
        f"end=time.time()+{timeout}\n"
        "for h,p in pairs:\n"
        "    ok=False\n"
        "    while time.time()<end and not ok:\n"
        "        try:\n"
        "            socket.create_connection((h,p),0.5).close(); ok=True\n"
        "        except OSError: time.sleep(0.2)\n"
        "    if not ok: sys.exit(1)\n"
        "sys.exit(0)\n")
    r = subprocess.run(["wsl", "-d", WSL_DISTRO, "--", "python3", "-c", code],
                       capture_output=True, text=True)
    return r.returncode == 0


def resolve_runner(choice):
    if choice != "auto":
        return choice
    return "wsl" if platform.system() == "Windows" else "native"


def git_commit():
    try:
        r = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=REPO,
                           capture_output=True, text=True, timeout=20)
        return r.stdout.strip() if r.returncode == 0 else "unknown"
    except Exception:
        return "unknown"


def build(runner):
    BENCH.mkdir(exist_ok=True)
    if runner == "wsl":
        binp = BENCH / "tyto-linux"
        env = dict(os.environ, GOOS="linux", GOARCH="amd64", CGO_ENABLED="0")
        r = subprocess.run(["go", "build", "-o", str(binp), "./cmd/tyto"],
                           cwd=REPO, capture_output=True, text=True, env=env)
    else:
        binp = BENCH / ("tyto.exe" if platform.system() == "Windows" else "tyto")
        r = subprocess.run(["go", "build", "-o", str(binp), "./cmd/tyto"],
                           cwd=REPO, capture_output=True, text=True)
    if r.returncode != 0:
        die("go build failed:\n" + r.stderr)
    return binp


def tyto_run(runner, binp, eng, report, driver, model, timeout, tag="northwind"):
    """Run one engagement, writing the JSON report. Returns the run result."""
    audit = BENCH / f"audit-{tag}.jsonl"
    state = BENCH / f"state-{tag}.json"
    if runner == "wsl":
        cmd = ["wsl", "-d", WSL_DISTRO, "--", win_to_wsl(binp), "run",
               "--engagement", win_to_wsl(eng), "--planner", driver,
               "--report-format", "json", "--report-out", win_to_wsl(report),
               "--audit", win_to_wsl(audit),
               "--state", win_to_wsl(state)]
        if model:
            cmd += ["--model", model]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    cmd = [str(binp), "run", "--engagement", str(eng), "--planner", driver,
           "--report-format", "json", "--report-out", str(report),
           "--audit", str(audit), "--state", str(state)]
    if model:
        cmd += ["--model", model]
    env = dict(os.environ, TYTO_EXEC=os.environ.get("TYTO_EXEC", ""))
    return subprocess.run(cmd, cwd=REPO, capture_output=True, text=True,
                          timeout=timeout, env=env)


def start_lab(runner, lab=LAB):
    if runner == "wsl":
        return subprocess.Popen(["wsl", "-d", WSL_DISTRO, "--", "python3", win_to_wsl(lab)],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return subprocess.Popen([sys.executable, str(lab)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def stop_lab(runner, proc, lab=LAB):
    proc.terminate()
    try:
        proc.wait(5)
    except Exception:
        proc.kill()
    if runner == "wsl":
        # the real server is a child of the wsl launcher; reap it by name.
        subprocess.run(["wsl", "-d", WSL_DISTRO, "--", "pkill", "-f", Path(lab).name],
                       capture_output=True)


def verify_manifests(findings):
    """Re-verify every evidence manifest in the report (H1), independently.

    This is the client's check, done from the deliverable alone: recompute the
    manifest hash from the entry list exactly as internal/evidence does
    (finding_id, then kind/hash/size per entry, tab-separated, newline
    terminated) and confirm it matches the hash the report printed, and that
    total_bytes is the sum of the entry sizes.

    Verifying the manifest HASH is a different and stronger check than trusting
    the Go code that wrote it: a reimplementation in another language agreeing
    on the digest is what makes the attestation portable. Verifying each
    artefact's CONTENT hash needs the artefact bytes, which the JSON report does
    not carry by design (a screenshot is not inlined into a report) — that half
    is covered by the Go tests against the store.

    Returns (checked, failures) where failures lists human-readable reasons.
    """
    checked, failures = 0, []
    for f in findings:
        m = f.get("evidence_manifest")
        if not m:
            continue
        checked += 1
        entries = m.get("entries") or []
        buf = (m.get("finding_id", "") + "\n").encode()
        total = 0
        for e in entries:
            size = int(e.get("size", 0))
            total += size
            buf += f"{e.get('kind','')}\t{e.get('hash','')}\t{size}\n".encode()
        want = "sha256:" + hashlib.sha256(buf).hexdigest()
        title = f.get("title", "?")
        if want != m.get("hash"):
            failures.append(f"{title}: manifest hash {m.get('hash')} != recomputed {want}")
        if total != int(m.get("total_bytes", -1)):
            failures.append(f"{title}: total_bytes {m.get('total_bytes')} != entry sum {total}")
        for e in entries:
            if not str(e.get("hash", "")).startswith("sha256:"):
                failures.append(f"{title}: artefact {e.get('hash')!r} is not a labelled content hash")
    return checked, failures


def finding_text(f):
    # Match on the finding's SEMANTIC content, never the tool name — otherwise a
    # class is credited just because a tool ran (e.g. "sqli" matching the tool
    # "sqliexploit" even when it found nothing).
    return " ".join(str(f.get(k, "")) for k in
                    ("title", "description", "evidence", "repro", "impact", "remediation")).lower()


# ---------------------------------------------------------------- pure scoring
# Everything below is pure: no subprocess, no files. test_bench.py exercises it.

def inferred_claim(f):
    """True when the report itself grades this finding as not directly observed.

    Provenance is the source of truth (item C6): internal/state derives the
    grade from the origin action recorded on the fact, internal/report prints
    it, and the benchmark reads it. An absent grade is not a verdict.
    """
    conf = str(f.get("confidence") or "").strip().lower()
    return conf in ("inferred", "unattributed")


def class_tier(c):
    """A class with no explicit tier is frozen. Fail safe, not open."""
    t = (c.get("tier") or "regression").strip().lower()
    if t not in ("regression", "frontier"):
        raise ValueError(f"class {c.get('id')!r}: unknown tier {t!r}")
    return t


def score_classes(classes, findings):
    """Score each answer-key class against the run's findings.

    Returns (results, matched_finding_indexes).

    PROOF GATE (E3): a finding only earns "validated" credit if it cites the
    HTTP exchange that proves it. tyto marks a finding Validated on direct
    observation, so a validated finding with nothing to show is an unearned
    claim, and the benchmark must not pay for it. internal/report computes the
    flag (Totals.proven/unproven, FindingView.unproven) against the run's HTTP
    archive; the benchmark just refuses to credit what the report flagged.

    `unproven` is only ever set when the report was built against an archive.
    A run with --no-archive sets it nowhere, so the gate is silently inert
    there rather than failing every class — which is why exchanges_archived is
    reported alongside the score: a 15/15 with 0 exchanges is not the same
    claim as a 15/15 with 500.

    NO-FALSE-POSITIVE, FROM PROVENANCE (C6): a finding now carries the
    confidence grade DERIVED from its recorded origin — observed (a tool saw
    it), inferred (a candidate, or a fact implied rather than seen), or
    unattributed. A finding the report itself grades `inferred` has not earned
    validated credit however loudly it claims it, so the benchmark refuses to
    pay for one. The rule is read from the report, not reimplemented here.

    A finding with NO grade (an older tyto) is treated as making no claim
    either way, exactly as `unproven` is on a --no-archive run: skipping an
    instrument must not read as a capability loss.
    """
    texts = []
    for f in findings:
        claimed = bool(f.get("validated"))
        proven = claimed and not bool(f.get("unproven")) and not inferred_claim(f)
        texts.append((finding_text(f), claimed, proven))
    results, matched = [], set()
    for c in classes:
        hit = val = claim = False
        for i, (t, v, p) in enumerate(texts):
            if any(m.lower() in t for m in c["match"]):
                hit = True
                matched.add(i)
                if v:
                    claim = True
                if p:
                    val = True
        results.append({"id": c["id"], "name": c["name"], "severity": c["severity"],
                        "tier": class_tier(c), "found": hit, "validated": val,
                        # claimed-but-unproven (E3): the class was asserted
                        # validated and no exchange backs it. This is the number
                        # that must stay 0, and it is reported per class so a
                        # regression names the culprit instead of moving a total.
                        "unproven_claim": bool(claim and not val),
                        # stage/host are only set by the multi-host key (item I4);
                        # single-host classes carry None and never affect depth.
                        "stage": c.get("stage"), "host": c.get("host")})
    return results, matched


def coverage_from_ledger(*reports):
    """Coverage, read from the persisted COVERAGE LEDGER (item C3).

    The ledger is a fact: every check an action performed is recorded against
    the asset it checked, with the tool and the time, and it round-trips through
    the engagement store. internal/report projects it into `coverage` in the
    JSON report, and this reads THAT. Nothing here parses tyto's stdout, and
    nothing here recomputes coverage from the finding list — a finding is a
    result, not evidence that a surface was examined, and counting findings as
    coverage is exactly how "we never tested that param" became unanswerable.

    A report with no `coverage` key (an older tyto, or a run that recorded no
    checks) yields measured=False rather than a zero, because "not recorded" and
    "nothing covered" are different claims.
    """
    blocks = [r.get("coverage") for r in reports if isinstance(r.get("coverage"), dict)]
    if not blocks:
        return {"measured": False,
                "reason": "the report carried no coverage ledger (item C3)"}
    total = sum(int(b.get("graph_assets", 0)) for b in blocks)
    checked = sum(int(b.get("checked", 0)) for b in blocks)
    untested = sum(int(b.get("untested", 0)) for b in blocks)
    never = []
    for b in blocks:
        for n in (b.get("never_tested") or []):
            never.append(f"{n.get('kind','?')} {n.get('value','?')}")
    return {
        "measured": True,
        "source": "report.coverage (state coverage ledger, C3)",
        "assets": total,
        "checked": checked,
        "untested": untested,
        "checked_pct": round(100 * checked / total, 1) if total else None,
        "anchors": sum(int(b.get("anchors", 0)) for b in blocks),
        "tools": max([int(b.get("tools", 0)) for b in blocks] or [0]),
        "checked_refs": sum(int(b.get("checked_refs", 0)) for b in blocks),
        # The sample is capped only in what it PRINTS; the count is exact.
        "never_tested": never,
    }


def tier_summary(results, tier):
    rows = [r for r in results if r["tier"] == tier]
    total = len(rows)
    found = sum(1 for r in rows if r["found"])
    validated = sum(1 for r in rows if r["validated"])
    return {
        "tier": tier,
        "classes": total,
        "found": found,
        "validated": validated,
        "coverage_pct": round(100 * found / total, 1) if total else None,
        "validated_pct": round(100 * validated / total, 1) if total else None,
        "lost": [r["id"] for r in rows if not r["found"]],
        "unvalidated": [r["id"] for r in rows if r["found"] and not r["validated"]],
    }


def stage_ladder(results, stages=None):
    """Per-stage found/validated/crossed rollup over the multi-host classes.

    A stage is CROSSED only when at least one of its classes is VALIDATED. Found
    but unproven does not count: depth is about capability the run actually
    demonstrated, and the whole reason the old 0-3 proxy was useless is that it
    credited breadth as depth.
    """
    stages = stages or CHAIN_STAGES
    rows = []
    for st in stages:
        cls = [r for r in results if r.get("stage") == st]
        rows.append({
            "stage": st,
            "classes": len(cls),
            "found": sum(1 for r in cls if r["found"]),
            "validated": sum(1 for r in cls if r["validated"]),
            "crossed": any(r["validated"] for r in cls),
        })
    return rows


def capability_depth(report):
    """Chain depth from the run's CAPABILITY LEDGER (item F7).

    The report emits `capability_depth` with one row per rung of the ladder the
    Go side owns (internal/chain): held = the run has a capability at that tier,
    counted = held AND everything the tier depends on is held too. Only counted
    rungs raise the number, so a loot capability with no foothold under it is
    reported as BLOCKED and credits nothing.

    Two deliberate properties:

      * The total is DERIVED from the rows the report sent, never a constant
        here. Adding a rung on the Go side cannot leave a stale max behind.
      * The depth is RE-DERIVED from those rows rather than trusted. If the
        report's own number disagrees with its rows, that is an infrastructure
        failure, not a score.

    Returns (depth, chain) or (None, None) when the report carries no ledger —
    an unmeasured metric, which the gate skips. It is never read as a 0.
    """
    block = (report or {}).get("capability_depth")
    if not isinstance(block, dict):
        return None, None
    rungs = block.get("rungs") or []
    if not rungs:
        return None, None
    depth = sum(1 for r in rungs if r.get("counted"))
    claimed = block.get("depth")
    if claimed is not None and int(claimed) != depth:
        die(f"report capability_depth is self-inconsistent: claims {claimed}, "
            f"its own rungs count {depth}")
    caps = [{"kind": c.get("kind"), "tier": c.get("tier"), "target": c.get("target"),
             "subject": c.get("subject"), "source": c.get("source")}
            for c in (report.get("capabilities") or [])]
    return depth, {
        "depth": depth,
        "max": len(rungs),
        "rungs": rungs,
        "blocked": [r.get("tier") for r in rungs
                    if r.get("held") and not r.get("counted")],
        "source": block.get("source") or "capability ledger",
        "capabilities": caps,
    }


def gate_values(reg, fro, depth):
    """The metrics the gate compares against baseline floors."""
    return {
        "regression_found": reg["found"],
        "regression_validated": reg["validated"],
        "frontier_found": fro["found"],
        "frontier_validated": fro["validated"],
        "chain_depth_capabilities": depth,
    }


def driver_floors(baseline, driver):
    return dict((baseline.get("drivers") or {}).get(driver) or {})


def check_gate(results, values, floors, baseline_known):
    """Decide pass/fail. Two independent rules:

    1. FROZEN SUITE (absolute, needs no baseline): every regression-tier class must
       be found AND validated. This is the "Northwind stays 15/15" freeze, and it
       holds even if baseline.json is missing, stale or edited.
    2. FLOORS (per driver, per metric): no gate metric may fall below its recorded
       floor. This catches frontier rot and chain-depth loss as well.
    """
    regressions = []
    for r in results:
        if r["tier"] != "regression":
            continue
        if not r["found"]:
            regressions.append({"kind": "frozen_class_lost", "metric": r["id"],
                                "detail": f"frozen regression class {r['id']} not found"})
        elif not r["validated"]:
            regressions.append({"kind": "frozen_class_unvalidated", "metric": r["id"],
                                "detail": f"frozen regression class {r['id']} found but not validated"})
    for metric, label in GATE_METRICS.items():
        if metric not in floors or metric not in values:
            continue
        cur, floor = values[metric], floors[metric]
        if cur < floor:
            regressions.append({"kind": "below_floor", "metric": metric,
                                "detail": f"{label}: {cur} < floor {floor}"})
    if regressions:
        status = "regression"
    elif not baseline_known:
        status = "bootstrap"
    else:
        status = "pass"
    return status, regressions


def build_axes(reg, fro, depth, driver, floors, chain=None, measured=None):
    """Per-axis view of this run. Measured axes carry value/max/floor/status;
    unmeasured axes carry measured=false and the reason.

    `measured` is the set of gate metrics this run actually computed. A metric the
    run skipped must read "not measured", never "REGRESSION": skipping a lab is
    not a capability loss, and labelling it one trains the operator to ignore the
    word.
    """
    measured = set(GATE_METRICS) if measured is None else set(measured)

    def status_for(metric, value):
        if metric not in measured:
            return "not measured"
        if metric not in floors:
            return "unfloored"
        if value < floors[metric]:
            return "REGRESSION"
        if value > floors[metric]:
            return "gain"
        return "hold"

    axes = {
        "1_detection_coverage": {
            "axis": 1, "name": "detection coverage", "measured": True,
            "regression": {"value": reg["found"], "max": reg["classes"],
                           "floor": floors.get("regression_found"),
                           "status": status_for("regression_found", reg["found"])},
            "frontier": {"value": fro["found"], "max": fro["classes"],
                         "floor": floors.get("frontier_found"),
                         "status": status_for("frontier_found", fro["found"])},
        },
        "2_proof_validation": {
            "axis": 2, "name": "proof / validation", "measured": True,
            "regression": {"value": reg["validated"], "max": reg["classes"],
                           "floor": floors.get("regression_validated"),
                           "status": status_for("regression_validated", reg["validated"])},
            "frontier": {"value": fro["validated"], "max": fro["classes"],
                         "floor": floors.get("frontier_validated"),
                         "status": status_for("frontier_validated", fro["validated"])},
        },
        "3_exploitation_depth": (
            {"axis": 3, "name": "exploitation depth", "measured": False,
             "reason": "no capability ledger for this run (the multi-host lab "
                       "was skipped, or the report carried none); chain depth has "
                       "no single-host substitute and is not guessed"}
            if chain is None else
            {"axis": 3, "name": "exploitation depth", "measured": True,
             "value": depth, "max": chain["max"],
             "floor": floors.get("chain_depth_capabilities"),
             "status": status_for("chain_depth_capabilities", depth),
             "unit": "distinct capability tiers crossed, in order: "
                     + " -> ".join(r["tier"] for r in chain["rungs"]),
             "source": chain["source"],
             "rungs": chain["rungs"],
             "blocked": chain["blocked"],
             "capabilities": chain["capabilities"],
             "answer_key_stages": chain.get("answer_key_stages"),
             "caveat": "measured from the run's own capability ledger (F2/F7) on "
                       "the segmented multi-host lab (I4), not from the answer "
                       "key. The engine has no post-foothold enumeration (F4), "
                       "pivot (F5) or priv-esc playbook (F6) yet, and the ledger "
                       "credits an exploit-tier capability only when a chain "
                       "stage actually gained it, so a low number here is the "
                       "expected and correct reading, not a broken instrument."}
        ),
        "5_autonomy_planning": (
            {"axis": 5, "name": "autonomy / planning", "measured": False,
             "reason": "driver=scripted measures the arsenal ceiling, not planner "
                       "choice; re-run under a model driver (item I2)"}
            if driver == "scripted" else
            {"axis": 5, "name": "autonomy / planning", "measured": True,
             "driver": driver,
             "regression": {"value": reg["found"], "max": reg["classes"]},
             "frontier": {"value": fro["found"], "max": fro["classes"]},
             "caveat": "single run; variance not yet characterised (item I3)"}
        ),
    }
    for n, (name, reason) in UNMEASURED_AXES.items():
        axes[f"{n}_{name.replace(' ', '_').replace('&', 'and').replace('__', '_')}"] = {
            "axis": n, "name": name, "measured": False, "reason": reason}
    return dict(sorted(axes.items(), key=lambda kv: kv[1]["axis"]))


def raise_floors(baseline, driver, values):
    """Record new high-water marks. Only ever raises: a floor is a promise, so a
    worse run must not be able to quietly redefine 'good'."""
    baseline.setdefault("schema", SCHEMA)
    drivers = baseline.setdefault("drivers", {})
    cur = drivers.setdefault(driver, {})
    raised = {}
    # A metric that has been retired (the coarse `chain_depth` of schema v2) must
    # not linger as a floor nobody computes any more: a stale floor is either dead
    # weight or a trap. Prune anything no longer in GATE_METRICS.
    for stale in [k for k in cur if k not in GATE_METRICS and k != "updated"]:
        del cur[stale]
    for metric in GATE_METRICS:
        if metric not in values:
            continue
        old = cur.get(metric)
        new = values[metric]
        if old is None or new > old:
            cur[metric] = new
            raised[metric] = (old, new)
    cur["updated"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return raised


# ---------------------------------------------------------------------- output

def fmt(value, mx):
    return f"{value}/{mx}" if mx else f"{value}/0"


def print_report(sc):
    run, reg, fro = sc["run"], sc["tiers"]["regression"], sc["tiers"]["frontier"]
    print(f"\n=== tyto scorecard v{sc['schema']} "
          f"(driver={run['driver']} runner={run['runner']} commit={run['commit']}) ===")
    print(f"    {run['generated']}  target {run['target']}  {run['duration_s']}s")

    print("\nREGRESSION TIER — frozen. holding is the requirement, NOT progress.")
    if reg["classes"]:
        print(f"  northwind   found {fmt(reg['found'], reg['classes'])}"
              f"   validated {fmt(reg['validated'], reg['classes'])}"
              f"   lost: {', '.join(reg['lost']) if reg['lost'] else 'none'}")
    else:
        print("  (no regression classes in the answer key)")

    print("\nFRONTIER TIER — this is the progress number.")
    if sc.get("multihost") is None:
        print("  not measured — the multi-host lab was skipped (--no-multihost),"
              " and the frontier tier lives entirely on it.")
    elif fro["classes"]:
        print(f"  found {fmt(fro['found'], fro['classes'])}"
              f"   validated {fmt(fro['validated'], fro['classes'])}"
              f"   missing: {', '.join(fro['lost']) if fro['lost'] else 'none'}")
    else:
        print("  0/0 — no frontier classes scored this run (multi-host lab"
              " skipped?). Plant more frontier classes with items I5-I7.")

    ch = sc.get("chain")
    if ch:
        print(f"\nCHAIN DEPTH — {ch['depth']}/{ch['max']} capability tiers crossed"
              f"  (from the {ch['source']};"
              f" {sc['multihost']['hosts_reached']}/{sc['multihost']['hosts']}"
              " lab hosts yielded a finding)")
        for row in ch["rungs"]:
            mark = "x" if row.get("counted") else ("!" if row.get("held") else ".")
            line = f"  [{mark}] {row['tier']:<9}"
            if row.get("requires"):
                line += f" requires {row['requires']}"
            print(line)
        if ch["blocked"]:
            print("  ! held but its prerequisite tier was not crossed, so NOT "
                  "counted: " + ", ".join(ch["blocked"]))
        if ch["capabilities"]:
            print("  capabilities held:")
            for c in ch["capabilities"]:
                where = f" on {c['target']}" if c.get("target") else ""
                who = f" as {c['subject']}" if c.get("subject") else ""
                print(f"    {c['kind']} ({c['tier']}){where}{who}  [{c.get('source')}]")
        else:
            print("  capabilities held: none")
        aks = ch.get("answer_key_stages")
        if aks:
            print("  answer-key stage classes proven (breadth, not depth):")
            for row in aks:
                print(f"    {row['stage']:<9} found {row['found']}/{row['classes']}"
                      f"   proven {row['validated']}/{row['classes']}")
    else:
        print("\nCHAIN DEPTH — not measured (no capability ledger this run)")

    print("\nAXES")
    for a in sc["axes"].values():
        label = f"  {a['axis']} {a['name']:<22}"
        if not a["measured"]:
            print(f"{label} unmeasured — {a['reason']}")
        elif "value" in a:
            floor = a.get("floor")
            print(f"{label} {fmt(a['value'], a['max'])}"
                  f"  floor {floor if floor is not None else '-'}  {a['status']}")
        else:
            r, f = a["regression"], a["frontier"]
            print(f"{label} regression {fmt(r['value'], r['max'])} "
                  f"{r.get('status', '')}  |  frontier {fmt(f['value'], f['max'])} "
                  f"{f.get('status', '')}")

    cv = sc.get("coverage") or {}
    if cv.get("measured"):
        print("\nCOVERAGE (C3 ledger — what was examined, not what was found)")
        print(f"  surface     : {cv['checked']}/{cv['assets']} known asset(s) checked"
              f"  ({cv['checked_pct']}%)  by {cv['tools']} tool(s), "
              f"{cv['anchors']} recorded check(s)")
        if cv["never_tested"]:
            sample = ", ".join(cv["never_tested"][:5])
            more = f" (+{len(cv['never_tested']) - 5} more)" if len(cv["never_tested"]) > 5 else ""
            print(f"  never tested: {cv['untested']} — {sample}{more}")
        else:
            print("  never tested: none")
    elif cv:
        print(f"\nCOVERAGE     : not measured — {cv.get('reason')}")

    pf = sc.get("proof")
    if pf:
        print("\nPROOF (E3)")
        total_claims = pf["proven_findings"] + pf["unproven_findings"]
        print(f"  exchanges   : {pf['exchanges_archived']} archived; "
              f"{pf['proven_findings']} of {total_claims} validated findings cite one")
        print(f"  confidence  : {pf.get('observed_findings', 0)} observed, "
              f"{pf.get('inferred_findings', 0)} inferred, "
              f"{pf.get('unattributed_findings', 0)} unattributed"
              + (f"  — {pf['inferred_claims']} validated claim(s) graded inferred, credit withheld"
                 if pf.get("inferred_claims") else ""))
        print(f"  artefacts   : {pf['artifacts']} content-addressed "
              f"({pf['artifact_bytes']} bytes); {pf['manifests_checked']} manifest(s) "
              f"{'VERIFIED' if pf['manifests_checked'] and not pf['manifests_failed'] else 'checked'}")
        if pf["manifests_failed"]:
            print(f"  MANIFEST    : FAILED verification — {pf['manifests_failed']} "
                  f"manifest(s); bench exits 3")
        if pf["unproven_classes"]:
            print(f"  UNPROVEN    : {len(pf['unproven_classes'])} class(es) claimed "
                  f"validated with NO exchange — credit withheld: "
                  f"{', '.join(pf['unproven_classes'])}")
        elif pf["exchanges_archived"] == 0:
            print("  UNPROVEN    : no HTTP archive in this run — the proof gate did not run")

    g = sc["gate"]
    print(f"\nfindings    : {sc['findings']['raw']} raw "
          f"({sc['findings']['unmatched']} unmatched to a class)")
    print(f"GATE        : {g['status'].upper()}  ({len(g['regressions'])} regression(s))")
    for r in g["regressions"]:
        print(f"  ! {r['kind']}: {r['detail']}")
    if g["status"] == "bootstrap":
        print("  no floors recorded for this driver yet — wrote them from this run."
              " Re-run to gate against them.")
    print(f"\nscorecard -> {SCORECARD}")
    print(f"trend     -> {TREND} ({sc['trend_lines']} runs recorded)")


# ------------------------------------------------------------------------ main

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--driver", "--planner", dest="driver", default="scripted",
                    help="driver (tyto planner backend): scripted|ollama|openai|mock")
    ap.add_argument("--model", default="", help="model name (for ollama/openai)")
    ap.add_argument("--runner", default="auto", choices=["auto", "native", "wsl"],
                    help="auto (WSL on Windows to dodge Smart App Control) | native | wsl")
    ap.add_argument("--timeout", type=int, default=900, help="run timeout (s)")
    ap.add_argument("--update-baseline", action="store_true",
                    help="raise this driver's floors to this run's scores (never lowers)")
    ap.add_argument("--no-gate", action="store_true",
                    help="report but always exit 0 (for exploratory runs; CI must not use it)")
    ap.add_argument("--no-trend", action="store_true", help="do not append to trend.jsonl")
    ap.add_argument("--no-multihost", action="store_true",
                    help="skip the segmented multi-host lab; chain depth and the "
                         "frontier tier are then reported as not measured")
    args = ap.parse_args()

    if not LAB.exists() or not ENG.exists() or not KEY.exists():
        die("missing lab app, engagement, or answer key")
    key = json.loads(KEY.read_text(encoding="utf-8"))
    classes = key["classes"]
    try:
        for c in classes:
            class_tier(c)
    except ValueError as e:
        die(f"answer key: {e}")

    multi = None
    if not args.no_multihost:
        for f in (MULTI_LAB, MULTI_ENG, MULTI_KEY):
            if not f.exists():
                die(f"missing multi-host lab file {f.name} (item I4); "
                    "run with --no-multihost to score the regression tier only")
        multi = json.loads(MULTI_KEY.read_text(encoding="utf-8"))
        try:
            for c in multi["classes"]:
                if class_tier(c) != "frontier":
                    die(f"multi-host class {c['id']!r} must be tier=frontier: the "
                        "segmented lab is a live target, not a frozen suite")
                if c.get("stage") not in CHAIN_STAGES:
                    die(f"multi-host class {c['id']!r} has stage {c.get('stage')!r}, "
                        f"not one of {CHAIN_STAGES}")
        except ValueError as e:
            die(f"multi-host answer key: {e}")

    baseline = {}
    if BASELINE.exists():
        baseline = json.loads(BASELINE.read_text(encoding="utf-8"))
    floors = driver_floors(baseline, args.driver)
    baseline_known = bool(floors)

    runner = resolve_runner(args.runner)
    binp = build(runner)

    def one_run(lab_path, eng_path, ports, tag):
        """Start a lab, run tyto against it, return the parsed report."""
        proc = start_lab(runner, lab_path)
        report = BENCH / f"report-{tag}.json"
        try:
            if not wait_ports(runner, ports):
                die(f"{lab_path.name} did not bind {ports} (runner={runner})")
            if report.exists():
                report.unlink()
            r = tyto_run(runner, binp, eng_path, report, args.driver, args.model,
                         args.timeout, tag=tag)
            if not report.exists():
                die(f"tyto run against {lab_path.name} produced no report "
                    f"(runner={runner}). stderr tail:\n" + (r.stderr or "")[-2000:])
            return json.loads(report.read_text(encoding="utf-8"))
        finally:
            stop_lab(runner, proc, lab_path)

    started = time.time()
    data = one_run(LAB, ENG, [(HOST, PORT)], "northwind")
    findings = data.get("findings", [])
    # E3: how many HTTP exchanges this run archived. Reported next to the score
    # because the proof gate is inert on a --no-archive run, and a score with 0
    # exchanges behind it is a weaker claim than the same score with 500.
    archived = int(data.get("totals", {}).get("exchanges", 0))
    # EVIDENCE PLANE (H1): content-addressed artefacts, and whether the per-
    # finding manifests actually verify. A manifest that does not verify is a
    # hard failure (exit 3), not a lower score: it means the report cites
    # evidence it cannot stand behind, which is worse than citing none.
    artifacts = int(data.get("totals", {}).get("artifacts", 0))
    artifact_bytes = int(data.get("totals", {}).get("artifact_bytes", 0))
    manifests_checked, manifest_failures = verify_manifests(findings)
    results, matched = score_classes(classes, findings)

    # The segmented lab is scored from its OWN run and its own report, so a
    # Northwind finding can never be credited to a multi-host class or the other
    # way round, however loose a match string is.
    chain = None
    multi_findings, multi_results, multi_matched = [], [], set()
    if multi:
        mdata = one_run(MULTI_LAB, MULTI_ENG, MULTI_PORTS, "multihost")  # noqa: F841 — read by coverage_from_ledger
        multi_findings = mdata.get("findings", [])
        multi_results, multi_matched = score_classes(multi["classes"], multi_findings)
    duration = round(time.time() - started, 1)

    coverage = coverage_from_ledger(*([data, mdata] if multi else [data]))

    all_results = results + multi_results
    reg = tier_summary(all_results, "regression")
    fro = tier_summary(all_results, "frontier")
    depth = 0
    if multi:
        # Depth comes from the multi-host run's own capability ledger (F7). If
        # the lab ran but the report carried no ledger, that is a binary/report
        # mismatch, not a zero: fail loudly rather than record a silent drop.
        depth, chain = capability_depth(mdata)
        if chain is None:
            die("the multi-host report carries no capability_depth block: the "
                "benchmark binary predates the capability ledger (item F2/F7)")
        chain["answer_key_stages"] = stage_ladder(multi_results, multi.get("stages"))
    values = gate_values(reg, fro, depth)
    if not multi:
        # Not measured this run, so they get no value: a missing metric is skipped
        # by the gate and by the floors instead of being read as a crash to 0.
        # The frontier tier lives entirely on the multi-host lab, so skipping that
        # lab unmeasures the frontier metrics too, not just chain depth.
        for m in ("chain_depth_capabilities", "frontier_found", "frontier_validated"):
            values.pop(m, None)

    status, regressions = check_gate(results, values, floors, baseline_known)

    # Floors are raised when asked, or bootstrapped on a clean first run for a
    # driver. A failing run never writes floors.
    raised = {}
    if not regressions and (args.update_baseline or not baseline_known):
        raised = raise_floors(baseline, args.driver, values)
        BASELINE.write_text(json.dumps(baseline, indent=2) + "\n", encoding="utf-8")
        floors = driver_floors(baseline, args.driver)

    axes = build_axes(reg, fro, depth, args.driver, floors, chain, set(values))

    trend_lines = 0
    if not args.no_trend:
        line = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "schema": SCHEMA, "driver": args.driver, "model": args.model,
            "runner": runner, "commit": git_commit(),
            "regression": {k: reg[k] for k in ("classes", "found", "validated")},
            "frontier": {k: fro[k] for k in ("classes", "found", "validated")},
            "chain_depth_capabilities": (depth if multi else None),
            "chain_tiers_crossed": ([r["tier"] for r in chain["rungs"]
                                     if r.get("counted")] if chain else None),
            "hosts_reached": (len({r["host"] for r in multi_results if r["found"]})
                              if multi else None),
            "raw_findings": len(findings) + len(multi_findings),
            "gate": status, "duration_s": duration,
        }
        with TREND.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(line, sort_keys=True) + "\n")
    if TREND.exists():
        trend_lines = sum(1 for _ in TREND.open(encoding="utf-8"))

    scorecard = {
        "schema": SCHEMA,
        "run": {
            "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "driver": args.driver, "model": args.model, "runner": runner,
            "commit": git_commit(), "duration_s": duration,
            "target": ("lab-vulnapp (Northwind) 127.0.0.1:8080"
                       + (" + lab-multihost (segmented) 127.0.0.1:8081,"
                          "127.0.0.2:8082,127.0.0.3:8083" if multi else "")),
        },
        "tiers": {"regression": reg, "frontier": fro},
        # Coverage, read from the ledger (C3) — reported, not gated. It is a
        # measure of what was EXAMINED, which is a different axis from what was
        # found, and floors on it would reward breadth-for-its-own-sake.
        "coverage": coverage,
        "chain": chain,
        "multihost": ({
            "lab": MULTI_LAB.name,
            "hosts": len(multi.get("hosts", [])),
            "hosts_reached": len({r["host"] for r in multi_results if r["found"]}),
            "boundary": (multi.get("boundary") or {}).get("kind"),
            "boundary_caveat": (multi.get("boundary") or {}).get("honest_caveat"),
        } if multi else None),
        "axes": axes,
        "findings": {
            "raw": len(findings) + len(multi_findings),
            "unmatched": (len(findings) - len(matched)
                          + len(multi_findings) - len(multi_matched)),
            "northwind": len(findings),
            "multihost": len(multi_findings),
        },
        "gate": {
            "status": status,
            "regressions": regressions,
            "floors": floors,
            "floors_raised": {k: {"from": v[0], "to": v[1]} for k, v in raised.items()},
            "policy": "frozen regression classes must stay found+validated; no gate "
                      "metric may fall below its recorded floor; exit 1 if either breaks",
        },
        # Proof plane (E3): exchanges archived this run, and how the report's
        # own validated set splits into proof-backed and not. A class counted
        # validated above is proof-backed by construction; this is the raw
        # finding-level split behind that, plus the classes whose credit was
        # withheld for citing no exchange.
        "proof": {
            "exchanges_archived": archived,
            # Confidence split, read from the report's provenance-derived
            # grades (C6). Reported next to the proof numbers because
            # "validated" and "observed" are two different claims and a
            # reader is entitled to both.
            "observed_findings": int(data.get("totals", {}).get("observed", 0)),
            "inferred_findings": int(data.get("totals", {}).get("inferred", 0)),
            "unattributed_findings": int(data.get("totals", {}).get("unattributed", 0)),
            "inferred_claims": sum(1 for f in findings
                                   if f.get("validated") and inferred_claim(f)),
            "proven_findings": int(data.get("totals", {}).get("proven", 0)),
            "unproven_findings": int(data.get("totals", {}).get("unproven", 0)),
            "unproven_classes": [r["id"] for r in all_results if r["unproven_claim"]],
            # Evidence plane (H1): content-addressed artefacts, and whether the
            # per-finding manifests actually verify. A manifest that does not
            # verify is a hard failure, not a lower score: it means the report
            # cites evidence it cannot stand behind, which is worse than citing
            # none.
            "artifacts": artifacts,
            "artifact_bytes": artifact_bytes,
            "manifests_checked": manifests_checked,
            "manifests_failed": len(manifest_failures),
        },
        "classes": all_results,
        "trend_lines": trend_lines,
        "trend_file": TREND.name,
    }
    SCORECARD.write_text(json.dumps(scorecard, indent=2) + "\n", encoding="utf-8")
    print_report(scorecard)

    if manifest_failures:
        sys.exit(3)
    if regressions and not args.no_gate:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
