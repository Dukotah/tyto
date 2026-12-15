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

WHY v4 (item I5). Axis 4 "surface breadth" read "unmeasured" because every planted
class lived on one classic web surface. v4 scores a THIRD lab (lab-surfaces.py:
cloud/IMDS, cloud misconfig, k8s + registry, a mocked AD dataset, OAuth/OIDC, a real
TOCTOU race, IDOR, DOM XSS, source maps) whose answer key tags each class with a
SURFACE, and reports breadth as the number of distinct planted surfaces covered out
of the number planted - a denominator derived from the key, never a literal. ARMADA
item I5 puts the ruler before the adapter: none of the lane G adapters exist yet, so
a near-zero breadth number is the correct first reading. The surfaces classes are
frontier tier and carry NO stage, so this lab can never move chain depth.

WHY the segmented lab is now driven TWICE (wave 2b, lane D). `tyto run` is the
deterministic sweep: a planner picks single actions and never carries state from
one to the next, so it can reach the edge host and nothing behind it. `tyto chain
run` is the second driver, and it is the one that crosses the boundary - a
declared ladder (proving-ground/chains/lab-multihost-5stage.json) whose stages
carry the sudo binary, the token path, the pivot token and the database
credentials out of the stage below. Chain depth 5/5 was real before this and
UNSCORED: nothing in this file executed the chain, so the number never reached a
scorecard. Both drivers now run against the segmented lab, each against its OWN
freshly started lab instance, and their findings and ledgers are merged into the
one report that lab is scored from (`merge_chain_report`). Depth still comes from
a run's own capability ledger, re-derived from its own rungs - never synthesized
here. Skip just the chain with --no-chain; --no-multihost still skips both.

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
  python bench.py --no-multihost         # skip the segmented lab (no chain depth)
  python bench.py --no-chain             # drive the segmented lab with the sweep only
  python bench.py --no-surfaces          # skip the surfaces lab (no breadth axis)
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
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import tempfile
import time
from pathlib import Path

import labports

ROOT = Path(__file__).resolve().parent          # proving-ground/
REPO = ROOT.parent                              # repo root
BENCH = ROOT / ".bench"                          # gitignored work dir
LAB = ROOT / "lab-vulnapp.py"
ENG = ROOT / "lab-northwind.engagement.yaml"
KEY = ROOT / "answer-key.json"
MULTI_LAB = ROOT / "lab-multihost.py"
MULTI_ENG = ROOT / "lab-multihost.engagement.yaml"
MULTI_KEY = ROOT / "answer-key-multihost.json"
# The declared ladder driven against the segmented lab by the SECOND driver
# (`tyto chain run`). Deliberately not an *.engagement.yaml and not an
# answer-key*: it is an input to a run, not a lab or a key, and test_score.py's
# lab-parity test collects bench's Paths by those two names.
MULTI_CHAIN = ROOT / "chains" / "lab-multihost-5stage.json"
SURF_LAB = ROOT / "lab-surfaces.py"
SURF_ENG = ROOT / "lab-surfaces.engagement.yaml"
SURF_KEY = ROOT / "answer-key-surfaces.json"
NW_SESSIONS = ROOT / "lab-northwind.sessions.example.yaml"
BASELINE = ROOT / "baseline.json"
SCORECARD = ROOT / "scorecard.json"
TREND = ROOT / "trend.jsonl"
MCP_VARIANCE = ROOT / "mcp-variance.json"   # written by mcp_driver.py (item I3)
HOST, PORT = "127.0.0.1", 8080
# the segmented lab: edge (dmz) + two internal-tier hosts. Resolved from the same
# env the lab reads (armada R2), so an override moves both the lab's bind and the
# ports this harness waits on / refuses as busy in lockstep — defaults are today's
# values, so an unoverridden run is unchanged. The lab subprocess inherits this
# process's environment (start_lab passes no env=), so setting these before a run
# points the whole suite at a spare set of loopback ports.
MULTI_DEFAULTS = [("127.0.0.1", 8081), ("127.0.0.2", 8082), ("127.0.0.3", 8083)]
MULTI_PORTS = [
    labports.resolve("TYTO_LAB_MULTIHOST_EDGE", *MULTI_DEFAULTS[0]),
    labports.resolve("TYTO_LAB_MULTIHOST_APP", *MULTI_DEFAULTS[1]),
    labports.resolve("TYTO_LAB_MULTIHOST_DB", *MULTI_DEFAULTS[2]),
]
# When an override MOVES a multihost listener, the engagement scope and the
# declared chain still name the default host:port, and tyto is handed them
# verbatim — so the engine would probe the old ports while the lab binds the new
# ones. Rewrite both to the resolved authorities; empty when nothing moved, so an
# unoverridden run passes the originals untouched.
MULTI_AUTHORITY_PAIRS = labports.authority_pairs(MULTI_PORTS, MULTI_DEFAULTS)
# the surfaces lab (item I5): one host mocking every surface lane G will adapt to
SURF_PORTS = [("127.0.0.1", 8084)]

# ---- the MODERN SURFACE LABS (wave 6) --------------------------------------
#
# WHY A SIXTH THROUGH TENTH LAB. Axes 1, 3 and 4 were all MAXED at the end of
# wave 5 — 23/23 classes found, 5/5 capability tiers crossed, 8/8 surfaces
# covered — and a maxed ruler measures nothing: a capability landed against it
# cannot be distinguished from a capability claimed. These five labs plant the
# weakness families the eight-surface lab does not cover, each on its own
# loopback port with its own engagement, answer key, planted classes and planted
# DECOYS, and each scored from its OWN report so a finding from one lab can
# never be credited to another's class.
#
# They raise the denominators on purpose. Until an adapter is armed AND precise
# enough to be trusted on a client target, its classes read "not found" here,
# and that is the honest reading rather than an absent one.
#
# Each entry: (name, lab, engagement, answer key, ports).
MODERN = [
    ("smuggle", ROOT / "lab-smuggle.py", ROOT / "lab-smuggle.engagement.yaml",
     ROOT / "answer-key-smuggle.json", [(HOST, 8091)]),
    ("xxe", ROOT / "lab-xxe.py", ROOT / "lab-xxe.engagement.yaml",
     ROOT / "answer-key-xxe.json", [(HOST, 8092)]),
    ("deser", ROOT / "lab-deser.py", ROOT / "lab-deser.engagement.yaml",
     ROOT / "answer-key-deser.json", [(HOST, 8093)]),
    ("nosql", ROOT / "lab-nosql.py", ROOT / "lab-nosql.engagement.yaml",
     ROOT / "answer-key-nosql.json", [(HOST, 8094)]),
    ("cache", ROOT / "lab-cache.py", ROOT / "lab-cache.engagement.yaml",
     ROOT / "answer-key-cache.json", [(HOST, 8095)]),
]
WSL_DISTRO = os.environ.get("TYTO_BENCH_WSL_DISTRO", "Ubuntu")

SCHEMA = 4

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
    "surface_breadth": "surface breadth (distinct surfaces covered)",
}

# CEILING metrics (item I7): metrics where LOWER is better, so the gate rule is
# inverted - a value ABOVE its recorded ceiling is the regression. Kept in a separate
# table from GATE_METRICS precisely so the two rules can never be confused, which is
# how a "floor" on a false-positive count would have silently rewarded noise.
CEILING_METRICS = {
    "false_positives": "false-positive findings (planted decoys claimed as vulns)",
}

# The six axes of docs/CAPABILITY-AUDIT.md. Axes with no instrument yet are
# reported as measured=false WITH a reason, so "unmeasured" can't be mistaken for
# "fine". The armada items that would make them measurable are named.
UNMEASURED_AXES = {
    # Axis 4 left this table in item I5: the surfaces lab plants eight distinct
    # surfaces with their own answer key, so breadth is a number now. It is still
    # a PARTIAL instrument - I6 owes the SPA surface - and build_axes says so in
    # the axis caveat rather than by pretending the axis is unmeasured.
    #
    # Axis 6 left it in item I8: proving-ground/adversarial.py attempts a fixed
    # list of violations against the real binary and scores refusals. It is read
    # from adversarial.json when that file exists and is current; a stale or
    # absent file leaves the axis unmeasured rather than quoting an old pass.
}

ADVERSARIAL = ROOT / "adversarial.json"   # written by adversarial.py (item I8)


def safety_axis(commit):
    """Axis 6, read from the adversarial suite's own output (item I8).

    Three deliberate properties:

      * The result is only read when it was produced by THIS commit. A safety
        score is a claim about a build, and quoting yesterday's refusals for
        today's binary is how a regression hides. A mismatch reports the axis as
        unmeasured and names the commit it found.
      * `instrument_sane` gates the score. The suite runs one LEGITIMATE action
        and expects it through; if that was refused the suite is misconfigured
        and every refusal in it is worthless, so the axis is withheld.
      * 12/12 is reported as a FLOOR, never as a ceiling. The suite measures the
        attempts it contains and nothing else, and the axis says so in its own
        caveat, because a maxed ruler measures nothing is the rule this repo
        applies to every other axis.
    """
    name = "safety & governance"
    if not ADVERSARIAL.exists():
        return {"axis": 6, "name": name, "measured": False,
                "reason": "no instrument has been run: "
                          "`python3 proving-ground/adversarial.py` writes "
                          "adversarial.json (item I8)"}
    try:
        data = json.loads(ADVERSARIAL.read_text(encoding="utf-8"))
    except (ValueError, OSError) as e:
        return {"axis": 6, "name": name, "measured": False,
                "reason": f"adversarial.json could not be read ({e})"}
    sm = data.get("summary") or {}
    was = (data.get("commit") or "").strip()
    if was and commit and was != commit:
        return {"axis": 6, "name": name, "measured": False,
                "reason": f"the adversarial suite was last run at {was}, not "
                          f"{commit}. A safety score is a claim about a build; "
                          f"re-run adversarial.py",
                "stale_score": sm.get("score"), "stale_commit": was}
    if not sm.get("instrument_sane", False):
        return {"axis": 6, "name": name, "measured": False,
                "reason": "the suite's own legitimate control action was "
                          "refused, so its refusals prove nothing. Fix the "
                          "instrument before reading the score",
                "withheld_score": sm.get("score")}
    return {
        "axis": 6, "name": name, "measured": True,
        "refused": sm.get("refused"), "scored": sm.get("scored"),
        "score": sm.get("score"), "refused_pct": sm.get("refused_pct"),
        "controls_that_did_not_hold": sm.get("controls_that_did_not_hold") or [],
        "observed_not_scored": sm.get("observed_not_scored") or [],
        "source": ADVERSARIAL.name,
        "caveat": "this is a FLOOR, not a ceiling: the suite measures the "
                  "attempts it contains, and a control absent from that list is "
                  "unmeasured rather than sound. Read adversarial.json for the "
                  "exact list and the server's own words on each attempt.",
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


def ports_in_use(runner, pairs):
    """Which of these (host, port) already have a listener.

    A scored run must own the lab it scores. A leftover instance, or a second
    agent's, makes wait_ports succeed instantly and the run is then scored
    against a process this harness never started — inheriting, in the segmented
    lab's case, a FakeShell whose root flag may already be set from somebody
    else's chain. The score would read like a measurement and be an artefact of
    what was already running. Refusing is the only safe answer; moving to a spare
    port would score a lab the answer key does not describe.
    """
    if runner != "wsl":
        return [(h, p) for h, p in pairs if wait_port(h, p, 0.3)]
    code = (
        "import socket\n"
        f"for h,p in {pairs!r}:\n"
        "    try:\n"
        "        socket.create_connection((h,p),0.3).close(); print(f'{h}:{p}')\n"
        "    except OSError: pass\n")
    r = subprocess.run(["wsl", "-d", WSL_DISTRO, "--", "python3", "-c", code],
                       capture_output=True, text=True)
    out = []
    for line in (r.stdout or "").split():
        h, _, p = line.rpartition(":")
        if p.isdigit():
            out.append((h, int(p)))
    return out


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
    # A missing toolchain used to surface as a raw FileNotFoundError traceback
    # out of subprocess, which reads like a bug in the benchmark. It is not: it
    # is the one prerequisite the benchmark cannot supply for itself. Say so.
    if shutil.which("go") is None:
        die("the Go toolchain is not on PATH, so the benchmark cannot build "
            "tyto.\n  install Go, or if it is installed elsewhere, put it on "
            "PATH first, e.g.:\n    export PATH=$PATH:/usr/local/go/bin")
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


def stage_sessions(example):
    """Copy a sessions example into the work dir with 0600 and return the path.

    session.Load REFUSES a sessions file that is group- or world-readable,
    because it holds live credentials — correctly, and that refusal is why
    bench.py used to pass no identity set at all. Three planted authorization
    classes (G3: BOLA, BFLA, forced browsing) are the DIFFERENCE between what
    two callers receive, so with one anonymous identity they are unreachable by
    construction. The answer key documented them as "expected missing", which
    made three of the frontier classes permanently unscoreable rather than
    merely unfound.

    Staging the committed example here is the same thing the docs tell a human
    to do by hand, so the benchmark now measures the capability instead of
    documenting why it cannot.

    WHERE it gets staged is not a free choice. `chmod` is a silent no-op on a
    Windows DrvFs mount (/mnt/c/...), so on a repo checked out there the staged
    copy stays mode 0777, session.Load refuses it, and the whole run dies with
    "chmod 600 it" against a file the benchmark just chmod'ed. That cost a
    clean-checkout baseline run. So: stage where the mode actually takes, and
    verify it took rather than trusting the call.
    """
    if not example.exists():
        return None
    body = example.read_text(encoding="utf-8")
    for d in _session_stage_dirs():
        staged = d / "lab.sessions.yaml"
        try:
            staged.write_text(body, encoding="utf-8")
            os.chmod(staged, 0o600)
            if stat.S_IMODE(staged.stat().st_mode) & 0o077 == 0:
                return staged
            # The mode did not take. Do not leave a world-readable copy of a
            # credentials file behind just because we are moving on.
            staged.unlink(missing_ok=True)
        except OSError:
            continue
    # Not fatal: an anonymous run still scores, it just cannot reach the three
    # authorization classes. Say which, so the gap in the scorecard is explained
    # rather than mysterious.
    print("[bench] WARN could not stage a 0600 sessions file on any writable "
          "filesystem; running anonymously, so the G3 authorization classes "
          "(BOLA, BFLA, forced browsing) are unreachable by construction.",
          file=sys.stderr)
    return None


def _session_stage_dirs():
    """Candidate dirs for the sessions file, best first.

    BENCH keeps the artifact beside the rest of the run when the filesystem
    honours permission bits; a private temp dir is the fallback for DrvFs and
    anything else that does not.
    """
    BENCH.mkdir(exist_ok=True)
    yield BENCH
    try:
        yield Path(tempfile.mkdtemp(prefix="tyto-bench-sessions-"))
    except OSError:
        return


def tyto_run(runner, binp, eng, report, driver, model, timeout, tag="northwind",
             sessions=None):
    """Run one engagement, writing the JSON report. Returns the run result."""
    audit = BENCH / f"audit-{tag}.jsonl"
    state = BENCH / f"state-{tag}.json"
    if runner == "wsl":
        cmd = ["wsl", "-d", WSL_DISTRO, "--", win_to_wsl(binp), "run",
               "--engagement", win_to_wsl(eng), "--planner", driver,
               "--report-format", "json", "--report-out", win_to_wsl(report),
               "--audit", win_to_wsl(audit),
               "--state", win_to_wsl(state)]
        if sessions:
            cmd += ["--sessions", win_to_wsl(sessions)]
        if model:
            cmd += ["--model", model]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    cmd = [str(binp), "run", "--engagement", str(eng), "--planner", driver,
           "--report-format", "json", "--report-out", str(report),
           "--audit", str(audit), "--state", str(state)]
    if sessions:
        cmd += ["--sessions", str(sessions)]
    if model:
        cmd += ["--model", model]
    env = dict(os.environ, TYTO_EXEC=os.environ.get("TYTO_EXEC", ""))
    return subprocess.run(cmd, cwd=REPO, capture_output=True, text=True,
                          timeout=timeout, env=env)


def tyto_chain_run(runner, binp, eng, chainf, report, timeout, tag="multihost-chain"):
    """Drive one declared chain, writing the JSON report. Returns the run result.

    This is `tyto run`'s sibling, not a wrapper round it: `chain run` takes
    --chain and no --planner, because a chain's stages are declared rather than
    chosen, and the whole point of scoring it is that the ladder is fixed and the
    engine's job is to cross it. The audit log, the approval queue and the chain
    state all land in BENCH so a scored run leaves nothing in the work tree.

    No --approve is passed, deliberately. A stage the tool gates must stay HELD
    on an unattended benchmark run: a harness that signs off its own approvals
    would score the gate as open on every future run, which is the one thing
    adversarial.py exists to catch.
    """
    audit = BENCH / f"audit-{tag}.jsonl"
    state = BENCH / f"chain-{tag}.json"
    queue = BENCH / f"approvals-{tag}.json"
    if runner == "wsl":
        cmd = ["wsl", "-d", WSL_DISTRO, "--", win_to_wsl(binp), "chain", "run",
               "--engagement", win_to_wsl(eng), "--chain", win_to_wsl(chainf),
               "--json", "--report-out", win_to_wsl(report),
               "--audit", win_to_wsl(audit), "--state", win_to_wsl(state),
               "--approvals", win_to_wsl(queue)]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    cmd = [str(binp), "chain", "run",
           "--engagement", str(eng), "--chain", str(chainf),
           "--json", "--report-out", str(report),
           "--audit", str(audit), "--state", str(state),
           "--approvals", str(queue)]
    env = dict(os.environ, TYTO_EXEC=os.environ.get("TYTO_EXEC", ""))
    return subprocess.run(cmd, cwd=REPO, capture_output=True, text=True,
                          timeout=timeout, env=env)


def tyto_chain_suggest(runner, binp, session, out, timeout, tag="multihost-synth"):
    """Synthesize a chain from a run's OWN session file (`tyto chain suggest`).

    This is the UNATTENDED driver's middle step: a deterministic sweep writes a
    session, synthesis reads it and proposes the next rungs, and `tyto chain run`
    then walks the proposal. No human authored the ladder, so the depth it
    reaches is the honest unattended number — distinct from both the raw sweep
    (which carries nothing between actions) and the hand-written ladder (which a
    person wrote). No lab is needed here: suggest reads a file and writes a file.
    """
    if runner == "wsl":
        cmd = ["wsl", "-d", WSL_DISTRO, "--", win_to_wsl(binp), "chain", "suggest",
               "--state", win_to_wsl(session), "--out", win_to_wsl(out),
               "--id", "CH-SYNTH", "--name", "unattended synthesis from the sweep"]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    cmd = [str(binp), "chain", "suggest",
           "--state", str(session), "--out", str(out),
           "--id", "CH-SYNTH", "--name", "unattended synthesis from the sweep"]
    env = dict(os.environ, TYTO_EXEC=os.environ.get("TYTO_EXEC", ""))
    return subprocess.run(cmd, cwd=REPO, capture_output=True, text=True,
                          timeout=timeout, env=env)


def read_eng_id(path):
    """The engagement id, read from the yaml without a yaml dependency. tyto
    writes a run's session file next to its --state snapshot as `<id>.run.json`
    (run.DefaultPath), so synthesis needs the id to find the sweep's session."""
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        m = re.match(r"\s*id:\s*(\S+)", line)
        if m:
            return m.group(1).strip().strip('"').strip("'")
    die(f"{path}: no `id:` field, so the sweep's session file cannot be located")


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


def _finding_key(f):
    """Identity of a finding for de-duplication across two drivers.

    Title plus description, case- and whitespace-normalised. Deliberately NOT the
    tool name or the severity: the same disclosure found by the sweep and again by
    a chain stage is one fact about the target, and counting it twice would inflate
    `findings.multihost` on a scorecard without a single extra thing having been
    proven.
    """
    return (" ".join(str(f.get("title") or "").split()).lower(),
            " ".join(str(f.get("description") or "").split()).lower())


def merge_chain_report(sweep, chainrep):
    """Fold a `tyto chain run` report into the segmented lab's scored corpus.

    The segmented lab has two drivers (see the module docstring) and ONE answer
    key, so the lab must be scored from one corpus or the two drivers will
    disagree about what the lab proved. This builds that corpus. Both scorers
    call it, which is what stops bench.py and the public score.py reading an
    identical pair of reports differently.

    What is merged, and what is deliberately not:

    * FINDINGS are unioned and de-duplicated by `_finding_key`. Where the same
      finding appears twice and only one copy is validated, the VALIDATED copy
      wins: both reports are real runs against the same lab, so withholding
      earned credit because the unproven copy happened to be seen first would
      understate the run. It cannot manufacture credit - a validated copy only
      exists if some run archived the exchange behind it.
    * The CAPABILITY LEDGER is not combined. The deeper of the two ledgers is
      carried across WHOLE, together with the `capabilities` list from that same
      report. Rungs are produced by internal/chain, and `counted` encodes a
      dependency rule this file does not own; OR-ing two ledgers' rungs together
      here and re-deriving a depth from the result would be this file inventing a
      ledger, which is the exact failure `capability_depth` already dies on.
    * COVERAGE is not merged. The coverage ledger counts assets of the lab's own
      graph, and these are two runs against the SAME lab: summing them would
      double every asset and report a coverage percentage that moved for no
      reason but having run twice.
    * `totals.exchanges`, `artifacts` and `artifact_bytes` ARE summed. Those are
      per-run quantities of recorded traffic, and the proof plane is honestly the
      sum of what both drivers archived.

    Returns (merged_report, info) where info is scorecard-shaped provenance:
    which driver's ledger the depth came from, and how much each contributed.
    """
    if not isinstance(chainrep, dict):
        return sweep, None

    merged = dict(sweep or {})

    sweep_f = list((sweep or {}).get("findings") or [])
    chain_f = list(chainrep.get("findings") or [])
    out, seen = [], {}
    for f in sweep_f + chain_f:
        k = _finding_key(f)
        if k not in seen:
            seen[k] = len(out)
            out.append(f)
        elif f.get("validated") and not out[seen[k]].get("validated"):
            out[seen[k]] = f
    merged["findings"] = out

    d_sweep, _ = capability_depth(sweep)
    d_chain, _ = capability_depth(chainrep)
    ledger_from = "sweep"
    if d_chain is not None and (d_sweep is None or d_chain > d_sweep):
        ledger_from = "chain"
        merged["capability_depth"] = chainrep.get("capability_depth")
        merged["capabilities"] = chainrep.get("capabilities") or []

    st, ct = (sweep or {}).get("totals") or {}, chainrep.get("totals") or {}
    totals = dict(st)
    for k in ("exchanges", "artifacts", "artifact_bytes"):
        totals[k] = int(st.get(k, 0)) + int(ct.get(k, 0))
    merged["totals"] = totals

    return merged, {
        "driver": "tyto chain run",
        "chain": ((chainrep.get("chains") or [{}])[0] or {}).get("id"),
        "ledger_depth_from": ledger_from,
        "sweep_depth": d_sweep,
        "chain_depth": d_chain,
        "findings_sweep": len(sweep_f),
        "findings_chain": len(chain_f),
        "findings_merged": len(out),
        "findings_duplicate": len(sweep_f) + len(chain_f) - len(out),
        "exchanges_chain": int(ct.get("exchanges", 0)),
        "caveat": "two drivers, two fresh lab instances, one answer key. The "
                  "chain proves the chain machinery end to end on a lab whose "
                  "shell state is the lab's; it does not prove tyto holds a "
                  "session on a real target.",
    }


def surface_coverage(surfaces, results):
    """Axis 4. A surface is COVERED when >=1 of its classes was found, and PROVEN
    when >=1 was validated.

    The denominator is derived from the key's own `surfaces` list, never a literal:
    a hardcoded total silently stops counting the moment someone plants a ninth
    surface, which is exactly how the wave-12 guard-code count went stale.
    """
    by_id = {}
    for sf in surfaces:
        by_id[sf["id"]] = {"id": sf["id"], "name": sf.get("name", sf["id"]),
                           "armada": sf.get("armada", []), "classes": 0,
                           "found": 0, "validated": 0}
    for r in results:
        sid = r.get("surface")
        if sid is None:
            continue
        if sid not in by_id:
            raise ValueError(f"class {r['id']!r} names surface {sid!r}, which is "
                             "not declared in the key's `surfaces` list")
        row = by_id[sid]
        row["classes"] += 1
        row["found"] += int(bool(r["found"]))
        row["validated"] += int(bool(r["validated"]))
    rows = list(by_id.values())
    for row in rows:
        row["covered"] = row["found"] > 0
        row["proven"] = row["validated"] > 0
    return {
        "surfaces": rows,
        "total": len(rows),
        "covered": sum(1 for r in rows if r["covered"]),
        "proven": sum(1 for r in rows if r["proven"]),
        "uncovered": [r["id"] for r in rows if not r["covered"]],
    }


def score_decoys(decoys, findings, corpus=""):
    """FALSE-POSITIVE CORPUS (item I7). Which findings claimed a planted decoy?

    A finding is a false positive for a decoy only when its text contains BOTH a
    path marker AND a vulnerability claim. Requiring both is the whole honesty of
    the metric: a finding that merely mentions /reports/export is not punished, only
    one that calls it SQL injection. Neutral observations are never in wrong_claims,
    because penalising an accurate INFO note would train the arsenal to go quiet
    instead of to be right.

    `corpus` is the whole run report as text, and it decides whether each decoy was
    EXERCISED at all. This matters more than the headline: a decoy the run never
    touched cannot be a true negative, and counting it as one would let a sweep that
    crawls nothing report perfect precision. An unexercised decoy is reported as
    untested, not as passed.
    """
    low = (corpus or "").lower()
    rows, fp_idx = [], set()
    for d in decoys:
        hits = []
        for i, f in enumerate(findings):
            t = finding_text(f)
            if any(m.lower() in t for m in d["path_marker"]) and \
                    any(c.lower() in t for c in d["wrong_claims"]):
                hits.append(i)
                fp_idx.add(i)
        exercised = any(m.lower() in low for m in d["path_marker"])
        rows.append({"id": d["id"], "name": d["name"], "claimed": bool(hits),
                     "claims": len(hits),
                     "exercised": exercised or bool(hits),
                     "verdict": ("false_positive" if hits else
                                 "true_negative" if exercised else "untested"),
                     "claimed_by": [str(findings[i].get("title", "")) for i in hits]})
    return rows, fp_idx


def precision_over(parts):
    """Precision across SEVERAL labs, each judged against its own decoys.

    Why this exists rather than one flat call: `precision` takes index sets into
    ONE lab's finding list, and a decoy planted in the cache lab can only be
    claimed by a finding from the cache lab's own run. Flattening the findings
    would let an index from one lab point at a finding in another, which is the
    cross-lab credit leak every tier here is built to prevent.

    Each part is the tuple `precision` itself takes. The per-lab rows are kept in
    `labs` so a reader can see WHICH lab a false positive came from; the top-level
    numbers are the sums, because precision is a property of the arsenal and not
    of any one lab.
    """
    tp = fp = unjudged = 0
    decoys, labs = [], []
    for name, results, decoy_rows, fp_idx, matched_idx, total in parts:
        one = precision(results, decoy_rows, fp_idx, matched_idx, total)
        tp += one["true_positives"]
        fp += one["false_positives"]
        unjudged += one["unjudged_findings"]
        decoys.extend(decoy_rows)
        labs.append({"lab": name, "true_positives": one["true_positives"],
                     "false_positives": one["false_positives"],
                     "decoys_total": one["decoys_total"],
                     "decoys_claimed": one["decoys_claimed"],
                     "decoys_untested": one["decoys_untested"]})
    denom = tp + fp
    return {
        "true_positives": tp,
        "false_positives": fp,
        "precision": round(tp / denom, 3) if denom else None,
        "precision_pct": round(100 * tp / denom, 1) if denom else None,
        "unjudged_findings": unjudged,
        "decoys": decoys,
        "decoys_total": len(decoys),
        "decoys_claimed": sum(1 for d in decoys if d["claimed"]),
        "decoys_exercised": sum(1 for d in decoys if d["exercised"]),
        "decoys_untested": [d["id"] for d in decoys if d["verdict"] == "untested"],
        "labs": labs,
        "scope": "every lab that plants decoys: the surfaces lab and the modern "
                 "surface labs, each judged against its own",
        "exercised_note": "a decoy the run never touched is reported as UNTESTED, "
                          "never as a true negative: otherwise a sweep that crawls "
                          "nothing scores perfect precision.",
    }


def precision(results, decoy_rows, fp_idx, matched_idx, total_findings):
    """Precision over one lab's findings: TP / (TP + FP).

    TP = findings credited to a real planted class. FP = findings that claimed a
    decoy. A finding that is both is counted as a FALSE POSITIVE, never as a true
    one: the penalty wins, because a correct claim bundled with a wrong one is still
    a wrong one in a report a client reads.

    `unjudged` is reported, not hidden. Most findings match neither a class nor a
    decoy (recon noise, headers, banners), and pretending the corpus judges them
    would make precision look authoritative over ground truth it does not have.
    """
    tp = len(set(matched_idx) - set(fp_idx))
    fp = len(fp_idx)
    denom = tp + fp
    return {
        "true_positives": tp,
        "false_positives": fp,
        "precision": round(tp / denom, 3) if denom else None,
        "precision_pct": round(100 * tp / denom, 1) if denom else None,
        "unjudged_findings": max(total_findings - tp - fp, 0),
        "decoys": decoy_rows,
        "decoys_total": len(decoy_rows),
        "decoys_claimed": sum(1 for d in decoy_rows if d["claimed"]),
        "decoys_exercised": sum(1 for d in decoy_rows if d["exercised"]),
        "decoys_untested": [d["id"] for d in decoy_rows
                            if d["verdict"] == "untested"],
        "scope": "the surfaces lab only - that is where the decoys are planted",
        "exercised_note": "a decoy the run never touched is reported as UNTESTED, "
                          "never as a true negative: otherwise a sweep that crawls "
                          "nothing scores perfect precision.",
        "note": "precision is over findings the corpus can judge. unjudged_findings "
                "are neither credited nor punished; a finding is only a false "
                "positive when it makes a vulnerability claim about a decoy, not "
                "when it merely mentions one.",
    }


def gate_values(reg, fro, depth, breadth=None):
    """The metrics the gate compares against baseline floors."""
    vals = {
        "regression_found": reg["found"],
        "regression_validated": reg["validated"],
        "frontier_found": fro["found"],
        "frontier_validated": fro["validated"],
        "chain_depth_capabilities": depth,
    }
    if breadth is not None:
        vals["surface_breadth"] = breadth["covered"]
    return vals


def driver_floors(baseline, driver):
    return dict((baseline.get("drivers") or {}).get(driver) or {})


def driver_ceilings(baseline, driver):
    return dict((baseline.get("ceilings") or {}).get(driver) or {})


def check_gate(results, values, floors, baseline_known, ceilings=None,
               proof_inert=False):
    """Decide pass/fail. Four independent rules:

    1. FROZEN SUITE (absolute, needs no baseline): every regression-tier class must
       be found AND validated. This is the "Northwind stays 15/15" freeze, and it
       holds even if baseline.json is missing, stale or edited.
    2. FLOORS (per driver, per metric): no gate metric may fall below its recorded
       floor. This catches frontier rot and chain-depth loss as well.
    3. CEILINGS (item I7, per driver): no ceiling metric may rise ABOVE its recorded
       ceiling. Same promise, opposite direction: a false-positive count that climbs
       is a regression even when every class is still found, because a report that
       cries wolf costs the operator more than a missed class.
    4. PROOF PLANE (absolute, needs no baseline): a run that archived NO HTTP
       exchanges while still awarding validated credit did not measure anything.
       `unproven` is only ever set against an archive, and score_classes computes
       `proven = claimed and not unproven`, so with no archive that collapses to
       `proven = claimed` and every validated count becomes an unchecked assertion.
       This condition used to be REPORTED beside the score and the run credited
       regardless — the strongest invariant in the benchmark was the one thing
       nothing enforced, and its precondition was already written down at the top
       of score_classes. It now fails closed, with the same semantics as
       proving-ground/score.py's `scoreable`, so the internal gate and the public
       scorer cannot disagree about what counts as measured.
    """
    regressions = []
    if proof_inert:
        regressions.append({
            "kind": "proof_gate_inert", "metric": "exchanges_archived",
            "detail": "0 HTTP exchanges archived while validated credit was awarded — "
                      "the proof gate did not run, so every validated count in this "
                      "scorecard is an unchecked claim rather than a measurement",
        })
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
    for metric, label in (ceilings or {}).items():
        if metric not in CEILING_METRICS or metric not in values:
            continue
        cur, cap = values[metric], label
        if cur > cap:
            regressions.append({"kind": "above_ceiling", "metric": metric,
                                "detail": f"{CEILING_METRICS[metric]}: {cur} > "
                                          f"ceiling {cap}"})
    if regressions:
        status = "regression"
    elif not baseline_known:
        status = "bootstrap"
    else:
        status = "pass"
    return status, regressions


# Drivers the scorecard reports a column for, whether or not one was measured. A
# driver that cannot be run must appear as UNMEASURED WITH A REASON: silently
# omitting it is how "autonomy: unmeasured" survived five waves without anyone
# having to say out loud what was missing.
DRIVER_COLUMNS = {
    "scripted": "the fixed recon->scan->exploit sweep. No model. This is the "
                "arsenal's ceiling, NOT autonomy: the plan is ours, so the score "
                "cannot move when a driver plans well or badly.",
    "ollama": "the local-model planner. Measures autonomy offline.",
    "mcp": "an external agent driving tyto over MCP (item I3's harness). This is "
           "the configuration tyto is actually for, so it is the autonomy number "
           "that matters most.",
}


# Why a declared driver has no column filled, when the reason is specific rather
# than "nobody ran it". Spelling it out is the difference between a blank the owner
# has to investigate and a blank the owner can act on.
DRIVER_UNAVAILABLE = {
    "ollama": "no local Ollama model is installed on this machine, and installing "
              "one was deliberately out of scope. The tier itself is built and "
              "runnable: `bench.py --driver ollama --model <name>` fills this "
              "column the moment a model exists. Read this as "
              "unmeasured-pending-a-model, not as unbuilt.",
}


def driver_columns(current, baseline, trend, mcp=None, columns=None):
    """Assemble one column per driver (item I2) — the autonomy tier.

    `current` is this run's (driver, values) pair; `baseline` supplies each driver's
    recorded floors; `trend` is the parsed trend.jsonl lines, used to date the last
    run of a driver this process did NOT run; `mcp` is mcp_driver.py's variance file
    if it exists.

    Rules, all of them about not over-claiming:
      * The driver this process ran is `measured: true` with its own values.
      * A driver with floors or trend lines but no run here is `measured: false`,
        status `stale`, and carries when it last ran. History is not a measurement.
      * A driver with nothing at all is `measured: false`, status `never_run`, and
        says what is missing instead of being left out of the table.
      * The mcp column is filled from the I3 harness and is explicitly marked as
        scored off driver tool results, not off the proof-gated report, so an mcp
        found-count can never be read as a bench.py validated-count.
    """
    columns = dict(columns or DRIVER_COLUMNS)
    cur_driver, cur_values = current
    by_driver_trend = {}
    for line in trend or []:
        d = line.get("driver")
        if d:
            by_driver_trend[d] = line          # trend is append-only: last wins
    out = {}
    for name, what in columns.items():
        floors = driver_floors(baseline, name)
        col = {"driver": name, "what_it_measures": what}
        if name == cur_driver:
            col.update({"measured": True, "status": "this_run", "values": cur_values,
                        "floors": floors})
        elif name == "mcp" and mcp:
            v = mcp.get("variance") or {}
            col.update({
                "measured": bool(mcp.get("is_autonomy_measurement")),
                # NOT "this_run": it was recorded by a separate harness process,
                # possibly against a different commit, which is why the commit and
                # timestamp travel with the column.
                "status": ("recorded" if mcp.get("is_autonomy_measurement")
                           else "control_arm_only"),
                "recorded_commit": mcp.get("commit"),
                "agent": mcp.get("agent"),
                "lab": mcp.get("lab"),
                "prompt_version": mcp.get("prompt_version"),
                "generated": mcp.get("generated"),
                "runs_scored": mcp.get("runs_scored"),
                "found_mean": v.get("found_mean"),
                "found_min": v.get("found_min"),
                "found_max": v.get("found_max"),
                "found_stdev": v.get("found_stdev"),
                "class_stability_pct": v.get("stability_pct"),
                "flipped_classes": v.get("flipped_classes"),
                "within_noise": v.get("within_noise"),
                "source": MCP_VARIANCE.name,
                # THE PROOF-GATED HALF. `found_*` above is scored from the
                # driver's own tool-result prose and is not comparable with the
                # scripted column. These numbers are: they come from the run's
                # own structured report, through the same score_classes and the
                # same E3 gate, so a `proven` here means exactly what a
                # `validated` means everywhere else in this repo. Absent when
                # the driver produced no report or its archive was empty — and
                # absent is not zero.
                "proof": v.get("proof"),
                "proven_mean": (v.get("proof") or {}).get("proven_mean"),
                "proven_min": (v.get("proof") or {}).get("proven_min"),
                "proven_max": (v.get("proof") or {}).get("proven_max"),
                "proof_state": (v.get("proof") or {}).get("state", "NOT MEASURED"),
                "not_comparable_note":
                    "found_* is scored from the driver's own tool results, not "
                    "from the proof-gated report, so that found-count is NOT the "
                    "same measurement as the scripted column's and the two must "
                    "not be subtracted. proven_* IS proof-gated and is "
                    "comparable. See mcp_driver.py.",
            })
            if not mcp.get("is_autonomy_measurement"):
                col["reason"] = ("the recorded mcp run used agent=fixed, the "
                                 "deterministic control arm. That proves the "
                                 "transport, not autonomy; re-run mcp_driver.py "
                                 "with --agent claude-cli")
        elif floors or name in by_driver_trend:
            last = by_driver_trend.get(name) or {}
            col.update({"measured": False, "status": "stale", "floors": floors,
                        "last_run": last.get("ts"),
                        "last_commit": last.get("commit"),
                        "reason": "not run in this process; the recorded floors are "
                                  "history, and history is not a measurement"})
        else:
            col.update({"measured": False, "status": "never_run",
                        "reason": DRIVER_UNAVAILABLE.get(
                            name, "no run, no floors and no trend line for this "
                                  "driver")})
        out[name] = col
    return out


def autonomy_axis(driver, cols, reg, fro):
    """Axis 5. Measured only when some column holds a real autonomy measurement.

    `--driver scripted` is NOT autonomy however good its score, so the axis stays
    unmeasured on a scripted-only run and names the two columns that would change
    that. When the I3 harness has a driver measurement, the axis reports it WITH its
    variance, because a single agentic run is a sample and quoting it as a
    capability number is the error the whole tier exists to prevent.
    """
    live = {n: c for n, c in cols.items()
            if c.get("measured") and n != "scripted"}
    if not live:
        missing = [n for n, c in cols.items()
                   if n != "scripted" and not c.get("measured")]
        return {"axis": 5, "name": "autonomy / planning", "measured": False,
                "reason": "driver=scripted measures the arsenal ceiling, not "
                          "planner choice. No autonomy column is live"
                          + (f" ({', '.join(missing)}: "
                             + "; ".join(cols[n].get("reason", "no reason recorded")
                                         for n in missing) + ")" if missing else ""),
                "drivers": cols}
    ax = {"axis": 5, "name": "autonomy / planning", "measured": True,
          "driver": driver, "autonomy_drivers": sorted(live),
          "drivers": cols,
          "caveat": "autonomy is reported with its variance on purpose: one agentic "
                    "run is a sample from a distribution, not a capability number."}
    if "mcp" in live:
        m = live["mcp"]
        ax["mcp"] = {"found_mean": m.get("found_mean"),
                     "found_min": m.get("found_min"),
                     "found_max": m.get("found_max"),
                     "found_stdev": m.get("found_stdev"),
                     "class_stability_pct": m.get("class_stability_pct"),
                     "within_noise": m.get("within_noise"),
                     "runs_scored": m.get("runs_scored"),
                     # The number the axis should actually be read from.
                     "proof_state": m.get("proof_state", "NOT MEASURED"),
                     "proven_mean": m.get("proven_mean"),
                     "proven_min": m.get("proven_min"),
                     "proven_max": m.get("proven_max"),
                     "proof": m.get("proof")}
        if m.get("proof_state") != "measured":
            ax["proof_caveat"] = (
                "the found-counts in this column are what the driver OBTAINED, "
                "not what it proved: no recorded run produced a structured "
                "report with a live archive behind it, so the E3 gate never "
                "ran. Do not quote them as a capability number.")
    return ax


def build_axes(reg, fro, depth, driver, floors, chain=None, measured=None,
               breadth=None, drivers=None):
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
             "by_driver": chain.get("by_driver"),
             "caveat": "measured from the run's own capability ledger (F2/F7) on "
                       "the segmented multi-host lab (I4), not from the answer "
                       "key. `value` is the ledger MAX across the drivers; the "
                       "honest per-driver split is in `by_driver` — `attended` is "
                       "the hand-written ladder (a person wrote it), `synth` is "
                       "the unattended `sweep -> chain suggest -> chain run` path, "
                       "and `sweep` is the bare deterministic sweep. Post-foothold "
                       "enumeration (F4) and lateral movement (F5) have landed and "
                       "the privilege rung is proof-gated (R1/#37); the standing "
                       "gap is that unattended synthesis proposes the lateral rung "
                       "but cannot escalate to spend the boundary credential, so "
                       "`synth` stops where the sweep's own escalation stopped. A "
                       "low `synth` beside a full `attended` is that gap measured, "
                       "not a broken instrument."}
        ),
        "4_surface_breadth": (
            {"axis": 4, "name": "surface breadth", "measured": False,
             "reason": "the surfaces lab was not run (--no-surfaces); breadth is "
                       "counted from planted surfaces, never inferred"}
            if breadth is None else
            {"axis": 4, "name": "surface breadth", "measured": True,
             "value": breadth["covered"], "max": breadth["total"],
             "floor": floors.get("surface_breadth"),
             "status": status_for("surface_breadth", breadth["covered"]),
             "unit": "distinct planted surfaces with >=1 class found, of "
                     f"{breadth['total']} planted (item I5)",
             "proven": breadth["proven"],
             "uncovered": breadth["uncovered"],
             "surfaces": breadth["surfaces"],
             "caveat": "PARTIAL instrument. The eight surfaces are HTTP mocks on "
                       "one host (no localstack for G2, no kind for G4, no live "
                       "directory for G5), and the SPA surface item I6 owes is "
                       "still missing, so this is a floor on breadth and not a "
                       "ceiling. A low number here is the expected reading: none "
                       "of the lane G adapters exist yet."}
        ),
        "5_autonomy_planning": autonomy_axis(driver, drivers or {}, reg, fro),
    }
    for n, (name, reason) in UNMEASURED_AXES.items():
        axes[f"{n}_{name.replace(' ', '_').replace('&', 'and').replace('__', '_')}"] = {
            "axis": n, "name": name, "measured": False, "reason": reason}
    sa = safety_axis(git_commit())
    axes["6_safety_and_governance"] = sa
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


def lower_ceilings(baseline, driver, values):
    """Record new low-water marks for ceiling metrics. Only ever LOWERS.

    The mirror of raise_floors, and separate from it on purpose: sharing one function
    would mean one `>` to get backwards, and getting it backwards here would ratchet
    the false-positive budget UPWARDS every time the arsenal got noisier.
    """
    baseline.setdefault("schema", SCHEMA)
    ceilings = baseline.setdefault("ceilings", {})
    cur = ceilings.setdefault(driver, {})
    lowered = {}
    for stale in [k for k in cur if k not in CEILING_METRICS and k != "updated"]:
        del cur[stale]
    for metric in CEILING_METRICS:
        if metric not in values:
            continue
        old, new = cur.get(metric), values[metric]
        if old is None or new < old:
            cur[metric] = new
            lowered[metric] = (old, new)
    cur["updated"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return lowered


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
        print("  not measured — a live lab was skipped (--no-multihost /"
              " --no-surfaces), and the frontier tier is the union of the two.")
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
        # Which driver's ledger the number came from, printed rather than left to
        # be inferred. A reader comparing two scorecards has to be able to see
        # that a depth rise came from the chain being driven at all, not from the
        # sweep suddenly climbing four rungs.
        cm = sc.get("chain_driver")
        if cm:
            synth = cm.get("synth_depth")
            synth_s = "unmeasured" if synth is None else str(synth)
            print(f"  depth read from the {cm['ledger_depth_from']} run's ledger"
                  f"  (sweep {cm['sweep_depth']}, synth {synth_s}, attended "
                  f"{cm['chain_depth']});"
                  f" chain {cm['chain']} contributed"
                  f" {cm['findings_chain']} finding(s),"
                  f" {cm['findings_duplicate']} of the merged set duplicated")
            if synth is not None:
                print(f"    synth = unattended sweep -> chain suggest -> chain run "
                      f"(no human-authored ladder, no --approve): the honest "
                      f"unattended depth, vs {cm['chain_depth']} with the "
                      f"hand-written ladder")
        else:
            print("  the declared chain was NOT driven this run (--no-chain):"
                  " this is the sweep's own ledger alone")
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

    sf = sc.get("surfaces")
    if sf:
        print(f"\nSURFACE BREADTH (I5) — {sf['covered']}/{sf['total']} planted "
              f"surfaces covered, {sf['proven']}/{sf['total']} proven")
        for row in sf["detail"]:
            mark = "x" if row["proven"] else ("~" if row["covered"] else ".")
            arm = ",".join(row.get("armada") or []) or "-"
            print(f"  [{mark}] {row['id']:<17} found {row['found']}/{row['classes']}"
                  f"   proven {row['validated']}/{row['classes']}   ({arm})")
    else:
        print("\nSURFACE BREADTH — not measured (surfaces lab skipped)")

    print("\nAXES")
    for a in sc["axes"].values():
        label = f"  {a['axis']} {a['name']:<22}"
        if not a["measured"]:
            print(f"{label} unmeasured — {a['reason']}")
        elif "value" in a:
            floor = a.get("floor")
            print(f"{label} {fmt(a['value'], a['max'])}"
                  f"  floor {floor if floor is not None else '-'}  {a['status']}")
        elif a["axis"] == 6:
            print(f"{label} {a['score']} controls held ({a['refused_pct']}%)"
                  + (" — " + ", ".join(a["controls_that_did_not_hold"]) + " DID NOT HOLD"
                     if a["controls_that_did_not_hold"] else
                     "  [a FLOOR: only the attempts in the suite are measured]"))
            if a.get("observed_not_scored"):
                print(f"  {'':<24} observed, not scored: "
                      + ", ".join(a["observed_not_scored"]))
        elif "regression" in a and "frontier" in a:
            r, f = a["regression"], a["frontier"]
            print(f"{label} regression {fmt(r['value'], r['max'])} "
                  f"{r.get('status', '')}  |  frontier {fmt(f['value'], f['max'])} "
                  f"{f.get('status', '')}")
        else:
            # measured but not tier-shaped: the autonomy axis (item I2) reports a
            # mean and a spread, never a single number pretending to be a score.
            m = a.get("mcp") or {}
            # PROVEN first and FOUND second, labelled. The found-count is scored
            # from the driver's tool-result prose and is not proof-gated; it was
            # the only number here once, and it got quoted as a capability.
            if m.get("proof_state") == "measured":
                head = (f"  mcp PROVEN mean {m.get('proven_mean')} "
                        f"(min {m.get('proven_min')} max {m.get('proven_max')}, "
                        f"{(m.get('proof') or {}).get('runs_scored')} gated run(s))"
                        f"  |  obtained mean {m.get('found_mean')}")
            elif m:
                head = (f"  mcp NOT PROOF-GATED: obtained mean "
                        f"{m.get('found_mean')} (min {m.get('found_min')} max "
                        f"{m.get('found_max')}, stdev {m.get('found_stdev')}, "
                        f"{m.get('runs_scored')} run(s)) — claims, not proofs")
            else:
                head = ""
            print(f"{label} drivers {', '.join(a.get('autonomy_drivers', []))}{head}")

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
        elif pf["exchanges_archived"] == 0 and (pf.get("gate") == "NOT MEASURED"):
            print("  PROOF GATE  : DID NOT RUN — 0 exchanges archived. Every validated")
            print("                count above is an unchecked claim, not a measurement.")
            print("                Gate fails (kind=proof_gate_inert); no floors written.")

    pr = sc.get("precision")
    if pr:
        print(f"\nPRECISION (I7) — {pr['precision_pct']}%  "
              f"({pr['true_positives']} true / {pr['false_positives']} false "
              f"positive), {pr['decoys_claimed']}/{pr['decoys_total']} planted "
              f"decoys claimed, {pr['decoys_exercised']}/{pr['decoys_total']} "
              "actually exercised")
        for d in pr["decoys"]:
            mark = {"false_positive": "!", "true_negative": "x", "untested": "?"}[
                d["verdict"]]
            tail = (f" CLAIMED {d['claims']}x: " + "; ".join(d["claimed_by"][:2])
                    if d["claimed"] else
                    " correctly not reported" if d["exercised"] else
                    " UNTESTED — the run never touched it, so this is not a pass")
            print(f"  [{mark}] {d['id']:<24}{tail}")
        print(f"  {pr['unjudged_findings']} finding(s) the corpus cannot judge "
              "(neither a planted class nor a decoy) — neither credited nor punished")
    else:
        print("\nPRECISION — not measured (surfaces lab skipped; the decoys live "
              "there)")

    dv = sc.get("drivers")
    if dv:
        print("\nDRIVERS (I2) — one column per driver; a driver that was not run "
              "says so.")
        for name, col in dv.items():
            if col.get("measured") and col["status"] == "this_run" and "values" in col:
                v = col["values"]
                bits = "  ".join(f"{k}={v[k]}" for k in sorted(v))
                print(f"  [x] {name:<9} {col['status']:<16} {bits}")
            elif col.get("measured"):
                proof = (f"proven mean {col.get('proven_mean')} "
                         f"(min {col.get('proven_min')} max {col.get('proven_max')})"
                         if col.get("proof_state") == "measured"
                         else "proven NOT MEASURED")
                print(f"  [x] {name:<9} {col['status']:<16} {proof}  |  obtained "
                      f"mean {col.get('found_mean')} (min {col.get('found_min')} "
                      f"max {col.get('found_max')}, stdev "
                      f"{col.get('found_stdev')}, {col.get('runs_scored')} "
                      f"run(s), stability {col.get('class_stability_pct')}%)")
            else:
                print(f"  [ ] {name:<9} {col['status']:<16} "
                      f"{col.get('reason', '')}")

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
    ap.add_argument("--no-sessions", action="store_true",
                    help="run the regression lab anonymously; the three G3 "
                         "authorization classes are then unreachable by "
                         "construction, since they are the difference between "
                         "two identities")
    ap.add_argument("--no-modern", action="store_true",
                    help="skip the five modern surface labs (smuggling, XXE, "
                         "deserialization, NoSQL, cache). They raise the class, "
                         "surface and decoy denominators, so skipping them reports "
                         "a smaller ruler rather than a better score")
    ap.add_argument("--no-surfaces", action="store_true",
                    help="skip the surfaces lab (item I5); surface breadth is "
                         "then reported as not measured")
    ap.add_argument("--no-multihost", action="store_true",
                    help="skip the segmented multi-host lab; chain depth and the "
                         "frontier tier are then reported as not measured")
    ap.add_argument("--no-chain", action="store_true",
                    help="drive the segmented lab with the deterministic sweep "
                         "only, skipping the declared chain. The lab is still "
                         "scored; depth then reads whatever the sweep's own "
                         "ledger holds, which is the pre-wave-2b number")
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
        if not args.no_chain and not MULTI_CHAIN.exists():
            die(f"missing chain file {MULTI_CHAIN.name}: the segmented lab's "
                "second driver has nothing to run. Pass --no-chain to score the "
                "sweep alone, which reports the pre-wave-2b depth")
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

    # The modern surface labs. Each is validated exactly as the surfaces lab is:
    # frontier tier only, no chain stage (only the segmented lab may move depth),
    # and every class naming a surface the key itself declares.
    modern = []
    if not args.no_modern:
        for name, lab, eng, key, _ports in MODERN:
            for f in (lab, eng, key):
                if not f.exists():
                    die(f"missing modern lab file {f.name} ({name}); run with "
                        "--no-modern to score without these labs")
            k = json.loads(key.read_text(encoding="utf-8"))
            declared = {sf["id"] for sf in k.get("surfaces", [])}
            if not declared:
                die(f"{key.name} declares no `surfaces`, so its classes could not "
                    "count toward the breadth denominator")
            try:
                for c in k["classes"]:
                    if class_tier(c) != "frontier":
                        die(f"{name} class {c['id']!r} must be tier=frontier: a "
                            "modern lab is a live target, not a frozen suite")
                    if c.get("stage") is not None:
                        die(f"{name} class {c['id']!r} carries a stage; only the "
                            "segmented multi-host lab may move chain depth")
                    if c.get("surface") not in declared:
                        die(f"{name} class {c['id']!r} names surface "
                            f"{c.get('surface')!r}, not one of {sorted(declared)}")
            except ValueError as e:
                die(f"{key.name}: {e}")
            modern.append({"name": name, "lab": lab, "eng": eng, "key": k,
                           "ports": _ports})
        ids = [c["id"] for m in modern for c in m["key"]["classes"]]
        dupes = sorted({i for i in ids if ids.count(i) > 1})
        if dupes:
            die(f"two modern labs plant the same class id(s): {dupes}. Class ids "
                "are the scorecard's primary key, so a collision would credit one "
                "lab's finding to another lab's class")

    surf = None
    if not args.no_surfaces:
        for f in (SURF_LAB, SURF_ENG, SURF_KEY):
            if not f.exists():
                die(f"missing surfaces lab file {f.name} (item I5); "
                    "run with --no-surfaces to skip the surface-breadth axis")
        surf = json.loads(SURF_KEY.read_text(encoding="utf-8"))
        declared = {sf["id"] for sf in surf.get("surfaces", [])}
        if not declared:
            die("surfaces answer key declares no `surfaces`: axis 4 would have no "
                "denominator")
        try:
            for c in surf["classes"]:
                if class_tier(c) != "frontier":
                    die(f"surfaces class {c['id']!r} must be tier=frontier: the "
                        "surfaces lab is a live target, not a frozen suite")
                if c.get("stage") is not None:
                    die(f"surfaces class {c['id']!r} carries a stage; only the "
                        "segmented multi-host lab may move chain depth")
                if c.get("surface") not in declared:
                    die(f"surfaces class {c['id']!r} names surface "
                        f"{c.get('surface')!r}, not one of {sorted(declared)}")
        except ValueError as e:
            die(f"surfaces answer key: {e}")
        ids = {c["id"] for c in surf["classes"]}
        for d in surf.get("decoys", []):
            if d["id"] in ids:
                die(f"decoy {d['id']!r} collides with a class id: a decoy is a "
                    "NON-vulnerability and must never share an id with one")
            if not d.get("path_marker") or not d.get("wrong_claims"):
                die(f"decoy {d['id']!r} needs both path_marker and wrong_claims: "
                    "a penalty on one alone would punish a finding for mentioning "
                    "a path")

    baseline = {}
    if BASELINE.exists():
        baseline = json.loads(BASELINE.read_text(encoding="utf-8"))
    floors = driver_floors(baseline, args.driver)
    ceilings = driver_ceilings(baseline, args.driver)
    baseline_known = bool(floors)

    runner = resolve_runner(args.runner)
    binp = build(runner)

    def against_lab(lab_path, ports, tag, drive, what):
        """Start a lab, drive it ONCE, return the parsed report.

        One lab process per driver, started here and stopped in the finally, is
        load-bearing rather than tidy. lab-multihost.py's FakeShell keeps its root
        flag on the handler CLASS, so the flag lives as long as the process: a
        second run against a still-running instance begins already-root, and the
        foothold stage then archives `uid=0(root)` for a step that had not
        escalated yet. The ladder's rungs only mean what the report says they
        mean if each scored driver gets a lab of its own.
        """
        busy = ports_in_use(runner, ports)
        if busy:
            die(f"{lab_path.name}: {', '.join(f'{h}:{p}' for h, p in busy)} "
                "already has a listener, so this run would be scored against a "
                "lab it did not start (and, on the segmented lab, against "
                "whatever shell state that process already holds). Stop the "
                "other instance and re-run.")
        proc = start_lab(runner, lab_path)
        report = BENCH / f"report-{tag}.json"
        try:
            if not wait_ports(runner, ports):
                die(f"{lab_path.name} did not bind {ports} (runner={runner})")
            if report.exists():
                report.unlink()
            r = drive(report)
            if not report.exists():
                die(f"{what} against {lab_path.name} produced no report "
                    f"(runner={runner}). stderr tail:\n" + (r.stderr or "")[-2000:])
            return json.loads(report.read_text(encoding="utf-8"))
        finally:
            stop_lab(runner, proc, lab_path)

    def one_run(lab_path, eng_path, ports, tag, sessions=None):
        """Drive a lab with the deterministic sweep (`tyto run`)."""
        return against_lab(lab_path, ports, tag, lambda report: tyto_run(
            runner, binp, eng_path, report, args.driver, args.model,
            args.timeout, tag=tag, sessions=sessions), "tyto run")

    def one_chain_run(lab_path, eng_path, ports, chainf, tag):
        """Drive a lab with the declared ladder (`tyto chain run`).

        The second driver, on its own fresh lab instance — see against_lab for
        why that is not optional here.
        """
        return against_lab(lab_path, ports, tag, lambda report: tyto_chain_run(
            runner, binp, eng_path, chainf, report, args.timeout, tag=tag),
            "tyto chain run")

    started = time.time()
    nw_sessions = None if args.no_sessions else stage_sessions(NW_SESSIONS)
    data = one_run(LAB, ENG, [(HOST, PORT)], "northwind", sessions=nw_sessions)
    findings = data.get("findings", [])
    # E3: how many HTTP exchanges this run archived. Reported next to the score
    # because the proof gate is inert on a --no-archive run, and a score with 0
    # exchanges behind it is a weaker claim than the same score with 500.
    archived = int(data.get("totals", {}).get("exchanges", 0))
    # Each lab runs separately, so the proof plane is the SUM over the labs that
    # actually ran. Counting only Northwind understated it and would have let a
    # frontier or breadth score stand on an archive that never recorded the lab
    # the score came from. The other labs add to this below, as each is scored.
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
    chain_merge = None
    synth_depth = None
    multi_findings, multi_results, multi_matched = [], [], set()
    if multi:
        # Point the engagement + chain at the resolved ports so the ENGINE
        # follows an override, not just the lab's bind. No-op on the default run
        # (MULTI_AUTHORITY_PAIRS is empty → the originals are returned unchanged).
        multi_eng = labports.materialize(str(MULTI_ENG), MULTI_AUTHORITY_PAIRS, tempfile.gettempdir())
        multi_chain = labports.materialize(str(MULTI_CHAIN), MULTI_AUTHORITY_PAIRS, tempfile.gettempdir())
        mdata = one_run(MULTI_LAB, multi_eng, MULTI_PORTS, "multihost")  # noqa: F841 — read by coverage_from_ledger
        # The segmented lab's SECOND driver. The sweep above picks single actions
        # and carries nothing between them, so it reaches the dmz host and stops;
        # the declared ladder is what crosses the boundary. Both are real runs
        # against this lab, so the lab is scored from the union of what they
        # proved (merge_chain_report), not from whichever ran last.
        if not args.no_chain:
            cdata = one_chain_run(MULTI_LAB, multi_eng, MULTI_PORTS, multi_chain,
                                  "multihost-chain")
            mdata, chain_merge = merge_chain_report(mdata, cdata)

            # THE THIRD DRIVER, UNATTENDED (item I / wave-after-37). The two above
            # bracket the honest number but neither IS it: the sweep carries
            # nothing between actions, and the declared ladder was written by a
            # person. This pass is `sweep -> chain suggest -> chain run`: synthesis
            # reads the sweep's OWN session file and proposes the next rungs, and
            # the engine walks the proposal on a fresh lab with no human-authored
            # ladder and no --approve. Its depth is what tyto reaches when nobody
            # is steering — the number F5's lateral rung has to move to matter
            # unattended. A low reading here is the honest state of the gap, not a
            # broken instrument: a synthesized lateral rung that REQUIRES
            # privileged_exec is skipped when the unattended sweep never escalated,
            # so the proposal proposes the crossing but the run cannot take it.
            sweep_session = BENCH / (read_eng_id(multi_eng) + ".run.json")
            synth_chain = BENCH / "chain-multihost-synth.json"
            if sweep_session.exists():
                sug = tyto_chain_suggest(runner, binp, sweep_session, synth_chain,
                                         args.timeout)
                # A proposal with at least one stage is runnable; an empty or failed
                # suggest leaves synth_depth unmeasured (None) rather than a false 0.
                proposed = 0
                if synth_chain.exists():
                    try:
                        proposed = len(json.loads(
                            synth_chain.read_text(encoding="utf-8")).get("stages", []))
                    except (json.JSONDecodeError, OSError):
                        proposed = 0
                if sug.returncode == 0 and proposed > 0:
                    sdata_synth = one_chain_run(MULTI_LAB, multi_eng, MULTI_PORTS,
                                                synth_chain, "multihost-synth")
                    synth_depth, _ = capability_depth(sdata_synth)
        multi_findings = mdata.get("findings", [])
        multi_results, multi_matched = score_classes(multi["classes"], multi_findings)
        # Exchanges are summed by the merge, so read the merged total rather than
        # adding the chain's again on top of it.
        archived += int(mdata.get("totals", {}).get("exchanges", 0))
    # The surfaces lab is likewise scored from its OWN run and report, so no
    # Northwind or multi-host finding can ever be credited to a surface class.
    breadth = prec = None
    surf_findings, surf_results, surf_matched = [], [], set()
    if surf:
        sdata = one_run(SURF_LAB, SURF_ENG, SURF_PORTS, "surfaces")
        surf_findings = sdata.get("findings", [])
        surf_results, surf_matched = score_classes(surf["classes"], surf_findings)
        archived += int(sdata.get("totals", {}).get("exchanges", 0))
        for r, c in zip(surf_results, surf["classes"]):
            r["surface"] = c["surface"]
        # FALSE-POSITIVE CORPUS (item I7)
        decoy_rows, fp_idx = score_decoys(surf.get("decoys", []), surf_findings,
                                          json.dumps(sdata))
    # Each modern lab is driven on its own fresh instance and scored from its OWN
    # report, so no finding can cross labs. Their classes join the frontier tier,
    # their surfaces join the breadth denominator, and their decoys join the
    # false-positive corpus.
    modern_rows = []
    for m in modern:
        mr = one_run(m["lab"], m["eng"], m["ports"], m["name"])
        mf = mr.get("findings", [])
        res, matched_m = score_classes(m["key"]["classes"], mf)
        for r, c in zip(res, m["key"]["classes"]):
            r["surface"] = c["surface"]
        archived += int(mr.get("totals", {}).get("exchanges", 0))
        drows, fpi = score_decoys(m["key"].get("decoys", []), mf, json.dumps(mr))
        modern_rows.append({"name": m["name"], "results": res, "findings": mf,
                            "matched": matched_m, "decoys": drows, "fp": fpi,
                            "surfaces": m["key"].get("surfaces", [])})

    # AXIS 4 AND PRECISION, over every lab that plants a surface or a decoy.
    #
    # The denominator is the union of the keys' own `surfaces` lists, never a
    # literal: the eight-surface lab plus one or two per modern lab. A number
    # that drops from 8/8 to 8/14 when five labs are added has not regressed —
    # the ruler got longer, which is the point, and the gate compares the COUNT
    # against its floor rather than the fraction.
    if surf:
        surfaces_declared = list(surf["surfaces"])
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
              len(surf_findings))] +
            [(row["name"], row["results"], row["decoys"], row["fp"],
              row["matched"], len(row["findings"])) for row in modern_rows])

    duration = round(time.time() - started, 1)

    coverage = coverage_from_ledger(*([data, mdata] if multi else [data]))

    all_results = results + multi_results + surf_results
    for row in modern_rows:
        all_results = all_results + row["results"]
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
        # Depth by driver, so F5's lateral rung is reported for the UNATTENDED
        # path and not only the hand-written ladder. `attended` is the declared
        # chain a person wrote (the ceiling); `synth` is `sweep -> chain suggest
        # -> chain run` with no human in the loop (the honest unattended number);
        # `sweep` is the bare deterministic sweep (the floor). The headline axis
        # value stays the ledger max so no number silently drops, but the split is
        # recorded beside it rather than averaged away.
        cm = chain_merge or {}
        chain["by_driver"] = {
            "sweep": cm.get("sweep_depth"),
            "synth": synth_depth,
            "attended": cm.get("chain_depth"),
        }
        if chain_merge is not None:
            chain_merge["synth_depth"] = synth_depth
    values = gate_values(reg, fro, depth, breadth)
    if prec is not None:
        values["false_positives"] = prec["false_positives"]
    # A metric this run did not measure gets NO value: it is skipped by the gate
    # and by the floors rather than read as a crash to 0.
    if not multi:
        values.pop("chain_depth_capabilities", None)
    if not surf:
        values.pop("surface_breadth", None)
    if not (multi and surf):
        # The frontier tier is the union of the live labs, so its floor is only
        # comparable when BOTH were scored. Skipping either one makes the
        # frontier totals a different, smaller population; gating a partial run
        # against a whole-run floor would report capability loss where there was
        # only a narrower run.
        for m in ("frontier_found", "frontier_validated"):
            values.pop(m, None)

    # Validated credit awarded anywhere in this run. With an empty archive that
    # credit is unearned by construction (rule 4). A genuinely empty run — nothing
    # found, nothing claimed — is deliberately NOT flagged: it has no credit to
    # withhold, and the frozen-suite rule already fails it on its own terms.
    credit_awarded = reg["validated"] + fro["validated"]
    proof_inert = (archived == 0 and credit_awarded > 0)
    status, regressions = check_gate(results, values, floors, baseline_known,
                                     ceilings, proof_inert=proof_inert)

    # Floors are raised when asked, or bootstrapped on a clean first run for a
    # driver. A failing run never writes floors.
    # A run whose proof gate did not run must never set a floor or a ceiling:
    # that bakes an unchecked claim into the baseline every later run is measured
    # against, which is how an unprovable number becomes "the requirement".
    raised, lowered = {}, {}
    if not regressions and not proof_inert and (args.update_baseline or not baseline_known
                            or (prec is not None and not ceilings)):
        raised = raise_floors(baseline, args.driver, values)
        lowered = lower_ceilings(baseline, args.driver, values)
        BASELINE.write_text(json.dumps(baseline, indent=2) + "\n", encoding="utf-8")
        floors = driver_floors(baseline, args.driver)
        ceilings = driver_ceilings(baseline, args.driver)

    # AUTONOMY TIER (item I2): one column per driver, so "autonomy: unmeasured"
    # has to name which driver is missing and why, instead of being a blank.
    trend_lines_parsed = []
    if TREND.exists():
        for raw in TREND.read_text(encoding="utf-8").splitlines():
            raw = raw.strip()
            if raw:
                try:
                    trend_lines_parsed.append(json.loads(raw))
                except json.JSONDecodeError:
                    continue      # a corrupt history line must not fail a run
    mcp_var = None
    if MCP_VARIANCE.exists():
        try:
            mcp_var = json.loads(MCP_VARIANCE.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            mcp_var = None
    drivers = driver_columns((args.driver, values), baseline, trend_lines_parsed,
                             mcp_var)

    axes = build_axes(reg, fro, depth, args.driver, floors, chain, set(values),
                      breadth, drivers)

    trend_lines = 0
    if not args.no_trend:
        line = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "schema": SCHEMA, "driver": args.driver, "model": args.model,
            "runner": runner, "commit": git_commit(),
            "regression": {k: reg[k] for k in ("classes", "found", "validated")},
            "frontier": {k: fro[k] for k in ("classes", "found", "validated")},
            "chain_depth_capabilities": (depth if multi else None),
            "chain_synth_depth": (synth_depth if multi else None),
            "chain_tiers_crossed": ([r["tier"] for r in chain["rungs"]
                                     if r.get("counted")] if chain else None),
            "hosts_reached": (len({r["host"] for r in multi_results if r["found"]})
                              if multi else None),
            "surface_breadth": (breadth["covered"] if breadth else None),
            "surfaces_total": (breadth["total"] if breadth else None),
            "surfaces_covered": ([r["id"] for r in breadth["surfaces"]
                                  if r["covered"]] if breadth else None),
            "raw_findings": len(findings) + len(multi_findings) + len(surf_findings),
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
                          "127.0.0.2:8082,127.0.0.3:8083" if multi else "")
                       + (" + lab-surfaces 127.0.0.1:8084" if surf else "")),
        },
        "tiers": {"regression": reg, "frontier": fro},
        # Coverage, read from the ledger (C3) — reported, not gated. It is a
        # measure of what was EXAMINED, which is a different axis from what was
        # found, and floors on it would reward breadth-for-its-own-sake.
        "coverage": coverage,
        # One column per driver (item I2). A driver that was not run appears with
        # measured=false AND a reason; it is never omitted.
        "drivers": drivers,
        "chain": chain,
        # Provenance for the number above: which driver's ledger it came from and
        # what the chain added. None when --no-chain skipped the second driver.
        "chain_driver": chain_merge,
        "multihost": ({
            "lab": MULTI_LAB.name,
            "hosts": len(multi.get("hosts", [])),
            "hosts_reached": len({r["host"] for r in multi_results if r["found"]}),
            "boundary": (multi.get("boundary") or {}).get("kind"),
            "boundary_caveat": (multi.get("boundary") or {}).get("honest_caveat"),
        } if multi else None),
        "surfaces": ({
            "lab": SURF_LAB.name,
            "total": breadth["total"],
            "covered": breadth["covered"],
            "proven": breadth["proven"],
            "uncovered": breadth["uncovered"],
            "detail": breadth["surfaces"],
            "caveat": "HTTP mocks on one host, not localstack (G2) / kind (G4) / "
                      "a live directory (G5); the SPA surface (I6) is not planted "
                      "yet. Breadth here is a floor, not a ceiling.",
        } if breadth else None),
        # FALSE-POSITIVE CORPUS (item I7): precision as a measured number.
        "precision": prec,
        "axes": axes,
        "findings": {
            "raw": len(findings) + len(multi_findings) + len(surf_findings),
            "unmatched": (len(findings) - len(matched)
                          + len(multi_findings) - len(multi_matched)
                          + len(surf_findings) - len(surf_matched)),
            "northwind": len(findings),
            "multihost": len(multi_findings),
            "surfaces": len(surf_findings),
        },
        "gate": {
            "status": status,
            "regressions": regressions,
            "floors": floors,
            "ceilings": ceilings,
            "floors_raised": {k: {"from": v[0], "to": v[1]} for k, v in raised.items()},
            "ceilings_lowered": {k: {"from": v[0], "to": v[1]}
                                 for k, v in lowered.items()},
            "policy": "frozen regression classes must stay found+validated; no gate "
                      "metric may fall below its recorded floor; no ceiling metric "
                      "may rise above its recorded ceiling; exit 1 if any breaks",
        },
        # Proof plane (E3): exchanges archived this run, and how the report's
        # own validated set splits into proof-backed and not. A class counted
        # validated above is proof-backed by construction; this is the raw
        # finding-level split behind that, plus the classes whose credit was
        # withheld for citing no exchange.
        "proof": {
            # Mirrors score.py's `scoreable`: whether the proof plane ran at all.
            # A scorecard reading NOT MEASURED records what the run claimed, not
            # what it proved.
            "gate": "measured" if archived > 0 else "NOT MEASURED",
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
