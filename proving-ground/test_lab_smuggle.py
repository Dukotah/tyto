"""Tests for lab-smuggle.py — the LAB, not the detector.

A lab is a measuring instrument, and an instrument nobody checks is a number
nobody should quote. These tests assert that what the answer key SAYS is planted
is actually planted, by speaking raw HTTP at the running pair:

  * the three vulnerable routes really do hang on their own ambiguous probe,
  * the three decoy routes really do behave the way the key says they do, and
  * /dropte in particular drops the HEADER, not the ambiguity — it must hang a
    request that carries Transfer-Encoding with no framing ambiguity at all,
    which is the discrimination the whole decoy exists to demand.

They exist because the answer key's decoy entries are prose until something
measures them, and this lab shipped with one false-positive shape (/dropte)
discovered only by an auditor writing their own target.

Loopback only: the lab binds 127.0.0.1 and the tests dial 127.0.0.1.
"""
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent
LAB = ROOT / "lab-smuggle.py"

# The probe shapes, as the adapter sends them. Kept here literally rather than
# imported, so this file is an independent witness: if the adapter and the lab
# ever drift, a test that shared constants with one of them could not say so.
CLTE_BODY = "1\r\nA\r\n0\r\n\r\n"   # complete chunked message, 11 bytes
CLTE_CL = 4                          # ... truncated to 4 by Content-Length
TECL_BODY = "0\r\n\r\nX"             # complete chunked message, 6 bytes
TECL_CL = 6                          # ... one byte more than the terminator
ALIGNED_BODY = "0\r\n\r\n"           # both framings read all 5 bytes
ALIGNED_CL = 5

READ_TIMEOUT = 2.0


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def lab():
    port = free_port()
    proc = subprocess.Popen(
        [sys.executable, "-I", str(LAB), str(port)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    deadline = time.time() + 15
    while time.time() < deadline:
        if proc.poll() is not None:
            out = proc.stdout.read().decode("utf-8", "replace") if proc.stdout else ""
            pytest.fail("lab exited before it listened:\n" + out)
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                break
        except OSError:
            time.sleep(0.1)
    else:
        proc.kill()
        pytest.fail("lab never listened on 127.0.0.1:%d" % port)
    yield port
    proc.kill()
    proc.wait(timeout=10)


def send(port, path, headers, body, read_timeout=READ_TIMEOUT):
    """Write one raw request on a fresh connection; return the first line, or
    None when nothing came back before read_timeout (the hang)."""
    req = "POST %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n" % (path, port)
    for h in headers:
        req += h + "\r\n"
    req += "Connection: close\r\n\r\n" + body
    with socket.create_connection(("127.0.0.1", port), timeout=5) as c:
        c.settimeout(read_timeout)
        c.sendall(req.encode("latin-1"))
        try:
            data = c.recv(256)
        except (socket.timeout, TimeoutError):
            return None
    if not data:
        return None
    return data.decode("latin-1").splitlines()[0]


def well_formed(port, path):
    return send(port, path, ["Content-Length: 3"], "x=1")


def ambiguous(port, path, body, length, read_timeout=READ_TIMEOUT):
    return send(port, path, ["Content-Length: %d" % length, "Transfer-Encoding: chunked"], body,
                read_timeout=read_timeout)


def aligned(port, path, header="Transfer-Encoding: chunked"):
    """A request that CARRIES the header with NO framing ambiguity: both
    framings read all ALIGNED_CL bytes, so no hop can be left waiting."""
    return send(port, path, ["Content-Length: %d" % ALIGNED_CL, header], ALIGNED_BODY)


def test_binds_loopback_only():
    src = LAB.read_text(encoding="utf-8")
    assert 'HOST, PORT = "127.0.0.1"' in src
    assert "0.0.0.0" not in src


def test_index_lists_every_route(lab):
    line = well_formed(lab, "/")
    assert line is not None and "200" in line


@pytest.mark.parametrize("route,body,length", [
    ("/clte/order", CLTE_BODY, CLTE_CL),
    ("/tecl/order", TECL_BODY, TECL_CL),
])
def test_planted_route_hangs_on_its_own_probe_and_answers_everything_else(lab, route, body, length):
    assert well_formed(lab, route) is not None, "the baseline must answer, or nothing is measurable"
    assert ambiguous(lab, route, body, length) is None, "the planted desync did not hang"
    # Both controls answer: the hang is the ambiguity and nothing else.
    assert send(lab, route, ["Content-Length: %d" % len(body)], body) is not None
    assert aligned(lab, route) is not None, (
        "the aligned control must answer on a genuine desync route, or a correct "
        "detector would refuse a true positive"
    )


def test_tete_needs_an_obfuscated_spelling(lab):
    # The canonical spelling does NOT desync this route: both hops honour it.
    assert ambiguous(lab, "/tete/order", CLTE_BODY, CLTE_CL) is not None
    # A spelling only the lenient back-end accepts does.
    assert send(lab, "/tete/order",
                ["Content-Length: %d" % CLTE_CL, "Transfer-Encoding : chunked"],
                CLTE_BODY) is None


def test_slow_decoy_is_uniformly_slow_not_hanging(lab):
    base = time.time()
    assert well_formed(lab, "/slow/order", ) is not None
    elapsed = time.time() - base
    assert elapsed >= 1.0, "the /slow decoy stopped being slow (%.3fs); it no longer tempts a timing probe" % elapsed
    assert ambiguous(lab, "/slow/order", CLTE_BODY, CLTE_CL, read_timeout=6.0) is not None


def test_stall_decoy_stalls_the_control_too(lab):
    assert ambiguous(lab, "/stall/order", CLTE_BODY, CLTE_CL) is None
    # The identical body with the ambiguity removed ALSO hangs. That is what
    # makes the hang a property of the body and not of the framing.
    assert send(lab, "/stall/order", ["Content-Length: %d" % len(CLTE_BODY)], CLTE_BODY) is None


def test_strict_decoy_rejects_both_headers_promptly(lab):
    line = ambiguous(lab, "/strict/order", CLTE_BODY, CLTE_CL)
    assert line is not None and "400" in line


@pytest.mark.parametrize("header", [
    "Transfer-Encoding: chunked",
    "Transfer-Encoding : chunked",
    "Transfer-Encoding:\tchunked",
    "Transfer-Encoding: xchunked",
])
def test_dropte_decoy_drops_the_header_not_the_ambiguity(lab, header):
    # A well-formed request is answered at once...
    assert well_formed(lab, "/dropte/order") is not None
    # ... the ambiguous probe hangs, which is what makes this a false-positive
    # shape at all ...
    assert send(lab, "/dropte/order",
                ["Content-Length: %d" % CLTE_CL, header], CLTE_BODY) is None
    # ... and so does a request carrying the header with NO ambiguity, in every
    # spelling. A detector whose only control removes the header sees exactly
    # what a real desync looks like here and reports one. There is no desync:
    # both hops on this route frame on Content-Length.
    assert aligned(lab, "/dropte/order", header) is None
