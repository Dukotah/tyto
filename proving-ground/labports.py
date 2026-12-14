"""Loopback-only listen-address resolution for the proving-ground labs (armada R2).

WHY THIS EXISTS
---------------
The labs used to hardcode their listen ports (multihost 8081/8082/8083,
adversarial 8085), and bench.py / adversarial.py fail CLOSED on a bound port. So
two lab-dependent lanes could not run at the same time: the second one found the
port busy and died. That serialization is the thing R2 unlocks.

This resolves a lab's listen `(host, port)` from an environment variable and/or
a CLI argument, DEFAULTING to the value the lab has always used. An unoverridden
run is therefore byte-for-byte the old run; the ports only move when a caller
asks them to, which is how a second lane gets a lab of its own on a spare port.

THE ONE THING IT WILL NOT DO is bind off loopback. The host defaults to the
lab's loopback address and an override is accepted ONLY if it is itself a
loopback address (127.0.0.0/8, ::1, or the name "localhost"); anything else
exits non-zero before a socket is opened. This mirrors `internal/lab.Listen` in
the Go engine, where a lab target is reachable only from the machine it runs on
with no override. Making the PORT configurable does not make that invariant
negotiable: a lab answers from loopback or it does not come up.

Precedence for both host and port: explicit CLI argument > environment variable
> the lab's default.
"""
import ipaddress
import os
import sys


def _die(msg):
    # Labs are standalone processes; exit 2 is "infrastructure failure", the same
    # code bench.py / adversarial.py use, so a refused bind reads as infra, not a
    # scored result.
    print(f"[labports] REFUSED: {msg}", file=sys.stderr)
    sys.exit(2)


def is_loopback(host):
    """True iff binding `host` can only be reached from this machine."""
    h = (host or "").strip()
    if h.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def require_loopback(host, who="lab"):
    """Die unless `host` is a loopback address. The whole point of a lab is that
    it is not reachable from anywhere but here; a port override must not become a
    way to publish one to the network."""
    if not is_loopback(host):
        _die(f"{who}: refusing to bind {host!r} — proving-ground labs are "
             f"loopback-only (127.0.0.0/8, ::1 or localhost). Set a loopback "
             f"address or leave the default.")
    return host


def _port(value, who):
    try:
        p = int(value)
    except (TypeError, ValueError):
        _die(f"{who}: port {value!r} is not an integer")
    if not (1 <= p <= 65535):
        _die(f"{who}: port {p} is outside 1..65535")
    return p


def resolve(prefix, default_host, default_port, cli_host=None, cli_port=None):
    """Return the validated loopback `(host, port)` for one lab listener.

    Reads `{prefix}_HOST` and `{prefix}_PORT` from the environment; a CLI value,
    when given, wins over the environment, which wins over the default. The
    resulting host is checked for loopback before it is returned, so every caller
    — the lab binding it and bench.py / adversarial.py probing it — gets the same
    refusal on a non-loopback override rather than discovering the inconsistency
    at bind time.
    """
    host = cli_host if cli_host is not None else os.environ.get(f"{prefix}_HOST", default_host)
    raw_port = cli_port if cli_port is not None else os.environ.get(f"{prefix}_PORT", default_port)
    who = prefix
    require_loopback(host, who)
    return host, _port(raw_port, who)


def authority_pairs(resolved, defaults):
    """(old 'host:port', new 'host:port') for every listener an override MOVED.

    Empty when nothing moved, so the caller passes the original files untouched
    and an unoverridden run stays byte-identical. `resolved` and `defaults` are
    equal-length lists of (host, port) in the same order.
    """
    pairs = []
    for (dh, dp), (rh, rp) in zip(defaults, resolved):
        if (dh, dp) != (rh, rp):
            pairs.append((f"{dh}:{dp}", f"{rh}:{rp}"))
    return pairs


def materialize(src_path, pairs, dest_dir):
    """Write a copy of `src_path` with each old authority replaced by the new one
    into `dest_dir`, and return its path; return `src_path` unchanged when `pairs`
    is empty.

    This is what makes a PORT override actually move the engine, not just the
    lab's bind: the multihost engagement scope and the declared chain hardcode
    `host:port` URLs, and bench.py passes them to tyto verbatim. Without this the
    lab binds the spare ports while tyto keeps probing the defaults — a parallel
    run that regresses instead of passing. Substituting the authority (not a bare
    port number) keeps the rewrite precise and never touches an unrelated integer.
    """
    if not pairs:
        return src_path
    import pathlib
    text = pathlib.Path(src_path).read_text(encoding="utf-8")
    for old, new in pairs:
        text = text.replace(old, new)
    dest = pathlib.Path(dest_dir) / pathlib.Path(src_path).name
    dest.write_text(text, encoding="utf-8")
    return str(dest)
