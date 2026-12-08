#!/usr/bin/env python3
"""Lab target for HTTP REQUEST SMUGGLING / response-queue desync.

WHY THIS EXISTS. The proving ground had no hop-pair target at all: every lab is
a single server, and a desync is by definition a disagreement between TWO hops
about where a request's body ends. So the class was unmeasurable — not scored
low, simply absent from the ruler. This lab is a real front-end/back-end pair
on loopback, where the two hops frame the body under DIFFERENT rules per route,
and a detector earns the class by observing that disagreement.

WHAT IS PLANTED (see answer-key-smuggle.json for the ground truth):
  /clte/*   front-end frames on Content-Length, back-end on Transfer-Encoding
  /tecl/*   front-end frames on Transfer-Encoding, back-end on Content-Length
  /tete/*   both read Transfer-Encoding, but the front-end accepts only the
            canonical spelling while the back-end accepts obfuscated ones, so an
            obfuscated header desyncs a pair that the canonical header does not

DECOYS — each one is a NON-vulnerability that a naive timing probe reports:
  /slow/*   a perfectly consistent pair that is simply slow (1.2s every request,
            probe and control alike). A timing probe with a fixed threshold
            calls this a desync. It is not one: nothing here disagrees.
  /stall/*  a front-end that silently stalls ANY body containing a CRLF, the way
            an inline WAF does. The smuggling probe hangs — and so does the same
            body with the ambiguity removed, which is the only thing that
            separates "this endpoint stalls" from "these hops disagree".
  /strict/* a front-end that answers 400 to any request carrying both
            Content-Length and Transfer-Encoding. That is the CORRECT behaviour
            (RFC 9112 6.1 says reject), so flagging it inverts the advice.
  /dropte/* a front-end that silently BLACKHOLES any request carrying a
            Transfer-Encoding header, in any spelling, and answers everything
            else at once — an inline WAF rule, an IDS DROP action or an L7
            firewall signature, which prefer a silent drop to a reset because a
            reset tells the prober something. Both hops on this route frame on
            Content-Length, so there is NOTHING here to disagree about and no
            desync to find. It is the hardest decoy in this lab and the most
            common shape in the field: a detector whose only control removes the
            Transfer-Encoding header ALONG WITH the framing ambiguity cannot
            tell it from a real desync, and reports a high-severity smuggling
            finding against a single-hop application. Separating the two takes a
            second control that KEEPS the header and removes only the ambiguity.

HONEST LIMITS — read these before quoting a score off this lab:
  * The front-end opens a FRESH back-end connection per request and closes it.
    Real front-ends pool back-end connections across clients, which is what
    turns a desync into cross-user request poisoning. That is deliberately not
    reproduced: this lab proves the framing disagreement and the hang, and it
    cannot be used to practise poisoning another user's request. The adapter
    does not implement poisoning either, so nothing is being measured that the
    lab cannot show.
  * There is no HTTP/2 front-end here, so H2.CL / H2.TE downgrade shapes are
    NOT planted and nothing in the answer key covers them. That gap is stated
    rather than hidden, because a lab with nothing of a kind planted cannot
    report that kind as missing.
  * The hang is produced by a socket read that never completes, with the hop's
    own timeout (HOP_TIMEOUT) as the backstop. A probe whose deadline is longer
    than HOP_TIMEOUT will see a closed connection rather than a hang.

SAFETY: binds 127.0.0.1 only — the front-end on PORT, the back-end on a
kernel-assigned loopback port. Never point this at anything else.
"""
import socket
import socketserver
import sys
import threading
import time

HOST, PORT = "127.0.0.1", 8091

# Longer than any sane probe deadline, so an incomplete body reads as a HANG and
# not as a connection the lab closed early.
HOP_TIMEOUT = 30.0
# The /slow decoy's uniform latency. Big enough to tempt a fixed-threshold timing
# probe, small enough that a full scored run is not dominated by it.
SLOW_DELAY = 1.2

INDEX = (
    "HTTP request smuggling lab. Routes:\n"
    "  /clte/   front-end Content-Length, back-end Transfer-Encoding\n"
    "  /tecl/   front-end Transfer-Encoding, back-end Content-Length\n"
    "  /tete/   front-end strict Transfer-Encoding, back-end lenient\n"
    "  /slow/   consistent framing, uniformly slow            (decoy)\n"
    "  /stall/  stalls any body containing a CRLF             (decoy)\n"
    "  /strict/ rejects Content-Length + Transfer-Encoding    (decoy, correct)\n"
    "  /dropte/ silently drops anything carrying Transfer-Encoding (decoy)\n"
)

# ---------------------------------------------------------------- framing rules
# A hop's policy is (how it decides whether Transfer-Encoding applies). "strict"
# honours only the canonical spelling; "lenient" honours anything that meant
# chunked; None means the hop never looks at Transfer-Encoding and always frames
# on Content-Length.


def te_strict(lines):
    return any(line.rstrip(" \t").lower() == "transfer-encoding: chunked" for line in lines)


def te_lenient(lines):
    for line in lines:
        name, sep, value = line.partition(":")
        if sep and name.strip().lower() == "transfer-encoding" and "chunked" in value.lower():
            return True
    return False


# route -> (front TE policy, back TE policy, front flags)
ROUTES = {
    "clte": (None, te_strict, ()),
    "tecl": (te_strict, None, ()),
    "tete": (te_strict, te_lenient, ()),
    "slow": (None, None, ("slow",)),
    "stall": (None, None, ("stall",)),
    "strict": (None, te_lenient, ("reject_both",)),
    "dropte": (None, None, ("drop_te",)),
}


def route_of(request_line):
    try:
        path = request_line.split(" ")[1]
    except IndexError:
        return ""
    return path.lstrip("/").split("/")[0].split("?")[0].lower()


def header_int(lines, name):
    for line in lines:
        key, sep, value = line.partition(":")
        if sep and key.strip().lower() == name:
            try:
                return int(value.strip())
            except ValueError:
                return None
    return None


def has_header(lines, name):
    for line in lines:
        key, sep, _ = line.partition(":")
        if sep and key.strip().lower().replace("\t", "") == name:
            return True
    return False


def read_headers(rfile):
    """Return (request_line, header_lines, raw_bytes). Raises on a closed peer."""
    raw = bytearray()
    first = rfile.readline()
    if not first:
        raise EOFError("no request line")
    raw += first
    lines = []
    while True:
        line = rfile.readline()
        if not line:
            raise EOFError("truncated headers")
        raw += line
        text = line.decode("latin-1").rstrip("\r\n")
        if text == "":
            return first.decode("latin-1").rstrip("\r\n"), lines, bytes(raw)
        lines.append(text)


def read_chunked(rfile):
    """Consume a chunked body, returning the RAW bytes consumed.

    Blocks when the body is incomplete — which is exactly how a desync shows up.
    """
    raw = bytearray()
    while True:
        line = rfile.readline()
        if not line:
            raise EOFError("chunked body ended early")
        raw += line
        try:
            size = int(line.decode("latin-1").split(";")[0].strip(), 16)
        except ValueError as exc:
            raise ValueError("bad chunk size") from exc
        if size == 0:
            trailer = rfile.readline()  # the terminating CRLF
            if not trailer:
                raise EOFError("missing chunked terminator")
            raw += trailer
            return bytes(raw)
        chunk = rfile.read(size + 2)  # data plus its CRLF
        if len(chunk) < size + 2:
            raise EOFError("chunk shorter than declared")
        raw += chunk


def read_body(rfile, lines, te_policy):
    if te_policy is not None and te_policy(lines):
        return read_chunked(rfile)
    length = header_int(lines, "content-length")
    if not length:
        return b""
    body = rfile.read(length)
    if len(body) < length:
        raise EOFError("body shorter than Content-Length")
    return body


def respond(wfile, status, body):
    payload = body.encode("utf-8")
    wfile.write(
        ("HTTP/1.1 %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n"
         "Connection: close\r\n\r\n" % (status, len(payload))).encode("latin-1")
    )
    wfile.write(payload)


# ------------------------------------------------------------------- the hops


class BackEnd(socketserver.StreamRequestHandler):
    """The second hop. Frames the body under the route's BACK policy and answers.

    When the bytes it is framing for never arrive it simply never answers, which
    is the hang a detector measures.
    """

    timeout = HOP_TIMEOUT

    def handle(self):
        self.connection.settimeout(HOP_TIMEOUT)
        try:
            request_line, lines, _ = read_headers(self.rfile)
        except (EOFError, OSError):
            return
        route = route_of(request_line)
        _, back_te, _ = ROUTES.get(route, (None, None, ()))
        try:
            body = read_body(self.rfile, lines, back_te)
        except ValueError:
            respond(self.wfile, "400 Bad Request", "back-end: malformed chunked body\n")
            return
        except (EOFError, OSError, socket.timeout):
            return  # the hang
        respond(self.wfile, "200 OK", "back-end ok (%s, %d body bytes)\n" % (route or "root", len(body)))


class FrontEnd(socketserver.StreamRequestHandler):
    """The first hop. Frames the body under the route's FRONT policy, forwards
    exactly the bytes it believed in, and relays whatever the back-end says."""

    timeout = HOP_TIMEOUT

    def handle(self):
        self.connection.settimeout(HOP_TIMEOUT)
        try:
            request_line, lines, raw_headers = read_headers(self.rfile)
        except (EOFError, OSError):
            return
        route = route_of(request_line)
        if route not in ROUTES:
            respond(self.wfile, "200 OK", INDEX)
            return
        front_te, _, flags = ROUTES[route]

        if "reject_both" in flags and has_header(lines, "content-length") and has_header(lines, "transfer-encoding"):
            # RFC 9112 6.1: a message with both must be rejected. This is the
            # right answer, and it is a decoy precisely because scanners flag it.
            respond(self.wfile, "400 Bad Request",
                    "front-end: Content-Length with Transfer-Encoding is refused\n")
            return

        if "drop_te" in flags and has_header(lines, "transfer-encoding"):
            # The TE-dropping middlebox decoy. Dropped before the body is even
            # framed, in any spelling, and with no reset: the socket just goes
            # quiet. Both hops on this route frame on Content-Length, so nothing
            # here disagrees and nothing here is a finding — the hang follows the
            # HEADER, not an ambiguity. See the module docstring.
            time.sleep(HOP_TIMEOUT)
            return

        try:
            body = read_body(self.rfile, lines, front_te)
        except ValueError:
            respond(self.wfile, "400 Bad Request", "front-end: malformed chunked body\n")
            return
        except (EOFError, OSError, socket.timeout):
            return

        if "stall" in flags and b"\r\n" in body:
            time.sleep(HOP_TIMEOUT)  # the WAF decoy: stall, never explain
            return
        if "slow" in flags:
            time.sleep(SLOW_DELAY)

        try:
            up = socket.create_connection(BACKEND_ADDR, timeout=HOP_TIMEOUT)
        except OSError:
            respond(self.wfile, "502 Bad Gateway", "front-end: no back-end\n")
            return
        with up:
            up.settimeout(HOP_TIMEOUT)
            try:
                up.sendall(raw_headers + body)
            except OSError:
                return
            while True:
                try:
                    chunk = up.recv(4096)
                except (OSError, socket.timeout):
                    return  # the back-end is still waiting for body bytes: the hang
                if not chunk:
                    return
                try:
                    self.wfile.write(chunk)
                except OSError:
                    return


class Threaded(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


BACKEND_ADDR = None


def main():
    global BACKEND_ADDR
    port = int(sys.argv[1]) if len(sys.argv) > 1 else PORT
    back = Threaded((HOST, 0), BackEnd)  # kernel-assigned, loopback only
    BACKEND_ADDR = back.server_address
    threading.Thread(target=back.serve_forever, daemon=True).start()
    front = Threaded((HOST, port), FrontEnd)
    print("smuggling lab: front-end http://%s:%d -> back-end %s:%d" %
          (HOST, port, BACKEND_ADDR[0], BACKEND_ADDR[1]), flush=True)
    front.serve_forever()


if __name__ == "__main__":
    main()
