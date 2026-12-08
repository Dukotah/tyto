package reqsmuggle

import (
	"bufio"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// startTEDropper stands up a SINGLE hop — no proxy, no second framing authority
// — that silently blackholes any request carrying a Transfer-Encoding header in
// any spelling, and answers everything else at once. That is the behaviour of an
// inline WAF rule, an IDS DROP action or an L7 firewall signature on obfuscated
// Transfer-Encoding: real security middleware prefers a silent drop to a reset,
// because a reset tells the prober something. It is written separately from
// serveHop on purpose, so it is an independent witness rather than one more
// policy flag on the harness the adapter was developed against.
//
// There is NOTHING to find here. One hop cannot disagree with itself about where
// a body ends, so every desync finding against this target is a false positive —
// and a false positive in a client report sends an infrastructure team hunting a
// desync in a load balancer that does not have one.
func startTEDropper(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(hopDeadline))
				br := bufio.NewReader(c)
				lines, _, err := readHeaderLines(br)
				if err != nil {
					return
				}
				if hasHeader(lines, "transfer-encoding") {
					// Dropped. Not a reset: the socket simply goes quiet, which
					// is what makes this shape indistinguishable from a desync
					// hang unless the detector asks a second question that keeps
					// the header and removes only the ambiguity.
					select {
					case <-done:
					case <-time.After(hopDeadline):
					}
					return
				}
				if n, ok := headerInt(lines, "content-length"); ok && n > 0 {
					_, _ = io.ReadFull(br, make([]byte, n))
				}
				reply(c, "200 OK", "ok\n")
			}(c)
		}
	}()
	return "http://" + ln.Addr().String()
}

func TestMiddleboxThatDropsTransferEncodingIsNotReportedAsADesync(t *testing.T) {
	res := run(t, startTEDropper(t), fastParams(nil))
	wantClasses(t, res)
	if !strings.Contains(res.Output, "no request-smuggling desync proven") {
		t.Errorf("a single hop with no desync should say so: %q", res.Output)
	}
}
