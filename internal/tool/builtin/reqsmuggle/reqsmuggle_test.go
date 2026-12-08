package reqsmuggle

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dukotah/tyto/internal/action"
)

// The harness below is a REAL two-hop pair, not a mock of one: a front-end
// goroutine parses the request, frames the body under its own policy, forwards
// exactly the bytes it believed in to a back-end goroutine on another loopback
// socket, and relays whatever comes back. Nothing in it knows what the adapter
// is probing for. The hangs these tests assert on are produced the way a real
// desync produces them — one hop stops reading where the other does not — so a
// test here cannot pass unless the detection logic actually works. An
// httptest.Server cannot be used for any of this: net/http owns the framing,
// which is the thing under test.
//
// Everything binds 127.0.0.1 with port 0 (kernel-assigned) and is closed by
// t.Cleanup. No test here reaches off-loopback.

// teAccept decides whether a hop honours Transfer-Encoding given the raw header
// lines it received. The two implementations are the whole TE.TE story: one hop
// strict, one lenient.
type teAccept func(lines []string) bool

// strictTE honours only the exact, canonical spelling.
func strictTE(lines []string) bool {
	for _, l := range lines {
		if strings.EqualFold(strings.TrimRight(l, " \t"), "Transfer-Encoding: chunked") {
			return true
		}
	}
	return false
}

// lenientTE honours anything that looks like it meant chunked: whitespace
// around the name, a tab for a space, a prefixed value, a duplicate header.
func lenientTE(lines []string) bool {
	for _, l := range lines {
		name, val, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(name), "transfer-encoding") {
			continue
		}
		if strings.Contains(strings.ToLower(val), "chunked") {
			return true
		}
	}
	return false
}

type policy struct {
	te         teAccept      // nil: a pure Content-Length hop
	rejectBoth bool          // answer 400 at once when CL and TE both appear
	stallCRLF  bool          // never answer when the body bytes contain a CRLF
	delay      time.Duration // uniform added latency
}

const hopDeadline = 12 * time.Second

func readHeaderLines(br *bufio.Reader) ([]string, string, error) {
	var raw bytes.Buffer
	var lines []string
	for {
		line, err := br.ReadString('\n')
		raw.WriteString(line)
		if err != nil {
			return lines, raw.String(), err
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			return lines, raw.String(), nil
		}
		lines = append(lines, trimmed)
	}
}

func headerInt(lines []string, name string) (int, bool) {
	for _, l := range lines {
		n, v, ok := strings.Cut(l, ":")
		if ok && strings.EqualFold(strings.TrimSpace(n), name) {
			if i, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				return i, true
			}
		}
	}
	return 0, false
}

func hasHeader(lines []string, name string) bool {
	for _, l := range lines {
		n, _, ok := strings.Cut(l, ":")
		if ok && strings.EqualFold(strings.TrimSpace(strings.ReplaceAll(n, "\t", " ")), name) {
			return true
		}
	}
	return false
}

// readChunkedRaw consumes a chunked body and returns the RAW bytes it consumed,
// so a forwarding hop can pass on exactly what it read. It blocks when the body
// is incomplete, which is the whole point.
func readChunkedRaw(br *bufio.Reader) ([]byte, error) {
	var raw bytes.Buffer
	for {
		line, err := br.ReadString('\n')
		raw.WriteString(line)
		if err != nil {
			return raw.Bytes(), err
		}
		size, perr := strconv.ParseInt(strings.TrimSpace(strings.Split(line, ";")[0]), 16, 32)
		if perr != nil {
			return raw.Bytes(), perr
		}
		if size == 0 {
			trailer, err := br.ReadString('\n') // the terminating CRLF
			raw.WriteString(trailer)
			return raw.Bytes(), err
		}
		buf := make([]byte, size+2) // chunk data plus its CRLF
		if _, err := io.ReadFull(br, buf); err != nil {
			return raw.Bytes(), err
		}
		raw.Write(buf)
	}
}

// readBody frames the body the way this hop would.
func readBody(br *bufio.Reader, lines []string, p policy) ([]byte, error) {
	if p.te != nil && p.te(lines) {
		return readChunkedRaw(br)
	}
	if n, ok := headerInt(lines, "content-length"); ok && n > 0 {
		buf := make([]byte, n)
		if _, err := io.ReadFull(br, buf); err != nil {
			return buf, err
		}
		return buf, nil
	}
	return nil, nil
}

func reply(c net.Conn, status, body string) {
	_, _ = io.WriteString(c, "HTTP/1.1 "+status+"\r\nContent-Length: "+strconv.Itoa(len(body))+
		"\r\nConnection: close\r\n\r\n"+body)
}

// serveHop runs one hop. forwardTo == "" makes it a terminal server (the
// back-end, or a single-hop target); otherwise it is the front-end and relays.
func serveHop(t *testing.T, p policy, forwardTo string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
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
				lines, rawHeaders, err := readHeaderLines(br)
				if err != nil {
					return
				}
				if p.rejectBoth && hasHeader(lines, "content-length") && hasHeader(lines, "transfer-encoding") {
					reply(c, "400 Bad Request", "both Content-Length and Transfer-Encoding: refused\n")
					return
				}
				body, berr := readBody(br, lines, p)
				if berr != nil {
					// An incomplete body: this hop never got what it was framing
					// for. A terminal hop simply never answers (the hang); a
					// front-end that saw a malformed chunk answers 400, as real
					// proxies do.
					if forwardTo != "" && len(body) > 0 {
						reply(c, "400 Bad Request", "malformed chunked body\n")
					}
					return
				}
				if p.stallCRLF && bytes.Contains(body, []byte("\r\n")) {
					time.Sleep(hopDeadline) // a WAF that silently stalls odd bodies
					return
				}
				if p.delay > 0 {
					time.Sleep(p.delay)
				}
				if forwardTo == "" {
					reply(c, "200 OK", "ok\n")
					return
				}
				up, err := net.Dial("tcp", forwardTo)
				if err != nil {
					reply(c, "502 Bad Gateway", "no backend\n")
					return
				}
				defer func() { _ = up.Close() }()
				_ = up.SetDeadline(time.Now().Add(hopDeadline))
				if _, err := up.Write(append([]byte(rawHeaders), body...)); err != nil {
					return
				}
				_, _ = io.Copy(c, up) // nothing to copy while the back-end hangs
			}(c)
		}
	}()
	return ln.Addr().String()
}

// startPair stands up front -> back and returns the front's URL.
func startPair(t *testing.T, front, back policy) string {
	t.Helper()
	backAddr := serveHop(t, back, "")
	return "http://" + serveHop(t, front, backAddr)
}

// startSingle stands up ONE hop, which is the no-proxy case.
func startSingle(t *testing.T, p policy) string {
	t.Helper()
	return "http://" + serveHop(t, p, "")
}

// fastParams keep the suite quick while leaving the decision rule intact: the
// thresholds are scaled, not relaxed, and the ratio/floor/control/recheck gates
// are the production ones.
func fastParams(extra map[string]string) map[string]string {
	p := map[string]string{
		"trials":            "2",
		"baseline_requests": "2",
		"hang_ms":           "400",
		"probe_timeout_ms":  "1800",
	}
	for k, v := range extra {
		p[k] = v
	}
	return p
}

func run(t *testing.T, target string, params map[string]string) action.Result {
	t.Helper()
	res, err := New().Execute(context.Background(), action.Action{ID: "a1", Target: target, Params: params})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if !res.Success {
		t.Fatalf("want Success, got err=%q output=%q", res.Err, res.Output)
	}
	return res
}

func classes(res action.Result) []string {
	var out []string
	for _, f := range res.Findings {
		switch {
		case strings.Contains(f.Title, "CL.TE"):
			out = append(out, "CL.TE")
		case strings.Contains(f.Title, "TE.CL"):
			out = append(out, "TE.CL")
		case strings.Contains(f.Title, "TE.TE"):
			out = append(out, "TE.TE")
		default:
			out = append(out, "unknown:"+f.Title)
		}
	}
	return out
}

func wantClasses(t *testing.T, res action.Result, want ...string) {
	t.Helper()
	got := classes(res)
	if len(got) != len(want) {
		t.Fatalf("want classes %v, got %v\n--- transcript ---\n%s", want, got, res.Output)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("want classes %v, got %v\n--- transcript ---\n%s", want, got, res.Output)
		}
	}
	for _, f := range res.Findings {
		if !f.Validated {
			t.Errorf("finding %s is not Validated", f.ID)
		}
		if f.Evidence == "" || !strings.Contains(f.Evidence, "raw probe") {
			t.Errorf("finding %s carries no raw-probe evidence: %q", f.ID, f.Evidence)
		}
		if !strings.Contains(f.Repro, "nc ") {
			t.Errorf("finding %s has no reproducible command: %q", f.ID, f.Repro)
		}
	}
}

// ------------------------------------------------------------ the real classes

func TestCLTEPairIsFoundAndNamedCorrectly(t *testing.T) {
	// Front frames on Content-Length, back-end on Transfer-Encoding (strict, so
	// the obfuscated spellings change nothing here).
	target := startPair(t, policy{}, policy{te: strictTE})
	res := run(t, target, fastParams(nil))
	wantClasses(t, res, "CL.TE")
	if !strings.Contains(res.Findings[0].Description, "Content-Length: 4") {
		t.Errorf("description should quote the framing headers actually sent: %q", res.Findings[0].Description)
	}
}

func TestTECLPairIsFoundAndNotMislabelledAsCLTE(t *testing.T) {
	// The reverse pair. This is the case the textbook probe body gets wrong: a
	// TE-honouring front-end hangs on an INCOMPLETE chunked body, which would be
	// reported as CL.TE. With a complete body it answers, and only the TE.CL
	// probe hangs.
	target := startPair(t, policy{te: strictTE}, policy{})
	res := run(t, target, fastParams(nil))
	wantClasses(t, res, "TE.CL")
}

func TestTETEObfuscationFoundWhenOnlyTheBackEndIsLenient(t *testing.T) {
	target := startPair(t, policy{te: strictTE}, policy{te: lenientTE})
	res := run(t, target, fastParams(nil))
	wantClasses(t, res, "TE.TE")
	if !strings.Contains(res.Findings[0].Description, "Transfer-Encoding") {
		t.Errorf("TE.TE finding should quote the obfuscated header: %q", res.Findings[0].Description)
	}
}

func TestTETEObfuscationFoundWhenOnlyTheFrontEndIsLenient(t *testing.T) {
	// The other direction of the same class: the front-end honours the
	// obfuscated header and the back-end falls back to Content-Length.
	target := startPair(t, policy{te: lenientTE}, policy{te: strictTE})
	res := run(t, target, fastParams(nil))
	wantClasses(t, res, "TE.TE")
}

// ------------------------------------------------------------------- the decoys

func TestSingleHopTEServerIsNotReported(t *testing.T) {
	// ONE server, no proxy, honouring Transfer-Encoding leniently: there is no
	// second hop, so there is no desync. This test fails with the probe body
	// that ends in a bare "X", which is exactly why this adapter does not use it.
	res := run(t, startSingle(t, policy{te: lenientTE}), fastParams(nil))
	wantClasses(t, res)
	if !strings.Contains(res.Output, "no request-smuggling desync proven") {
		t.Errorf("a clean target should say so in the output: %q", res.Output)
	}
}

func TestUniformlySlowEndpointIsNotReported(t *testing.T) {
	// A consistent hop pair that is simply slow. A naive timing probe reports a
	// desync here; the ratio term and the control refuse it.
	target := startPair(t, policy{}, policy{delay: 150 * time.Millisecond})
	res := run(t, target, fastParams(nil))
	wantClasses(t, res)
}

func TestStallingWAFIsRefusedByTheDisambiguatedControl(t *testing.T) {
	// A front-end that silently stalls any body containing a CRLF. The ambiguous
	// probe hangs — and so does the identical body with the ambiguity removed,
	// which is what tells the rule this is the endpoint and not the framing.
	target := startPair(t, policy{stallCRLF: true}, policy{})
	res := run(t, target, fastParams(nil))
	wantClasses(t, res)
	if !strings.Contains(res.Output, "ambiguity removed also took") {
		t.Errorf("the refusal and its measurement should be in the transcript: %q", res.Output)
	}
}

func TestConformantRejectionOfBothHeadersIsNotReported(t *testing.T) {
	// A front-end that refuses requests carrying both framing headers is doing
	// the right thing. It must not be a finding.
	target := startPair(t, policy{rejectBoth: true}, policy{te: lenientTE})
	res := run(t, target, fastParams(nil))
	wantClasses(t, res)
}

func TestUnreachableTargetIsNotAFinding(t *testing.T) {
	// A closed port is a statement about the invocation, not about the target's
	// framing, so it belongs in Output and never in Findings.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	res := run(t, "http://"+addr, fastParams(nil))
	wantClasses(t, res)
	if !strings.Contains(res.Output, "no well-formed baseline answered") {
		t.Errorf("want the reachability refusal in the output: %q", res.Output)
	}
}

// ------------------------------------------------------- the gate and the rule

func TestBaselineModeSendsNoAmbiguousFramingAndNeedsNoApproval(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(c)
				lines, _, err := readHeaderLines(br)
				if err != nil {
					return
				}
				mu.Lock()
				seen = append(seen, strings.Join(lines, "\n"))
				mu.Unlock()
				if n, ok := headerInt(lines, "content-length"); ok && n > 0 {
					_, _ = io.ReadFull(br, make([]byte, n))
				}
				reply(c, "200 OK", "ok\n")
			}(c)
		}
	}()

	tl := New()
	if tl.NeedsApproval(map[string]string{"mode": "baseline"}) {
		t.Error("baseline mode is self-contained and must not require approval")
	}
	if !tl.NeedsApproval(nil) {
		t.Error("a probing run MUST require approval: it can affect other users of the target")
	}
	if !tl.NeedsApproval(map[string]string{"mode": "full"}) {
		t.Error("any mode other than baseline must require approval")
	}

	res := run(t, "http://"+ln.Addr().String(), fastParams(map[string]string{"mode": "baseline"}))
	wantClasses(t, res)
	mu.Lock()
	defer mu.Unlock()
	if len(seen) == 0 {
		t.Fatal("baseline mode sent nothing at all")
	}
	for _, h := range seen {
		if strings.Contains(strings.ToLower(h), "transfer-encoding") {
			t.Fatalf("baseline mode sent an ambiguous request:\n%s", h)
		}
	}
}

func TestCategoryAndRiskAreTheHonestOnes(t *testing.T) {
	tl := New()
	// Exploit, not scan. The probe writes bytes into a connection the front-end
	// pools across clients, so its side effect lands on other users of the
	// target. An engagement contracted for non-intrusive scanning must not admit
	// it on the strength of the category axis alone.
	if got := tl.Category(); got != action.CategoryExploit {
		t.Errorf("category = %v, want exploit: the probe has a production side effect on third parties", got)
	}
	if got := tl.Category(); got == action.CategoryDoS {
		t.Errorf("category = %v: nothing here floods or exhausts; dos would overstate it", got)
	}
	if got := tl.MaxRisk(); got != action.RiskHigh {
		t.Errorf("MaxRisk = %v, want high: the probe can affect other users of the target", got)
	}
	if tl.Name() != "reqsmuggle" {
		t.Errorf("name = %q", tl.Name())
	}
}

func TestDecideRefusesEveryAmbiguousCase(t *testing.T) {
	const required = time.Second
	const ceiling = 300 * time.Millisecond
	hang := exchange{timedOut: true, elapsed: 2 * time.Second}
	fast := exchange{elapsed: 10 * time.Millisecond, firstLine: "HTTP/1.1 200 OK"}

	cases := []struct {
		name string
		obs  observation
		want bool
		says string
	}{
		{"nothing sent", observation{}, false, "no probe was sent"},
		{"probe answered", observation{trials: []exchange{fast}}, false, "agrees on where the body ends"},
		{"second trial answered", observation{trials: []exchange{hang, fast}}, false, "trial 2 answered"},
		{"transport error", observation{trials: []exchange{{err: io.ErrUnexpectedEOF}}}, false, "not a desync"},
		{"control also hung", observation{trials: []exchange{hang, hang}, ran: true,
			control: hang, aligned: fast, recheck: fast}, false, "ambiguity removed also took"},
		{"aligned control also hung", observation{trials: []exchange{hang, hang}, ran: true,
			control: fast, aligned: hang, recheck: fast}, false, "follows the HEADER"},
		{"aligned control failed", observation{trials: []exchange{hang, hang}, ran: true,
			control: fast, aligned: exchange{err: io.ErrUnexpectedEOF}, recheck: fast}, false,
			"aligned control failed at the transport"},
		{"server degraded", observation{trials: []exchange{hang, hang}, ran: true,
			control: fast, aligned: fast, recheck: exchange{elapsed: time.Second}}, false, "server was degrading"},
		{"confirmed", observation{trials: []exchange{hang, hang}, ran: true,
			control: fast, aligned: fast, recheck: fast}, true, "CONFIRMED"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := decide(required, ceiling, c.obs)
			if d.confirmed != c.want {
				t.Fatalf("confirmed = %v, want %v (%s)", d.confirmed, c.want, d.reason)
			}
			if !strings.Contains(d.reason, c.says) {
				t.Fatalf("reason %q does not explain itself with %q", d.reason, c.says)
			}
		})
	}
}

func TestRequiredHangUsesWhicheverTermIsStricter(t *testing.T) {
	if got := requiredHang(2*time.Millisecond, 400*time.Millisecond); got != 402*time.Millisecond {
		t.Errorf("fast target: got %s, want the absolute floor to dominate", got)
	}
	if got := requiredHang(time.Second, 400*time.Millisecond); got != 3*time.Second {
		t.Errorf("slow target: got %s, want the ratio to dominate", got)
	}
}

func TestProbeBodiesAreCompleteUnderTheirOwnEncoding(t *testing.T) {
	// The single-hop-safety property, asserted directly: each ambiguous body
	// must be a COMPLETE chunked message, and the Content-Length we declare must
	// cut it short. If someone "simplifies" these constants back to the textbook
	// bare-X form, this fails before the integration tests do.
	for _, c := range []struct {
		name string
		body string
		cl   int
	}{{"CL.TE", bodyCLTE, clCLTE}, {"TE.CL", bodyTECL, clTECL}} {
		br := bufio.NewReader(strings.NewReader(c.body))
		consumed, err := readChunkedRaw(br)
		if err != nil {
			t.Errorf("%s body is not a complete chunked message, so a lone TE server would hang on it: %v",
				c.name, err)
			continue
		}
		// The two framings must disagree about this body's length — that
		// disagreement IS the probe. And each framing must be satisfiable on its
		// own, so neither a lone CL server nor a lone TE server can hang.
		if len(consumed) == c.cl {
			t.Errorf("%s: both framings read %d bytes, so the probe is not ambiguous at all", c.name, c.cl)
		}
		if c.cl > len(c.body) {
			t.Errorf("%s: Content-Length %d exceeds the body (%d bytes), which hangs a lone CL server",
				c.name, c.cl, len(c.body))
		}
	}
	if !strings.Contains(ambiguous(mustURL(t, "http://127.0.0.1:1"), "/", variants()[0]), "Transfer-Encoding: chunked") {
		t.Error("the CL.TE probe must actually carry a Transfer-Encoding header")
	}
	if strings.Contains(disambiguated(mustURL(t, "http://127.0.0.1:1"), "/", variants()[0]), "Transfer-Encoding") {
		t.Error("control A must carry NO Transfer-Encoding header; that is what makes it a control")
	}
}

func TestAlignedControlKeepsTheHeaderAndCannotDesync(t *testing.T) {
	// Control B's two properties, asserted directly, because the whole
	// middlebox-vs-desync discrimination rests on them. (1) It carries the
	// variant's Transfer-Encoding header line byte for byte, obfuscated spelling
	// included — a control that normalised the spelling would not be dropped by a
	// WAF rule keyed on the obfuscation, and would clear a false positive it
	// should refuse. (2) Both framings read exactly the same bytes, so no hop can
	// be left waiting and no hop pair can desync on it however badly they
	// disagree; a control that could itself desync would refuse true positives.
	u := mustURL(t, "http://127.0.0.1:1")
	for _, v := range variants() {
		raw := aligned(u, "/", v)
		for _, line := range strings.Split(v.header, "\r\n") {
			if !strings.Contains(raw, line+"\r\n") {
				t.Errorf("aligned control dropped or rewrote the header line %q:\n%s", line, raw)
			}
		}
		if !strings.Contains(raw, "Content-Length: "+strconv.Itoa(clAligned)+"\r\n") {
			t.Errorf("aligned control must declare the true length %d:\n%s", clAligned, raw)
		}
		if !strings.HasSuffix(raw, bodyAligned) {
			t.Errorf("aligned control must end with the aligned body:\n%s", raw)
		}
	}
	// The body is a complete chunked message AND exactly clAligned bytes long,
	// which is what makes the two framings agree.
	consumed, err := readChunkedRaw(bufio.NewReader(strings.NewReader(bodyAligned)))
	if err != nil {
		t.Fatalf("the aligned body is not a complete chunked message, so a TE hop would hang on it: %v", err)
	}
	if len(consumed) != clAligned || len(bodyAligned) != clAligned {
		t.Fatalf("the two framings disagree about the aligned body: chunked reads %d, Content-Length declares %d, "+
			"the body is %d bytes — this control could itself desync",
			len(consumed), clAligned, len(bodyAligned))
	}
}

func TestBadParamsAreReportedNotGuessed(t *testing.T) {
	res, err := New().Execute(context.Background(), action.Action{
		ID: "a1", Target: "http://127.0.0.1:1", Params: map[string]string{"trials": "99"}})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if res.Err == "" || len(res.Findings) != 0 {
		t.Fatalf("want a param error and no findings, got err=%q findings=%d", res.Err, len(res.Findings))
	}
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return u
}
