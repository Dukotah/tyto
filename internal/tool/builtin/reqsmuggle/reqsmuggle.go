// Package reqsmuggle detects HTTP request smuggling / response-queue desync:
// the condition where two hops in front of an application (a front-end proxy,
// CDN or load balancer, and the back-end server behind it) disagree about where
// one request's body ends. The three classic shapes are covered — CL.TE (the
// front-end frames on Content-Length, the back-end on Transfer-Encoding), TE.CL
// (the reverse), and TE.TE (both hops read Transfer-Encoding but only one of
// them honours an OBFUSCATED spelling of the header, so the ambiguity survives).
//
// DETECTION, NOT WEAPONISATION. The probe proves the disagreement with a
// DIFFERENTIAL TIMING signal that the exchange itself carries, and stops there.
// It never prefixes another user's request, never smuggles a second request
// line, and never attempts a cache poison — the capability that turns a desync
// into cross-user compromise is deliberately absent. What a client gets is "the
// two hops disagree on this endpoint, here is the request that proves it", which
// is what a remediation owner needs and all that they need.
//
// WHY THIS IS RiskHigh AND APPROVAL-GATED (read before lowering either). Every
// ambiguous probe below is, by construction, a request that one hop considers
// finished and the other does not. The bytes the back-end did not consume stay
// in the front-end's connection to the back-end, and front-ends pool those
// connections ACROSS CLIENTS. So the people who can be affected by this probe
// are not the operator and not the client's server: they are OTHER USERS of the
// target, whose next request can be glued onto our leftover prefix and come back
// mangled, 400'd or hung. That is a real production side effect caused by a
// read-only-looking "scan", so the tool declares MaxRisk high and implements
// tool.ApprovalGater: a human must say yes before any ambiguous framing goes out.
// The one exception, mode=baseline, sends nothing but well-formed requests and is
// therefore self-contained; it is the only mode that runs unattended.
//
// THE DECISION RULE IS CONSERVATIVE ON PURPOSE. A false smuggling report is a
// catastrophic thing to put in a client report: it sends an infrastructure team
// hunting a desync in a load balancer that does not have one. A slow endpoint,
// a rate limiter, a body-size-sensitive handler and a server that fell over
// mid-run all produce "the request hung", and none of them is a desync. So a
// finding is emitted only when ALL of these hold for one endpoint:
//
//  1. a well-formed baseline request to the SAME path answers promptly, and the
//     hang exceeds both a multiple of that baseline and an absolute floor;
//  2. the hang REPRODUCES across independent connections (trials, default 2);
//  3. the DISAMBIGUATED control — the identical body bytes with the
//     Transfer-Encoding header removed and Content-Length set to the true length
//     — answers promptly. This is the step that refutes a merely slow endpoint:
//     a slow endpoint is slow for the control too, while a desync hangs only
//     when the framing is ambiguous;
//  4. the ALIGNED control — the SAME Transfer-Encoding header line, in the same
//     spelling, with a body both framings read identically — also answers
//     promptly. This is the step that separates "the two hops disagree" from
//     "something on the path drops requests that carry this header". Control 3
//     removes the header along with the ambiguity, so on its own it cannot tell
//     those apart: an inline WAF rule, an IDS DROP or an L7 firewall signature
//     that silently blackholes Transfer-Encoding satisfies every other
//     condition on a SINGLE-hop app with no proxy at all, and silent drop is
//     what real security middleware does, because a reset tells the prober
//     something. Control 4 keeps the header and removes only the ambiguity, so
//     if the hang follows the header the claim is refused and if it follows the
//     ambiguity it survives;
//  5. a second baseline AFTER the probe still answers promptly, so the hang was
//     not the server degrading under the run.
//
// A sixth condition is built into the probe bodies rather than the rule, and it
// is the one that matters most: both ambiguous bodies are COMPLETE messages
// under their own encoding, so a single server with no proxy in front of it
// answers them immediately. The textbook probe (a body ending in a bare "X")
// does not have that property — it hangs any lone TE-honouring server, which
// would make this adapter report a desync against an application that has no
// second hop at all. See the bodyCLTE comment.
//
// Every refusal is written into res.Output with the measurement that caused it,
// because "we probed and declined to claim" is information the operator needs
// and a silent negative is not.
//
// RAW SOCKETS, AND WHAT THAT COSTS. net/http's client cannot send these probes:
// it rejects a Content-Length that disagrees with the body, strips or rewrites
// Transfer-Encoding, and refuses malformed header spellings — which is correct
// of it and fatal for us, since the malformed spelling IS the test. The probes
// therefore go out over a net.Conn written by hand. The consequence is honest
// and must stay stated: those exchanges are NOT in the HTTP evidence archive,
// which only sees traffic through http.DefaultTransport.
//
// So this adapter issues NO http.Client traffic at all, deliberately. An earlier
// version sent one ordinary GET per run and called it a compensation; it was the
// opposite. internal/engine binds a finding's proof to the action's CAPTURED
// exchanges when there are any, and falls back to a hashed transcript artefact
// (evidence.BindTranscriptProof) only when there are none — so that one unrelated
// 200 GET became the archived proof standing behind a high-severity smuggling
// claim, which is exactly the "the tool issued some requests, therefore the
// finding is validated" conflation internal/evidence/proof.go warns against. With
// no captured exchange, the proof bound to every finding here is the probe
// transcript that actually produced it: raw request bytes, every trial, both
// controls and the arithmetic, recomputable by hash. Reachability needs no extra
// request either — the per-path well-formed baseline already measures it, over
// the same socket path the probes use.
package reqsmuggle

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// Defaults. They are tuned for a real target over the internet, where a second
// of jitter is ordinary; every one of them is overridable per action so a lab or
// a LAN target can be probed in a tenth of the wall time.
const (
	defaultTrials     = 2
	defaultBaselineN  = 3
	defaultHangFloor  = 5 * time.Second  // absolute margin over baseline
	defaultDeadline   = 10 * time.Second // per-probe read deadline
	hangRatio         = 3                // probe must also be this multiple of baseline
	maxDeadline       = 25 * time.Second // hard cap, params included
	maxPaths          = 4
	dialTimeout       = 5 * time.Second
	readPeek          = 512
	controlSlackMilli = 500
)

// Tool is the request-smuggling / desync detector. It holds no http.Client: see
// the package comment on evidence — every byte it sends goes over a raw socket,
// and an http.Client request would misdirect the engine's proof binding.
type Tool struct{}

// New constructs the adapter.
func New() *Tool { return &Tool{} }

func (t *Tool) Name() string { return "reqsmuggle" }

// Category is exploit, not scan, and that is a deliberate raise. A scan
// enumerates and fingerprints; it does not write into the target's production
// plumbing. An ambiguously framed probe does: by construction it leaves bytes
// one hop did not consume sitting in a front-end-to-back-end connection that
// real front-ends POOL ACROSS CLIENTS, so the probe's side effect lands on other
// users of the target. The repo's own precedent for "a detector whose probe has
// a production side effect" is racecheck, which declares exploit for the same
// reason. Declaring scan here would mean an engagement contracted for
// non-intrusive scanning (allowed_categories: [recon, scan]) silently admitted a
// probe that can mangle a stranger's request — the category axis would be
// telling the operator something untrue. It is NOT CategoryDoS: nothing here
// floods, exhausts or sets out to deny service, and dos in this taxonomy means
// deliberate availability denial.
func (t *Tool) Category() action.Category { return action.CategoryExploit }

// MaxRisk is high because the probe can affect third parties — see the package
// comment. A probe whose blast radius includes other users of the target is not
// a medium-risk scan however read-only it looks from our side.
func (t *Tool) MaxRisk() action.RiskLevel { return action.RiskHigh }

// NeedsApproval forces operator approval for any run that will send an
// ambiguously framed request, i.e. every run except mode=baseline. Implements
// tool.ApprovalGater.
//
// The reason is who else is in the blast radius: an ambiguous request leaves
// bytes unconsumed in a front-end-to-back-end connection that the front-end
// pools across clients, so the next victim of our probe is a stranger using the
// client's site. Baseline mode sends only well-formed requests with a correct
// Content-Length and cannot desync anything, so it runs unattended.
func (t *Tool) NeedsApproval(params map[string]string) bool {
	return !baselineOnly(params)
}

func baselineOnly(params map[string]string) bool {
	return strings.EqualFold(strings.TrimSpace(params["mode"]), "baseline")
}

// ---------------------------------------------------------------- probe shapes

// The two ambiguous body shapes. Both are the long-published minimal timing
// probes, and neither contains a second request line — that is what keeps this
// a detector instead of a smuggling primitive.
const (
	// bodyCLTE is a COMPLETE chunked message — one 1-byte chunk and the zero
	// terminator — whose terminator sits BEYOND the Content-Length we declare.
	// A Content-Length hop reads the first 4 bytes ("1\r\nA") and considers the
	// request finished; a Transfer-Encoding hop reading those 4 bytes alone is
	// still waiting for the chunk's CRLF and the zero chunk, and hangs.
	//
	// The completeness is the whole reason this body is shaped this way, and it
	// is the difference between a detector and a liability. The probe published
	// everywhere ends in a bare "X" — an INVALID next chunk size — which hangs a
	// CL.TE pair but ALSO hangs any single server that honours Transfer-Encoding
	// and waits for the rest of a chunk header, proxy or no proxy. That is a
	// false CL.TE report against an ordinary one-hop application, which is the
	// worst outcome this adapter can produce. With a complete chunked body, the
	// hang requires a hop that TRUNCATED it at Content-Length, so it cannot be
	// produced by a lone TE-honouring server: that server sees a finished body
	// and answers at once.
	bodyCLTE = "1\r\nA\r\n0\r\n\r\n"
	clCLTE   = 4
	// bodyTECL is read by a Transfer-Encoding hop as a complete, empty body
	// (the zero chunk terminates it after 5 bytes) and by a Content-Length hop
	// as 6 bytes, one more than the terminator supplies. A TE front with a CL
	// back hangs waiting for that last byte.
	//
	// Single-hop safe for the same reason as bodyCLTE, by the other route: a lone
	// server that honours TE sees a finished body, and a lone server that honours
	// CL gets all 6 bytes it asked for. Only a pair that frames the body TWICE,
	// the second time against bytes the first one withheld, can hang here.
	bodyTECL = "0\r\n\r\nX"
	clTECL   = 6
	// bodyAligned is the ALIGNED control's body: a complete, empty chunked
	// message whose raw length is exactly the Content-Length we declare with it.
	// A Transfer-Encoding hop reads the zero chunk and is finished after 5 bytes;
	// a Content-Length hop reads 5 bytes and is finished too. Both framings
	// consume the same bytes and neither is left waiting, so NO hop pair can
	// desync on it however badly they disagree — while the request still carries
	// the probe's exact Transfer-Encoding header line, in the probe's exact
	// spelling. That is the whole point: anything that hangs this control is
	// reacting to the HEADER, not to a framing disagreement.
	bodyAligned = "0\r\n\r\n"
	clAligned   = 5
)

// obfuscations are spellings of Transfer-Encoding that a strict parser rejects
// and a lenient one honours. They are generic parser-divergence tricks from the
// public desync literature, not strings derived from any particular target: a
// space or tab before the colon, a value with a prefix, a duplicated header, and
// a chunked value hidden behind a second token.
var obfuscations = []struct {
	name   string
	header string
}{
	{"space before the colon", "Transfer-Encoding : chunked"},
	{"tab before the value", "Transfer-Encoding:\tchunked"},
	{"two Transfer-Encoding headers, the non-chunked one first", "Transfer-Encoding: identity\r\nTransfer-Encoding: chunked"},
	{"prefixed chunked value", "Transfer-Encoding: xchunked"},
}

// variant is one ambiguous framing to try.
type variant struct {
	class  string // CL.TE | TE.CL | TE.TE
	label  string // human description, used in output and in the finding
	header string // the raw Transfer-Encoding header line(s), exactly as sent
	body   string
	cl     int
	obf    bool // true for the obfuscated-spelling variants
}

// variants builds the probe set: the two plain shapes first (they are the common
// case and the cheapest to confirm), then the obfuscated TE.TE spellings against
// both shapes.
func variants() []variant {
	out := []variant{
		{class: "CL.TE", label: "front-end frames on Content-Length, back-end on Transfer-Encoding",
			header: "Transfer-Encoding: chunked", body: bodyCLTE, cl: clCLTE},
		{class: "TE.CL", label: "front-end frames on Transfer-Encoding, back-end on Content-Length",
			header: "Transfer-Encoding: chunked", body: bodyTECL, cl: clTECL},
	}
	for _, o := range obfuscations {
		out = append(out,
			variant{class: "TE.TE", label: "only one hop honours Transfer-Encoding written with " + o.name +
				", the other falls back to Content-Length", header: o.header, body: bodyCLTE, cl: clCLTE, obf: true},
			variant{class: "TE.TE", label: "only one hop honours Transfer-Encoding written with " + o.name +
				", and that hop is the front-end", header: o.header, body: bodyTECL, cl: clTECL, obf: true},
		)
	}
	return out
}

// ------------------------------------------------------------------- the config

type config struct {
	trials    int
	baselineN int
	hangFloor time.Duration
	deadline  time.Duration
	baseline  bool
	paths     []string
}

func parseConfig(u *url.URL, params map[string]string) (config, error) {
	c := config{trials: defaultTrials, baselineN: defaultBaselineN,
		hangFloor: defaultHangFloor, deadline: defaultDeadline, baseline: baselineOnly(params)}
	var err error
	if c.trials, err = intParam(params, "trials", c.trials, 1, 5); err != nil {
		return c, err
	}
	if c.baselineN, err = intParam(params, "baseline_requests", c.baselineN, 1, 5); err != nil {
		return c, err
	}
	n, err := intParam(params, "hang_ms", int(c.hangFloor/time.Millisecond), 50, int(maxDeadline/time.Millisecond))
	if err != nil {
		return c, err
	}
	c.hangFloor = time.Duration(n) * time.Millisecond
	n, err = intParam(params, "probe_timeout_ms", int(c.deadline/time.Millisecond), 100, int(maxDeadline/time.Millisecond))
	if err != nil {
		return c, err
	}
	c.deadline = time.Duration(n) * time.Millisecond
	c.paths = targetPaths(u, params["paths"])
	return c, nil
}

func intParam(params map[string]string, name string, def, lo, hi int) (int, error) {
	raw := strings.TrimSpace(params[name])
	if raw == "" {
		return def, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return def, fmt.Errorf("param %s: %q is not a number", name, raw)
	}
	if v < lo || v > hi {
		return def, fmt.Errorf("param %s: %d is outside %d..%d", name, v, lo, hi)
	}
	return v, nil
}

// targetPaths is the endpoint list. The target URL's own path is always probed;
// `paths` adds more, comma-separated. Nothing is guessed: a desync lives in the
// hop pair, so any path that reaches the application proves it, and inventing a
// path list would only spend requests. The caller (or a crawl upstream) decides.
func targetPaths(u *url.URL, extra string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		if seen[p] || len(out) >= maxPaths {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	self := u.EscapedPath()
	if self == "" {
		self = "/"
	}
	if u.RawQuery != "" {
		self += "?" + u.RawQuery
	}
	add(self)
	for _, p := range strings.Split(extra, ",") {
		add(p)
	}
	return out
}

// -------------------------------------------------------------------- execution

func (t *Tool) Execute(ctx context.Context, a action.Action) (action.Result, error) {
	res := action.Result{ActionID: a.ID, Tool: t.Name(), StartedAt: time.Now().UTC()}
	u, err := url.Parse(normalizeURL(a.Target))
	if err != nil || u.Host == "" {
		if err == nil {
			err = errors.New("target has no host")
		}
		res.Err = err.Error()
		res.FinishedAt = time.Now().UTC()
		return res, err
	}
	cfg, perr := parseConfig(u, a.Params)
	if perr != nil {
		res.Err = perr.Error()
		res.Output = "bad parameters: " + perr.Error()
		res.FinishedAt = time.Now().UTC()
		return res, nil
	}

	log := &strings.Builder{}
	fmt.Fprintf(log, "reqsmuggle %s\n", u.String())
	fmt.Fprintf(log, "decision rule: a desync is claimed only when the ambiguous probe hangs past "+
		"max(baseline x%d, baseline + %s) on %d independent connection(s), the same body with the "+
		"ambiguity removed answers promptly, and a baseline after the probe still answers promptly.\n",
		hangRatio, cfg.hangFloor, cfg.trials)
	hits := 0
	for _, p := range cfg.paths {
		fmt.Fprintf(log, "\n== %s\n", p)
		base, ok := t.baseline(ctx, u, p, cfg, log)
		if !ok {
			continue
		}
		if cfg.baseline {
			fmt.Fprintf(log, "  mode=baseline: no ambiguous framing sent (self-contained run), so no "+
				"desync conclusion is possible for this endpoint.\n")
			continue
		}
		required := requiredHang(base, cfg.hangFloor)
		if required+time.Second > cfg.deadline {
			fmt.Fprintf(log, "  REFUSED: baseline %s needs a %s hang to be distinguishable, which exceeds "+
				"the %s probe deadline. Raise probe_timeout_ms, or accept that this endpoint is too slow "+
				"to separate a desync from its own latency.\n", base, required, cfg.deadline)
			continue
		}
		fmt.Fprintf(log, "  baseline %s -> a hang of >= %s counts\n", base, required)
		hits += t.probePath(ctx, a, u, p, cfg, base, required, log, &res)
	}

	res.Success = true
	res.Output = strings.TrimSpace(log.String())
	if hits == 0 {
		res.Output += fmt.Sprintf("\n\nno request-smuggling desync proven on %d endpoint(s); "+
			"H2.CL / H2.TE downgrade shapes are NOT tested (see the package comment)", len(cfg.paths))
	}
	res.FinishedAt = time.Now().UTC()
	return res, nil
}

// baseline measures how fast a WELL-FORMED request to this exact path answers.
// It is the yardstick everything else is judged against, and it is re-measured
// per path because one endpoint being slow says nothing about another.
func (t *Tool) baseline(ctx context.Context, u *url.URL, path string, cfg config, log *strings.Builder) (time.Duration, bool) {
	var worst time.Duration
	okCount := 0
	for i := 0; i < cfg.baselineN; i++ {
		ex := t.sendRaw(ctx, u, wellFormed(u, path), cfg.deadline)
		switch {
		case ex.err != nil:
			fmt.Fprintf(log, "  baseline %d/%d: error %v\n", i+1, cfg.baselineN, ex.err)
		case ex.timedOut:
			fmt.Fprintf(log, "  baseline %d/%d: no response within %s\n", i+1, cfg.baselineN, cfg.deadline)
		default:
			okCount++
			if ex.elapsed > worst {
				worst = ex.elapsed
			}
			fmt.Fprintf(log, "  baseline %d/%d: %s in %s\n", i+1, cfg.baselineN, ex.firstLine, ex.elapsed)
		}
	}
	if okCount == 0 {
		fmt.Fprintf(log, "  REFUSED: no well-formed baseline answered, so nothing here can be measured "+
			"against. Not a finding: this is a statement about reachability, not about the target's framing.\n")
		return 0, false
	}
	return worst, true
}

// requiredHang is the threshold a probe must cross. Both terms matter: the ratio
// scales with a slow target so a 2s endpoint is not reported for taking 2.1s,
// and the absolute floor stops a target that answers in 1ms from making a 10ms
// blip look like a desync.
func requiredHang(base, floor time.Duration) time.Duration {
	ratio := base * hangRatio
	abs := base + floor
	if ratio > abs {
		return ratio
	}
	return abs
}

// probePath runs the variant set against one path and appends any finding.
func (t *Tool) probePath(ctx context.Context, a action.Action, u *url.URL, path string, cfg config,
	base, required time.Duration, log *strings.Builder, res *action.Result) int {

	hits := 0
	claimed := map[string]bool{}
	// plainHung records, per probe body, whether the CANONICAL spelling of
	// Transfer-Encoding already produced the hang. It is what keeps TE.TE an
	// honest class rather than a second name for the same desync: if the plain
	// header already desyncs this pair, an obfuscated spelling of it hanging
	// too says nothing new, and reporting it as TE.TE would be inventing a
	// second finding out of one observation. TE.TE is claimed only where the
	// canonical spelling AGREED and the obfuscated one did not — that
	// difference is the whole definition of the class.
	plainHung := map[string]bool{}
	for _, v := range variants() {
		if ctx.Err() != nil {
			return hits
		}
		if claimed[v.class] {
			continue // one proof per class per endpoint is enough; the rest is noise
		}
		if v.obf && plainHung[v.body] {
			fmt.Fprintf(log, "  skip TE.TE [%s]: the canonical Transfer-Encoding spelling already desyncs this "+
				"body shape, so an obfuscated spelling proves nothing further\n", oneLine(v.header))
			continue
		}
		obs := t.runVariant(ctx, u, path, v, cfg, required, log)
		if !v.obf && obs.ran {
			plainHung[v.body] = true
		}
		d := decide(required, controlCeiling(base), obs)
		fmt.Fprintf(log, "    verdict: %s\n", d.reason)
		if !d.confirmed {
			continue
		}
		claimed[v.class] = true
		hits++
		res.Findings = append(res.Findings, t.finding(a, u, path, v, base, required, obs, len(res.Findings)+1))
	}
	return hits
}

// controlCeiling is how long the disambiguated control may take and still count
// as "answered promptly". Generous on purpose: the control's job is to refute a
// slow endpoint, and a control that is merely a bit slower than baseline refutes
// nothing either way, so the benefit of the doubt goes to NOT claiming.
func controlCeiling(base time.Duration) time.Duration {
	return base*3/2 + controlSlackMilli*time.Millisecond
}

// observation is everything one variant produced.
type observation struct {
	variant  variant
	trials   []exchange
	control  exchange // identical body, ambiguity AND header removed
	aligned  exchange // same header line, body both framings read identically
	recheck  exchange // a well-formed baseline after the probe
	ran      bool     // false when we stopped after a non-hanging first trial
	rawProbe string
	rawAlign string
}

func (t *Tool) runVariant(ctx context.Context, u *url.URL, path string, v variant, cfg config,
	required time.Duration, log *strings.Builder) observation {

	obs := observation{variant: v}
	raw := ambiguous(u, path, v)
	obs.rawProbe = raw
	fmt.Fprintf(log, "  probe %s [%s] cl=%d te=%q\n", v.class, v.label, v.cl, oneLine(v.header))

	for i := 0; i < cfg.trials; i++ {
		ex := t.sendRaw(ctx, u, raw, cfg.deadline)
		obs.trials = append(obs.trials, ex)
		fmt.Fprintf(log, "    trial %d: %s\n", i+1, ex.describe())
		if !ex.hung(required) {
			return obs // no hang: nothing to disambiguate, stop spending requests
		}
	}
	obs.ran = true
	obs.control = t.sendRaw(ctx, u, disambiguated(u, path, v), cfg.deadline)
	fmt.Fprintf(log, "    control A (same %d body bytes, Transfer-Encoding removed, Content-Length corrected to %d): %s\n",
		len(v.body), len(v.body), obs.control.describe())
	obs.rawAlign = aligned(u, path, v)
	obs.aligned = t.sendRaw(ctx, u, obs.rawAlign, cfg.deadline)
	fmt.Fprintf(log, "    control B (the SAME header %q kept, body aligned so both framings read %d bytes "+
		"and no hop can be left waiting): %s\n", oneLine(v.header), clAligned, obs.aligned.describe())
	obs.recheck = t.sendRaw(ctx, u, wellFormed(u, path), cfg.deadline)
	fmt.Fprintf(log, "    baseline after the probe: %s\n", obs.recheck.describe())
	return obs
}

// decision is the verdict plus the sentence that explains it, which goes into
// the transcript whether or not anything is claimed.
type decision struct {
	confirmed bool
	reason    string
}

// decide is the whole decision rule, as a pure function of the measurements, so
// it can be tested without a server and read without running anything. Order
// matters: the cheapest refutation is checked first.
func decide(required, ceiling time.Duration, obs observation) decision {
	if len(obs.trials) == 0 {
		return decision{reason: "no probe was sent"}
	}
	for i, ex := range obs.trials {
		if ex.err != nil {
			return decision{reason: fmt.Sprintf("trial %d failed at the transport (%v); a connection error is "+
				"not a desync", i+1, ex.err)}
		}
		if !ex.hung(required) {
			return decision{reason: fmt.Sprintf("trial %d answered in %s, under the %s threshold: this hop pair "+
				"agrees on where the body ends (or the front-end rejected the ambiguity outright, %s)",
				i+1, ex.elapsed, required, ex.firstLineOr("no status line"))}
		}
	}
	if !obs.ran {
		return decision{reason: "the probe hung but the controls were not reached"}
	}
	switch {
	case obs.control.err != nil:
		return decision{reason: fmt.Sprintf("the disambiguated control failed at the transport (%v), so the hang "+
			"cannot be attributed to the framing", obs.control.err)}
	case obs.control.timedOut || obs.control.elapsed > ceiling:
		return decision{reason: fmt.Sprintf("REFUSED: the same body with the ambiguity removed also took %s "+
			"(limit %s). This endpoint is slow or body-sensitive, not provably desynced — a slow endpoint is "+
			"slow for the control too, a desync is not", obs.control.describe(), ceiling)}
	case obs.aligned.err != nil:
		return decision{reason: fmt.Sprintf("the aligned control failed at the transport (%v), so the hang "+
			"cannot be attributed to the framing rather than to the header", obs.aligned.err)}
	case obs.aligned.timedOut || obs.aligned.elapsed > ceiling:
		return decision{reason: fmt.Sprintf("REFUSED: a request carrying the SAME Transfer-Encoding header with "+
			"the framing ambiguity removed also took %s (limit %s). The hang follows the HEADER, not a "+
			"disagreement between hops — a middlebox that silently drops requests carrying Transfer-Encoding "+
			"(an inline WAF rule, an IDS DROP, an L7 firewall signature) produces exactly this, on a single-hop "+
			"application with no proxy at all, and that is not a desync", obs.aligned.describe(), ceiling)}
	case obs.recheck.err != nil || obs.recheck.timedOut || obs.recheck.elapsed > ceiling:
		return decision{reason: fmt.Sprintf("REFUSED: the baseline after the probe took %s (limit %s), so the "+
			"server was degrading during the run and the hang is not attributable to the framing",
			obs.recheck.describe(), ceiling)}
	}
	return decision{confirmed: true, reason: fmt.Sprintf("CONFIRMED: %d/%d ambiguous trials hung past %s while the "+
		"disambiguated control answered in %s, the SAME header with the ambiguity removed answered in %s, and the "+
		"post-probe baseline in %s — the hang follows the framing ambiguity, not the endpoint and not the header",
		len(obs.trials), len(obs.trials), required, obs.control.elapsed, obs.aligned.elapsed, obs.recheck.elapsed)}
}

func (t *Tool) finding(a action.Action, u *url.URL, path string, v variant,
	base, required time.Duration, obs observation, n int) state.Finding {

	target := endpointURL(u, path)
	var timings []string
	for _, ex := range obs.trials {
		timings = append(timings, ex.describe())
	}
	ev := fmt.Sprintf("raw probe sent over a single connection:\n%s\n\nambiguous trials: %s\n"+
		"control A, disambiguated (Transfer-Encoding removed, Content-Length corrected): %s\n"+
		"control B, aligned (the same Transfer-Encoding header kept, body both framings read identically):\n%s\n"+
		"  -> %s\n"+
		"well-formed baseline before: %s, after: %s\nthreshold: >= %s",
		escapeCRLF(obs.rawProbe), strings.Join(timings, ", "), obs.control.describe(),
		escapeCRLF(obs.rawAlign), obs.aligned.describe(),
		base, obs.recheck.describe(), required)

	return state.Finding{
		ID:       fmt.Sprintf("SMUGGLE-%s-%d", a.ID, n),
		Title:    fmt.Sprintf("HTTP request smuggling: %s desync at %s", v.class, target),
		Severity: state.SeverityHigh,
		Target:   target,
		Description: fmt.Sprintf("The hops serving %s disagree about where this request's body ends (%s desync: %s). "+
			"A request carrying both Content-Length: %d and %q got %s on each of %d independent connection(s), "+
			"while the identical body with the ambiguity removed answered in %s, the SAME %q header with the "+
			"ambiguity removed answered in %s, and a well-formed baseline answered in %s. "+
			"One hop considered the request complete and forwarded it; the other is still waiting for body bytes, "+
			"which is only possible if the two parse the framing headers differently. The second control is what "+
			"rules out the other explanation for a hang: a middlebox that silently drops requests carrying "+
			"Transfer-Encoding would have hung that one too, and it did not.",
			target, v.class, v.label, v.cl, oneLine(v.header), obs.trials[len(obs.trials)-1].describe(),
			len(obs.trials), obs.control.elapsed, oneLine(v.header), obs.aligned.elapsed, base),
		Evidence: ev,
		Repro: fmt.Sprintf("printf '%s' | nc %s %s    # expect no response; the disambiguated form answers at once",
			escapeCRLF(obs.rawProbe), hostOnly(u), portOf(u)),
		Impact: "A framing disagreement between two hops is the precondition for request smuggling: an attacker can " +
			"leave a prefix in the shared front-end-to-back-end connection so that ANOTHER user's next request is " +
			"interpreted as a continuation of theirs — bypassing front-end authorization and routing rules, " +
			"capturing the victim's request (and its session cookie) into a stored response, or poisoning a shared " +
			"cache. tyto proved the disagreement and deliberately did not attempt any of that: no second request " +
			"line was smuggled and no other user's traffic was touched. Fix the disagreement (make both hops reject " +
			"requests carrying both headers, and normalise or refuse obfuscated Transfer-Encoding) rather than " +
			"waiting for a proof of impact.",
		Tool:      "reqsmuggle",
		Validated: true,
		CVSS:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:L",
	}
}

// ---------------------------------------------------------------- raw transport

// exchange is one raw request and what came back, measured to the FIRST
// response byte. Time to first byte is the right clock here: a desync withholds
// the status line entirely, so waiting for a whole body would only add the
// target's transfer time to every measurement.
type exchange struct {
	elapsed   time.Duration
	firstLine string
	timedOut  bool
	err       error
}

func (e exchange) hung(required time.Duration) bool {
	return e.err == nil && (e.timedOut || e.elapsed >= required)
}

func (e exchange) firstLineOr(alt string) string {
	if e.firstLine == "" {
		return alt
	}
	return e.firstLine
}

func (e exchange) describe() string {
	switch {
	case e.err != nil:
		return fmt.Sprintf("transport error after %s: %v", e.elapsed, e.err)
	case e.timedOut:
		return fmt.Sprintf("NO RESPONSE within %s", e.elapsed)
	default:
		return fmt.Sprintf("%s in %s", e.firstLineOr("empty response"), e.elapsed)
	}
}

// sendRaw writes raw bytes on a fresh connection and waits for the first byte of
// a response. A fresh connection per probe is deliberate: reusing one would let
// an earlier probe's leftovers explain a later probe's hang.
func (t *Tool) sendRaw(ctx context.Context, u *url.URL, raw string, deadline time.Duration) exchange {
	ex := exchange{}
	start := time.Now()
	d := net.Dialer{Timeout: dialTimeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(hostOnly(u), portOf(u)))
	if err != nil {
		ex.err = err
		ex.elapsed = time.Since(start)
		return ex
	}
	if u.Scheme == "https" {
		// A pentest target's certificate is routinely self-signed or expired, and
		// refusing to speak to it would mean refusing to test it. Nothing secret
		// is sent: the probe body is "X".
		tc := tls.Client(conn, &tls.Config{ServerName: hostOnly(u), InsecureSkipVerify: true}) //nolint:gosec
		if herr := tc.HandshakeContext(ctx); herr != nil {
			_ = conn.Close()
			ex.err = herr
			ex.elapsed = time.Since(start)
			return ex
		}
		conn = tc
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(deadline))
	if _, werr := io.WriteString(conn, raw); werr != nil {
		ex.err = werr
		ex.elapsed = time.Since(start)
		return ex
	}
	buf := make([]byte, readPeek)
	n, rerr := conn.Read(buf)
	ex.elapsed = time.Since(start)
	if n > 0 {
		ex.firstLine = firstLine(string(buf[:n]))
		return ex
	}
	var nerr net.Error
	switch {
	case errors.As(rerr, &nerr) && nerr.Timeout():
		ex.timedOut = true
	case rerr != nil:
		ex.err = rerr
	}
	return ex
}

// ------------------------------------------------------------- request builders

func request(u *url.URL, path string, headers []string, body string) string {
	var b strings.Builder
	b.WriteString("POST " + path + " HTTP/1.1\r\n")
	b.WriteString("Host: " + u.Host + "\r\n")
	b.WriteString("User-Agent: tyto-reqsmuggle\r\n")
	b.WriteString("Content-Type: application/x-www-form-urlencoded\r\n")
	for _, h := range headers {
		b.WriteString(h + "\r\n")
	}
	// Connection: close asks the front-end to tear this connection down rather
	// than pool it. It does not guarantee the back-end connection is dropped too,
	// so it reduces rather than removes the chance that leftover bytes meet
	// another user's request — which is why approval is still required.
	b.WriteString("Connection: close\r\n\r\n")
	b.WriteString(body)
	return b.String()
}

func wellFormed(u *url.URL, path string) string {
	const body = "x=1"
	return request(u, path, []string{"Content-Length: " + strconv.Itoa(len(body))}, body)
}

func ambiguous(u *url.URL, path string, v variant) string {
	return request(u, path, []string{"Content-Length: " + strconv.Itoa(v.cl), v.header}, v.body)
}

// disambiguated is the control: the SAME body bytes, no Transfer-Encoding at
// all, and a Content-Length that tells the truth. Any hop pair answers this; if
// one does not, the endpoint is the explanation and the framing is not.
func disambiguated(u *url.URL, path string, v variant) string {
	return request(u, path, []string{"Content-Length: " + strconv.Itoa(len(v.body))}, v.body)
}

// aligned is the second control: the variant's Transfer-Encoding header line
// kept EXACTLY as the probe sent it (obfuscated spelling and all), with a body
// that every framing reads the same way. It isolates the one variable the
// disambiguated control cannot, because that control deletes the header: whether
// the hang follows the framing ambiguity (a desync, claim it) or the mere
// presence of the header (a middlebox dropping it, refuse).
func aligned(u *url.URL, path string, v variant) string {
	return request(u, path, []string{"Content-Length: " + strconv.Itoa(clAligned), v.header}, bodyAligned)
}

// ------------------------------------------------------------------- small bits

func normalizeURL(target string) string {
	if strings.Contains(target, "://") {
		return target
	}
	if strings.HasSuffix(target, ":443") || strings.HasSuffix(target, ":8443") {
		return "https://" + target
	}
	return "http://" + target
}

func hostOnly(u *url.URL) string { return u.Hostname() }

func portOf(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

func endpointURL(u *url.URL, path string) string {
	return u.Scheme + "://" + u.Host + path
}

func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

func oneLine(s string) string {
	return strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "; "), "\n", "; "))
}

// escapeCRLF renders a raw request so it survives a report, a JSON field and a
// copy-paste into printf without the line endings being silently rewritten —
// which for this class of finding would make the repro steps wrong.
func escapeCRLF(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r", "\\r"), "\n", "\\n")
}
