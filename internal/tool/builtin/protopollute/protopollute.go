// Package protopollute detects SERVER-SIDE PROTOTYPE POLLUTION: a merge,
// extend or query-string parser that walks the magic keys `__proto__` and
// `constructor.prototype` and writes attacker-controlled properties onto the
// prototype every other object inherits from.
//
// THE PROBLEM WITH THE OBVIOUS CHECK. "Send `__proto__[x]=y` and look for x in
// the response" fires on three different things, only one of which is a
// vulnerability: a real pollution, an endpoint that echoes the request back,
// and an endpoint whose merge flattens every nested object regardless of its
// key. This adapter separates them with two controls and a path-aware read of
// the response, and it refuses to claim anything the controls do not clear.
//
// THE PROOF, in the order of strength:
//
//  1. INHERITANCE PROOF (default, per request). Send a nonce property nested
//     under `__proto__` (and, separately, under `constructor.prototype`). Parse
//     the response as JSON and find every path to that property. The claim is
//     made only when at least one path does NOT pass through a magic key: the
//     property has appeared somewhere it was never sent, which is what
//     inheritance from a polluted prototype looks like from outside. An echo
//     puts the property back exactly where it came from — under a magic key —
//     and is therefore not claimed.
//
//     CONTROL A, FLATTENING: a second nonce is sent under a NON-magic wrapper
//     key of the same depth. If that one also surfaces outside its wrapper, the
//     endpoint flattens everything it is given and the first result said nothing
//     about prototypes. The whole location is then dropped, not reported.
//
//  2. PERSISTENCE PROOF (opt-in, approval-gated). After a pollution attempt,
//     issue a CLEAN request carrying none of the probe and look for the nonce.
//     A nonce in a response to a request that never mentioned it cannot be an
//     echo and cannot be a per-request merge artefact: the prototype of the
//     running process has been changed. That is the critical form of the class
//     and also the reason this probe is gated — see below.
//
// For a response that is not JSON, the path-aware read is impossible, so the
// inheritance proof degrades honestly: the nonce must be present AND no magic
// key may appear anywhere in the response (otherwise it could be an echo). That
// is weaker, it is labelled as such in the finding, and the persistence proof is
// the recommended follow-up.
//
// WHY THIS IS APPROVAL-GATED. A successful pollution writes onto the prototype
// of the TARGET PROCESS, so it can change behaviour for every other user of
// that process and persists until it is restarted. That is a state-changing
// action against a shared resource, exactly like cache poisoning, so:
//
//   - Category is EXPLOIT. The success condition of this tool is that the
//     target's shared state changed, which is not a scan however small the
//     payload is.
//   - MaxRisk is HIGH, flat. An engagement that has not raised its ceiling
//     cannot reach this tool at all.
//   - tool.ApprovalGater is implemented, and NeedsApproval returns true for
//     EVERY invocation — not only for `persist=on`. The default probe cannot be
//     *guaranteed* non-persistent: if the target's merge writes to a real
//     prototype, the write persists whether or not this adapter looks for it
//     afterwards. Gating only the looking, and not the writing, would have been
//     a gate on the evidence rather than on the act.
//   - `persist=on` additionally runs the clean-request confirmation, and
//     `reset_path` exists so an operator can tell the adapter how to put the
//     target back.
//
// NOTHING IS GUESSED. No path list, no parameter names, no product signatures:
// the only keys this adapter writes are the two magic keys the JavaScript
// language defines, plus nonces it generates. The endpoint comes from the
// action target (whatever the crawler or the operator handed it).
//
// The HTTP client has a nil Transport, so internal/evidence archives every
// exchange behind every finding.
package protopollute

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// Tool implements server-side prototype-pollution detection.
type Tool struct {
	http   *http.Client
	cookie string
}

// New returns a protopollute Tool.
func New() *Tool {
	return &Tool{http: &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}
}

func (t *Tool) Name() string { return "protopollute" }

// Category is EXPLOIT, not scan. This was declared `scan` and that was wrong:
// the DEFAULT probe — not just the persistence probe — sends `__proto__` and
// `constructor.prototype` at a merge, and if the merge is unsafe the write lands
// on state shared by the whole target process. A tool whose success condition is
// "the target's shared state changed" is state-changing, whatever it is called,
// and `racecheck` (this repo's other state-changing probe) already declares
// exploit. Declaring scan let the adapter reach any engagement that allows
// scanning, which is a wider blast radius than the declaration admitted.
func (t *Tool) Category() action.Category { return action.CategoryExploit }

// MaxRisk is HIGH and flat. The risk is not the size of the payload, it is that
// a successful write lands on a prototype shared by the whole target process.
func (t *Tool) MaxRisk() action.RiskLevel { return action.RiskHigh }

// NeedsApproval is TRUE FOR EVERY INVOCATION, and it used to be true only for
// `persist=on`. The narrow version was indefensible on its own terms: the
// package comment already admits that the default probe "cannot be guaranteed
// non-persistent — if the target's merge writes to a real prototype, the write
// persists whether or not this adapter looks for it afterwards". A probe that
// may permanently change a shared process is not a thing to run unattended
// because the adapter declined to go looking for the damage.
//
// So the gate covers the whole tool. `persist=on` is still the louder case and
// still named in the approval record, but it is no longer the only gated one.
// Returning true with no approver wired fails closed, which is the right
// default for a check that cannot be undone from here.
func (t *Tool) NeedsApproval(map[string]string) bool { return true }

func persistEnabled(params map[string]string) bool {
	switch strings.ToLower(strings.TrimSpace(params["persist"])) {
	case "on", "1", "true", "yes":
		return true
	}
	return false
}

const (
	maxBody     = 256 << 10
	quoteWindow = 180
)

// magicKeys are the two property names JavaScript gives special meaning to on
// the way to an object's prototype. This is language, not signature.
var magicKeys = []string{"__proto__", "constructor", "prototype"}

// vector is one way of smuggling a nested property into a request.
type vector struct {
	name string
	// build returns the request for a payload that nests leaf under the given
	// wrapper path (e.g. ["__proto__"] or ["constructor","prototype"]).
	build func(base *url.URL, path []string, key, val string) request
}

func (t *Tool) Execute(ctx context.Context, a action.Action) (action.Result, error) {
	res := action.Result{ActionID: a.ID, Tool: t.Name(), StartedAt: time.Now().UTC()}
	t.cookie = a.Cookie

	base, err := url.Parse(normalizeURL(a.Target))
	if err != nil {
		res.Err = err.Error()
		res.FinishedAt = time.Now().UTC()
		return res, err
	}
	persist := persistEnabled(a.Params)

	// A reachability check first: an endpoint that does not answer at all cannot
	// be probed, and three failed requests would otherwise read as "all the
	// responses differed".
	if _, _, err := t.send(ctx, request{method: http.MethodGet, u: base}); err != nil {
		res.Err = err.Error()
		res.Output = "request error: " + err.Error()
		res.FinishedAt = time.Now().UTC()
		return res, nil
	}

	vectors := []vector{
		{name: "query-string bracket notation", build: buildQuery},
		{name: "JSON request body", build: buildJSON},
	}
	paths := [][]string{{"__proto__"}, {"constructor", "prototype"}}

	var (
		findings  []state.Finding
		flattened []string
		tried     int
	)
	for _, v := range vectors {
		for _, p := range paths {
			if ctx.Err() != nil {
				break
			}
			tried++
			r := t.attempt(ctx, base, v, p, persist)
			switch {
			case r.flattens:
				flattened = append(flattened, v.name)
			case r.polluted:
				findings = append(findings, r.finding(a.ID, len(findings)+1, base, v, p, t.Name()))
			}
		}
	}

	// Put the target back, if the operator told us how. A pollution this adapter
	// caused is a change it should offer to undo; there is no generic way to
	// discover the route, so it is an explicit parameter rather than a guess.
	reset := ""
	if p := strings.TrimSpace(a.Params["reset_path"]); p != "" {
		if u, err := base.Parse(p); err == nil {
			if _, _, err := t.send(ctx, request{method: http.MethodPost, u: u}); err == nil {
				reset = "; target reset via " + u.String()
			} else {
				reset = "; reset via " + u.String() + " FAILED: " + err.Error()
			}
		}
	}

	res.Findings = findings
	res.Success = true
	msg := fmt.Sprintf("%s: %d prototype-pollution probe(s) across %d vector(s), %d confirmed",
		base.String(), tried, len(vectors), len(findings))
	if len(flattened) > 0 {
		msg += "; dropped as indiscriminate (a non-magic wrapper key surfaced the same way, so the " +
			"endpoint flattens every nested object and the magic keys prove nothing): " +
			strings.Join(dedupe(flattened), ", ")
	}
	if !persist {
		msg += "; persistence probe not run (persist=on, approval-gated)"
	}
	msg += reset
	if len(findings) == 0 {
		return res.NothingToTest("%s", msg), nil
	}
	res.Output = msg
	res.FinishedAt = time.Now().UTC()
	return res, nil
}

// ------------------------------------------------------------------- attempts

type attempt struct {
	polluted   bool
	persistent bool
	flattens   bool
	jsonParsed bool // the response was JSON, so the path-aware read was available
	key, val   string
	paths      []string // the response paths the injected property was found at
	ev         []string
}

func (t *Tool) attempt(ctx context.Context, base *url.URL, v vector, magic []string, persist bool) attempt {
	var at attempt
	at.key, at.val = "tytopp"+randHex(5), "tyto-"+randHex(6)

	r := v.build(base, magic, at.key, at.val)
	resp, body, err := t.send(ctx, r)
	if err != nil {
		return at
	}
	at.ev = append(at.ev, fmt.Sprintf("%s %s -> HTTP %d", r.method, r.u.String(), resp.StatusCode))
	if r.body != "" {
		at.ev = append(at.ev, "request body: "+r.body)
	}

	outside, parsed, found := surfacedOutsideMagic(body, at.key)
	at.jsonParsed = parsed
	at.paths = found
	if !outside {
		return at
	}

	// CONTROL A. The same shape under a key with no language meaning. If this
	// also surfaces, the endpoint is flattening, not polluting.
	ctlKey, ctlVal := "tytoctl"+randHex(5), "tyto-"+randHex(6)
	ctlWrap := make([]string, len(magic))
	for i := range magic {
		ctlWrap[i] = "tytow" + randHex(3)
	}
	cr := v.build(base, ctlWrap, ctlKey, ctlVal)
	_, cbody, err := t.send(ctx, cr)
	if err != nil {
		return at
	}
	ctlOutside, _, ctlPaths := surfacedOutsideMagicAt(cbody, ctlKey, ctlWrap)
	if ctlOutside {
		at.flattens = true
		at.ev = append(at.ev, fmt.Sprintf("control: the same property nested under the non-magic "+
			"wrapper %v ALSO surfaced outside it (at %v), so the endpoint flattens every nested "+
			"object and the magic-key result proves nothing", ctlWrap, ctlPaths))
		return at
	}
	at.polluted = true
	at.ev = append(at.ev, fmt.Sprintf("the property %q was sent ONLY nested under %v and came back "+
		"at response path(s) %v, which no path through a magic key explains",
		at.key, magic, at.paths))
	at.ev = append(at.ev, fmt.Sprintf("control: the same property nested under the non-magic wrapper "+
		"%v did NOT surface outside it, so this is specific to the magic keys rather than a merge "+
		"that flattens everything", ctlWrap))
	// The response itself, bounded. A reader cannot check a path they cannot
	// see, and the returned object is the whole evidence for inheritance.
	at.ev = append(at.ev, "response to the pollution request: "+clip(body, 800))
	if !parsed {
		at.ev = append(at.ev, "the response was not JSON, so the path-aware read was unavailable: the "+
			"weaker rule was used (the property is present and no magic key appears anywhere in the "+
			"response, so it cannot be a verbatim echo)")
	}

	// PERSISTENCE. Approval-gated; see the package comment.
	if persist {
		_, clean, err := t.send(ctx, request{method: http.MethodGet, u: base})
		if err == nil && strings.Contains(clean, at.key) {
			at.persistent = true
			i := strings.Index(clean, at.key)
			at.ev = append(at.ev, "persistence: a CLEAN GET carrying none of the probe returned the "+
				"injected property, so the write outlived the request: "+quoteAround(clean, i, len(at.key)))
		} else if err == nil {
			at.ev = append(at.ev, "persistence: a clean GET did not return the injected property, so "+
				"the pollution was scoped to the request that caused it")
		}
	}
	return at
}

func (a attempt) finding(actionID string, n int, base *url.URL, v vector, magic []string, tool string) state.Finding {
	sev, scope := state.SeverityHigh, "per request"
	cvss := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:L"
	if a.persistent {
		sev, scope = state.SeverityCritical, "process-wide and persistent"
		cvss = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:H/A:H"
	}
	strength := "path-aware (the response was parsed as JSON and every path to the injected " +
		"property was examined)"
	if !a.jsonParsed {
		strength = "textual (the response was not JSON, so the weaker present-and-not-echoed rule " +
			"was used); confirm with the approval-gated persistence probe"
	}
	return state.Finding{
		ID: fmt.Sprintf("PROTO-%s-%d", actionID, n),
		Title: fmt.Sprintf("Prototype pollution via %s at %s (%s)",
			strings.Join(magic, "."), base.Path, v.name),
		Severity: sev, Target: base.String(), Param: strings.Join(magic, "."),
		Description: fmt.Sprintf("the endpoint merges client-supplied structure without refusing the "+
			"JavaScript magic keys: a property sent ONLY underneath %s via the %s came back on the "+
			"returned object outside any %s container, which is inheritance from a polluted "+
			"prototype. The effect observed is %s. Proof strength: %s. A control property nested the "+
			"same way under a key with no language meaning did not surface, so this is not a merge "+
			"that flattens everything it is handed.",
			strings.Join(magic, "."), v.name, strings.Join(magic, "."), scope, strength),
		Evidence: strings.Join(a.ev, "\n"),
		Repro: fmt.Sprintf("send %s to %s with a unique property nested under %s, then look for that "+
			"property on the returned object outside the %s container; repeat with the wrapper renamed "+
			"to a non-magic key, which must NOT surface",
			v.name, base.String(), strings.Join(magic, "."), strings.Join(magic, ".")),
		Impact: "every object in the process inherits the injected property. Depending on what the " +
			"application reads off its objects, that reaches authorization checks that test for a " +
			"property's presence, template and command options assembled from object properties, and " +
			"availability. Reject `__proto__`, `constructor` and `prototype` keys in any merge of " +
			"untrusted input, parse into null-prototype objects, or validate against a schema.",
		Tool: tool, Validated: true, CVSS: cvss, FoundAt: time.Now().UTC(),
	}
}

// --------------------------------------------------------------- the analysis

// surfacedOutsideMagic reports whether key appears in the response at a path
// that does not pass through a magic key. See surfacedOutsideMagicAt.
func surfacedOutsideMagic(body, key string) (bool, bool, []string) {
	return surfacedOutsideMagicAt(body, key, magicKeys)
}

// surfacedOutsideMagicAt is the discriminator that makes this adapter honest.
//
// For a JSON response it walks the document and records the path to every
// occurrence of key. A path containing any of `wrap` is where the property was
// SENT, so finding it there is an echo and proves nothing. A path without one is
// the property appearing somewhere it was never put.
//
// For a non-JSON response no path exists, so the rule degrades: the key must be
// present and none of `wrap` may appear anywhere in the body, because a body
// quoting the wrapper could be echoing the request verbatim. The caller is told
// which rule was used (the second return value) and the finding says so.
func surfacedOutsideMagicAt(body, key string, wrap []string) (bool, bool, []string) {
	var doc any
	if err := json.Unmarshal([]byte(strings.TrimSpace(body)), &doc); err == nil {
		var out []string
		walkJSON(doc, nil, key, wrap, &out)
		return len(out) > 0, true, out
	}
	if !strings.Contains(body, key) {
		return false, false, nil
	}
	for _, w := range wrap {
		if strings.Contains(body, w) {
			return false, false, nil
		}
	}
	return true, false, []string{"(non-JSON response; no path available)"}
}

func walkJSON(node any, path []string, key string, wrap []string, out *[]string) {
	switch n := node.(type) {
	case map[string]any:
		for k, v := range n {
			p := append(append([]string{}, path...), k)
			if k == key && !containsAny(p, wrap) {
				*out = append(*out, "$."+strings.Join(p, "."))
			}
			walkJSON(v, p, key, wrap, out)
		}
	case []any:
		for i, v := range n {
			walkJSON(v, append(append([]string{}, path...), fmt.Sprintf("[%d]", i)), key, wrap, out)
		}
	}
}

func containsAny(path, wrap []string) bool {
	for _, p := range path {
		for _, w := range wrap {
			if p == w {
				return true
			}
		}
	}
	return false
}

// ------------------------------------------------------------------- vectors

type request struct {
	method string
	u      *url.URL
	header http.Header
	body   string
}

// buildQuery nests the property using the bracket notation every mainstream
// query-string parser understands: `a[b][c]=v`.
func buildQuery(base *url.URL, path []string, key, val string) request {
	u := *base
	q := u.Query()
	name := path[0]
	for _, seg := range append(path[1:], key) {
		name += "[" + seg + "]"
	}
	q.Set(name, val)
	u.RawQuery = q.Encode()
	return request{method: http.MethodGet, u: &u, header: http.Header{}}
}

// buildJSON nests the property in a JSON object body. A sibling scalar is
// included because an endpoint that merges a document usually needs one real
// field to have anything to merge into, and because its absence would otherwise
// be a reason the request was rejected.
func buildJSON(base *url.URL, path []string, key, val string) request {
	leaf := map[string]any{key: val}
	var node any = leaf
	for i := len(path) - 1; i >= 0; i-- {
		node = map[string]any{path[i]: node}
	}
	doc, _ := node.(map[string]any)
	doc["tytofield"] = "tyto-probe"
	b, _ := json.Marshal(doc)
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	return request{method: http.MethodPost, u: base, header: h, body: string(b)}
}

// ----------------------------------------------------------------- transport

func (t *Tool) send(ctx context.Context, r request) (*http.Response, string, error) {
	var rdr io.Reader
	if r.body != "" {
		rdr = strings.NewReader(r.body)
	}
	method := r.method
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, r.u.String(), rdr)
	if err != nil {
		return nil, "", err
	}
	for k, vs := range r.header {
		for _, v := range vs {
			req.Header.Set(k, v)
		}
	}
	req.Header.Set("User-Agent", "tyto-protopollute")
	req.Header.Set("Accept", "application/json, */*;q=0.5")
	if t.cookie != "" {
		req.Header.Set("Cookie", t.cookie)
	}
	resp, err := t.http.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	return resp, string(body), nil
}

// ------------------------------------------------------------------- helpers

func quoteAround(body string, at, n int) string {
	lo, hi := at-quoteWindow/2, at+n+quoteWindow/2
	if lo < 0 {
		lo = 0
	}
	if hi > len(body) {
		hi = len(body)
	}
	return strings.Join(strings.Fields(body[lo:hi]), " ")
}

// clip collapses whitespace and bounds a quoted response.
func clip(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := in[:0]
	for _, s := range in {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "0123456789abcdef"[:n*2]
	}
	return hex.EncodeToString(b)
}

func normalizeURL(target string) string {
	if strings.Contains(target, "://") {
		return target
	}
	if strings.HasSuffix(target, ":443") || strings.HasSuffix(target, ":8443") {
		return "https://" + target
	}
	return "http://" + target
}
