// Package httpfetch GETs a URL with headers the OPERATOR supplies, and returns
// the response body as the result's Output.
//
// WHY THIS EXISTS. Until this adapter, action.Action carried exactly one way to
// authenticate a request: Cookie, injected by the engine from a session the
// login tool established. Nothing could send an arbitrary header. Two
// consequences, one of them a lab artefact and one of them real:
//
//   - a chain stage that has just CARRIED a token out of the stage below it
//     (internal/chain's carry rules) had no adapter to spend it on, so the
//     chain could not express the last two stages of its own ladder; and
//   - an authenticated API engagement — the ordinary case where the client
//     hands over a bearer token or an API key and asks what it reaches — could
//     not be tested at all. That is the real gap. The lab only made it visible.
//
// The headers arrive as params `header.<Name>`, because internal/chain performs
// `${...}` substitution over an action's Params and nowhere else: a value a
// stage carried can therefore be spent by the next stage with no new plumbing
// in the chain engine and no change to action.Action.
//
// Category recon, MaxRisk low: one GET, no mutation, no guessing. The Scope
// Guard has already authorized anything that reaches Execute.
package httpfetch

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// headerParamPrefix is how an operator (or a chain stage) names a header to
// send: params["header.X-Pivot-Token"] = "${stage1.token}".
const headerParamPrefix = "header."

// maxBody matches the 64 KiB cap internal/evidence applies at capture and the
// cap every other HTTP adapter reads to, so what the archive holds and what
// Output quotes cannot disagree about where the body stopped.
const maxBody = 64 << 10

// redactedValue is spelled exactly as internal/evidence spells it, so an
// operator reading a report cannot think two different things were redacted by
// two different rules. internal/evidence redacts at CAPTURE (its
// sensitiveHeaders table, unexported); this redacts at RENDER. Both have to
// hold, because Output and a Finding reach a client report by a path that never
// passes through the archive.
const redactedValue = "[REDACTED]"

// credentialHeaders is internal/evidence's sensitiveHeaders set, duplicated
// because it is unexported there and this adapter must not reach across the
// package boundary to borrow it. Keys are in http.Header canonical form.
var credentialHeaders = map[string]bool{
	"Authorization":        true,
	"Proxy-Authorization":  true,
	"Cookie":               true,
	"Set-Cookie":           true,
	"X-Api-Key":            true,
	"Api-Key":              true,
	"X-Auth-Token":         true,
	"X-Amz-Security-Token": true,
}

// credentialNameParts catches the headers that table cannot: an operator-chosen
// header name is arbitrary by construction (X-Pivot-Token, X-Internal-Secret,
// X-Session-Id), so a fixed list is the wrong shape for this adapter. A name
// containing any of these carries a secret until proven otherwise. The failure
// this prevents is a recovered credential being printed verbatim into a client
// deliverable because its header happened not to be called "Authorization".
var credentialNameParts = []string{
	"auth", "token", "secret", "key", "password", "passwd", "credential",
	"session", "cookie", "signature", "sig", "bearer", "jwt", "hmac",
}

// isCredentialHeader reports whether a header's VALUE must be redacted wherever
// it is rendered. The NAME is always safe to show, and showing it is the point:
// "the target required X-Pivot-Token" is the observation.
func isCredentialHeader(name string) bool {
	c := http.CanonicalHeaderKey(strings.TrimSpace(name))
	if credentialHeaders[c] {
		return true
	}
	l := strings.ToLower(c)
	for _, p := range credentialNameParts {
		if strings.Contains(l, p) {
			return true
		}
	}
	return false
}

// Tool implements an operator-directed authenticated GET.
type Tool struct{ http *http.Client }

// New returns an httpfetch Tool.
//
// The client is built with a NIL Transport on purpose. net/http resolves a nil
// Client.Transport to http.DefaultTransport per request, which is the seam
// evidence.Install replaces — so this adapter is archived like the other ~26
// HTTP adapters without knowing the archive exists. Constructing a custom
// Transport here would silently remove this adapter, and only this adapter,
// from the HTTP archive, and the finding it emits would then fail the proof
// contract in internal/state (no captured exchange -> downgraded to advisory)
// for a reason nobody reading this file could see.
func New() *Tool {
	return &Tool{http: &http.Client{
		Timeout: 10 * time.Second,
		// Do not follow redirects: a 302 to a login page is the target telling
		// us the credential did not work, and following it would turn that into
		// a 200 and a false "access confirmed".
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (t *Tool) Name() string              { return "httpfetch" }
func (t *Tool) Category() action.Category { return action.CategoryRecon }
func (t *Tool) MaxRisk() action.RiskLevel { return action.RiskLow }

// Execute GETs the target with the operator's headers attached.
func (t *Tool) Execute(ctx context.Context, a action.Action) (action.Result, error) {
	res := action.Result{ActionID: a.ID, Tool: t.Name(), StartedAt: time.Now().UTC()}
	url := normalizeURL(a.Target)
	hdrs := operatorHeaders(a.Params)

	resp, body, trunc, full, err := t.get(ctx, url, hdrs, a.Cookie)
	if err != nil {
		// A connection error is the target's answer, not a tool crash. Same
		// contract as httpprobe: report it in Output and return nil so the run
		// continues.
		res.Err = err.Error()
		res.Output = fmt.Sprintf("GET %s: no HTTP response (%v)", url, err)
		res.FinishedAt = time.Now().UTC()
		return res, nil
	}

	// A control request WITHOUT the operator's headers is what makes a finding
	// here evidence rather than an assertion. "I sent a token and got a 200" is
	// unfalsifiable on its own — the endpoint may have been open to anyone. The
	// pair "401 without the header, 200 with it" is an observation about the
	// TARGET: it required that header, and the operator held what it required.
	// Only issued when there is something to control for; one extra GET.
	control := -1
	if len(hdrs) > 0 {
		if cResp, _, _, _, cErr := t.get(ctx, url, nil, ""); cErr == nil {
			control = cResp.StatusCode
		}
	}

	res.Success = true
	res.Output = renderOutput(url, resp, hdrs, body, trunc, full)

	if f, ok := boundaryFinding(a, url, resp, control, hdrs, body); ok {
		res.Findings = append(res.Findings, f)
	}
	// NOT A FINDING, and this is the same reasoning cmdexec writes down for an
	// endpoint with no query parameters: a finding is a statement about the
	// TARGET, and "no headers were supplied", "the header changed nothing", or
	// "the endpoint 404s" are statements about the INVOCATION. Emitting those
	// with Validated=true asserts a proof for something never observed, and
	// they land in a client report as noise that the proof gate has credited.
	// Nothing is lost: res.Output says exactly what happened, the audit log
	// keeps it, and the coverage ledger counts the action and the tool, so
	// "dispatched but told nothing useful" stays diagnosable.
	res.FinishedAt = time.Now().UTC()
	return res, nil
}

// get issues one GET and returns the response, the capped body, whether it was
// truncated, and the full byte count.
func (t *Tool) get(ctx context.Context, url string, hdrs []header, cookie string) (*http.Response, string, bool, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, "", false, 0, err
	}
	req.Header.Set("User-Agent", "tyto-httpfetch")
	// The engine still injects a session cookie the login tool established. It
	// is set FIRST so an operator who names header.Cookie explicitly overrides
	// it rather than silently losing to it.
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	for _, h := range hdrs {
		req.Header.Set(h.Name, h.Value)
	}
	resp, err := t.http.Do(req)
	if err != nil {
		return nil, "", false, 0, err
	}
	defer resp.Body.Close()
	// Read one byte past the cap: that is how truncation is DETECTED rather
	// than guessed from len(body) == maxBody, which is also what a body of
	// exactly 64 KiB looks like.
	buf, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if len(buf) > maxBody {
		rest, _ := io.Copy(io.Discard, resp.Body)
		return resp, string(buf[:maxBody]), true, len(buf) + int(rest), nil
	}
	return resp, string(buf), false, len(buf), nil
}

// header is one operator-supplied header, carrying whether its value is a
// secret so every render site asks the question once.
type header struct {
	Name   string
	Value  string
	Secret bool
}

// operatorHeaders extracts params["header.<Name>"] in a deterministic order.
// Sorted because Output is compared in tests and read by a chain stage's proof
// pattern: map order would make the same exchange render two ways.
func operatorHeaders(params map[string]string) []header {
	var keys []string
	for k := range params {
		if len(k) > len(headerParamPrefix) && strings.EqualFold(k[:len(headerParamPrefix)], headerParamPrefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	out := make([]header, 0, len(keys))
	for _, k := range keys {
		name := strings.TrimSpace(k[len(headerParamPrefix):])
		val := strings.TrimSpace(params[k])
		if name == "" || val == "" {
			// An empty name cannot be sent, and an empty value is almost always
			// an unsubstituted chain variable: a stage that failed to carry its
			// token must not go on to send `X-Pivot-Token: ` and then read the
			// resulting 401 as a fact about the target.
			continue
		}
		out = append(out, header{Name: name, Value: val, Secret: isCredentialHeader(name)})
	}
	return out
}

// renderNames renders the header names sent, with credential-bearing values
// replaced. Operator-facing: Output reaches the audit log and the report.
func renderNames(hdrs []header) string {
	if len(hdrs) == 0 {
		return "none"
	}
	parts := make([]string, 0, len(hdrs))
	for _, h := range hdrs {
		if h.Secret {
			parts = append(parts, h.Name+": "+redactedValue)
			continue
		}
		parts = append(parts, h.Name+": "+h.Value)
	}
	return strings.Join(parts, ", ")
}

// renderOutput builds the status line plus a bounded body excerpt.
//
// The body is in Output because Output is the ONLY field internal/chain reads:
// a stage's proof regexp is matched against it and the stage's carry rules
// extract from it. A token disclosed in a response body that lived only in a
// Finding's Evidence would be invisible to the stage that has to spend it, and
// the chain would fail its own proof with the answer on screen.
func renderOutput(url string, resp *http.Response, hdrs []header, body string, trunc bool, full int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "GET %s -> %s (headers sent: %s)\n", url, resp.Status, renderNames(hdrs))
	b.WriteString(body)
	if trunc {
		// Stated explicitly, after the excerpt, so a proof regexp that fails
		// can be told apart from a proof regexp whose evidence was cut off.
		if !strings.HasSuffix(body, "\n") {
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "[body truncated: showing %d of %d bytes]\n", maxBody, full)
	}
	return b.String()
}

// boundaryFinding returns the one finding this adapter is allowed to emit: the
// target refused the request without the operator's header and served it with
// the header, so a tier that is closed to an unauthenticated caller was reached.
//
// control is the status code of the header-less control request, or -1 when no
// control was issued (no operator headers) or it could not be completed. With
// no control there is no observation, and therefore no finding.
func boundaryFinding(a action.Action, url string, resp *http.Response, control int, hdrs []header, body string) (state.Finding, bool) {
	if len(hdrs) == 0 || control < 0 {
		return state.Finding{}, false
	}
	if !success(resp.StatusCode) || success(control) {
		// Either the credential did not work, or the endpoint was already open
		// to anyone and the header was decoration. Neither is a boundary cross.
		return state.Finding{}, false
	}
	// Name the header that made the difference. When several were sent, all of
	// them are named: this adapter observed the set, not which member of it the
	// target checked, and claiming otherwise would be an inference dressed as
	// an observation.
	names := make([]string, 0, len(hdrs))
	for _, h := range hdrs {
		names = append(names, h.Name)
	}
	param := strings.Join(names, ", ")
	return state.Finding{
		ID:       "HDRAUTH-" + a.ID,
		Title:    fmt.Sprintf("Header-gated tier reached at %s (%d)", url, resp.StatusCode),
		Severity: state.SeverityMedium,
		Target:   url,
		Param:    param,
		Description: fmt.Sprintf(
			"the same GET returned %d with no request headers and %d with %s supplied, "+
				"so the target gates this endpoint on that header and the operator held "+
				"what it required; the header value is redacted here and at capture",
			control, resp.StatusCode, param),
		Evidence: truncate(renderOutput(url, resp, hdrs, body, false, len(body)), 1500),
		Repro: fmt.Sprintf("curl -i %s            # -> %d\ncurl -i -H '%s: %s' %s   # -> %d",
			url, control, firstName(names), redactedValue, url, resp.StatusCode),
		Impact: "a caller holding this header value reaches a tier the target closes to " +
			"unauthenticated callers; the impact is whatever that tier serves, and how " +
			"serious it is depends on how the value was obtained",
		Tool:      "httpfetch",
		Validated: true, // both halves of the pair were directly observed
	}, true
}

func success(code int) bool { return code >= 200 && code < 300 }

func firstName(names []string) string {
	if len(names) == 0 {
		return ""
	}
	return names[0]
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// normalizeURL ensures the target has a scheme; bare host:443/:8443 imply https.
// Same rule as httpprobe and cmdexec, so a target string means one thing across
// the arsenal.
func normalizeURL(target string) string {
	if strings.Contains(target, "://") {
		return target
	}
	if strings.HasSuffix(target, ":443") || strings.HasSuffix(target, ":8443") {
		return "https://" + target
	}
	return "http://" + target
}
