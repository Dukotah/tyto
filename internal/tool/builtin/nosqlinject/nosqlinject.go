package nosqlinject

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// Tool is the DETECTION half: it decides whether an endpoint lets a caller
// write query operators, and proves it with a differential. It reads data only
// incidentally (whatever the endpoint returns for a predicate the attacker
// controls) and never iterates to extract a value — that is nosqlextract, which
// is CategoryExploit, RiskHigh and approval-gated.
//
// CategoryScan / RiskMedium: the probes are a handful of GETs and POSTs with
// odd-shaped values, each a per-field predicate the application's own filter
// still ANDs with everything else. They are not read-only in the strictest sense
// — a POST to a login endpoint is a login attempt, and an injectable endpoint
// may return records it should not have — but they change no state the client
// can see and write nothing. The authentication-bypass probe does mint a session
// on a vulnerable target; that session is never used for anything and never
// stored.
//
// Everything whose blast radius is bigger than that was moved OUT of this
// declaration rather than tolerated inside it: filter-level $where/$expr (which
// needs the app's own conditions dropped) is nosqlfilter at
// CategoryExploit/RiskHigh behind an unconditional approval gate, and
// character-by-character recovery is nosqlextract on the same footing.
type Tool struct {
	http *http.Client
	// budget is the hard request ceiling for one Execute. Overridable by the
	// operator through params, capped at detectBudgetMax.
	budget int
}

// New returns a detection Tool.
func New() *Tool {
	return &Tool{http: &http.Client{
		Timeout: 8 * time.Second,
		// A login that answers success with a 302 is common, and the 302 IS the
		// observation. Following it would compare the dashboard against the login
		// page and attribute the difference to the wrong thing.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, budget: detectBudget}
}

func (t *Tool) Name() string              { return "nosqlinject" }
func (t *Tool) Category() action.Category { return action.CategoryScan }
func (t *Tool) MaxRisk() action.RiskLevel { return action.RiskMedium }

const (
	// detectBudget bounds one detection run. Worst case per field is
	// 2 baselines + 1 control + 4 operator probes + 1 semantic control = 8, so
	// per site that is 6 fields x 8 + an 8-request all-fields pass + the
	// reachability probe = 57. Eight sites fit inside 600 with room for the
	// discovery fetch. The filter-level requests are no longer counted here:
	// they are nosqlfilter, with its own budget.
	detectBudget    = 600
	detectBudgetMax = 1500

	bypassCVSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	opCVSS     = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"
)

// operators are the comparison operators a document store exposes inside a
// field's predicate. Each is spelled twice because a JSON body and a bracketed
// query string are different encodings of the same nested object.
//
// They are the generic MongoDB query operators from the public query language,
// not payloads chosen for any particular target: $ne and $gt make a predicate
// that matches a record the caller cannot name, and $regex makes one that
// matches everything. Any of the three turning a non-match into a match is the
// class.
var operators = []struct {
	label string
	// jsonValue is the raw JSON to put in the field's slot.
	jsonValue func(tok string) string
	// suffix is the bracketed key for query/form mode; "" means this operator
	// has no single-key spelling and is JSON-only.
	suffix string
	value  func(tok string) string
}{
	{"$ne", func(tok string) string { return `{"$ne":` + strconv.Quote(tok) + `}` },
		"[$ne]", func(tok string) string { return tok }},
	{"$gt", func(string) string { return `{"$gt":""}` },
		"[$gt]", func(string) string { return "" }},
	{"$regex", func(string) string { return `{"$regex":".*"}` },
		"[$regex]", func(string) string { return ".*" }},
	{"$in", func(tok string) string { return `{"$in":[` + strconv.Quote(tok) + `,null]}` },
		"", nil},
}

// semanticControlJSON and semanticControlSuffix spell the SEMANTIC control: an
// operator object that means exactly what the baseline scalar meant. {"$eq":tok}
// is the same predicate as tok, so on an endpoint that really evaluates the
// object as a predicate it must read like the baseline. On an endpoint that
// merely REACTS to the shape — a type validator, a $-key blocklist, a parser
// that 500s on a nested object, a framework that drops the parameter — it reads
// like the probe instead, and the field is abandoned.
//
// This is the leg the first version of this adapter did not have, and its
// absence is why an application implementing the recommended mitigation was
// reported as injectable three times.
const semanticControlSuffix = "[$eq]"

func semanticControlJSON(tok string) string { return `{"$eq":` + strconv.Quote(tok) + `}` }

func (t *Tool) Execute(ctx context.Context, a action.Action) (action.Result, error) {
	res := action.Result{ActionID: a.ID, Tool: t.Name(), StartedAt: time.Now().UTC()}

	budget := t.budget
	if v, err := strconv.Atoi(strings.TrimSpace(a.Params["max_requests"])); err == nil && v > 0 {
		budget = min(v, detectBudgetMax)
	}
	cl := &client{http: t.http, budget: budget}

	sites, note := discover(ctx, cl, normalizeURL(a.Target), a.Params)
	if len(sites) == 0 {
		// NOT A FINDING. "This invocation had nothing to inject into" is a
		// statement about the invocation, not about the target.
		return res.NothingToTest("%s", note), nil
	}

	var notes []string
	for i := range sites {
		fs, ns := t.probeSite(ctx, cl, &sites[i], a.ID)
		res.Findings = append(res.Findings, fs...)
		notes = append(notes, ns...)
	}

	res.Success = true
	res.Output = fmt.Sprintf("%s: %s; %d site(s) probed in %d request(s), %d operator-injection issue(s)",
		a.Target, note, len(sites), cl.spent, len(res.Findings))
	if len(notes) > 0 {
		res.Output += "\n" + strings.Join(notes, "\n")
	}
	res.FinishedAt = time.Now().UTC()
	return res, nil
}

// probeSite runs the three phases against one site.
func (t *Tool) probeSite(ctx context.Context, cl *client, s *site, aID string) ([]state.Finding, []string) {
	var fs []state.Finding
	var notes []string

	// Phase 0: is this endpoint usable at all, and in the encoding we picked?
	base, err := cl.do(ctx, *s, probeSpec{})
	if err != nil {
		return nil, []string{"  " + s.endpoint + " [" + s.mode + "]: " + err.Error()}
	}
	// A JSON body the endpoint will not accept proves nothing about the endpoint.
	// Fall back to form encoding, which is the other way a framework gets handed
	// a nested object (name[$ne]=x in the body).
	if s.mode == modeJSON && (base.code == http.StatusUnsupportedMediaType ||
		base.code == http.StatusMethodNotAllowed || base.code == http.StatusNotImplemented) {
		notes = append(notes, fmt.Sprintf("  %s: HTTP %d for a JSON body; retried as form encoding",
			s.endpoint, base.code))
		s.mode = modeForm
	}

	// Phase 1: one field at a time. This is the shape that finds an injectable
	// search or lookup parameter, where a single predicate is the whole filter.
	bypassFound := false
	for _, f := range s.fields {
		if cl.exhausted() {
			notes = append(notes, "  request budget exhausted before "+s.endpoint+" field "+f)
			return fs, notes
		}
		d, why := fieldControl(ctx, cl, *s, f, false)
		if why != "" {
			notes = append(notes, "  "+s.endpoint+" ["+f+"]: "+why)
			continue
		}
		fnd, ok, ns := t.injectOperators(ctx, cl, *s, f, false, d, aID, len(fs)+1)
		notes = append(notes, ns...)
		if ok {
			fs = append(fs, fnd)
			if fnd.Severity == state.SeverityCritical {
				bypassFound = true
			}
		}
	}

	// Phase 2: EVERY field at once. An authentication check ANDs its conditions,
	// so injecting one of two credentials leaves the other unsatisfiable and the
	// bypass is invisible. This is the pass that finds the login class, and it is
	// skipped for a single-field site because phase 1 already covered it.
	if len(s.fields) > 1 && !bypassFound && !cl.exhausted() {
		d, why := fieldControl(ctx, cl, *s, "", true)
		if why != "" {
			notes = append(notes, "  "+s.endpoint+" [all fields]: "+why)
		} else {
			fnd, ok, ns := t.injectOperators(ctx, cl, *s, "", true, d, aID, len(fs)+1)
			notes = append(notes, ns...)
			if ok {
				fs = append(fs, fnd)
			}
		}
	}

	// There is no filter-level phase here any more. Probing $where/$expr means
	// sending a server-side-JavaScript predicate with the application's OWN
	// conditions deliberately dropped — an unindexed full-collection evaluation
	// on a real MongoDB, which is a denial-of-service primitive and not a
	// medium-risk scan. It lives in nosqlfilter (CategoryExploit, RiskHigh,
	// ApprovalGater), so the declaration matches the blast radius instead of the
	// gate being sized to fit the probe.
	return fs, notes
}

// control is the three observations a per-field claim rests on.
type control struct {
	base reply // field = a random non-matching string
	ctrl reply // field = the operator, as a STRING (or a benign bracketed key)
	sent []string
}

// fieldControl establishes the baseline and the control for one field (or for
// every field at once). A non-empty why means the field must be abandoned, and
// says which guard rejected it — the guards are the whole precision story, so
// they are reported rather than swallowed.
func fieldControl(ctx context.Context, cl *client, s site, field string, all bool) (control, string) {
	tok := token()
	sent := s.sentValues(tok)

	base, err := cl.do(ctx, s, probeSpec{field: field, all: all})
	if err != nil {
		return control{}, err.Error()
	}
	// The determinism check. A second baseline with different random values must
	// read identically; otherwise the endpoint's response varies on its own and
	// no later difference can be attributed to a payload.
	s2 := s
	s2.baseline = map[string]string{}
	for _, f := range s.fields {
		s2.baseline[f] = token()
	}
	base2, err := cl.do(ctx, s2, probeSpec{field: field, all: all})
	if err != nil {
		return control{}, err.Error()
	}
	sent = append(sent, s2.sentValues()...)
	if base.sig(sent) != base2.sig(sent) {
		return control{}, "response is not deterministic for two different non-matching values " +
			"(nonce, timestamp or echo of something unscrubbed), so a differential cannot be " +
			"attributed to a payload; field skipped"
	}

	// The control. Same content, non-operator SHAPE.
	var spec probeSpec
	switch s.mode {
	case modeJSON:
		spec = probeSpec{field: field, all: all, raw: strconv.Quote(operators[0].jsonValue(tok))}
	default:
		spec = probeSpec{field: field, all: all, suffix: "[tytoctl" + tok + "]", value: tok}
	}
	ctrl, err := cl.do(ctx, s, spec)
	if err != nil {
		return control{}, err.Error()
	}
	if ctrl.sig(sent) != base.sig(sent) {
		return control{}, "the control (the same payload in a NON-operator shape: " +
			controlDescription(s.mode) + ") already changes the response, so a change under the " +
			"operator shape cannot be attributed to operator semantics; field skipped"
	}
	return control{base: base, ctrl: ctrl, sent: sent}, ""
}

func controlDescription(mode string) string {
	if mode == modeJSON {
		return "the operator object sent as a JSON string"
	}
	return "a bracketed key that is not an operator"
}

// newRejection reports whether the probe's response is a REFUSAL the baseline
// did not have. It is the direction test: validation, a type schema, a $-key
// blocklist and a WAF all answer an operator-shaped payload with a status the
// baseline never saw, and that is evidence the payload was REJECTED — the
// opposite of evidence that it was interpreted. Claiming injection from it fires
// on exactly the applications that did the right thing.
//
// A 5xx is included. A type-confusion crash is interesting, but a stack trace is
// not proof that the predicate reached a query, and a 500 from a WAF or a
// request-validation middleware looks identical from outside. The old package
// comment claimed the 500 case as a finding; it is now a deliberate false
// negative, reported in res.Output.
func newRejection(baseCode, probeCode int) bool {
	return probeCode >= 400 && probeCode != baseCode
}

// injectOperators tries each operator against a field (or all fields) and
// returns at most one finding — the first operator that produces the
// differential. One injectable field is one finding however many operators
// reach it. Abandonment reasons are returned as notes, never swallowed.
func (t *Tool) injectOperators(ctx context.Context, cl *client, s site, field string, all bool,
	d control, aID string, n int) (state.Finding, bool, []string) {

	var notes []string
	label := "[" + field + "]"
	if all {
		label = "[all fields]"
	}
	for _, op := range operators {
		if cl.exhausted() {
			return state.Finding{}, false, notes
		}
		tok := token()
		var spec probeSpec
		if s.mode == modeJSON {
			spec = probeSpec{field: field, all: all, raw: op.jsonValue(tok)}
		} else {
			if op.suffix == "" {
				continue // JSON-only operator
			}
			spec = probeSpec{field: field, all: all, suffix: op.suffix, value: op.value(tok)}
		}
		probe, err := cl.do(ctx, s, spec)
		if err != nil {
			return state.Finding{}, false, notes
		}
		sent := append(append([]string{}, d.sent...), tok)
		if probe.sig(sent) == d.base.sig(sent) {
			continue // the operator shape changed nothing
		}

		// DIRECTION, test 1. A new refusal is a rejection of the payload.
		if newRejection(d.base.code, probe.code) {
			notes = append(notes, fmt.Sprintf("  %s %s: the %s probe was REFUSED with HTTP %d "+
				"where the baseline answered HTTP %d (%s). A status the baseline never returned is "+
				"evidence the payload was validated and rejected, not interpreted as a query; "+
				"field abandoned", s.endpoint, label, op.label, probe.code, d.base.code,
				strings.TrimSpace(probe.excerpt())))
			break
		}

		// DIRECTION, test 2: the SEMANTIC control. {"$eq":<fresh token>} is an
		// operator object that means exactly what the baseline scalar meant, so
		// an endpoint that truly evaluates the object as a predicate must answer
		// it like the baseline. If it does not, the endpoint is reacting to the
		// SHAPE (a type rejection with a 2xx body, a parser that drops the
		// parameter, a sanitizer that strips the key) and no operator semantics
		// have been demonstrated.
		eqTok := token()
		var eqSpec probeSpec
		if s.mode == modeJSON {
			eqSpec = probeSpec{field: field, all: all, raw: semanticControlJSON(eqTok)}
		} else {
			eqSpec = probeSpec{field: field, all: all, suffix: semanticControlSuffix, value: eqTok}
		}
		eq, err := cl.do(ctx, s, eqSpec)
		if err != nil {
			return state.Finding{}, false, notes
		}
		sentEq := append(append([]string{}, sent...), eqTok)
		if eq.sig(sentEq) != d.base.sig(sentEq) {
			notes = append(notes, fmt.Sprintf("  %s %s: the semantic control ($eq with an "+
				"unguessable value — an operator object that means exactly what the baseline "+
				"scalar meant) did NOT read like the baseline (HTTP %d vs HTTP %d), so this "+
				"endpoint reacts to the SHAPE of a nested object rather than evaluating it as a "+
				"predicate; field abandoned", s.endpoint, label, eq.code, d.base.code))
			break
		}

		where := "parameter " + field
		param := field
		if all {
			where = "every parameter (" + strings.Join(s.fields, ", ") + ")"
			param = strings.Join(s.fields, ",")
		}
		// The bypass claim is reserved for a probe that crossed an AUTHORIZATION
		// boundary: the baseline was refused with 401 or 403 and the probe was
		// not, or a session cookie was newly minted.
		//
		// 404 is deliberately excluded. "404 when the row is absent, 200 when it
		// is present" is the ordinary REST not-found idiom and exists on public,
		// unauthenticated endpoints; treating it as an auth boundary turned every
		// injectable catalogue lookup into a Critical authentication bypass. Same
		// for 410 and anything else that is not 401/403: without a refusal that
		// means "you are not allowed", there is no authorization to bypass.
		authRefused := d.base.code == http.StatusUnauthorized || d.base.code == http.StatusForbidden
		bypass := (authRefused && probe.code >= 200 && probe.code < 400) ||
			(!d.base.setCookie && probe.setCookie)

		title := fmt.Sprintf("NoSQL operator injection (%s) in %s", op.label, where)
		sev, cvss := state.SeverityHigh, opCVSS
		impact := "a caller controls part of the query predicate, so they can select records " +
			"the application never meant to expose to them"
		if bypass {
			title = fmt.Sprintf("Authentication/authorization bypass via NoSQL operator injection (%s) in %s",
				op.label, where)
			sev, cvss = state.SeverityCritical, bypassCVSS
			impact = "an unauthenticated caller reaches an authenticated response without " +
				"knowing any credential, because the credential comparison was replaced by a " +
				"predicate the caller wrote"
		}

		return state.Finding{
			ID:       fmt.Sprintf("NOSQLI-%s-%d", aID, n),
			Title:    title,
			Severity: sev,
			Target:   s.endpoint,
			Param:    param,
			Description: fmt.Sprintf(
				"%s accepts a nested query operator where it expected a scalar. The operator %s, "+
					"sent as %s, produced a different response from an unguessable non-matching "+
					"value — while the SAME payload in a non-operator shape (%s) produced a "+
					"response identical to the baseline, and two different non-matching values "+
					"produced identical responses. The probe was not refused: it returned HTTP %d "+
					"where the baseline returned HTTP %d, so this is not a validator rejecting an "+
					"odd type. And the semantic control — $eq with an unguessable value, which is "+
					"an operator OBJECT that means exactly what the baseline scalar meant — read "+
					"identically to the baseline, so the endpoint evaluates the object as a "+
					"predicate rather than reacting to its shape. Content, determinism, rejection "+
					"and shape-sensitivity are therefore all excluded; what remains is that the "+
					"operator reached the query.",
				s.endpoint, op.label, encodingName(s.mode), controlDescription(s.mode),
				probe.code, d.base.code),
			Evidence: fmt.Sprintf(
				"baseline (non-matching value)\n  %s\n  %s\n\ncontrol (%s, same content, no operator)\n  %s\n  %s\n\nsemantic control ($eq — an operator object meaning the same as the baseline value)\n  %s\n  %s\n\nprobe (%s as a query operator)\n  %s\n  %s",
				d.base.desc, d.base.excerpt(), controlDescription(s.mode), d.ctrl.desc, d.ctrl.excerpt(),
				eq.desc, eq.excerpt(), op.label, probe.desc, probe.excerpt()),
			Repro:     probe.desc,
			Impact:    impact,
			Tool:      t.Name(),
			Validated: true,
			CVSS:      cvss,
			FoundAt:   time.Now().UTC(),
		}, true, notes
	}
	return state.Finding{}, false, notes
}

func encodingName(mode string) string {
	switch mode {
	case modeJSON:
		return "a nested object in the JSON request body"
	case modeForm:
		return "a bracketed key in the form-encoded request body"
	default:
		return "a bracketed key in the query string"
	}
}
