// Package nosqlinject detects and (separately, under approval) exploits
// MongoDB-style OPERATOR INJECTION: the class where a document-store query is
// built from request data, so a caller who sends a nested object where the app
// expected a scalar gets to write part of the query predicate instead of
// supplying a value to it.
//
// The three shapes it covers are the three that occur in the field:
//
//	a JSON body     {"user":"x","pass":{"$ne":null}}  — the classic login bypass
//	a query string  ?user[$ne]=x                      — frameworks (qs, Rack,
//	                PHP, Express' extended parser) silently turn a bracketed key
//	                into a nested object, so the attacker never needs a body
//	a filter-level  ?$where=return%20true             — an operator smuggled in
//	                operator                            beside the app's own
//	                                                    conditions, which in a
//	                                                    $where is server-side
//	                                                    JavaScript
//
// WHAT IS AND IS NOT A DECISION HERE
// ==================================
// "The response changed when I sent a weird value" is not injection, and this
// adapter refuses to report it. Every claim rests on a FIVE-leg differential in
// which only the SHAPE of the payload varies, plus a DIRECTION test:
//
//	baseline  field = "<random>"                 a value that cannot match
//	baseline' field = "<other random>"           the determinism check
//	control   field = "{\"$ne\":\"<random>\"}"   the operator, as a STRING
//	semantic  field =  {"$eq":"<random>"}        an operator OBJECT that means
//	                                             exactly what the baseline meant
//	probe     field =  {"$ne":"<random>"}        the operator, as an OBJECT
//
//	(query/form mode: control is field[<benign-key>]=<random>, semantic is
//	 field[$eq]=<random>, probe is field[$ne]=<random> — same bracket coercion,
//	 only the key differs)
//
// A finding requires ALL of:
//
//  1. baseline == baseline'  — the endpoint is deterministic for a non-matching
//     value, so a later difference is not a clock or a nonce.
//  2. control == baseline    — the endpoint does not react to the CONTENT of the
//     value, so a reaction cannot be attributed to the bytes.
//  3. probe != baseline      — the operator shape changed something.
//  4. DIRECTION: the probe did NOT return a status the baseline never returned.
//     A new 4xx or 5xx is a REFUSAL — a type schema, a $-key blocklist, a WAF, a
//     parser that crashes. It is evidence the payload was rejected, which is the
//     opposite of evidence that it was interpreted, and claiming it fires on
//     exactly the applications that implemented the recommended mitigation.
//  5. semantic == baseline   — {"$eq":<fresh token>} is the same predicate as
//     the baseline scalar, so an endpoint that evaluates the object as a
//     predicate must answer it like the baseline. An endpoint that merely reacts
//     to the SHAPE (a validator answering 200 with "invalid input", a framework
//     dropping the parameter, a sanitizer stripping the key) answers it like the
//     probe, and the field is abandoned.
//
// The AUTHORIZATION-BYPASS claim is narrower still: the baseline must have been
// refused with 401 or 403 and the probe not, or a session cookie must have been
// newly minted. A 404 is NOT an authorization boundary — "404 absent, 200
// present" is the ordinary REST not-found idiom and lives on public endpoints,
// and reading it as auth turned every injectable catalogue lookup into a
// Critical authentication bypass.
//
// FILTER-LEVEL OPERATORS ARE A DIFFERENT TOOL. $where/$expr have to be probed
// with the application's own conditions dropped, which on a real MongoDB is an
// unindexed server-side-JavaScript predicate over a whole collection. That lives
// in nosqlfilter (CategoryExploit, RiskHigh, unconditional ApprovalGater), with
// its own per-operator control and a TRUE/FALSE confirmation: the key is only
// claimed when the predicate answers both ways, so a 403 from a policy layer can
// never read as server-side JavaScript execution.
//
// WHAT A FALSE POSITIVE WOULD LOOK LIKE, AND WHY EACH IS EXCLUDED
//
//	A search box that echoes the term. baseline and probe differ because the
//	echoed term differs — excluded, because every random value this adapter
//	sends is scrubbed out of the body before comparison (see reply.sig), so an
//	echo of the input cannot by itself create a difference.
//
//	A nonce, timestamp or request id in the body. baseline != baseline' and the
//	field is abandoned. A deliberate false NEGATIVE: better to miss than to
//	report a clock as an injection.
//
//	A framework that coerces ANY bracketed key into an object and behaves
//	differently when the scalar it wanted is gone. control (a benign bracketed
//	key) already differs from baseline, so the field is abandoned. This is the
//	rule that keeps a bracket-INSENSITIVE endpoint that merely drops the
//	parameter from being called injectable.
//
//	Input validation that rejects braces. control differs from baseline, field
//	abandoned. Also a deliberate false negative.
//
//	An app that REFUSES the operator shape by type — express-mongo-sanitize, a
//	joi/zod schema, a typed DTO — with a distinguishable 400/403/422. The
//	brace-rejection guard cannot catch this, because that guard is a VALUE check
//	and a type rejection only moves the PROBE. Excluded by the direction test:
//	a status the baseline never returned is a rejection. This was the worst FP
//	this package had — it fired, three times, on the mitigation itself.
//
//	A WAF or policy layer that refuses any $-prefixed parameter name in front of
//	an app with no document store at all. Excluded by the same direction test,
//	and at the filter level by the TRUE/FALSE confirmation, which a blocked key
//	can never satisfy because it answers both sides identically.
//
//	A 500 under an unexpected type. A difference, yes — and now ABANDONED, not
//	reported. A stack trace is not proof that a predicate reached a query, and a
//	500 from a request-validation middleware is indistinguishable from outside.
//	An earlier version of this comment claimed that case as a finding; it is a
//	deliberate false negative, written to res.Output with the status quoted.
//
// NO LAB STRINGS. There is no path, parameter name, payload or response token in
// this package that exists because proving-ground/lab-nosql.py uses it. Endpoints
// and field names come from the operator's params or from parsing the HTML forms
// the target itself serves; the decision is a property of the differential. A
// detector keyed to a lab scores on the bench and finds nothing for a client.
//
// Evidence comes free: the http.Client here is built with a NIL Transport, so
// net/http resolves the process default per request and internal/evidence
// archives every exchange behind every finding.
package nosqlinject

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// Request-shaping modes. query is a GET query string, json a POST JSON body,
// form a POST application/x-www-form-urlencoded body — the last two differ only
// in how a nested object has to be spelled.
const (
	modeQuery = "query"
	modeJSON  = "json"
	modeForm  = "form"
)

const (
	maxBody     = 64 << 10 // body read cap per probe
	bodyExcerpt = 320      // quoted proof length per reply
	maxFields   = 6        // fields injected per site
	maxSites    = 8        // forms/endpoints tested per run
)

// token is an unguessable value that cannot match a stored record and cannot
// act as a regex metacharacter, so it is safe both as a baseline value and
// inside a $regex. It is also what reply.sig scrubs, which is why it must be
// distinctive rather than short.
func token() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "tytoz000000000000"
	}
	return "tytoz" + hex.EncodeToString(b)
}

// reply is one probed response reduced to what a decision may rest on.
type reply struct {
	code      int
	body      string
	setCookie bool
	desc      string // the request as an operator would re-send it
}

// sig is the comparable fingerprint of a reply: the status code plus the body
// with whitespace collapsed and every value this adapter sent replaced by a
// placeholder. Scrubbing the sent values is what stops an endpoint that merely
// ECHOES its input from looking like an endpoint that INTERPRETED it.
//
// Set-Cookie is deliberately not part of the fingerprint: a session cookie is
// random per request, so including it would make every comparison fail. It is
// carried beside the fingerprint and read only as a severity signal.
func (r reply) sig(sent []string) string {
	b := r.body
	for _, s := range sent {
		if len(s) >= 4 {
			b = strings.ReplaceAll(b, s, "<sent>")
		}
	}
	return strconv.Itoa(r.code) + "|" + strings.Join(strings.Fields(b), " ")
}

// excerpt quotes a bounded prefix of the body for a finding's Evidence. A
// finding that only counts what it saw is an assertion; a reader cannot check
// an assertion.
func (r reply) excerpt() string {
	b := strings.Join(strings.Fields(r.body), " ")
	if len(b) > bodyExcerpt {
		b = b[:bodyExcerpt] + "..."
	}
	return fmt.Sprintf("HTTP %d %s", r.code, b)
}

// site is one injectable request shape: where to send, how to encode, and which
// fields carry values.
type site struct {
	mode     string
	endpoint string            // absolute URL, no query string for query mode
	fields   []string          // sorted, capped at maxFields
	baseline map[string]string // field -> the non-matching value sent for it
	origin   string            // how this site was found, for res.Output
}

// sentValues is every value this probe put on the wire for the site, which is
// what reply.sig scrubs.
func (s site) sentValues(extra ...string) []string {
	out := make([]string, 0, len(s.baseline)+len(extra))
	for _, f := range s.fields {
		out = append(out, s.baseline[f])
	}
	return append(out, extra...)
}

// probeSpec describes one request relative to a site's baseline.
type probeSpec struct {
	field   string            // the field whose value is replaced ("" = none)
	all     bool              // replace EVERY field instead of one
	raw     string            // json mode: the raw JSON to use as the value
	suffix  string            // query/form mode: bracket suffix, e.g. "[$ne]"
	value   string            // query/form mode: the replacement value
	isolate bool              // drop the baseline fields; send only extra
	extra   map[string]string // extra top-level keys, as strings
}

// client is the HTTP side, plus a hard request budget. A detection probe that
// can fire an unbounded number of requests at a client's endpoint is not a
// detection probe.
type client struct {
	http   *http.Client
	budget int
	spent  int
}

func (c *client) exhausted() bool { return c.spent >= c.budget }

func (c *client) do(ctx context.Context, s site, p probeSpec) (reply, error) {
	if c.exhausted() {
		return reply{}, fmt.Errorf("request budget of %d exhausted", c.budget)
	}
	c.spent++
	switch s.mode {
	case modeJSON:
		parts := make([]string, 0, len(s.fields)+len(p.extra))
		if !p.isolate {
			for _, f := range s.fields {
				v := strconv.Quote(s.baseline[f])
				if (p.all || f == p.field) && p.raw != "" {
					v = p.raw
				}
				parts = append(parts, strconv.Quote(f)+":"+v)
			}
		}
		for _, k := range sortedKeys(p.extra) {
			parts = append(parts, strconv.Quote(k)+":"+strconv.Quote(p.extra[k]))
		}
		body := "{" + strings.Join(parts, ",") + "}"
		return c.send(ctx, http.MethodPost, s.endpoint, "application/json", body,
			fmt.Sprintf("POST %s  Content-Type: application/json  %s", s.endpoint, body))
	default:
		q := url.Values{}
		if !p.isolate {
			for _, f := range s.fields {
				// Only a spec that actually carries a bracketed key replaces the
				// field. A spec with no suffix is a BASELINE request, and it must
				// send the field's baseline value — substituting p.value (empty)
				// there would make the baseline itself an empty-parameter request,
				// which silently turns every later comparison into a comparison
				// against the wrong thing. That bug existed and the decoy test
				// passed for the wrong reason until it was caught.
				if (p.all || f == p.field) && p.suffix != "" {
					q.Set(f+p.suffix, p.value)
					continue
				}
				q.Set(f, s.baseline[f])
			}
		}
		for _, k := range sortedKeys(p.extra) {
			q.Set(k, p.extra[k])
		}
		enc := q.Encode()
		if s.mode == modeForm {
			return c.send(ctx, http.MethodPost, s.endpoint,
				"application/x-www-form-urlencoded", enc,
				fmt.Sprintf("POST %s  %s", s.endpoint, enc))
		}
		u := s.endpoint
		if enc != "" {
			u += "?" + enc
		}
		return c.send(ctx, http.MethodGet, u, "", "", "GET "+u)
	}
}

func (c *client) send(ctx context.Context, method, u, ctype, body, desc string) (reply, error) {
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rdr)
	if err != nil {
		return reply{}, err
	}
	req.Header.Set("User-Agent", "tyto-nosqlinject")
	req.Header.Set("Accept", "application/json, text/html;q=0.8")
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return reply{}, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	return reply{
		code:      resp.StatusCode,
		body:      string(b),
		setCookie: resp.Header.Get("Set-Cookie") != "",
		desc:      desc,
	}, nil
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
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
