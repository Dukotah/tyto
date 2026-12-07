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
// adapter refuses to report it. Every claim rests on a THREE-WAY differential
// against a control that is the same content in a non-operator SHAPE:
//
//	baseline  field = "<random>"                 a value that cannot match
//	baseline' field = "<other random>"           the determinism check
//	control   field = "{\"$ne\":\"<random>\"}"   the operator, as a STRING
//	probe     field =  {"$ne":"<random>"}        the operator, as an OBJECT
//
//	(query/form mode: control is field[<benign-key>]=<random>, probe is
//	 field[$ne]=<random> — same bracket coercion, only the key differs)
//
// A finding requires baseline == baseline' (the endpoint is deterministic for a
// non-matching value), control == baseline (the endpoint does not react to the
// CONTENT of the value, so a reaction cannot be attributed to the bytes), and
// probe != baseline. Only the SHAPE differs between control and probe, so the
// only remaining explanation is that the shape reached the query.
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
//	A 500 under an unexpected type. A difference, yes — and reported, because a
//	type-confusion crash from a nested object IS the app handing user input to
//	its query layer. It is reported as operator injection at High, not as an
//	authentication bypass: the bypass claim is reserved for a probe that turned
//	a >=400 into a <400 or minted a session cookie.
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
	maxSites    = 6        // forms/endpoints tested per run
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
