// Package rewrite is tyto's declarative request-rewrite engine (item E5).
//
// Three jobs come up on every authenticated engagement and all three are the
// same shape — match a request, change one thing about it:
//
//   - AUTH INJECTION: put a bearer token (or cookie) on every request to the
//     API so the scan is testing the authenticated surface at all;
//   - TENANT SWITCHING: flip the tenant/org identifier so the same request is
//     replayed as another customer, which is how a BOLA is proven;
//   - SESSION PINNING: force one known-good session onto traffic that would
//     otherwise carry whatever the browser had.
//
// Doing those by hand means editing adapters. Doing them declaratively means a
// rules file the operator can read, diff, and hand to the client as part of the
// method. A rule is `match -> mutate`, rules apply in file order, and every
// firing is traced by RULE NAME AND FIELD — never by value, because the whole
// point is that these rules carry credentials.
//
// What this package does NOT do: decide anything. It mutates requests the
// operator's own proxy session already issued, strictly downstream of the Scope
// Guard and only for in-scope traffic (see internal/proxy). It cannot create a
// request, cannot retarget one at a host the scope does not contain (the host
// is matched, never set), and adds no approval or denial of its own.
package rewrite

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Rule is one match -> mutate pair.
type Rule struct {
	// Name identifies the rule in the trace. Required and unique: an untraceable
	// rewrite is worse than no rewrite.
	Name string `yaml:"name"`
	// Match selects requests. An empty Match matches every request the engine is
	// given (which the proxy has already scope-filtered).
	Match Match `yaml:"match"`

	SetHeaders    map[string]string `yaml:"set_headers"`
	RemoveHeaders []string          `yaml:"remove_headers"`
	SetQuery      map[string]string `yaml:"set_query"`
	RemoveQuery   []string          `yaml:"remove_query"`
	// SetForm / RemoveForm act on an application/x-www-form-urlencoded body.
	SetForm    map[string]string `yaml:"set_form"`
	RemoveForm []string          `yaml:"remove_form"`
	// BodyReplace is literal substring replacement, for bodies that are neither
	// a form nor worth modelling (JSON, GraphQL, XML).
	BodyReplace []Replacement `yaml:"body_replace"`
}

// Replacement is one literal substring substitution in a request body.
type Replacement struct {
	From string `yaml:"from"`
	To   string `yaml:"to"`
}

// Match is the selector half of a rule. Every set field must hold for the rule
// to fire (AND), and a list field holds if any of its entries matches (OR).
type Match struct {
	Hosts        []string          `yaml:"hosts"`
	Methods      []string          `yaml:"methods"`
	PathPrefix   string            `yaml:"path_prefix"`
	PathRegex    string            `yaml:"path_regex"`
	HasQuery     string            `yaml:"has_query"`
	HasHeader    string            `yaml:"has_header"`
	HeaderEquals map[string]string `yaml:"header_equals"`
	BodyContains string            `yaml:"body_contains"`
}

// Fired is one rule firing: which rule, and which FIELDS it changed. Values are
// deliberately absent — a rule whose job is to inject a bearer token must not
// print the token into a log, a report, or a terminal someone screenshots.
type Fired struct {
	Rule    string
	Changes []string
}

func (f Fired) String() string {
	if len(f.Changes) == 0 {
		return f.Rule
	}
	return f.Rule + " (" + strings.Join(f.Changes, "; ") + ")"
}

// Engine is a compiled, immutable rule set. It is safe for concurrent use.
type Engine struct {
	rules []compiled
}

type compiled struct {
	rule  Rule
	regex *regexp.Regexp
}

// file is the on-disk shape: a top-level `rules:` list.
type file struct {
	Rules []Rule `yaml:"rules"`
}

// Parse compiles a rule file. It rejects a rule with no name, a duplicate name,
// an uncompilable path_regex, or no mutation at all — a rule that changes
// nothing is a typo, and failing loudly at load beats a silent no-op mid-run.
func Parse(b []byte) (*Engine, error) {
	var f file
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true) // a misspelled key is a rule that silently never fires
	if err := dec.Decode(&f); err != nil && err != io.EOF {
		return nil, fmt.Errorf("parse rewrite rules: %w", err)
	}
	if len(f.Rules) == 0 {
		return nil, fmt.Errorf("parse rewrite rules: no rules found (expected a top-level `rules:` list)")
	}
	eng := &Engine{}
	seen := map[string]bool{}
	for i, r := range f.Rules {
		if strings.TrimSpace(r.Name) == "" {
			return nil, fmt.Errorf("rules[%d]: name is required", i)
		}
		if seen[r.Name] {
			return nil, fmt.Errorf("rules[%d]: duplicate rule name %q", i, r.Name)
		}
		seen[r.Name] = true
		if !r.mutates() {
			return nil, fmt.Errorf("rules[%d] (%s): rule changes nothing", i, r.Name)
		}
		c := compiled{rule: r}
		if r.Match.PathRegex != "" {
			re, err := regexp.Compile(r.Match.PathRegex)
			if err != nil {
				return nil, fmt.Errorf("rules[%d] (%s): path_regex: %w", i, r.Name, err)
			}
			c.regex = re
		}
		eng.rules = append(eng.rules, c)
	}
	return eng, nil
}

// Names returns the rule names in file order.
func (e *Engine) Names() []string {
	out := make([]string, 0, len(e.rules))
	for _, c := range e.rules {
		out = append(out, c.rule.Name)
	}
	return out
}

// Count is how many rules are loaded.
func (e *Engine) Count() int {
	if e == nil {
		return 0
	}
	return len(e.rules)
}

// Rewrite applies every matching rule to req in place and returns the names of
// the rules that fired, in order. It satisfies proxy.Rewriter.
func (e *Engine) Rewrite(req *http.Request) ([]string, error) {
	fired, err := e.Apply(req)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(fired))
	for _, f := range fired {
		out = append(out, f.Rule)
	}
	return out, nil
}

// Apply applies every matching rule to req in place and returns the full trace.
// On error req may be partially mutated, so the caller must abort the exchange
// rather than forward it — internal/proxy does.
func (e *Engine) Apply(req *http.Request) ([]Fired, error) {
	if e == nil || req == nil || len(e.rules) == 0 {
		return nil, nil
	}
	// The body is read once, shared by matching and mutation, and written back
	// once at the end, so a dozen rules do not each buffer the request.
	body, hadBody, err := readBody(req)
	if err != nil {
		return nil, err
	}
	bodyChanged := false

	var trace []Fired
	for _, c := range e.rules {
		if !c.matches(req, body) {
			continue
		}
		f := Fired{Rule: c.rule.Name}
		applyHeaders(req, c.rule, &f)
		applyQuery(req, c.rule, &f)
		if nb, changed := applyBody(req, c.rule, body, &f); changed {
			body = nb
			bodyChanged = true
		}
		if len(f.Changes) > 0 {
			trace = append(trace, f)
		}
	}
	if hadBody || bodyChanged {
		setBody(req, body)
	}
	return trace, nil
}

// mutates reports whether a rule changes anything at all.
func (r Rule) mutates() bool {
	return len(r.SetHeaders) > 0 || len(r.RemoveHeaders) > 0 ||
		len(r.SetQuery) > 0 || len(r.RemoveQuery) > 0 ||
		len(r.SetForm) > 0 || len(r.RemoveForm) > 0 || len(r.BodyReplace) > 0
}

func (c compiled) matches(req *http.Request, body []byte) bool {
	m := c.rule.Match
	if len(m.Hosts) > 0 && !matchesAny(m.Hosts, hostOf(req), true) {
		return false
	}
	if len(m.Methods) > 0 && !matchesAny(m.Methods, req.Method, true) {
		return false
	}
	path := "/"
	if req.URL != nil && req.URL.Path != "" {
		path = req.URL.Path
	}
	if m.PathPrefix != "" && !strings.HasPrefix(path, m.PathPrefix) {
		return false
	}
	if c.regex != nil && !c.regex.MatchString(path) {
		return false
	}
	if m.HasQuery != "" {
		if req.URL == nil || !req.URL.Query().Has(m.HasQuery) {
			return false
		}
	}
	if m.HasHeader != "" && req.Header.Get(m.HasHeader) == "" {
		return false
	}
	for k, v := range m.HeaderEquals {
		if req.Header.Get(k) != v {
			return false
		}
	}
	if m.BodyContains != "" && !bytes.Contains(body, []byte(m.BodyContains)) {
		return false
	}
	return true
}

// hostOf prefers the request's Host header, falling back to the URL — the proxy
// sets both, but a hand-built request may set only one.
func hostOf(req *http.Request) string {
	if req.Host != "" {
		return req.Host
	}
	if req.URL != nil {
		return req.URL.Host
	}
	return ""
}

func matchesAny(set []string, value string, fold bool) bool {
	for _, s := range set {
		if fold && strings.EqualFold(s, value) {
			return true
		}
		if !fold && s == value {
			return true
		}
	}
	return false
}

func applyHeaders(req *http.Request, r Rule, f *Fired) {
	if req.Header == nil {
		req.Header = http.Header{}
	}
	for _, k := range sortedKeys(r.SetHeaders) {
		req.Header.Set(k, r.SetHeaders[k])
		// Setting the Host header on a proxied request means retargeting it, so
		// keep req.Host in step rather than sending a mismatched pair.
		if strings.EqualFold(k, "Host") {
			req.Host = r.SetHeaders[k]
		}
		f.Changes = append(f.Changes, "set header "+http.CanonicalHeaderKey(k))
	}
	for _, k := range r.RemoveHeaders {
		if req.Header.Get(k) == "" {
			continue
		}
		req.Header.Del(k)
		f.Changes = append(f.Changes, "removed header "+http.CanonicalHeaderKey(k))
	}
}

func applyQuery(req *http.Request, r Rule, f *Fired) {
	if req.URL == nil || (len(r.SetQuery) == 0 && len(r.RemoveQuery) == 0) {
		return
	}
	q := req.URL.Query()
	for _, k := range sortedKeys(r.SetQuery) {
		q.Set(k, r.SetQuery[k])
		f.Changes = append(f.Changes, "set query "+k)
	}
	for _, k := range r.RemoveQuery {
		if !q.Has(k) {
			continue
		}
		q.Del(k)
		f.Changes = append(f.Changes, "removed query "+k)
	}
	req.URL.RawQuery = q.Encode()
}

// applyBody mutates the request body. Form mutations only apply when the
// content type says the body IS a form; body_replace is literal and applies to
// any body.
func applyBody(req *http.Request, r Rule, body []byte, f *Fired) ([]byte, bool) {
	changed := false
	if len(r.SetForm) > 0 || len(r.RemoveForm) > 0 {
		if isForm(req) {
			vals, err := url.ParseQuery(string(body))
			if err == nil {
				for _, k := range sortedKeys(r.SetForm) {
					vals.Set(k, r.SetForm[k])
					f.Changes = append(f.Changes, "set form field "+k)
					changed = true
				}
				for _, k := range r.RemoveForm {
					if !vals.Has(k) {
						continue
					}
					vals.Del(k)
					f.Changes = append(f.Changes, "removed form field "+k)
					changed = true
				}
				if changed {
					body = []byte(vals.Encode())
				}
			}
		} else {
			// Say so rather than silently doing nothing: a form rule on a JSON
			// body is a mistake the operator needs to see in the trace.
			f.Changes = append(f.Changes, "form fields skipped (body is not form-encoded)")
		}
	}
	for i, rep := range r.BodyReplace {
		if rep.From == "" || !bytes.Contains(body, []byte(rep.From)) {
			continue
		}
		body = bytes.ReplaceAll(body, []byte(rep.From), []byte(rep.To))
		f.Changes = append(f.Changes, fmt.Sprintf("body replacement %d applied", i+1))
		changed = true
	}
	return body, changed
}

func isForm(req *http.Request) bool {
	ct := req.Header.Get("Content-Type")
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(ct)), "application/x-www-form-urlencoded")
}

// readBody buffers the request body so rules can match and mutate it. It
// returns whether there was a body at all.
func readBody(req *http.Request) ([]byte, bool, error) {
	if req.Body == nil || req.Body == http.NoBody {
		return nil, false, nil
	}
	b, err := io.ReadAll(req.Body)
	req.Body.Close()
	if err != nil {
		return nil, true, fmt.Errorf("read request body: %w", err)
	}
	req.Body = io.NopCloser(bytes.NewReader(b))
	return b, true, nil
}

// setBody installs body as the request body, keeping ContentLength and GetBody
// consistent — GetBody matters because the evidence recorder uses it to capture
// the body without consuming it.
func setBody(req *http.Request, body []byte) {
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}
	// A rewritten body invalidates a chunked/compressed framing decision made
	// for the original.
	req.Header.Del("Content-Encoding")
	req.TransferEncoding = nil
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
