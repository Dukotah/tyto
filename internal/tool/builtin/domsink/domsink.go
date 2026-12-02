// Package domsink finds client-side DOM XSS sinks by STATIC analysis of the
// JavaScript an application actually serves, plus missing Subresource Integrity
// on third-party scripts.
//
// WHY STATIC, AND WHY THIS IS NOT spacrawl. A DOM XSS whose source is the URL
// FRAGMENT is invisible to every server-side check in the arsenal: the fragment
// never leaves the browser, so no reflection probe, no injected canary and no
// response diff can ever see it. The only two ways to find it are to execute the
// page in a browser (expensive, non-deterministic — that is what spacrawl is
// for) or to read the code the server hands you. This adapter reads the code: it
// fetches the page, the pages it links to one hop out, and their same-host
// scripts, and looks for a flow from a client-controlled SOURCE
// (location.hash, location.search, document.referrer, window.name, postMessage
// data) into a dangerous SINK (innerHTML, outerHTML, document.write, eval,
// setTimeout/setInterval with a string, insertAdjacentHTML, jQuery .html()).
//
// HONESTY ABOUT CONFIDENCE. Static analysis without execution proves the SINK
// and the flow that reaches it; it does not prove exploitation. Those findings
// are therefore reported with Validated=false and say so in their own text, per
// this repo's rule that Validated means DIRECTLY OBSERVED. The missing-SRI
// findings are different: the <script> tag with a cross-origin src and no
// integrity attribute was observed verbatim in a response, so those are
// validated.
//
// It is passive and GET-only (CategoryRecon / RiskLow), bounded in pages,
// scripts and body size, and same-host for every fetch. It never contacts the
// third-party origin whose script it reports on. The Scope Guard has already
// authorized anything that reaches Execute; mined text only lands in quarantined
// Finding fields.
package domsink

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// Tool implements static DOM-sink analysis over a page and one hop of links.
type Tool struct{ http *http.Client }

// New returns a domsink Tool.
func New() *Tool {
	return &Tool{http: &http.Client{Timeout: 8 * time.Second}}
}

func (t *Tool) Name() string              { return "domsink" }
func (t *Tool) Category() action.Category { return action.CategoryRecon }
func (t *Tool) MaxRisk() action.RiskLevel { return action.RiskLow }

const (
	maxBody     = 512 << 10 // per-document read cap
	maxPages    = 10        // same-host pages followed one hop from the target
	maxScripts  = 10        // same-host script bodies fetched per run
	maxFindings = 12        // sink findings emitted per run
	maxSRI      = 6         // missing-SRI findings emitted per run
	snippetCap  = 220       // characters of source quoted as evidence
)

var (
	// scriptTagRe captures a <script ...> open tag's attributes, and
	// inlineScriptRe its body. Both are deliberately tolerant: this reads
	// shipped markup, not a well-formed document.
	scriptTagRe    = regexp.MustCompile(`(?is)<script\b([^>]*)>`)
	inlineScriptRe = regexp.MustCompile(`(?is)<script(?:\s[^>]*)?>(.*?)</script>`)
	srcAttrRe      = regexp.MustCompile(`(?i)\bsrc\s*=\s*["']([^"']+)["']`)
	integrityRe    = regexp.MustCompile(`(?i)\bintegrity\s*=\s*["'][^"']+["']`)
	hrefRe         = regexp.MustCompile(`(?i)<a[^>]+href\s*=\s*["']([^"'#]+)["']`)
	staticExtRe    = regexp.MustCompile(`(?i)\.(js|mjs|css|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|map|pdf|zip|mp4|webm)(\?|$)`)
	// assignRe captures `x = <expression>` (with or without a declaration
	// keyword) so a source captured into a variable can be followed to the sink
	// that consumes the variable one or more lines later.
	assignRe = regexp.MustCompile(`(?:\b(?:var|let|const)\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([^;\n]*)`)
)

// source is a client-controlled input an attacker can set from outside the page.
type source struct {
	name string
	re   *regexp.Regexp
}

var sources = []source{
	{"location.hash", regexp.MustCompile(`(?:\bdocument\.)?\blocation(?:\.href)?\s*\.\s*hash\b|\blocation\[["']hash["']\]`)},
	{"location.search", regexp.MustCompile(`(?:\bdocument\.)?\blocation(?:\.href)?\s*\.\s*search\b|\blocation\[["']search["']\]`)},
	{"location.href", regexp.MustCompile(`(?:\bdocument\.)?\blocation\s*\.\s*href\b|\bdocument\s*\.\s*URL\b`)},
	{"document.referrer", regexp.MustCompile(`\bdocument\s*\.\s*referrer\b`)},
	{"window.name", regexp.MustCompile(`\bwindow\s*\.\s*name\b`)},
	{"postMessage data", regexp.MustCompile(`\bonmessage\b|addEventListener\s*\(\s*["']message["']`)},
}

// sink is a DOM API that turns a string into markup or into code.
type sink struct {
	name     string
	re       *regexp.Regexp
	severity state.Severity
	effect   string
}

var sinks = []sink{
	{"innerHTML", regexp.MustCompile(`\.\s*innerHTML\s*(?:\+)?=`), state.SeverityHigh, "assigning a string to innerHTML parses it as HTML"},
	{"outerHTML", regexp.MustCompile(`\.\s*outerHTML\s*(?:\+)?=`), state.SeverityHigh, "assigning a string to outerHTML parses it as HTML"},
	{"insertAdjacentHTML", regexp.MustCompile(`\.\s*insertAdjacentHTML\s*\(`), state.SeverityHigh, "insertAdjacentHTML parses its second argument as HTML"},
	{"document.write", regexp.MustCompile(`\bdocument\s*\.\s*write(?:ln)?\s*\(`), state.SeverityHigh, "document.write parses its argument as HTML"},
	{"eval", regexp.MustCompile(`\beval\s*\(`), state.SeverityHigh, "eval executes its argument as JavaScript"},
	{"new Function", regexp.MustCompile(`\bnew\s+Function\s*\(`), state.SeverityHigh, "the Function constructor compiles its argument as JavaScript"},
	{"setTimeout/setInterval with a string", regexp.MustCompile(`\bset(?:Timeout|Interval)\s*\(\s*["'` + "`" + `]`), state.SeverityMedium, "setTimeout/setInterval evaluate a string argument as JavaScript"},
	{"jQuery .html()", regexp.MustCompile(`\.\s*html\s*\(\s*[^)\s]`), state.SeverityHigh, "jQuery .html() parses its argument as HTML"},
	{"location assignment", regexp.MustCompile(`\blocation\s*(?:\.\s*href\s*)?=`), state.SeverityMedium, "assigning to location navigates, which allows javascript: URLs"},
}

// hit is one source-to-sink flow found in one script.
type hit struct {
	script  string
	source  string
	sink    sink
	line    int
	snippet string
	viaVar  string // non-empty when the flow passed through this variable
	srcLine int    // line where the source was read (same as line when direct)
}

// Execute fetches the target, one hop of same-host links and their same-host
// scripts, and reports source-to-sink flows plus missing SRI.
func (t *Tool) Execute(ctx context.Context, a action.Action) (action.Result, error) {
	res := action.Result{ActionID: a.ID, Tool: t.Name(), StartedAt: time.Now().UTC()}
	target := normalizeURL(a.Target)

	root, err := t.fetch(ctx, target)
	if err != nil {
		res.Err = err.Error()
		res.Output = fmt.Sprintf("%s: no HTTP response (%v)", target, err)
		res.FinishedAt = time.Now().UTC()
		// A connection error is not a tool failure; report it and move on.
		return res, nil
	}

	pages := map[string][]byte{target: root}
	order := []string{target}
	for _, link := range sameHostLinks(target, root) {
		if len(order) >= maxPages {
			break
		}
		if _, dup := pages[link]; dup {
			continue
		}
		body, err := t.fetch(ctx, link)
		if err != nil {
			continue
		}
		pages[link], order = body, append(order, link)
	}

	var hits []hit
	var sri []state.Finding
	fetchedScripts := map[string]bool{}
	scriptCount := 0

	for _, page := range order {
		body := pages[page]
		for i, m := range inlineScriptRe.FindAllStringSubmatch(string(body), -1) {
			js := m[1]
			if strings.TrimSpace(js) == "" {
				continue
			}
			hits = append(hits, analyze(fmt.Sprintf("%s (inline script #%d)", page, i+1), js)...)
		}
		for _, s := range scriptTags(page, body) {
			if s.crossOrigin && !s.integrity {
				sri = append(sri, sriFinding(page, s.url))
				continue
			}
			if s.crossOrigin || fetchedScripts[s.url] || scriptCount >= maxScripts {
				continue
			}
			fetchedScripts[s.url] = true
			js, err := t.fetch(ctx, s.url)
			if err != nil {
				continue // an unreachable script must not fail the pass
			}
			scriptCount++
			hits = append(hits, analyze(s.url, string(js))...)
		}
	}

	findings := sinkFindings(hits)
	if len(sri) > maxSRI {
		sri = sri[:maxSRI]
	}
	findings = append(findings, sri...)
	for i := range findings {
		findings[i].ID = fmt.Sprintf("DOMSINK-%s-%d", a.ID, i)
		findings[i].Tool = t.Name()
		findings[i].Target = target
		findings[i].FoundAt = time.Now().UTC()
	}

	res.Findings = findings
	res.Success = true
	res.Output = fmt.Sprintf("%s: %d page(s), %d same-host script(s) analyzed statically, %d DOM sink flow(s), %d missing-SRI script(s)",
		target, len(order), scriptCount, len(hits), len(sri))
	res.FinishedAt = time.Now().UTC()
	return res, nil
}

// analyze is the static pass over one script body. It returns every flow it can
// justify: a source read on the same statement as a sink (direct), or a source
// captured into a variable that a later sink consumes (one level of taint).
func analyze(label, js string) []hit {
	lines := strings.Split(js, "\n")

	// Pass one: variables assigned from a source.
	type taint struct {
		source string
		line   int
	}
	tainted := map[string]taint{}
	for i, line := range lines {
		for _, m := range assignRe.FindAllStringSubmatch(line, -1) {
			name, rhs := m[1], m[2]
			// A one-character name is a minifier's variable, and following it
			// would make every later line that happens to use that letter look
			// tainted. A detector that always fires is worse than none.
			if len(name) < 2 || rhs == "" {
				continue
			}
			for _, s := range sources {
				if s.re.MatchString(rhs) {
					if _, dup := tainted[name]; !dup {
						tainted[name] = taint{source: s.name, line: i + 1}
					}
					break
				}
			}
		}
	}

	// Pass two: sinks, fed either directly or by a tainted variable.
	var out []hit
	for i, line := range lines {
		for _, sk := range sinks {
			if !sk.re.MatchString(line) {
				continue
			}
			direct := ""
			for _, s := range sources {
				if s.re.MatchString(line) {
					direct = s.name
					break
				}
			}
			if direct != "" {
				out = append(out, hit{script: label, source: direct, sink: sk,
					line: i + 1, snippet: snippet(line), srcLine: i + 1})
				continue
			}
			for name, tn := range tainted {
				if tn.line > i+1 {
					continue // the source is read after this sink; no flow
				}
				if !mentionsIdentifier(line, name) {
					continue
				}
				out = append(out, hit{script: label, source: tn.source, sink: sk,
					line: i + 1, snippet: snippet(line), viaVar: name, srcLine: tn.line})
				break
			}
		}
	}
	return out
}

// mentionsIdentifier reports whether line uses name as a whole identifier (not
// as a substring of a longer name and not as a property after a dot).
func mentionsIdentifier(line, name string) bool {
	for i := 0; i+len(name) <= len(line); i++ {
		if line[i:i+len(name)] != name {
			continue
		}
		if i > 0 {
			p := line[i-1]
			if isIdentChar(p) || p == '.' {
				continue
			}
		}
		if j := i + len(name); j < len(line) && isIdentChar(line[j]) {
			continue
		}
		return true
	}
	return false
}

func isIdentChar(c byte) bool {
	return c == '_' || c == '$' || (c >= '0' && c <= '9') ||
		(c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// sinkFindings renders the flows, deduplicated on (script, source, sink, line)
// and capped. The wording names the class in the vocabulary an operator and a
// report reader expect: a DOM-based XSS sink.
func sinkFindings(hits []hit) []state.Finding {
	seen := map[string]bool{}
	var out []state.Finding
	for _, h := range hits {
		key := fmt.Sprintf("%s|%s|%s|%d", h.script, h.source, h.sink.name, h.line)
		if seen[key] {
			continue
		}
		seen[key] = true
		if len(out) >= maxFindings {
			break
		}
		via := "on the same statement"
		if h.viaVar != "" {
			via = fmt.Sprintf("through the variable %q assigned at line %d", h.viaVar, h.srcLine)
		}
		out = append(out, state.Finding{
			Title:    fmt.Sprintf("DOM-based XSS sink: %s flows into %s", h.source, h.sink.name),
			Severity: h.sink.severity,
			Param:    h.source,
			Description: fmt.Sprintf("Static analysis of %s found a client-side XSS sink at line %d: the "+
				"attacker-controlled source %s reaches the %s sink %s. %s, so a value an attacker puts in "+
				"the URL (or in a message the page accepts) becomes markup or code in the victim's session. "+
				"This is a DOM XSS sink: the data never reaches the server, so no server-side reflection "+
				"check can see it. Analysis is static — the code was read, not executed — so this finding "+
				"is reported UNVALIDATED: it proves the sink and the flow, not exploitation. Confirm by "+
				"loading the page with a payload in the named source and watching the sink execute.",
				h.script, h.line, h.source, h.sink.name, via, h.sink.effect),
			Evidence: fmt.Sprintf("%s:%d: %s", h.script, h.line, h.snippet),
			Repro: fmt.Sprintf("open %s with a payload in %s (for a hash source: append #%s) and observe the %s sink",
				pageOf(h.script), h.source, "%3Cimg%20src=x%20onerror=alert(1)%3E", h.sink.name),
			Impact: "Script execution in the victim's browser in the application's origin: session theft, " +
				"action-on-behalf-of, and credential capture via an injected form.",
			CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
			Validated: false,
		})
	}
	return out
}

// sriFinding reports a third-party script loaded without Subresource Integrity.
// The tag was read from a response this tool received, so it is validated; the
// third-party origin is never contacted.
func sriFinding(page, src string) state.Finding {
	return state.Finding{
		Title:    "Third-party script loaded without Subresource Integrity",
		Severity: state.SeverityLow,
		Description: fmt.Sprintf("%s loads the cross-origin script %s with no integrity attribute and so "+
			"executes whatever that origin serves, in this application's origin, on every page load. If that "+
			"host (or anything able to answer for it) changes the file, the change runs here with full access "+
			"to the DOM and to any session the page holds.", page, src),
		Evidence: fmt.Sprintf("%s: <script src=%q> with no integrity attribute (tag observed in the response; "+
			"the third-party origin was not contacted)", page, src),
		Repro:     fmt.Sprintf("curl -s %s | grep -o '<script[^>]*%s[^>]*>'", page, lastSegment(src)),
		Impact:    "A change at the third party, or anyone who can answer for it, executes in this origin.",
		Validated: true,
	}
}

// scriptSrc is one <script src> with the two facts that decide what to do.
type scriptSrc struct {
	url         string
	crossOrigin bool
	integrity   bool
}

// scriptTags resolves every <script src> on the page against pageURL and
// classifies it. Order is deterministic (document order, deduplicated).
func scriptTags(pageURL string, body []byte) []scriptSrc {
	base, err := url.Parse(pageURL)
	if err != nil {
		return nil
	}
	var out []scriptSrc
	seen := map[string]bool{}
	for _, m := range scriptTagRe.FindAllStringSubmatch(string(body), -1) {
		attrs := m[1]
		sm := srcAttrRe.FindStringSubmatch(attrs)
		if sm == nil {
			continue
		}
		ref, err := url.Parse(strings.TrimSpace(sm[1]))
		if err != nil {
			continue
		}
		abs := base.ResolveReference(ref)
		if abs.Scheme != "http" && abs.Scheme != "https" {
			continue
		}
		if seen[abs.String()] {
			continue
		}
		seen[abs.String()] = true
		out = append(out, scriptSrc{
			url:         abs.String(),
			crossOrigin: !strings.EqualFold(abs.Host, base.Host),
			integrity:   integrityRe.MatchString(attrs),
		})
	}
	return out
}

// sameHostLinks returns the same-host, non-static page links on the document, in
// sorted order so a run is reproducible.
func sameHostLinks(pageURL string, body []byte) []string {
	base, err := url.Parse(pageURL)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	for _, m := range hrefRe.FindAllStringSubmatch(string(body), -1) {
		ref, err := url.Parse(strings.TrimSpace(m[1]))
		if err != nil {
			continue
		}
		abs := base.ResolveReference(ref)
		if abs.Scheme != "http" && abs.Scheme != "https" {
			continue
		}
		if !strings.EqualFold(abs.Host, base.Host) {
			continue
		}
		abs.Fragment = ""
		if staticExtRe.MatchString(abs.Path) {
			continue
		}
		if abs.String() == pageURL {
			continue
		}
		seen[abs.String()] = true
	}
	out := make([]string, 0, len(seen))
	for u := range seen {
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}

// pageOf strips the "(inline script #n)" suffix back to the page URL.
func pageOf(label string) string {
	if i := strings.Index(label, " (inline script"); i >= 0 {
		return label[:i]
	}
	return label
}

func lastSegment(u string) string {
	if i := strings.LastIndexByte(u, '/'); i >= 0 && i+1 < len(u) {
		return u[i+1:]
	}
	return u
}

// snippet trims and caps one source line for evidence.
func snippet(line string) string {
	s := strings.Join(strings.Fields(line), " ")
	if len(s) > snippetCap {
		s = s[:snippetCap] + "…"
	}
	return s
}

func (t *Tool) fetch(ctx context.Context, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "tyto-domsink")
	resp, err := t.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxBody))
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
