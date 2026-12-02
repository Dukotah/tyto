// Package sourcemap proves SOURCE DISCLOSURE through published JavaScript
// source maps, and quotes the disclosed material.
//
// WHY THIS EXISTS NEXT TO secretscan. secretscan already follows a bundle's
// `//# sourceMappingURL=` comment and recovers `sourcesContent` — that machinery
// works and this adapter deliberately does not duplicate its secret regexes.
// What secretscan cannot do is EVIDENCE the disclosure: by design it redacts
// every match down to a pattern name plus the first four and last two characters
// of the value, and its generic secret regex only fires on a small keyword set
// (`api_key`, `secret`, `password`, `token`), so an exposed constant called
// SIGNING_KEY, or an internal host URL, is recovered and then reported as
// nothing at all. For a source-DISCLOSURE finding the disclosed line IS the
// finding: the client needs to see which of their own source lines a stranger
// can read, and a redacted fingerprint cannot tell them that.
//
// So this adapter reports the exposure, not the secret: it lists the original
// module paths the map publishes and quotes, bounded, the lines of recovered
// source that carry configuration-shaped constants (keys, tokens, internal
// hosts, credentials). It recommends rotation precisely because quoting is the
// point — anything readable here is already public.
//
// Passive and GET-only (CategoryRecon / RiskLow). Same-host maps only, with caps
// on maps per bundle, map body size, sources scanned and lines quoted. Inline
// `data:` maps are decoded from the bundle with no extra request. Everything is
// directly observed in responses this tool received, so findings are validated.
package sourcemap

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// Tool implements source-map source disclosure detection.
type Tool struct{ http *http.Client }

// New returns a sourcemap Tool.
func New() *Tool {
	return &Tool{http: &http.Client{Timeout: 8 * time.Second}}
}

func (t *Tool) Name() string              { return "sourcemap" }
func (t *Tool) Category() action.Category { return action.CategoryRecon }
func (t *Tool) MaxRisk() action.RiskLevel { return action.RiskLow }

const (
	maxBody       = 512 << 10 // page / bundle read cap
	maxMapBody    = 2 << 20   // a map is bigger than its bundle
	maxScripts    = 10        // same-host <script src> bundles followed
	maxMapsPerJS  = 4         // maps followed per bundle
	maxMapSources = 40        // recovered sources inspected per map
	maxQuoted     = 6         // interesting source lines quoted per map
	lineCap       = 200       // characters quoted per line
	maxSourceList = 12        // module paths named in the finding
)

// mapRefRe matches both comment spellings of the annotation, `//#` (current) and
// `//@` (legacy), plus the CSS form.
var mapRefRe = regexp.MustCompile(`(?i)(?://|/\*)[#@]\s*sourceMappingURL\s*=\s*([^\s'"*]+)`)

var scriptSrcRe = regexp.MustCompile(`(?i)<script[^>]+src\s*=\s*["']([^"']+)["']`)

// interestingRe marks a recovered source line worth quoting: a constant whose
// NAME says it is configuration or a credential, or an internal-looking URL.
// Matching on the name (not on the value) is what lets this report an exposed
// `SIGNING_KEY` that no value-shaped secret regex recognises.
var interestingRe = regexp.MustCompile(`(?i)\b(?:[a-z0-9_]*(?:key|secret|token|password|passwd|credential|cred|auth|signing|private|internal|admin|api)[a-z0-9_]*)\b\s*[:=]|https?://(?:localhost|127\.0\.0\.1|10\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|192\.168\.)`)

// sourceMapDoc is the subset of the v3 source-map format that matters here.
type sourceMapDoc struct {
	Version        int      `json:"version"`
	File           string   `json:"file"`
	Sources        []string `json:"sources"`
	SourcesContent []string `json:"sourcesContent"`
}

// Execute fetches the target, its same-host bundles, and any source map those
// bundles point at, and reports what each map discloses.
func (t *Tool) Execute(ctx context.Context, a action.Action) (action.Result, error) {
	res := action.Result{ActionID: a.ID, Tool: t.Name(), StartedAt: time.Now().UTC()}
	target := normalizeURL(a.Target)

	body, err := t.fetch(ctx, target, maxBody)
	if err != nil {
		res.Err = err.Error()
		res.Output = fmt.Sprintf("%s: no HTTP response (%v)", target, err)
		res.FinishedAt = time.Now().UTC()
		// A connection error is not a tool failure; report it and move on.
		return res, nil
	}

	// The page itself can carry an annotation (rare, but free), then every
	// same-host bundle it loads.
	type doc struct {
		url  string
		body []byte
	}
	docs := []doc{{target, body}}
	for i, src := range sameHostScripts(target, body) {
		if i >= maxScripts {
			break
		}
		js, err := t.fetch(ctx, src, maxBody)
		if err != nil {
			continue // an unreachable bundle must not fail the pass
		}
		docs = append(docs, doc{src, js})
	}

	var findings []state.Finding
	seenMaps := map[string]bool{}
	for _, d := range docs {
		refs := mapRefRe.FindAllStringSubmatch(string(d.body), -1)
		followed := 0
		for _, m := range refs {
			if followed >= maxMapsPerJS {
				break
			}
			ref := strings.TrimSpace(m[1])
			mapURL, raw, ok := t.loadMap(ctx, d.url, ref)
			if !ok {
				continue
			}
			followed++
			if seenMaps[mapURL] {
				continue
			}
			seenMaps[mapURL] = true

			var sm sourceMapDoc
			if err := json.Unmarshal(raw, &sm); err != nil {
				continue
			}
			findings = append(findings, mapFinding(d.url, mapURL, ref, sm))
		}
	}

	for i := range findings {
		findings[i].ID = fmt.Sprintf("SRCMAP-%s-%d", a.ID, i)
		findings[i].Tool = t.Name()
		findings[i].FoundAt = time.Now().UTC()
	}
	res.Findings = findings
	res.Success = true
	res.Output = fmt.Sprintf("%s: %d document(s) checked for sourceMappingURL, %d source map(s) retrieved",
		target, len(docs), len(findings))
	res.FinishedAt = time.Now().UTC()
	return res, nil
}

// mapFinding renders one retrieved map. A map with sourcesContent discloses the
// original source and is quoted; a map without still discloses the module graph.
func mapFinding(jsURL, mapURL, ref string, sm sourceMapDoc) state.Finding {
	if len(sm.SourcesContent) == 0 {
		return state.Finding{
			Title:    "Exposed source map discloses the module graph",
			Severity: state.SeverityLow,
			Target:   mapURL,
			Description: fmt.Sprintf("%s points at a source map at %s, which is served and lists %d original "+
				"module path(s): %s. It carries no sourcesContent, so no original source was recovered, but "+
				"the internal file layout is published to every visitor.",
				jsURL, mapURL, len(sm.Sources), strings.Join(namesOf(sm.Sources), ", ")),
			Evidence:  fmt.Sprintf("sourceMappingURL=%s; version=%d; sources=%d; sourcesContent=0", ref, sm.Version, len(sm.Sources)),
			Repro:     fmt.Sprintf("curl -s %s | head -c 400", mapURL),
			Impact:    "Internal module layout and file names are readable by anyone.",
			Validated: true,
		}
	}

	quoted, sev := quoteInteresting(sm)
	ev := fmt.Sprintf("sourceMappingURL=%s; version=%d; sources=%d; sourcesContent=%d",
		ref, sm.Version, len(sm.Sources), len(sm.SourcesContent))
	if len(quoted) > 0 {
		ev += "\nrecovered original source lines (quoted verbatim from the served map):\n" + strings.Join(quoted, "\n")
	}
	desc := fmt.Sprintf("%s points at a source map at %s that is served publicly and carries sourcesContent: "+
		"%d original, unminified module(s) were recovered from it — %s — including comments and inlined "+
		"configuration the shipped bundle had stripped. The map is not linked from any page; it is reachable "+
		"only by following the sourceMappingURL comment in the bundle, which is exactly what a browser (or "+
		"this check) does automatically.",
		jsURL, mapURL, len(sm.SourcesContent), strings.Join(namesOf(sm.Sources), ", "))
	if len(quoted) > 0 {
		desc += " The recovered source contains configuration-shaped constants, quoted in the evidence: " +
			"anything named there is already public and must be treated as compromised and rotated, not " +
			"merely hidden. The disclosed values are shown in full on purpose — a redacted fingerprint " +
			"cannot tell the owner which of their own constants a stranger can read."
	}
	return state.Finding{
		Title:       "Exposed source map discloses original application source",
		Severity:    sev,
		Target:      mapURL,
		Description: desc,
		Evidence:    ev,
		Repro: fmt.Sprintf("curl -s %s | python3 -c 'import json,sys; m=json.load(sys.stdin); "+
			"print(\"\\n\".join(m[\"sourcesContent\"]))'", mapURL),
		Impact: "The application's original source — module layout, comments, and any constant the build " +
			"inlined — is readable by anyone who fetches the map. Where that includes keys or internal " +
			"hostnames, they are disclosed credentials and internal-network intelligence, not just source.",
		Validated: true,
	}
}

// quoteInteresting pulls the configuration-shaped lines out of the recovered
// sources, bounded, and raises severity when any were found.
func quoteInteresting(sm sourceMapDoc) ([]string, state.Severity) {
	var out []string
	sev := state.SeverityMedium
	for i, content := range sm.SourcesContent {
		if i >= maxMapSources || len(out) >= maxQuoted {
			break
		}
		if content == "" {
			continue
		}
		name := fmt.Sprintf("source[%d]", i)
		if i < len(sm.Sources) && strings.TrimSpace(sm.Sources[i]) != "" {
			name = sm.Sources[i]
		}
		for _, line := range strings.Split(content, "\n") {
			if len(out) >= maxQuoted {
				break
			}
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || !interestingRe.MatchString(trimmed) {
				continue
			}
			if len(trimmed) > lineCap {
				trimmed = trimmed[:lineCap] + "…"
			}
			out = append(out, fmt.Sprintf("  %s: %s", name, trimmed))
			sev = state.SeverityHigh
		}
	}
	return out, sev
}

// namesOf bounds the module-path list named in prose.
func namesOf(sources []string) []string {
	if len(sources) == 0 {
		return []string{"(no source list)"}
	}
	out := make([]string, 0, maxSourceList+1)
	for i, s := range sources {
		if i >= maxSourceList {
			out = append(out, fmt.Sprintf("(+%d more)", len(sources)-maxSourceList))
			break
		}
		s = strings.TrimSpace(s)
		if s == "" {
			s = fmt.Sprintf("source[%d]", i)
		}
		out = append(out, s)
	}
	return out
}

// loadMap resolves ref against the bundle URL and returns the map bytes. An
// inline `data:` map is decoded from the reference with no request; a cross-host
// map is skipped, like every other fetch here.
func (t *Tool) loadMap(ctx context.Context, jsURL, ref string) (string, []byte, bool) {
	if strings.HasPrefix(strings.ToLower(ref), "data:") {
		raw, ok := decodeDataURI(ref)
		if !ok {
			return "", nil, false
		}
		return jsURL + " (inline source map)", raw, true
	}
	base, err := url.Parse(jsURL)
	if err != nil {
		return "", nil, false
	}
	r, err := url.Parse(ref)
	if err != nil {
		return "", nil, false
	}
	abs := base.ResolveReference(r)
	if abs.Scheme != "http" && abs.Scheme != "https" {
		return "", nil, false
	}
	if !strings.EqualFold(abs.Host, base.Host) {
		return "", nil, false
	}
	raw, err := t.fetch(ctx, abs.String(), maxMapBody)
	if err != nil || len(raw) == 0 {
		return "", nil, false
	}
	return abs.String(), raw, true
}

// decodeDataURI decodes a base64 (or percent-encoded) data: URI payload.
func decodeDataURI(ref string) ([]byte, bool) {
	i := strings.Index(ref, ",")
	if i < 0 {
		return nil, false
	}
	meta, payload := ref[:i], ref[i+1:]
	if strings.Contains(strings.ToLower(meta), ";base64") {
		raw, err := base64.StdEncoding.DecodeString(payload)
		if err != nil {
			return nil, false
		}
		return raw, true
	}
	un, err := url.QueryUnescape(payload)
	if err != nil {
		return nil, false
	}
	return []byte(un), true
}

// sameHostScripts resolves the page's <script src> URLs and keeps the same-host
// ones in document order.
func sameHostScripts(pageURL string, body []byte) []string {
	base, err := url.Parse(pageURL)
	if err != nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, m := range scriptSrcRe.FindAllStringSubmatch(string(body), -1) {
		ref, err := url.Parse(strings.TrimSpace(m[1]))
		if err != nil {
			continue
		}
		abs := base.ResolveReference(ref)
		if abs.Scheme != "http" && abs.Scheme != "https" {
			continue
		}
		if !strings.EqualFold(abs.Host, base.Host) || seen[abs.String()] {
			continue
		}
		seen[abs.String()] = true
		out = append(out, abs.String())
	}
	return out
}

func (t *Tool) fetch(ctx context.Context, u string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "tyto-sourcemap")
	resp, err := t.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, limit))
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
