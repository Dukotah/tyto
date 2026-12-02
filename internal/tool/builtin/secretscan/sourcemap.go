package secretscan

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/dukotah/tyto/internal/state"
)

// Source-map recovery, item G9.
//
// THE PROBLEM THIS SOLVES. A regex scan of a production bundle reads minified,
// mangled, tree-shaken output. The build step that produced it also commonly
// emits a .map carrying `sourcesContent` — the ORIGINAL, unminified modules,
// comments and all — and deploys it next to the bundle because the default
// webpack/vite config says to. Every secret the bundler inlined, every commented
// credential, every internal API path is in there in its pre-minification form.
// Scanning app.js and skipping app.js.map is scanning the photocopy and ignoring
// the original.
//
// Two findings come out of this: the exposed map itself (source disclosure), and
// any secret recovered from the sources it carries, attributed to the original
// file name so the operator can tell the client WHICH module to fix.
//
// Bounded like everything else here: same-host maps only, a cap on maps per
// bundle, a cap on map body size and a cap on recovered sources scanned. Inline
// `data:` maps are read from the bundle itself — no extra request.

const (
	maxSourceMaps   = 4         // .map files followed per run
	maxMapBody      = 2 << 20   // a map is bigger than its bundle; allow 2 MiB
	maxMapSources   = 40        // recovered original files scanned per map
	maxSourceLength = 256 << 10 // per recovered source scan cap
)

// sourceMapRefRe matches both comment spellings of the annotation, `//#` (current)
// and `//@` (legacy), plus the CSS form.
var sourceMapRefRe = regexp.MustCompile(`(?i)(?://|/\*)[#@]\s*sourceMappingURL\s*=\s*([^\s'"*]+)`)

// sourceMap is the subset of the v3 source-map format that matters here.
type sourceMap struct {
	Version        int      `json:"version"`
	File           string   `json:"file"`
	Sources        []string `json:"sources"`
	SourcesContent []string `json:"sourcesContent"`
}

// mineSourceMaps finds the source maps a bundle points at, recovers the original
// sources and scans them for secrets. jsURL is the bundle's URL and js its body.
func (t *Tool) mineSourceMaps(ctx context.Context, jsURL string, js []byte, seen map[string]bool) ([]state.Finding, []state.Credential) {
	var findings []state.Finding
	var creds []state.Credential

	refs := sourceMapRefRe.FindAllStringSubmatch(string(js), -1)
	count := 0
	for _, m := range refs {
		if count >= maxSourceMaps {
			break
		}
		ref := strings.TrimSpace(m[1])
		mapURL, raw, ok := t.loadSourceMap(ctx, jsURL, ref)
		if !ok {
			continue
		}
		count++

		var sm sourceMap
		if err := json.Unmarshal(raw, &sm); err != nil {
			continue
		}
		if len(sm.SourcesContent) == 0 {
			// A map with no inlined sources still discloses the module graph,
			// which is worth saying, but there is nothing to scan.
			findings = append(findings, state.Finding{
				Title:    "Exposed JavaScript source map",
				Severity: state.SeverityLow,
				Target:   mapURL,
				Description: fmt.Sprintf("%s publishes a source map (%s) listing %d original module paths. "+
					"It carries no sourcesContent, so no original source was recovered, but the module "+
					"graph and internal paths are disclosed.", jsURL, mapURL, len(sm.Sources)),
				Evidence:  fmt.Sprintf("sourceMappingURL=%s; version=%d; sources=%d; sourcesContent=0", ref, sm.Version, len(sm.Sources)),
				Repro:     fmt.Sprintf("curl -s %s | head -c 400", mapURL),
				Impact:    "Internal module layout and file names are published to every visitor.",
				Validated: true,
			})
			continue
		}

		findings = append(findings, state.Finding{
			Title:    "Exposed JavaScript source map (original source recovered)",
			Severity: state.SeverityMedium,
			Target:   mapURL,
			Description: fmt.Sprintf("%s publishes a source map at %s carrying sourcesContent: %d original, "+
				"unminified module(s) were recovered from it, including comments stripped from the "+
				"shipped bundle. Pre-minification source is the richest place a client-side secret hides.",
				jsURL, mapURL, len(sm.SourcesContent)),
			Evidence:  fmt.Sprintf("sourceMappingURL=%s; version=%d; sources=%d; sourcesContent=%d", ref, sm.Version, len(sm.Sources), len(sm.SourcesContent)),
			Repro:     fmt.Sprintf("curl -s %s | python3 -c 'import json,sys; m=json.load(sys.stdin); print(m[\"sources\"])'", mapURL),
			Impact:    "The application's original source, including comments and inlined configuration, is readable by anyone.",
			Validated: true,
		})

		for i, content := range sm.SourcesContent {
			if i >= maxMapSources {
				break
			}
			if content == "" {
				continue
			}
			if len(content) > maxSourceLength {
				content = content[:maxSourceLength]
			}
			name := "source[" + fmt.Sprint(i) + "]"
			if i < len(sm.Sources) && strings.TrimSpace(sm.Sources[i]) != "" {
				name = sm.Sources[i]
			}
			label := fmt.Sprintf("%s (sourcemap: %s)", mapURL, name)
			f, c := scan(label, []byte(content), seen)
			for j := range f {
				f[j].Description = fmt.Sprintf("%s — recovered from the ORIGINAL source %q inside the published "+
					"source map %s, not from the minified bundle.", f[j].Description, name, mapURL)
				if f[j].Repro == "" {
					f[j].Repro = fmt.Sprintf("curl -s %s | python3 -c 'import json,sys; m=json.load(sys.stdin); print(m[\"sourcesContent\"][%d])'", mapURL, i)
				}
			}
			findings, creds = append(findings, f...), append(creds, c...)
		}
	}
	return findings, creds
}

// loadSourceMap resolves ref against the bundle URL and returns the map bytes.
// An inline `data:` map is decoded from the reference with no request at all; a
// cross-host map is skipped (bounded to the same host, like every other fetch
// here). The returned string is the map's URL for reporting ("inline" for a
// data: map).
func (t *Tool) loadSourceMap(ctx context.Context, jsURL, ref string) (string, []byte, bool) {
	if strings.HasPrefix(strings.ToLower(ref), "data:") {
		raw, ok := decodeDataURI(ref)
		if !ok {
			return "", nil, false
		}
		return jsURL + " (inline source map)", raw, true
	}
	bu, err := url.Parse(jsURL)
	if err != nil {
		return "", nil, false
	}
	r, err := url.Parse(ref)
	if err != nil {
		return "", nil, false
	}
	abs := bu.ResolveReference(r)
	if abs.Scheme != "http" && abs.Scheme != "https" {
		return "", nil, false
	}
	if !strings.EqualFold(abs.Host, bu.Host) {
		return "", nil, false
	}
	body, err := t.fetchLimit(ctx, abs.String(), maxMapBody)
	if err != nil || len(body) == 0 {
		return "", nil, false
	}
	return abs.String(), body, true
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
