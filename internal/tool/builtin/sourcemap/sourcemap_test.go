package sourcemap

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
	"github.com/dukotah/tyto/internal/tool/builtin/secretscan"
)

// Copied VERBATIM from proving-ground/lab-surfaces.py: the bundle, its map, and
// the canary the answer key matches on. The lab binds a fixed port that other
// lanes are using, so the adapter is proved against this replica.
const labCanary = "sourcemap-canary-1d5a"

const labBundleJS = `"use strict";var NW=function(){return{boot:function(){}}}();
//# sourceMappingURL=/static/bundle.js.map
`

const labIndexHTML = `<!doctype html><html><head><title>Northwind Platform (surfaces lab)</title>
<script src="/static/bundle.js"></script></head><body><h1>Northwind Platform</h1></body></html>`

func labBundleMap() string {
	raw, err := json.MarshalIndent(map[string]any{
		"version": 3,
		"file":    "bundle.js",
		"sources": []string{"src/config.ts", "src/boot.ts"},
		"sourcesContent": []string{
			"// src/config.ts — NOT meant to ship\n" +
				"export const INTERNAL_API = 'http://10.0.4.12:9200';\n" +
				"export const SIGNING_KEY = '" + labCanary + "';\n",
			"import {SIGNING_KEY} from './config';\nexport function boot(){}\n",
		},
		"names":    []string{},
		"mappings": "AAAA",
	}, "", "  ")
	if err != nil {
		panic(err)
	}
	return string(raw)
}

// labServer serves the lab's sourcemap surface. The .map is NOT linked from any
// page: it is reachable only by following the sourceMappingURL comment.
func labServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(labIndexHTML))
	})
	mux.HandleFunc("/static/bundle.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(labBundleJS))
	})
	mux.HandleFunc("/static/bundle.js.map", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(labBundleMap()))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// findingText is the answer key's matcher: title + description + evidence +
// repro + impact + remediation, lowercased.
func findingText(f state.Finding) string {
	return strings.ToLower(strings.Join([]string{
		f.Title, f.Description, f.Evidence, f.Repro, f.Impact,
	}, " "))
}

func titles(fs []state.Finding) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.Title)
	}
	return out
}

// answer-key-surfaces.json, class exposed-sourcemap-sources: match is the canary
// that lives in the map's sourcesContent.
func TestSourcemapRecoversTheLabCanary(t *testing.T) {
	srv := labServer(t)

	res, err := New().Execute(context.Background(), action.Action{ID: "a1", Target: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Success {
		t.Fatalf("expected success, got %q", res.Err)
	}
	if len(res.Findings) == 0 {
		t.Fatal("no finding for a served map carrying sourcesContent")
	}

	var hit *state.Finding
	for i := range res.Findings {
		if strings.Contains(findingText(res.Findings[i]), strings.ToLower(labCanary)) {
			hit = &res.Findings[i]
		}
	}
	if hit == nil {
		t.Fatalf("no finding contains the answer-key match %q; findings: %v\n%+v",
			labCanary, titles(res.Findings), res.Findings)
	}
	if !hit.Validated {
		t.Errorf("the map was fetched and read, so %q must be Validated", hit.Title)
	}
	if hit.Severity != state.SeverityHigh {
		t.Errorf("a map disclosing a signing key should be High, got %s", hit.Severity)
	}
	// The module graph and the internal host are disclosure too.
	txt := findingText(*hit)
	for _, want := range []string{"src/config.ts", "internal_api", "10.0.4.12"} {
		if !strings.Contains(txt, strings.ToLower(want)) {
			t.Errorf("finding text should name %q: %s", want, hit.Evidence)
		}
	}
}

// THE DIAGNOSIS, pinned as a test. secretscan already follows the
// sourceMappingURL and recovers the same sources — that machinery is fine — but
// it reports the canary NOWHERE: its generic secret regex does not recognise
// `SIGNING_KEY`, and even on a match its evidence is redacted to a pattern name
// plus four leading characters. So the class was unreachable by construction,
// not by missing wiring. If secretscan is ever changed to quote recovered
// values, this test fails and this adapter's reason for existing is gone.
func TestSecretscanRecoversTheMapButNeverQuotesTheCanary(t *testing.T) {
	srv := labServer(t)

	res, err := secretscan.New().Execute(context.Background(), action.Action{ID: "b1", Target: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	var sawMap, sawCanary bool
	for _, f := range res.Findings {
		txt := findingText(f)
		if strings.Contains(txt, "source map") {
			sawMap = true
		}
		if strings.Contains(txt, strings.ToLower(labCanary)) {
			sawCanary = true
		}
	}
	if !sawMap {
		t.Error("secretscan should still report the exposed map itself; the recovery path is not the gap")
	}
	if sawCanary {
		t.Skip("secretscan now quotes the recovered canary, so this adapter's disclosure evidence is redundant")
	}
}

// NEGATIVE: a bundle with no sourceMappingURL, and a .map that 404s. Nothing may
// be reported — a detector that always fires is worse than none.
func TestSourcemapQuietWithoutAMap(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`<html><head><script src="/static/app.js"></script></head><body>ok</body></html>`))
	})
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, _ *http.Request) {
		// Built with source maps disabled: no annotation at all.
		_, _ = w.Write([]byte("\"use strict\";var a=1;function b(c){return c+a}\n"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	res, err := New().Execute(context.Background(), action.Action{ID: "a2", Target: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Errorf("no annotation means no finding, got %v", titles(res.Findings))
	}
}

// An annotation whose map is NOT served (the normal, correct deployment: maps
// built but not published) is not a finding either.
func TestSourcemapQuietWhenTheMapIsNotServed(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`<html><head><script src="/static/app.js"></script></head><body>ok</body></html>`))
	})
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("var a=1;\n//# sourceMappingURL=/static/app.js.map\n"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	res, err := New().Execute(context.Background(), action.Action{ID: "a3", Target: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Errorf("an unserved map is correct behaviour, got %v", titles(res.Findings))
	}
}

// A cross-host map is out of scope for a fetch and must be skipped, not followed.
func TestSourcemapDoesNotFollowACrossHostMap(t *testing.T) {
	var elsewhere bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		elsewhere = true
		_, _ = w.Write([]byte(labBundleMap()))
	}))
	defer other.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`<html><head><script src="/static/app.js"></script></head><body>ok</body></html>`))
	})
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("var a=1;\n//# sourceMappingURL=" + other.URL + "/app.js.map\n"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	res, err := New().Execute(context.Background(), action.Action{ID: "a4", Target: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if elsewhere {
		t.Error("a cross-host map must not be fetched")
	}
	if len(res.Findings) != 0 {
		t.Errorf("a skipped cross-host map is not a finding, got %v", titles(res.Findings))
	}
}

// A map with no sourcesContent still discloses the module graph, at Low.
func TestSourcemapReportsAGraphOnlyMapAsLow(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`<html><head><script src="/static/app.js"></script></head><body>ok</body></html>`))
	})
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("var a=1;\n//# sourceMappingURL=/static/app.js.map\n"))
	})
	mux.HandleFunc("/static/app.js.map", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"version":3,"file":"app.js","sources":["src/a.ts"],"mappings":"AAAA"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	res, err := New().Execute(context.Background(), action.Action{ID: "a5", Target: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("want one graph-disclosure finding, got %v", titles(res.Findings))
	}
	if got := res.Findings[0].Severity; got != state.SeverityLow {
		t.Errorf("a map with no sourcesContent is Low, got %s", got)
	}
	if !strings.Contains(res.Findings[0].Description, "src/a.ts") {
		t.Errorf("the module path should be named: %q", res.Findings[0].Description)
	}
}

// An inline data: map is decoded from the bundle with no extra request.
func TestSourcemapDecodesAnInlineMap(t *testing.T) {
	inline := base64Of(`{"version":3,"sources":["src/cfg.ts"],` +
		`"sourcesContent":["export const SIGNING_KEY = '` + labCanary + `';\n"]}`)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`<html><head><script src="/static/app.js"></script></head><body>ok</body></html>`))
	})
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("var a=1;\n//# sourceMappingURL=data:application/json;base64," + inline + "\n"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	res, err := New().Execute(context.Background(), action.Action{ID: "a6", Target: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || !strings.Contains(res.Findings[0].Evidence, labCanary) {
		t.Fatalf("inline map should disclose the canary, got %v", titles(res.Findings))
	}
}

func TestSourcemapSurvivesAnUnreachableTarget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := srv.URL
	srv.Close()

	res, err := New().Execute(context.Background(), action.Action{ID: "a7", Target: url})
	if err != nil {
		t.Fatalf("a dead target is not a tool error: %v", err)
	}
	if len(res.Findings) != 0 {
		t.Errorf("a dead target must yield no findings, got %v", titles(res.Findings))
	}
	if res.Output == "" {
		t.Error("the unreachable case belongs in Output, not in a finding")
	}
}

func base64Of(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
