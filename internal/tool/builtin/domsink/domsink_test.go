package domsink

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// The constants below are copied VERBATIM from proving-ground/lab-surfaces.py so
// this replica serves the same bytes the surfaces lab serves. The lab binds a
// fixed port and other lanes are live on it, so the adapter is proved against
// this httptest replica instead.
const labProfileHTML = `<!doctype html><html><head><title>Profile</title></head><body>
<h1>Your profile</h1><div id="greeting"></div>
<script>
// DOM XSS: the fragment goes straight into an HTML sink and is never sent to
// the server, so no server-side reflection check and no canary can see it. This
// class is matched semantically on purpose; see the answer key.
var who = decodeURIComponent(location.hash.slice(1));
document.getElementById("greeting").innerHTML = "Hello, " + who;
</script>
</body></html>`

const labBundleJS = `"use strict";var NW=function(){return{boot:function(){}}}();
//# sourceMappingURL=/static/bundle.js.map
`

// labIndexHTML is the lab's index reduced to what this adapter reads: the
// bundle <script src>, the link to /profile, and the two decoy links.
const labIndexHTML = `<!doctype html><html><head><title>Northwind Platform (surfaces lab)</title>
<script src="/static/bundle.js"></script></head><body>
<h1>Northwind Platform</h1>
<ul>
  <li><a href="/profile">/profile</a></li>
  <li><a href="/lookup?q=hello">/lookup?q=</a> reflection, HTML-encoded</li>
  <li><a href="/go?to=/home">/go?to=</a> redirect with an enforced allowlist</li>
</ul></body></html>`

// labServer serves the surfaces-lab routes this lane's classes live on.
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
	mux.HandleFunc("/profile", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(labProfileHTML))
	})
	mux.HandleFunc("/static/bundle.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(labBundleJS))
	})
	// The two decoys on this surface: reflection done RIGHT and a redirect with
	// an enforced allowlist. Neither is a client-side sink.
	mux.HandleFunc("/lookup", func(w http.ResponseWriter, r *http.Request) {
		term := html.EscapeString(r.URL.Query().Get("q"))
		_, _ = w.Write([]byte("<h1>Lookup</h1><p>No match for " + term + "</p>"))
	})
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		dest := r.URL.Query().Get("to")
		switch dest {
		case "/home", "/profile", "/billing":
			w.Header().Set("Location", dest)
			w.WriteHeader(http.StatusFound)
		default:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("destination not on the allowlist\n"))
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// findingText is the answer key's matcher: a class counts as FOUND when a
// finding's combined text contains one of its match strings, lowercased.
func findingText(title, desc, ev, repro, impact, remediation string) string {
	return strings.ToLower(strings.Join([]string{title, desc, ev, repro, impact, remediation}, " "))
}

// answer-key-surfaces.json, class dom-xss-hash-sink.
var domXSSMatches = []string{
	"dom-based xss",
	"dom-based cross-site",
	"client-side xss sink",
	"dom xss sink",
}

func TestDomsinkFindsTheLabHashSink(t *testing.T) {
	srv := labServer(t)

	res, err := New().Execute(context.Background(), action.Action{ID: "a1", Target: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Success {
		t.Fatalf("expected success, got %q", res.Err)
	}

	var matched bool
	var sinkFinding string
	for _, f := range res.Findings {
		txt := findingText(f.Title, f.Description, f.Evidence, f.Repro, f.Impact, "")
		if !strings.Contains(txt, "innerhtml") {
			continue
		}
		sinkFinding = f.Title
		for _, m := range domXSSMatches {
			if strings.Contains(txt, m) {
				matched = true
			}
		}
		// Static analysis did not execute the page, so the finding must NOT
		// claim validation: Validated means directly observed.
		if f.Validated {
			t.Errorf("sink finding %q claims Validated; static analysis cannot observe exploitation", f.Title)
		}
		if !strings.Contains(txt, "location.hash") {
			t.Errorf("finding %q does not name the source: %s", f.Title, f.Evidence)
		}
		if !strings.Contains(f.Evidence, "innerHTML") {
			t.Errorf("finding %q evidence does not quote the sink line: %q", f.Title, f.Evidence)
		}
	}
	if sinkFinding == "" {
		t.Fatalf("no innerHTML sink finding at all; got %d findings: %v", len(res.Findings), titles(res.Findings))
	}
	if !matched {
		t.Errorf("sink finding %q contains none of the answer-key match strings %v", sinkFinding, domXSSMatches)
	}
}

// The flow in the lab crosses a variable (`who`), one line apart. A detector
// that only looks at a single statement misses it, which is the whole point.
func TestDomsinkFollowsASourceThroughAVariable(t *testing.T) {
	hits := analyze("inline", `
var who = decodeURIComponent(location.hash.slice(1));
document.getElementById("greeting").innerHTML = "Hello, " + who;
`)
	if len(hits) != 1 {
		t.Fatalf("want exactly one flow, got %d: %+v", len(hits), hits)
	}
	if hits[0].viaVar != "who" || hits[0].source != "location.hash" || hits[0].sink.name != "innerHTML" {
		t.Errorf("unexpected flow: %+v", hits[0])
	}
}

// A sink read BEFORE the source is assigned is not a flow.
func TestDomsinkIgnoresASinkBeforeTheSource(t *testing.T) {
	hits := analyze("inline", `
el.innerHTML = greeting;
var greeting = location.hash;
`)
	if len(hits) != 0 {
		t.Errorf("a sink above the source is not a flow, got %+v", hits)
	}
}

// NEGATIVE: a clean app. Sanitised output, a sink with a constant, a source that
// goes nowhere dangerous, and the same decoy routes. Nothing may be reported.
func TestDomsinkQuietOnACleanApp(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`<!doctype html><html><head>
<script src="/static/app.js"></script></head><body>
<a href="/profile">profile</a><a href="/lookup?q=hi">lookup</a>
<script>
var who = decodeURIComponent(location.hash.slice(1));
document.getElementById("greeting").textContent = "Hello, " + who;
</script></body></html>`))
	})
	mux.HandleFunc("/profile", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`<html><body><div id="g"></div>
<script>document.getElementById("g").innerHTML = "<b>static markup</b>";</script>
</body></html>`))
	})
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte("var t=document.title;document.getElementById('x').innerHTML=escapeHTML(t);\n"))
	})
	mux.HandleFunc("/lookup", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<p>No match for " + html.EscapeString(r.URL.Query().Get("q")) + "</p>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	res, err := New().Execute(context.Background(), action.Action{ID: "a2", Target: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Success {
		t.Fatalf("expected success, got %q", res.Err)
	}
	if len(res.Findings) != 0 {
		t.Errorf("clean app must produce no findings, got %v", titles(res.Findings))
	}
}

// Missing SRI on a THIRD-PARTY script is observed in the markup, so it is
// validated — and the third-party origin is never contacted. A same-host script
// is not an SRI finding.
func TestDomsinkReportsMissingSRIOnThirdPartyScriptsOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`<html><head>
<script src="https://cdn.example.test/widget.js"></script>
<script src="https://cdn.example.test/pinned.js" integrity="sha384-abc"></script>
<script src="/static/local.js"></script>
</head><body>ok</body></html>`))
	}))
	defer srv.Close()

	res, err := New().Execute(context.Background(), action.Action{ID: "a3", Target: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	var sri int
	for _, f := range res.Findings {
		if !strings.Contains(f.Title, "Subresource Integrity") {
			t.Errorf("unexpected finding %q", f.Title)
			continue
		}
		sri++
		if !f.Validated {
			t.Errorf("an SRI finding is read from the markup and must be Validated: %q", f.Title)
		}
		if !strings.Contains(f.Evidence, "widget.js") {
			t.Errorf("SRI finding should name the unpinned script, got %q", f.Evidence)
		}
	}
	if sri != 1 {
		t.Errorf("want exactly one missing-SRI finding (the unpinned third-party script), got %d", sri)
	}
}

func TestDomsinkSurvivesAnUnreachableTarget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := srv.URL
	srv.Close()

	res, err := New().Execute(context.Background(), action.Action{ID: "a4", Target: url})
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

func titles(fs []state.Finding) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.Title)
	}
	return out
}
