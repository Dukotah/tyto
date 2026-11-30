package evidence_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/evidence"
)

// labServer is a stand-in for tyto's proving ground: everything here talks to
// 127.0.0.1 only.
func labServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "hello lab")
	})
	mux.HandleFunc("/boom", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, `{"error":"you have an error in your SQL syntax"}`)
	})
	mux.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(strings.Repeat("A", 200<<10)))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// TestArchiveRecordsAndIndexes is the E1 core: every exchange a default-transport
// client issues under a tagged context lands in the archive, indexed and hashed.
func TestArchiveRecordsAndIndexes(t *testing.T) {
	srv := labServer(t)
	arc := evidence.NewMemStore()
	restore, already := evidence.Install(arc)
	if already {
		t.Fatal("an archive was already installed")
	}
	defer restore()

	// A tool-shaped client: nil Transport, exactly how tyto's adapters build it.
	client := &http.Client{}
	ctx, cap := evidence.TagContext(t.Context(), "corscheck", "A-1")
	for _, path := range []string{"/ok", "/boom"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer super-secret")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}

	if got := arc.Len(); got != 2 {
		t.Fatalf("archive length = %d, want 2", got)
	}
	if got := len(cap.IDs()); got != 2 {
		t.Fatalf("capture collected %d ids, want 2", got)
	}

	all := arc.All()
	for i, rec := range all {
		if rec.Seq != i+1 {
			t.Errorf("record %d Seq = %d, want %d", i, rec.Seq, i+1)
		}
		if rec.Tool != "corscheck" || rec.ActionID != "A-1" {
			t.Errorf("record %d provenance = %q/%q, want corscheck/A-1", i, rec.Tool, rec.ActionID)
		}
		if rec.RequestHash == "" {
			t.Errorf("record %d has no request hash", i)
		}
		if rec.ResponseHash == "" {
			t.Errorf("record %d has no response hash", i)
		}
		if rec.Host == "" {
			t.Errorf("record %d has no host", i)
		}
		if rec.Proto == "" {
			t.Errorf("record %d has no proto", i)
		}
		if got := rec.RequestHeaders.Get("Authorization"); got != "[REDACTED]" {
			t.Errorf("record %d leaked Authorization: %q", i, got)
		}
	}

	// Status-range query finds the error exchange and nothing else.
	errs := arc.Query(evidence.Query{StatusMin: 500})
	if len(errs) != 1 || errs[0].Status != 500 {
		t.Fatalf("StatusMin 500 query = %+v, want one 500", errs)
	}
	if !strings.Contains(errs[0].ResponseBody, "SQL syntax") {
		t.Errorf("500 body not archived: %q", errs[0].ResponseBody)
	}
	// Host index covers the lab host and nothing else.
	hosts := arc.Hosts()
	if len(hosts) != 1 {
		t.Fatalf("hosts = %v, want exactly the lab host", hosts)
	}
	if n := len(arc.Query(evidence.Query{Host: hosts[0]})); n != 2 {
		t.Errorf("host query returned %d, want 2", n)
	}
	if n := len(arc.Query(evidence.Query{Tool: "corscheck"})); n != 2 {
		t.Errorf("tool query returned %d, want 2", n)
	}
	if n := len(arc.Query(evidence.Query{Tool: "nmapscan"})); n != 0 {
		t.Errorf("wrong-tool query returned %d, want 0", n)
	}
	if n := len(arc.Query(evidence.Query{URLContains: "/boom"})); n != 1 {
		t.Errorf("URLContains query returned %d, want 1", n)
	}
	if n := len(arc.Query(evidence.Query{Limit: 1})); n != 1 {
		t.Errorf("Limit 1 returned %d", n)
	}
}

// TestUntaggedTrafficIsNotArchived is the safety property that makes a
// process-wide recorder acceptable: model/planner traffic never enters the
// archive, because it carries no action tag.
func TestUntaggedTrafficIsNotArchived(t *testing.T) {
	srv := labServer(t)
	arc := evidence.NewMemStore()
	restore, _ := evidence.Install(arc)
	defer restore()

	resp, err := (&http.Client{}).Get(srv.URL + "/ok")
	if err != nil {
		t.Fatal(err)
	}
	body := make([]byte, 64)
	n, _ := resp.Body.Read(body)
	resp.Body.Close()

	if arc.Len() != 0 {
		t.Fatalf("untagged request was archived: %+v", arc.All())
	}
	if string(body[:n]) != "hello lab" {
		t.Fatalf("pass-through corrupted the body: %q", body[:n])
	}
}

// TestDoubleInstallRefused keeps two engagements from stacking recorders and
// double-counting exchanges.
func TestDoubleInstallRefused(t *testing.T) {
	a, b := evidence.NewMemStore(), evidence.NewMemStore()
	restore, already := evidence.Install(a)
	defer restore()
	if already {
		t.Fatal("first install reported already-installed")
	}
	noop, already := evidence.Install(b)
	defer noop()
	if !already {
		t.Fatal("second install was allowed")
	}
	if evidence.Installed() != evidence.Archive(a) {
		t.Fatal("second install replaced the first archive")
	}
}

// TestRestorePutsTransportBack proves Install is reversible — a test or a second
// run is not permanently shadowed by a previous recorder.
func TestRestorePutsTransportBack(t *testing.T) {
	before := http.DefaultTransport
	restore, _ := evidence.Install(evidence.NewMemStore())
	if http.DefaultTransport == before {
		t.Fatal("Install did not replace the default transport")
	}
	restore()
	if http.DefaultTransport != before {
		t.Fatal("restore did not put the original transport back")
	}
	if evidence.Installed() != nil {
		t.Fatal("archive still reported installed after restore")
	}
}

// TestTruncationIsQuantified: a body over the cap is truncated, flagged, and the
// full size is still recorded honestly.
func TestTruncationIsQuantified(t *testing.T) {
	srv := labServer(t)
	arc := evidence.NewMemStore()
	restore, _ := evidence.Install(arc)
	defer restore()

	ctx, _ := evidence.TagContext(t.Context(), "dirfuzz", "A-9")
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/big", nil)
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	recs := arc.All()
	if len(recs) != 1 {
		t.Fatalf("archived %d records, want 1", len(recs))
	}
	rec := recs[0]
	if !rec.ResponseTruncated {
		t.Error("oversize body not flagged truncated")
	}
	if got := len(rec.ResponseBody); got != 64<<10 {
		t.Errorf("stored body = %d bytes, want the 64 KiB cap", got)
	}
	if rec.ResponseBodyBytes != 200<<10 {
		t.Errorf("full body size = %d, want %d", rec.ResponseBodyBytes, 200<<10)
	}
}

// TestSameRequestHash: the same question asked twice hashes alike and is
// retrievable as one group — the dedup/compare primitive E2 and E3 build on.
func TestSameRequestHash(t *testing.T) {
	arc := evidence.NewMemStore()
	mk := func(body string) string {
		return arc.Put(evidence.Record{
			Method: "GET", URL: "http://127.0.0.1:9/x", Status: 200,
			RequestHeaders: http.Header{"User-Agent": []string{"tyto"}},
			ResponseBody:   body,
		})
	}
	id1, id2 := mk("one"), mk("two")
	group := arc.SameRequest(id1)
	if len(group) != 2 {
		t.Fatalf("SameRequest returned %d, want 2", len(group))
	}
	r1, _ := arc.Get(id1)
	r2, _ := arc.Get(id2)
	if r1.RequestHash != r2.RequestHash {
		t.Error("identical requests hashed differently")
	}
	if r1.ResponseHash == r2.ResponseHash {
		t.Error("different responses hashed alike")
	}
}

// TestHARExportIsValid is the E1 done-when: the full exchange set exports as a
// HAR 1.2 document that passes structural validation and round-trips as JSON.
func TestHARExportIsValid(t *testing.T) {
	srv := labServer(t)
	arc := evidence.NewMemStore()
	restore, _ := evidence.Install(arc)
	defer restore()

	ctx, _ := evidence.TagContext(t.Context(), "webinject", "A-3")
	for _, path := range []string{"/ok", "/boom?id=1%27+OR+1%3D1"} {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+path, strings.NewReader("q=payload"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := (&http.Client{}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}

	b, err := evidence.ExportHAR(arc, "v0-test")
	if err != nil {
		t.Fatal(err)
	}
	if err := evidence.ValidateHAR(b); err != nil {
		t.Fatalf("exported HAR is not valid: %v\n%s", err, b)
	}

	var doc evidence.HARLog
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("HAR does not round-trip: %v", err)
	}
	if doc.Log.Version != "1.2" {
		t.Errorf("HAR version = %q, want 1.2", doc.Log.Version)
	}
	if doc.Log.Creator.Name != "tyto" || doc.Log.Creator.Version != "v0-test" {
		t.Errorf("creator = %+v", doc.Log.Creator)
	}
	if len(doc.Log.Entries) != 2 {
		t.Fatalf("HAR has %d entries, want 2", len(doc.Log.Entries))
	}
	if len(doc.Log.Pages) != 1 {
		t.Errorf("HAR has %d pages, want one per host", len(doc.Log.Pages))
	}
	e := doc.Log.Entries[1]
	if e.Request.Method != "POST" {
		t.Errorf("entry method = %q", e.Request.Method)
	}
	if e.Request.PostData == nil || e.Request.PostData.Text != "q=payload" {
		t.Errorf("request body missing from HAR: %+v", e.Request.PostData)
	}
	if len(e.Request.QueryString) == 0 {
		t.Error("query string not parsed into the HAR entry")
	}
	if e.Response.Status != 500 {
		t.Errorf("entry status = %d, want 500", e.Response.Status)
	}
	if !strings.Contains(e.Response.Content.Text, "SQL syntax") {
		t.Errorf("response body missing from HAR: %q", e.Response.Content.Text)
	}
	if e.PageRef == "" {
		t.Error("entry has no pageref")
	}
}

// TestValidateHARRejectsMalformed keeps the validator honest: it must actually
// reject documents an importer would reject.
func TestValidateHARRejectsMalformed(t *testing.T) {
	cases := map[string]string{
		"not json":        `{`,
		"no log":          `{}`,
		"no entries":      `{"log":{"version":"1.2","creator":{"name":"tyto","version":"1"}}}`,
		"no creator name": `{"log":{"version":"1.2","creator":{"name":"","version":"1"},"entries":[]}}`,
		"entry missing timings": `{"log":{"version":"1.2","creator":{"name":"tyto","version":"1"},"entries":[
			{"startedDateTime":"2026-01-01T00:00:00.000Z","time":1,"request":{},"response":{},"cache":{}}]}}`,
		"bad timestamp": `{"log":{"version":"1.2","creator":{"name":"tyto","version":"1"},"entries":[
			{"startedDateTime":"yesterday","time":0,"request":{"method":"GET","url":"u","httpVersion":"HTTP/1.1","cookies":[],"headers":[],"queryString":[]},"response":{"httpVersion":"HTTP/1.1","cookies":[],"headers":[]},"cache":{},"timings":{"send":0,"wait":0,"receive":0}}]}}`,
		"timing mismatch": `{"log":{"version":"1.2","creator":{"name":"tyto","version":"1"},"entries":[
			{"startedDateTime":"2026-01-01T00:00:00.000Z","time":10,"request":{"method":"GET","url":"u","httpVersion":"HTTP/1.1","cookies":[],"headers":[],"queryString":[]},"response":{"httpVersion":"HTTP/1.1","cookies":[],"headers":[]},"cache":{},"timings":{"send":0,"wait":0,"receive":0}}]}}`,
	}
	for name, doc := range cases {
		if err := evidence.ValidateHAR([]byte(doc)); err == nil {
			t.Errorf("%s: ValidateHAR accepted an invalid document", name)
		}
	}
}

// TestEmptyArchiveExportsValidHAR: a run that issued no HTTP traffic must still
// export a loadable (empty) archive, not a broken file.
func TestEmptyArchiveExportsValidHAR(t *testing.T) {
	b, err := evidence.ExportHAR(evidence.NewMemStore(), "v0")
	if err != nil {
		t.Fatal(err)
	}
	if err := evidence.ValidateHAR(b); err != nil {
		t.Fatalf("empty archive exported invalid HAR: %v\n%s", err, b)
	}
	if !strings.Contains(string(b), `"entries": []`) {
		t.Errorf("empty HAR should carry an empty entries array:\n%s", b)
	}
}
