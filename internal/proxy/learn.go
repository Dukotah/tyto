package proxy

import (
	"encoding/json"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/state"
)

// Learning the surface from a recorded exchange.
//
// This is the whole point of E4: a browsed exchange is not just evidence, it is
// a *discovery*. An endpoint the crawler never guessed, a parameter only the
// app's own JS sends, a form field behind a login. Learn turns one archived
// Record into asset-graph observations so the planner can pick follow-ups from
// State.Frontier() exactly as it does for a crawl.
//
// What is learned, and nothing more:
//   - the endpoint, canonicalized to scheme://host/path (query stripped, so
//     /item?id=1 and /item?id=2 are ONE endpoint with one parameter, not two
//     endpoints);
//   - query-string parameter names;
//   - form-body parameter names (application/x-www-form-urlencoded);
//   - JSON body keys, top level only (the shape a planner can actually fuzz).
//
// Parameter VALUES are never learned. They are the operator's own session data
// (and often their credentials); the graph needs the name to know what to test.

// Learned reports what one Record contributed to the graph.
type Learned struct {
	// Endpoint is the canonical endpoint value observed, empty if the record's
	// URL could not be parsed.
	Endpoint string
	// NewEndpoints / NewParams count nodes that did not exist before. A
	// re-browse of the same page therefore contributes zero, which is what makes
	// the count meaningful.
	NewEndpoints int
	NewParams    int
	// Params lists the parameter names seen on this exchange, sorted, with their
	// location ("query", "body", "json").
	Params []Param
}

// Param is one learned parameter name and where it travelled.
type Param struct {
	Name string
	In   string
}

// Learn records the endpoint and parameters of rec in st. A nil st is a no-op
// (so a proxy without a graph still archives). Learn makes no network calls and
// is safe to call concurrently — State owns its own locking.
func Learn(st *state.State, rec evidence.Record) Learned {
	var out Learned
	if st == nil || rec.URL == "" {
		return out
	}
	u, err := url.Parse(rec.URL)
	if err != nil || u.Host == "" {
		return out
	}

	endpoint := canonicalEndpoint(u)
	out.Endpoint = endpoint

	at := rec.CapturedAt
	if at.IsZero() {
		at = time.Now().UTC()
	}
	tool := rec.Tool
	if tool == "" {
		tool = "proxy"
	}
	prov := state.Provenance{
		Action: firstNonEmpty(rec.ActionID, "proxy"),
		Tool:   tool,
		Target: endpoint,
		At:     at,
	}

	if _, isNew := st.Observe(state.Observation{
		Kind:  state.KindEndpoint,
		Value: endpoint,
		Attrs: endpointAttrs(rec),
		Prov:  prov,
	}); isNew {
		out.NewEndpoints++
	}

	for _, p := range paramsOf(rec, u) {
		out.Params = append(out.Params, p)
		if _, isNew := st.ObserveParam(endpoint, p.Name, p.In, prov); isNew {
			out.NewParams++
		}
	}
	return out
}

// canonicalEndpoint is scheme://host/path — no query, no fragment, no
// credentials. An empty path becomes "/" so "http://h" and "http://h/" are one
// node.
func canonicalEndpoint(u *url.URL) string {
	c := &url.URL{
		Scheme: strings.ToLower(u.Scheme),
		Host:   strings.ToLower(u.Host),
		Path:   u.Path,
	}
	if c.Scheme == "" {
		c.Scheme = "http"
	}
	if c.Path == "" {
		c.Path = "/"
	}
	return c.String()
}

// endpointAttrs records the method and the observed status on the endpoint node
// so a consumer can tell a live route from a 404 the browser happened to hit.
func endpointAttrs(rec evidence.Record) map[string]string {
	attrs := map[string]string{"source": "proxy"}
	if rec.Method != "" {
		attrs["method"] = strings.ToUpper(rec.Method)
	}
	if rec.Status != 0 {
		attrs["status"] = strconv.Itoa(rec.Status)
	}
	return attrs
}

// paramsOf extracts parameter names from the query string and, when the
// content type says so, from the request body. Results are deduped by
// (name, location) and sorted, so learning is deterministic.
func paramsOf(rec evidence.Record, u *url.URL) []Param {
	seen := map[Param]bool{}
	add := func(name, in string) {
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		seen[Param{Name: name, In: in}] = true
	}

	for name := range u.Query() {
		add(name, "query")
	}

	if rec.RequestBody != "" {
		switch bodyKind(rec.RequestHeaders) {
		case "form":
			if vals, err := url.ParseQuery(rec.RequestBody); err == nil {
				for name := range vals {
					add(name, "body")
				}
			}
		case "json":
			var obj map[string]json.RawMessage
			if err := json.Unmarshal([]byte(rec.RequestBody), &obj); err == nil {
				for name := range obj {
					add(name, "json")
				}
			}
		}
	}

	out := make([]Param, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].In < out[j].In
	})
	return out
}

// bodyKind classifies a request body by Content-Type: "form", "json", or "".
// A truncated body is still classified; ParseQuery/Unmarshal simply yield what
// they can, and a half-parsed JSON body yields nothing rather than a guess.
func bodyKind(h http.Header) string {
	ct := h.Get("Content-Type")
	if ct == "" {
		return ""
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		mt = strings.ToLower(strings.TrimSpace(strings.Split(ct, ";")[0]))
	}
	switch {
	case mt == "application/x-www-form-urlencoded":
		return "form"
	case mt == "application/json" || strings.HasSuffix(mt, "+json"):
		return "json"
	}
	return ""
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
