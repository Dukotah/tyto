package proxy

import (
	"net/http"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/state"
)

func TestLearnStripsQueryFromEndpointIdentity(t *testing.T) {
	st := state.New()
	first := Learn(st, evidence.Record{Method: "GET", URL: "http://127.0.0.1:8080/item?id=1", Status: 200})
	if first.Endpoint != "http://127.0.0.1:8080/item" {
		t.Fatalf("endpoint = %q, want the query stripped", first.Endpoint)
	}
	if first.NewEndpoints != 1 || first.NewParams != 1 {
		t.Fatalf("first browse learned %+v, want 1 endpoint / 1 param", first)
	}
	// Re-browsing the same route with a different value teaches nothing new:
	// that is what makes the "new endpoints/params" counters meaningful.
	second := Learn(st, evidence.Record{Method: "GET", URL: "http://127.0.0.1:8080/item?id=2", Status: 200})
	if second.NewEndpoints != 0 || second.NewParams != 0 {
		t.Fatalf("re-browse learned %+v, want 0 / 0", second)
	}
	// A new parameter on a known endpoint is still a discovery.
	third := Learn(st, evidence.Record{Method: "GET", URL: "http://127.0.0.1:8080/item?id=2&debug=1", Status: 200})
	if third.NewEndpoints != 0 || third.NewParams != 1 {
		t.Fatalf("new param on known endpoint learned %+v, want 0 / 1", third)
	}
}

func TestLearnEmptyPathBecomesRoot(t *testing.T) {
	st := state.New()
	a := Learn(st, evidence.Record{Method: "GET", URL: "http://127.0.0.1:8080", Status: 200})
	b := Learn(st, evidence.Record{Method: "GET", URL: "http://127.0.0.1:8080/", Status: 200})
	if a.Endpoint != "http://127.0.0.1:8080/" || b.Endpoint != a.Endpoint {
		t.Fatalf("%q and %q should be one endpoint", a.Endpoint, b.Endpoint)
	}
	if b.NewEndpoints != 0 {
		t.Error("http://host and http://host/ were learned as two endpoints")
	}
}

func TestLearnBodyParamsOnlyForDeclaredContentTypes(t *testing.T) {
	cases := []struct {
		name  string
		ctype string
		body  string
		want  []Param
	}{
		{"form", "application/x-www-form-urlencoded", "username=admin&password=x", []Param{{"password", "body"}, {"username", "body"}}},
		{"json", "application/json", `{"token":"abc","tenant":2}`, []Param{{"tenant", "json"}, {"token", "json"}}},
		{"json suffix", "application/vnd.api+json; charset=utf-8", `{"id":1}`, []Param{{"id", "json"}}},
		{"no content type", "", "username=admin", nil},
		{"opaque body", "application/octet-stream", "username=admin", nil},
		// A body truncated at the archive's cap is not valid JSON any more. It
		// must yield nothing rather than a guessed key.
		{"truncated json", "application/json", `{"token":"ab`, nil},
		{"json array", "application/json", `[{"token":"ab"}]`, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := state.New()
			h := http.Header{}
			if tc.ctype != "" {
				h.Set("Content-Type", tc.ctype)
			}
			got := Learn(st, evidence.Record{
				Method: "POST", URL: "http://127.0.0.1:8080/admin", Status: 200,
				RequestHeaders: h, RequestBody: tc.body,
			})
			if len(got.Params) != len(tc.want) {
				t.Fatalf("params = %+v, want %+v", got.Params, tc.want)
			}
			for i := range tc.want {
				if got.Params[i] != tc.want[i] {
					t.Errorf("param %d = %+v, want %+v", i, got.Params[i], tc.want[i])
				}
			}
		})
	}
}

func TestLearnNeverRecordsParameterValues(t *testing.T) {
	st := state.New()
	h := http.Header{}
	h.Set("Content-Type", "application/x-www-form-urlencoded")
	Learn(st, evidence.Record{
		Method: "POST", URL: "http://127.0.0.1:8080/admin?session=SECRETCOOKIE", Status: 200,
		RequestHeaders: h, RequestBody: "password=Password123!",
	})
	for _, n := range st.Graph() {
		if strings.Contains(n.Value, "Password123!") || strings.Contains(n.Value, "SECRETCOOKIE") {
			t.Fatalf("a parameter VALUE leaked into the graph: %q", n.Value)
		}
		for k, v := range n.Attrs {
			if strings.Contains(v, "Password123!") || strings.Contains(v, "SECRETCOOKIE") {
				t.Fatalf("a parameter VALUE leaked into attr %q: %q", k, v)
			}
		}
	}
}

func TestLearnIsANoOpWithoutStateOrURL(t *testing.T) {
	if got := Learn(nil, evidence.Record{URL: "http://127.0.0.1/x"}); got.Endpoint != "" {
		t.Errorf("nil state learned %+v", got)
	}
	st := state.New()
	if got := Learn(st, evidence.Record{}); got.Endpoint != "" || len(st.Graph()) != 0 {
		t.Errorf("empty record learned %+v", got)
	}
	if got := Learn(st, evidence.Record{URL: "::not a url::"}); got.Endpoint != "" {
		t.Errorf("unparseable URL learned %+v", got)
	}
}

func TestCAMintsAChainedLeafPerHost(t *testing.T) {
	ca, err := NewCA("")
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	leaf, err := ca.LeafFor("127.0.0.1")
	if err != nil {
		t.Fatalf("LeafFor: %v", err)
	}
	if len(leaf.Certificate) != 2 {
		t.Errorf("leaf chain has %d certs, want leaf + CA", len(leaf.Certificate))
	}
	again, err := ca.LeafFor("127.0.0.1")
	if err != nil {
		t.Fatalf("LeafFor again: %v", err)
	}
	if again != leaf {
		t.Error("leaf certificates are not cached per host")
	}
	if _, err := ca.LeafFor(""); err == nil {
		t.Error("an empty host must not get a certificate")
	}
	if !strings.Contains(string(ca.CertPEM()), "BEGIN CERTIFICATE") {
		t.Error("CertPEM is not PEM")
	}
	if strings.Contains(string(ca.CertPEM()), "PRIVATE KEY") {
		t.Fatal("CertPEM exported the CA PRIVATE KEY")
	}
}
