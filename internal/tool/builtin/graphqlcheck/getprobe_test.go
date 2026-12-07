package graphqlcheck

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// TestIntrospectionOverGET pins the GET fallback: an endpoint that answers
// introspection on GET and returns non-GraphQL on POST (the shape the
// regression lab plants) must still be detected, and reported as the real
// MEDIUM issue rather than as "no GraphQL endpoint".
func TestIntrospectionOverGET(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/graphql" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<h1>Invalid credentials</h1>"))
			return
		}
		if r.URL.Query().Get("query") == "" {
			http.Error(w, "no query", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"__schema":{"queryType":{"name":"Query"}}}}`))
	}))
	defer srv.Close()

	res, err := New().Execute(context.Background(), action.Action{ID: "g1", Target: srv.URL})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("want exactly one finding, got %d: %+v", len(res.Findings), res.Findings)
	}
	f := res.Findings[0]
	if f.Severity != state.SeverityMedium || !strings.Contains(f.Title, "introspection enabled") {
		t.Fatalf("GET-only introspection must be reported as the real issue: %+v", f)
	}
}
