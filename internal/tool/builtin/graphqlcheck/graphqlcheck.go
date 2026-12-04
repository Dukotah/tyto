// Package graphqlcheck discovers GraphQL endpoints and tests whether schema
// introspection is enabled — an exposed schema hands an attacker the full API
// map (types, queries, mutations), which is a real attack-surface leak and a
// frequent precursor to access-control bugs. Content-validated: we confirm the
// response actually returns a GraphQL schema, not just any 200.
package graphqlcheck

import (
	"context"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

type Tool struct{ http *http.Client }

func New() *Tool {
	return &Tool{http: &http.Client{Timeout: 8 * time.Second}}
}

func (t *Tool) Name() string              { return "graphqlcheck" }
func (t *Tool) Category() action.Category { return action.CategoryScan }
func (t *Tool) MaxRisk() action.RiskLevel { return action.RiskLow }

const maxBody = 64 << 10

// candidatePaths are the common GraphQL mount points.
var candidatePaths = []string{"/graphql", "/api/graphql", "/v1/graphql", "/query", "/gql"}

// introQuery is a minimal introspection probe.
const introQuery = `{"query":"{__schema{queryType{name}}}"}`

// introGetQuery is the same query for GraphQL-over-GET, where the query is a
// plain query-string parameter rather than a JSON body.
const introGetQuery = `{__schema{queryType{name}}}`

func (t *Tool) Execute(ctx context.Context, a action.Action) (action.Result, error) {
	res := action.Result{ActionID: a.ID, Tool: t.Name(), StartedAt: time.Now().UTC()}
	base := strings.TrimRight(normalizeURL(a.Target), "/")

	for _, p := range candidatePaths {
		if ctx.Err() != nil {
			break
		}
		url := base + p
		body, ok := t.probe(ctx, url, a.Cookie)
		if !ok {
			continue
		}
		// The endpoint speaks GraphQL. Did introspection succeed?
		if strings.Contains(body, "__schema") || strings.Contains(body, "\"queryType\"") {
			res.Findings = append(res.Findings, state.Finding{
				ID:       "GQL-" + a.ID,
				Title:    "GraphQL introspection enabled at " + p,
				Severity: state.SeverityMedium,
				Target:   url,
				Description: "the GraphQL endpoint answers __schema introspection, exposing the full type/query/" +
					"mutation map; disable introspection in production and review per-field authorization",
				Evidence:  truncate(body, 200),
				CVSS:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
				Tool:      t.Name(),
				Validated: true,
				FoundAt:   time.Now().UTC(),
			})
			res.Assets = append(res.Assets, state.Asset{ID: url, Type: "endpoint", Value: url, Attrs: map[string]string{"kind": "graphql"}})
			res.Success = true
			res.Output = fmt.Sprintf("%s: GraphQL introspection ENABLED at %s", base, p)
			res.FinishedAt = time.Now().UTC()
			return res, nil
		}
		// Endpoint exists but introspection is off — still worth recording.
		res.Findings = append(res.Findings, state.Finding{
			ID: "GQL-" + a.ID, Title: "GraphQL endpoint at " + p + " (introspection disabled)", Severity: state.SeverityInfo,
			Target: url, Description: "a GraphQL endpoint is present; introspection appears disabled (good)", Tool: t.Name(), Validated: true, FoundAt: time.Now().UTC(),
		})
		res.Assets = append(res.Assets, state.Asset{ID: url, Type: "endpoint", Value: url, Attrs: map[string]string{"kind": "graphql"}})
		res.Success = true
		res.Output = fmt.Sprintf("%s: GraphQL at %s, introspection off", base, p)
		res.FinishedAt = time.Now().UTC()
		return res, nil
	}

	// No GraphQL endpoint means there was nothing to test, which is a status.
	return res.NothingToTest("%s: no GraphQL endpoint at the common paths, nothing to test", base), nil
}

// probe sends the introspection query and reports the body + whether the
// response is actually GraphQL (a JSON object carrying "data" or "errors" — not
// arbitrary HTML).
//
// It tries POST first, then GraphQL-over-GET. The GET half is not a nicety: an
// endpoint that serves introspection on GET and nothing on POST was invisible to
// this check, and the planted graphql-introspection class in the regression lab
// is exactly that shape. The class had looked "found" only because the adapter's
// old "No GraphQL endpoint found" row carried the word graphql and the benchmark
// credits a class on any matching term — a noise finding standing in for a
// capability. Deleting the noise row made the real gap visible; this closes it.
func (t *Tool) probe(ctx context.Context, url, cookie string) (string, bool) {
	if body, ok := t.send(ctx, http.MethodPost, url, cookie, introQuery); ok {
		return body, true
	}
	sep := "?"
	if strings.Contains(url, "?") {
		sep = "&"
	}
	return t.send(ctx, http.MethodGet, url+sep+"query="+neturl.QueryEscape(introGetQuery), cookie, "")
}

// send issues one probe request. An empty body means no request body is sent.
func (t *Tool) send(ctx context.Context, method, url, cookie, body string) (string, bool) {
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rdr)
	if err != nil {
		return "", false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "tyto-graphqlcheck")
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	resp, err := t.http.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	s := strings.TrimSpace(string(raw))
	// GraphQL responses are JSON with "data" or "errors". Require that shape so a
	// catch-all HTML 200 isn't mistaken for a GraphQL endpoint.
	looksGraphQL := strings.HasPrefix(s, "{") && (strings.Contains(s, "\"data\"") || strings.Contains(s, "\"errors\""))
	return s, looksGraphQL
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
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
