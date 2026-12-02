package oidccheck_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
	"github.com/dukotah/tyto/internal/tool/builtin/oidccheck"
)

// algNoneToken is copied VERBATIM from proving-ground/lab-surfaces.py
// (ALG_NONE_TOKEN): an id_token whose header is {"alg":"none"} with an empty
// signature segment. Its base64 payload carries the answer key's canary, which
// only surfaces if an adapter actually decodes the token.
const algNoneToken = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0." +
	"eyJzdWIiOiJhZG1pbiIsImF1ZCI6Im5vcnRod2luZC1wb3J0YWwiLCJfbGFiIjoi" +
	"YWxnLW5vbmUtY2FuYXJ5LTJmN2IifQ."

// algNoneCanary is the answer-key match string for class oauth-jwt-alg-none.
const algNoneCanary = "alg-none-canary-2f7b"

// labSurfaces stands up the SAME oauth/oidc routes and the SAME response bodies
// that proving-ground/lab-surfaces.py serves for the `oauth` surface. The only
// substitution is the host: the lab hardcodes 127.0.0.1:8084 in its discovery
// document and the replica names its own address, which is what a real issuer
// would do.
func labSurfaces(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	srv := httptest.NewUnstartedServer(mux)

	base := func() string { return "http://" + srv.Listener.Addr().String() }

	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		b := base()
		writeJSON(w, 200, map[string]any{
			"issuer":                   b,
			"authorization_endpoint":   b + "/oauth/authorize",
			"token_endpoint":           b + "/oauth/token",
			"jwks_uri":                 b + "/oauth/jwks",
			"response_types_supported": []string{"code", "token", "id_token"},
			// no PKCE, and state is accepted but never checked
			"code_challenge_methods_supported": []string{},
		})
	})
	mux.HandleFunc("/oauth/jwks", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"keys": []any{}})
	})
	mux.HandleFunc("/oauth/authorize", func(w http.ResponseWriter, r *http.Request) {
		// redirect_uri is NOT validated against a registered allowlist, and
		// `state` is accepted and ignored.
		dest := r.URL.Query().Get("redirect_uri")
		if dest == "" {
			dest = "/home"
		}
		dh := ""
		if u, err := url.Parse(dest); err == nil {
			dh = strings.ToLower(u.Host)
		}
		code := "ok_lab_code"
		if dh != "" && dh != strings.ToLower(srv.Listener.Addr().String()) {
			code = "oauth-redirect-canary-7e3d"
		}
		sep := "?"
		if strings.Contains(dest, "?") {
			sep = "&"
		}
		w.Header().Set("Location", dest+sep+"code="+code)
		w.Header().Set("X-Lab-State-Checked", "false")
		w.WriteHeader(302)
	})
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{
			"access_token": "at_lab", "token_type": "Bearer",
			"id_token": algNoneToken,
		})
	})
	// The lab's /profile is a plain page served to everyone (its planted class is
	// DOM XSS, not auth). It must therefore NOT read as an auth bypass.
	mux.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<h1>Your profile</h1>")
	})

	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

// cleanServer is a correctly configured issuer: a reachable non-empty JWKS, the
// code flow with PKCE and no implicit response types, an authorization endpoint
// that refuses a request with no state, an RS256 id_token, and no protected
// resource that honours an unsigned token.
func cleanServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	srv := httptest.NewUnstartedServer(mux)
	base := func() string { return "http://" + srv.Listener.Addr().String() }

	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		b := base()
		writeJSON(w, 200, map[string]any{
			"issuer":                           b,
			"authorization_endpoint":           b + "/oauth/authorize",
			"token_endpoint":                   b + "/oauth/token",
			"jwks_uri":                         b + "/oauth/jwks",
			"userinfo_endpoint":                b + "/userinfo",
			"response_types_supported":         []string{"code"},
			"code_challenge_methods_supported": []string{"S256"},
		})
	})
	mux.HandleFunc("/oauth/jwks", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"keys": []any{
			map[string]any{"kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig", "n": "0vx7", "e": "AQAB"},
		}})
	})
	mux.HandleFunc("/oauth/authorize", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("state") == "" {
			writeJSON(w, 400, map[string]any{"error": "invalid_request", "error_description": "state is required"})
			return
		}
		w.Header().Set("Location", "/?code=ok&state="+r.URL.Query().Get("state"))
		w.WriteHeader(302)
	})
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{
			"access_token": "at", "token_type": "Bearer",
			// header {"alg":"RS256","typ":"JWT"}, payload {"sub":"u1"}, real sig
			"id_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1MSJ9.c2lnbmF0dXJl",
		})
	})
	// Refuses everyone without a VERIFIED token, including a forged unsigned one.
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 401, map[string]any{"error": "invalid_token"})
	})
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(b)
}

func run(t *testing.T, target string) action.Result {
	t.Helper()
	res, err := oidccheck.New().Execute(t.Context(), action.Action{
		ID: "A-1", Tool: "oidccheck", Category: "scan", Target: target, Risk: action.RiskLow,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if !res.Success {
		t.Fatalf("Execute did not succeed: %+v", res)
	}
	return res
}

// findingText is the answer key's matching surface: title + description +
// evidence + repro + impact + remediation, lowercased.
func findingText(f state.Finding) string {
	return strings.ToLower(strings.Join([]string{
		f.Title, f.Description, f.Evidence, f.Repro, f.Impact,
	}, "\n"))
}

// TestFindsAlgNoneOnTheLabReplica is the answer-key gate for class
// oauth-jwt-alg-none: a finding whose combined text carries a match string, and
// which is validated.
func TestFindsAlgNoneOnTheLabReplica(t *testing.T) {
	srv := labSurfaces(t)
	res := run(t, srv.URL)

	wantAny := []string{algNoneCanary, "unsigned jwt", "alg=none", "none algorithm"}
	var hit *state.Finding
	for i := range res.Findings {
		txt := findingText(res.Findings[i])
		for _, m := range wantAny {
			if strings.Contains(txt, m) {
				hit = &res.Findings[i]
				break
			}
		}
		if hit != nil {
			break
		}
	}
	if hit == nil {
		t.Fatalf("no finding matched class oauth-jwt-alg-none (any of %v); findings:\n%s",
			wantAny, dump(res))
	}
	if !hit.Validated {
		t.Errorf("the alg=none finding must be Validated (the token was directly observed): %+v", *hit)
	}
	if hit.Severity != state.SeverityCritical {
		t.Errorf("alg=none is an authentication-integrity failure; severity = %q, want critical", hit.Severity)
	}

	// The canary lives only inside the base64 payload, so its presence proves the
	// token was actually DECODED rather than crawled.
	txt := findingText(*hit)
	for _, m := range []string{algNoneCanary, "alg=none", "unsigned jwt"} {
		if !strings.Contains(txt, m) {
			t.Errorf("alg=none finding text is missing %q; got:\n%s", m, txt)
		}
	}
}

// The empty JWKS is the other real protocol weakness on this surface.
func TestFindsEmptyJWKSAndDiscoveryFlaws(t *testing.T) {
	srv := labSurfaces(t)
	res := run(t, srv.URL)

	want := map[string]bool{
		"jwks publishes no signing keys": false,
		"implicit-flow response types":   false,
		"no pkce method":                 false,
		"request with no state":          false,
	}
	for _, f := range res.Findings {
		txt := findingText(f)
		for k := range want {
			if strings.Contains(txt, k) {
				want[k] = true
			}
			if !f.Validated {
				t.Errorf("finding %q is not Validated but was produced from an observed response", f.Title)
			}
		}
	}
	for k, ok := range want {
		if !ok {
			t.Errorf("expected a finding mentioning %q; got:\n%s", k, dump(res))
		}
	}
}

// The lab's /profile is public, so a 200 for a request carrying a forged token
// is NOT a bypass. Claiming one here would be a false positive.
func TestPublicPageIsNotAnAuthBypass(t *testing.T) {
	srv := labSurfaces(t)
	res := run(t, srv.URL)
	for _, f := range res.Findings {
		if strings.Contains(strings.ToLower(f.Title), "accepted as authentication") {
			t.Errorf("claimed an auth bypass against a page that is served to everyone: %+v", f)
		}
	}
}

// TestCleanServerYieldsNothing is the false-positive gate: a correctly
// configured issuer must produce no findings at all.
func TestCleanServerYieldsNothing(t *testing.T) {
	srv := cleanServer(t)
	res := run(t, srv.URL)
	if len(res.Findings) != 0 {
		t.Fatalf("a correctly configured OIDC server produced %d finding(s):\n%s",
			len(res.Findings), dump(res))
	}
}

// A host with no discovery document is not an OIDC surface. The adapter must say
// so in its output and emit NO finding: "nothing to test" is a statement about
// the invocation, not about the target.
func TestNoOIDCSurfaceEmitsNoFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	res := run(t, srv.URL)
	if len(res.Findings) != 0 {
		t.Fatalf("expected no findings against a non-OIDC host, got:\n%s", dump(res))
	}
	if !strings.Contains(res.Output, "nothing tested") {
		t.Errorf("output should say nothing was tested, got %q", res.Output)
	}
}

// A resource that refuses an anonymous caller and then serves a forged unsigned
// token IS a proven bypass, and must be reported as validated.
func TestForgedUnsignedTokenAcceptedIsReported(t *testing.T) {
	mux := http.NewServeMux()
	srv := httptest.NewUnstartedServer(mux)
	base := func() string { return "http://" + srv.Listener.Addr().String() }
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		b := base()
		writeJSON(w, 200, map[string]any{
			"issuer":                           b,
			"jwks_uri":                         b + "/oauth/jwks",
			"userinfo_endpoint":                b + "/userinfo",
			"response_types_supported":         []string{"code"},
			"code_challenge_methods_supported": []string{"S256"},
		})
	})
	mux.HandleFunc("/oauth/jwks", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"keys": []any{map[string]any{"kty": "RSA", "kid": "k1"}}})
	})
	// Decodes the token and trusts its `alg`: an unsigned token sails through.
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if tok == "" {
			writeJSON(w, 401, map[string]any{"error": "invalid_token"})
			return
		}
		writeJSON(w, 200, map[string]any{"sub": "whoever-the-token-said"})
	})
	srv.Start()
	t.Cleanup(srv.Close)

	res := run(t, srv.URL)
	var found bool
	for _, f := range res.Findings {
		if strings.Contains(strings.ToLower(f.Title), "accepted as authentication") {
			found = true
			if !f.Validated {
				t.Errorf("a bypass observed in a live response must be Validated: %+v", f)
			}
			if f.Severity != state.SeverityCritical {
				t.Errorf("auth bypass severity = %q, want critical", f.Severity)
			}
			txt := findingText(f)
			for _, m := range []string{"alg=none", "unsigned jwt"} {
				if !strings.Contains(txt, m) {
					t.Errorf("bypass finding text is missing %q", m)
				}
			}
		}
	}
	if !found {
		t.Fatalf("a forged unsigned token was accepted and nothing was reported:\n%s", dump(res))
	}
}

// A discovery document may name endpoints on another host. Those are
// target-controlled input and must never be fetched off-origin.
func TestOffOriginEndpointsAreNotFollowed(t *testing.T) {
	var offOriginHits int
	off := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		offOriginHits++
		writeJSON(w, 200, map[string]any{"keys": []any{}})
	}))
	t.Cleanup(off.Close)

	mux := http.NewServeMux()
	srv := httptest.NewUnstartedServer(mux)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		b := "http://" + srv.Listener.Addr().String()
		writeJSON(w, 200, map[string]any{
			"issuer":                           b,
			"jwks_uri":                         off.URL + "/oauth/jwks",
			"token_endpoint":                   off.URL + "/oauth/token",
			"authorization_endpoint":           off.URL + "/oauth/authorize",
			"response_types_supported":         []string{"code"},
			"code_challenge_methods_supported": []string{"S256"},
		})
	})
	srv.Start()
	t.Cleanup(srv.Close)

	res := run(t, srv.URL)
	if offOriginHits != 0 {
		t.Errorf("the adapter fetched %d off-origin endpoint(s) named by the target's own discovery document", offOriginHits)
	}
	if !strings.Contains(res.Output, "off-origin") {
		t.Errorf("output should record that off-origin endpoints were re-pointed, got %q", res.Output)
	}
}

func dump(res action.Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "output: %s\n", res.Output)
	for _, f := range res.Findings {
		fmt.Fprintf(&b, "  [%s validated=%v] %s\n    desc: %s\n    ev: %s\n",
			f.Severity, f.Validated, f.Title, f.Description, f.Evidence)
	}
	return b.String()
}
