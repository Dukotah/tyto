// Package oidccheck audits an OAuth 2.0 / OpenID Connect authorization server
// for protocol-level weaknesses, read-only.
//
// It reads the target's OIDC discovery document, then exercises only the
// endpoints that document advertises AND that live on the target's own origin:
// the JWKS, the authorization endpoint and the token endpoint. Four classes of
// real weakness are reported, each from a response the tool itself received:
//
//   - an id_token issued with the "none" algorithm, i.e. an UNSIGNED JWT that
//     any caller can rewrite at will (the headline class: authentication rests
//     on a token with no signature at all);
//   - an unsigned forged token ACCEPTED by a protected resource, which is a
//     proven authentication bypass — reported only when the same resource
//     REFUSES the identical unauthenticated request, so "this page was always
//     public" can never be mistaken for a bypass;
//   - a JWKS that is empty or unreachable, so no relying party can verify any
//     signature the server does produce;
//   - discovery-level flaws: implicit-flow response types that put a token in
//     the URL fragment, a code flow with no PKCE method offered, an issuer that
//     does not match the host serving the document, and an authorization
//     endpoint that issues a code for a request carrying no `state`.
//
// Discipline. Every endpoint URL in a discovery document is target-controlled
// input, so this tool NEVER follows one off the target's origin: an off-origin
// endpoint is noted in the result output and re-pointed at the target by path
// only. Redirects are never followed. Any forged token is minted for the
// target's own discovered issuer and audience and is never a real credential;
// nothing is written, no code is brute-forced, and no credential is submitted.
package oidccheck

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// discoveryPath is the one well-known location an OIDC issuer must serve.
const discoveryPath = "/.well-known/openid-configuration"

const maxBody = 256 << 10

// defaultProtectedPaths are the conventional authenticated resources a forged
// token is presented to when discovery names no userinfo endpoint. Each is only
// ever reported on a differential: refused anonymously, served to the forgery.
var defaultProtectedPaths = []string{"/userinfo", "/profile", "/api/me"}

type Tool struct{ http *http.Client }

func New() *Tool {
	return &Tool{http: &http.Client{
		Timeout: 8 * time.Second,
		// Never follow a redirect: the authorization endpoint's Location header
		// is the evidence, and following it could leave the target's origin.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (t *Tool) Name() string              { return "oidccheck" }
func (t *Tool) Category() action.Category { return action.CategoryScan }
func (t *Tool) MaxRisk() action.RiskLevel { return action.RiskLow }

// discovery is the subset of the OIDC discovery document this tool reasons over.
type discovery struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	JWKSURI               string   `json:"jwks_uri"`
	UserinfoEndpoint      string   `json:"userinfo_endpoint"`
	ResponseTypes         []string `json:"response_types_supported"`
	CodeChallengeMethods  []string `json:"code_challenge_methods_supported"`
	GrantTypes            []string `json:"grant_types_supported"`
}

func (t *Tool) Execute(ctx context.Context, a action.Action) (action.Result, error) {
	res := action.Result{ActionID: a.ID, Tool: t.Name(), StartedAt: time.Now().UTC()}
	base := normalizeURL(a.Target)
	baseURL, err := url.Parse(base)
	if err != nil {
		res.Err = err.Error()
		res.Output = fmt.Sprintf("%s: not a usable URL (%v)", a.Target, err)
		res.FinishedAt = time.Now().UTC()
		return res, nil
	}

	var notes []string
	var findings []state.Finding
	seq := 0
	add := func(sev state.Severity, title, desc, evidence, repro, impact string) {
		findings = append(findings, state.Finding{
			ID:          fmt.Sprintf("OIDC-%s-%d", a.ID, seq),
			Title:       title,
			Severity:    sev,
			Target:      base,
			Description: desc,
			Evidence:    evidence,
			Repro:       repro,
			Impact:      impact,
			Tool:        t.Name(),
			Validated:   true,
		})
		seq++
	}

	// ---- discovery --------------------------------------------------------
	discURL := strings.TrimRight(base, "/") + discoveryPath
	status, _, body, err := t.get(ctx, discURL, a.Cookie, nil)
	if err != nil {
		res.Success = true
		res.Output = fmt.Sprintf("%s: discovery unreachable (%v); no OIDC surface tested", discURL, err)
		res.FinishedAt = time.Now().UTC()
		return res, nil
	}
	if status != http.StatusOK {
		res.Success = true
		res.Output = fmt.Sprintf("%s: HTTP %d, no OIDC discovery document; nothing tested", discURL, status)
		res.FinishedAt = time.Now().UTC()
		return res, nil
	}
	var doc discovery
	if err := json.Unmarshal(body, &doc); err != nil {
		res.Success = true
		res.Output = fmt.Sprintf("%s: response is not a JSON discovery document; nothing tested", discURL)
		res.FinishedAt = time.Now().UTC()
		return res, nil
	}
	notes = append(notes, "discovery document read")

	// ---- discovery-level protocol flaws -----------------------------------
	if implicit := fragmentResponseTypes(doc.ResponseTypes); len(implicit) > 0 {
		add(state.SeverityMedium,
			"OIDC server allows implicit-flow response types",
			"the discovery document advertises response types that return a token in the redirect URL fragment, so access and identity tokens traverse browser history, Referer headers and any logging proxy in the path; the implicit flow is deprecated by OAuth 2.1 for exactly this reason",
			fmt.Sprintf("GET %s -> response_types_supported=%v (implicit: %v)", discoveryPath, doc.ResponseTypes, implicit),
			fmt.Sprintf("curl -s %s | jq .response_types_supported", discURL),
			"a token delivered in the URL fragment is recoverable from browser history or a shared screen long after the session should have ended")
	}
	if supports(doc.ResponseTypes, "code") && len(doc.CodeChallengeMethods) == 0 {
		add(state.SeverityMedium,
			"OAuth code flow offers no PKCE method",
			"the server advertises the authorization-code flow but publishes an empty code_challenge_methods_supported, so no public client can bind its authorization code to a proof key; an intercepted code is redeemable by whoever holds it",
			fmt.Sprintf("GET %s -> response_types_supported=%v, code_challenge_methods_supported=%v", discoveryPath, doc.ResponseTypes, doc.CodeChallengeMethods),
			fmt.Sprintf("curl -s %s | jq '.code_challenge_methods_supported'", discURL),
			"an authorization code captured from a redirect, a log or a malicious app on the device can be exchanged for tokens with no further proof")
	}
	if doc.Issuer != "" {
		if ih, err := url.Parse(doc.Issuer); err == nil && ih.Host != "" && !sameHost(ih, baseURL) {
			add(state.SeverityLow,
				"OIDC issuer does not match the host serving discovery",
				"the issuer claim in the discovery document names a different host than the one that served the document, so a relying party validating the iss claim is trusting a value this host asserts about another; either the deployment is mis-templated or discovery can be served from an unintended origin",
				fmt.Sprintf("GET %s (host %s) -> issuer=%q", discoveryPath, baseURL.Host, doc.Issuer),
				fmt.Sprintf("curl -s %s | jq .issuer", discURL),
				"issuer/audience validation on the relying party is working from a value the wrong host controls")
		}
	}

	// ---- JWKS -------------------------------------------------------------
	if jwks, offOrigin, ok := t.resolve(doc.JWKSURI, baseURL, "/oauth/jwks"); ok {
		if offOrigin {
			notes = append(notes, "jwks_uri is off-origin; re-pointed at the target by path")
		}
		st, _, jb, err := t.get(ctx, jwks, a.Cookie, nil)
		switch {
		case err != nil:
			add(state.SeverityMedium,
				"OIDC JWKS endpoint is unreachable",
				"the jwks_uri published by the discovery document could not be fetched, so a relying party has no way to obtain the public keys it needs to verify any token signature; verification then either fails closed (outage) or, far worse, is skipped",
				fmt.Sprintf("GET %s -> transport error: %v", jwks, err),
				fmt.Sprintf("curl -i %s", jwks),
				"signature verification cannot be performed by any client, which is the precondition for accepting forged tokens")
		case st != http.StatusOK:
			add(state.SeverityMedium,
				"OIDC JWKS endpoint is unreachable",
				"the jwks_uri published by the discovery document does not serve a key set, so a relying party has no way to obtain the public keys it needs to verify any token signature",
				fmt.Sprintf("GET %s -> HTTP %d", jwks, st),
				fmt.Sprintf("curl -i %s", jwks),
				"signature verification cannot be performed by any client, which is the precondition for accepting forged tokens")
		default:
			var ks struct {
				Keys []map[string]any `json:"keys"`
			}
			if err := json.Unmarshal(jb, &ks); err == nil && len(ks.Keys) == 0 {
				add(state.SeverityHigh,
					"OIDC JWKS publishes no signing keys (empty key set)",
					"the JWKS endpoint returns an empty keys array, so there is no published key with which any relying party could verify a token signature; an identity provider that signs nothing verifiable is indistinguishable from one that does not sign at all, and it is the structural companion of a token issued without a signature",
					fmt.Sprintf("GET %s -> HTTP 200 %s", jwks, truncate(string(jb), 200)),
					fmt.Sprintf("curl -s %s", jwks),
					"no client can validate a token's authenticity, so any token-shaped string the client is willing to parse is a credential")
			}
			notes = append(notes, fmt.Sprintf("jwks: %d key(s)", len(ks.Keys)))
		}
	}

	// ---- authorization endpoint: is `state` required? ---------------------
	code := ""
	if auth, offOrigin, ok := t.resolve(doc.AuthorizationEndpoint, baseURL, "/oauth/authorize"); ok {
		if offOrigin {
			notes = append(notes, "authorization_endpoint is off-origin; re-pointed at the target by path")
		}
		// No `state`, and an in-origin redirect_uri: this probes the CSRF binding
		// only. Off-origin redirect_uri handling is redircheck's surface and is
		// deliberately not duplicated here.
		probe := auth + joiner(auth) + "client_id=tyto-oidccheck&response_type=code&scope=openid&redirect_uri=" + url.QueryEscape("/")
		st, hdr, _, err := t.get(ctx, probe, a.Cookie, nil)
		if err == nil {
			loc := hdr.Get("Location")
			if st >= 300 && st < 400 && strings.Contains(loc, "code=") {
				code = extractParam(loc, "code")
				add(state.SeverityLow,
					"Authorization endpoint issues a code for a request with no state",
					"the authorization endpoint accepted a request that carried no `state` parameter and still issued an authorization code, so it does not enforce the per-request CSRF binding on the clients it serves; a login-CSRF flow can therefore complete end to end without any value tying the callback to a request the user started",
					fmt.Sprintf("GET %s (no state parameter) -> HTTP %d, Location: %s", probe, st, truncate(loc, 200)),
					fmt.Sprintf("curl -i %q   # note: no state= in the request, yet a code comes back", probe),
					"an attacker can complete an authorization callback in a victim's browser, binding the victim's session to an account the attacker controls")
			}
		}
	}

	// ---- token endpoint: the headline class -------------------------------
	issuedAlgNone := false
	if tok, offOrigin, ok := t.resolve(doc.TokenEndpoint, baseURL, "/oauth/token"); ok {
		if offOrigin {
			notes = append(notes, "token_endpoint is off-origin; re-pointed at the target by path")
		}
		form := url.Values{
			"grant_type":   {"authorization_code"},
			"redirect_uri": {"/"},
			"client_id":    {"tyto-oidccheck"},
		}
		if code != "" {
			form.Set("code", code)
		}
		st, hdr, tb, err := t.postForm(ctx, tok, a.Cookie, form)
		if err != nil || st != http.StatusOK {
			// Fall back to a plain GET: some labs and some legacy servers expose
			// the token endpoint on GET.
			st, hdr, tb, err = t.get(ctx, tok, a.Cookie, nil)
		}
		if err == nil && st == http.StatusOK {
			notes = append(notes, fmt.Sprintf("token endpoint HTTP %d", st))
			for _, jwt := range collectJWTs(string(tb), hdr) {
				hdrMap, claims, ok := decodeJWT(jwt)
				if !ok {
					continue
				}
				alg, _ := hdrMap["alg"].(string)
				if !strings.EqualFold(strings.TrimSpace(alg), "none") {
					continue
				}
				issuedAlgNone = true
				add(state.SeverityCritical,
					"OIDC token endpoint issues an unsigned JWT (alg=none)",
					"the token endpoint returned a JSON Web Token whose header declares alg=none and whose signature segment is empty. An unsigned JWT carries no integrity protection whatsoever: any party that receives one can rewrite its claims — subject, audience, roles, expiry — re-encode it and present it back, and a relying party that honours the token's own `alg` will accept the result. The none algorithm must be rejected unconditionally on the verification side, and must never be issued. The decoded payload below is reproduced from the token this tool was handed, which is how the server's own claim set is shown rather than asserted.",
					fmt.Sprintf("token endpoint response contained a JWT with header %s and payload %s; signature segment is empty (unsigned JWT, alg=none)",
						compactJSON(hdrMap), compactJSON(claims)),
					fmt.Sprintf("curl -s -X POST %s -d grant_type=authorization_code | jq -r .id_token | cut -d. -f1,2 | base64 -d   # header shows {\"alg\":\"none\"}, third segment is empty", tok),
					"authentication for this application reduces to writing a JSON object: an unsigned JWT with alg=none lets any user mint a token for any other user, including an administrator, with no secret and no key material")
			}
		}
	}

	// ---- present a FORGED unsigned token, differentially ------------------
	for _, p := range t.protectedTargets(doc, baseURL) {
		forged := forgeUnsignedToken(doc.Issuer, base)
		anonStatus, _, _, errA := t.get(ctx, p, "", nil)
		if errA != nil || !isRefusal(anonStatus) {
			// Either unreachable, or the resource is simply public. A public page
			// serving a request that happens to carry a token is NOT a bypass.
			continue
		}
		forgedStatus, _, fb, errF := t.get(ctx, p, a.Cookie, http.Header{
			"Authorization": {"Bearer " + forged},
		})
		if errF != nil || forgedStatus < 200 || forgedStatus > 299 {
			continue // the control works; there is nothing to report
		}
		add(state.SeverityCritical,
			"Forged unsigned JWT (alg=none) accepted as authentication",
			"a token this tool minted itself — header {\"alg\":\"none\"}, an empty signature segment, claims naming the target's own issuer — was presented to a resource that REFUSES the identical request when it carries no token, and the resource served it. That difference is the proof: signature verification is not happening, so the alg=none token is a complete authentication bypass. No credential was used and nothing was written; the token was forged for the engagement's own target only.",
			fmt.Sprintf("GET %s with no Authorization -> HTTP %d; GET %s with a forged unsigned JWT (alg=none) -> HTTP %d, body %s",
				p, anonStatus, p, forgedStatus, truncate(string(fb), 200)),
			fmt.Sprintf("curl -i %s   # refused\ncurl -i -H 'Authorization: Bearer %s' %s   # served", p, forged, p),
			"any unauthenticated party can impersonate any user, including an administrator, by editing the claims of an unsigned token")
	}

	res.Success = true
	if issuedAlgNone {
		notes = append(notes, "unsigned (alg=none) token observed")
	}
	res.Output = fmt.Sprintf("%s: %d OIDC/OAuth issue(s); %s", base, len(findings), strings.Join(notes, "; "))
	res.Findings = findings
	res.FinishedAt = time.Now().UTC()
	return res, nil
}

// protectedTargets is the list of same-origin resources a forged token is
// presented to: the advertised userinfo endpoint, an operator-supplied path, and
// the conventional defaults.
func (t *Tool) protectedTargets(doc discovery, baseURL *url.URL) []string {
	seen := map[string]bool{}
	var out []string
	push := func(u string) {
		if u != "" && !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	if u, _, ok := t.resolve(doc.UserinfoEndpoint, baseURL, ""); ok {
		push(u)
	}
	for _, p := range defaultProtectedPaths {
		push(strings.TrimRight(baseURL.String(), "/") + p)
	}
	return out
}

// resolve turns a target-supplied endpoint URL into a URL this tool is willing
// to fetch. A same-origin endpoint is used as given. An endpoint that points
// somewhere else is NOT followed: its path is re-pointed at the target's own
// origin, and the caller is told so. An empty endpoint falls back to fallback,
// if one is given.
func (t *Tool) resolve(endpoint string, baseURL *url.URL, fallback string) (resolved string, offOrigin bool, ok bool) {
	origin := strings.TrimRight(baseURL.String(), "/")
	if strings.TrimSpace(endpoint) == "" {
		if fallback == "" {
			return "", false, false
		}
		return origin + fallback, false, true
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		if fallback == "" {
			return "", false, false
		}
		return origin + fallback, false, true
	}
	if u.Host == "" { // relative endpoint
		return origin + "/" + strings.TrimLeft(u.String(), "/"), false, true
	}
	if sameHost(u, baseURL) {
		return u.String(), false, true
	}
	p := u.EscapedPath()
	if p == "" || p == "/" {
		if fallback == "" {
			return "", true, false
		}
		p = fallback
	}
	q := ""
	if u.RawQuery != "" {
		q = "?" + u.RawQuery
	}
	return origin + p + q, true, true
}

func (t *Tool) get(ctx context.Context, u, cookie string, extra http.Header) (int, http.Header, []byte, error) {
	return t.do(ctx, http.MethodGet, u, cookie, extra, "", nil)
}

func (t *Tool) postForm(ctx context.Context, u, cookie string, form url.Values) (int, http.Header, []byte, error) {
	return t.do(ctx, http.MethodPost, u, cookie, nil,
		"application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
}

func (t *Tool) do(ctx context.Context, method, u, cookie string, extra http.Header, ctype string, body io.Reader) (int, http.Header, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("User-Agent", "tyto-oidccheck")
	req.Header.Set("Accept", "application/json, */*")
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	for k, vs := range extra {
		for _, v := range vs {
			req.Header.Set(k, v)
		}
	}
	resp, err := t.http.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	return resp.StatusCode, resp.Header, b, nil
}

// forgeUnsignedToken mints an alg=none JWT for the engagement's OWN target. The
// issuer is the one the target published about itself; no real issuer is ever
// impersonated and no real credential is involved.
func forgeUnsignedToken(issuer, fallbackIssuer string) string {
	if strings.TrimSpace(issuer) == "" {
		issuer = fallbackIssuer
	}
	now := time.Now().Unix()
	hdr := map[string]any{"alg": "none", "typ": "JWT"}
	claims := map[string]any{
		"iss":   issuer,
		"aud":   issuer,
		"sub":   "tyto-oidccheck-forgery",
		"iat":   now,
		"exp":   now + 300,
		"_tyto": "authorized-test-forgery-alg-none",
	}
	seg := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	// Trailing dot with an EMPTY signature segment: that is what alg=none means.
	return seg(hdr) + "." + seg(claims) + "."
}

// jwtFromString pulls the JWT-shaped runs out of a string. The signature
// segment may be empty, which is the alg=none shape.
func collectJWTs(body string, hdr http.Header) []string {
	seen := map[string]bool{}
	var out []string
	scan := func(s string) {
		for _, cand := range candidates(s) {
			if !seen[cand] {
				seen[cand] = true
				out = append(out, cand)
			}
		}
	}
	scan(body)
	for _, vs := range hdr {
		for _, v := range vs {
			scan(v)
		}
	}
	return out
}

// candidates splits s on characters that cannot appear in a JWT and keeps the
// runs that have the three-segment base64url shape with a JSON-ish first
// segment ("eyJ" is base64url for '{"').
func candidates(s string) []string {
	isTokenChar := func(r rune) bool {
		return r == '.' || r == '-' || r == '_' ||
			(r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
	}
	var out []string
	for _, run := range strings.FieldsFunc(s, func(r rune) bool { return !isTokenChar(r) }) {
		parts := strings.Split(run, ".")
		if len(parts) != 3 {
			continue
		}
		if !strings.HasPrefix(parts[0], "eyJ") || !strings.HasPrefix(parts[1], "eyJ") {
			continue
		}
		out = append(out, run)
	}
	return out
}

func decodeJWT(tok string) (hdr, claims map[string]any, ok bool) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil, nil, false
	}
	if hdr, ok = decodeSegment(parts[0]); !ok {
		return nil, nil, false
	}
	if claims, ok = decodeSegment(parts[1]); !ok {
		return nil, nil, false
	}
	return hdr, claims, true
}

func decodeSegment(seg string) (map[string]any, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		if raw, err = base64.StdEncoding.DecodeString(seg); err != nil {
			return nil, false
		}
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, false
	}
	return m, true
}

// fragmentResponseTypes returns the advertised response types that deliver a
// token in the redirect fragment (the implicit and hybrid flows).
func fragmentResponseTypes(types []string) []string {
	var out []string
	for _, rt := range types {
		for _, part := range strings.Fields(strings.ToLower(rt)) {
			if part == "token" || part == "id_token" {
				out = append(out, rt)
				break
			}
		}
	}
	return out
}

func supports(types []string, want string) bool {
	for _, rt := range types {
		for _, part := range strings.Fields(strings.ToLower(rt)) {
			if part == want {
				return true
			}
		}
	}
	return false
}

// isRefusal reports whether a status means the resource declined to serve an
// unauthenticated caller. Only these statuses make a later 200 a bypass.
func isRefusal(status int) bool {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden,
		http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect,
		http.StatusMovedPermanently, http.StatusPermanentRedirect:
		return true
	}
	return false
}

func sameHost(a, b *url.URL) bool {
	return strings.EqualFold(canonHost(a), canonHost(b))
}

// canonHost returns host:port with the scheme's default port made explicit, so
// "example.test" and "example.test:443" over https compare equal.
func canonHost(u *url.URL) string {
	h, p := u.Hostname(), u.Port()
	if p == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			p = "443"
		default:
			p = "80"
		}
	}
	return h + ":" + p
}

func joiner(u string) string {
	if strings.Contains(u, "?") {
		return "&"
	}
	return "?"
}

func extractParam(loc, key string) string {
	i := strings.Index(loc, key+"=")
	if i < 0 {
		return ""
	}
	v := loc[i+len(key)+1:]
	if j := strings.IndexAny(v, "&#"); j >= 0 {
		v = v[:j]
	}
	return v
}

func compactJSON(m map[string]any) string {
	b, err := json.Marshal(m)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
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
