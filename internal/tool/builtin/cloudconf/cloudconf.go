// Package cloudconf is read-only cloud misconfiguration detection over HTTP. It
// finds the two classes that are visible from outside with no provider
// credentials and no API call:
//
//   - an object-store bucket whose ACL grants READ (or worse) to the predefined
//     AllUsers / AuthenticatedUsers groups — i.e. the bucket is public;
//   - an IAM policy document served to an anonymous caller that contains an
//     Allow statement with a wildcard Action and/or Resource.
//
// It works from the application's own surface: the target URL, plus the
// same-host links the target page exposes, filtered to the ones whose shape says
// "object store" or "identity policy". The real document shapes are parsed — S3
// AccessControlPolicy XML and IAM policy JSON — not any one server's exact
// bytes, so the detector works against a real endpoint and not only a fixture.
//
// Discipline:
//   - GET only. No provider SDK is linked and no write path exists: there is no
//     code here that could put an ACL, attach a policy or create a key, which is
//     a stronger guarantee than gating one.
//   - A finding is emitted only when the parsed document actually carries the
//     misconfiguration, and the raw response is quoted as evidence, so every
//     finding is directly observed and Validated.
//   - "Nothing here looked like a bucket or a policy" is a statement about the
//     invocation: it goes to res.Output and emits no finding.
package cloudconf

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/html"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

const (
	maxBody       = 256 << 10
	evidenceLimit = 2048
	// maxCandidates bounds how many linked resources one invocation probes.
	maxCandidates = 12
	// maxLinks bounds how much of a page's link set we consider.
	maxLinks = 200
)

// publicGroups are the predefined grantee URIs that make a bucket public. The
// first is "anyone on the internet"; the second is "any authenticated principal
// in ANY account of this provider", which is public in every way that matters.
var publicGroups = map[string]string{
	"http://acs.amazonaws.com/groups/global/allusers":           "AllUsers (anyone on the internet, unauthenticated)",
	"http://acs.amazonaws.com/groups/global/authenticatedusers": "AuthenticatedUsers (any authenticated principal in any account of this provider, not just this one)",
	"allusers":           "AllUsers (anyone on the internet, unauthenticated)",
	"authenticatedusers": "AuthenticatedUsers (any authenticated principal in any account of this provider, not just this one)",
}

// bucketHints are path/query shapes that say "object store".
var bucketHints = []string{
	"/s3/", "/s3.", ".s3.", "s3.amazonaws.com", "/bucket", "buckets/",
	"/storage/", "storage.googleapis.com", "/gcs/", "/blob/", ".blob.core.windows.net",
	"/objects", "/object-store", "digitaloceanspaces.com", "/minio/", "/oss/",
}

// policyHints are path shapes that say "identity policy document".
var policyHints = []string{
	"/iam", "iam/", "/policy", "/policies", "policy.json", "/roles", "/role/",
	"/serviceaccount", "/service-account", "/permissions", "/entitlements",
	"/trust-policy", "/assume-role",
}

type Tool struct{ http *http.Client }

func New() *Tool {
	return &Tool{http: &http.Client{Timeout: 10 * time.Second}}
}

func (t *Tool) Name() string { return "cloudconf" }

// Category is scan: enumeration and fingerprinting of exposed cloud resources.
func (t *Tool) Category() action.Category { return action.CategoryScan }

// MaxRisk is low: a handful of benign GETs against endpoints the application
// already publishes.
func (t *Tool) MaxRisk() action.RiskLevel { return action.RiskLow }

func (t *Tool) Execute(ctx context.Context, a action.Action) (action.Result, error) {
	res := action.Result{ActionID: a.ID, Tool: t.Name(), StartedAt: time.Now().UTC()}

	base, err := url.Parse(normalizeURL(a.Target))
	if err != nil {
		res.Err = err.Error()
		res.FinishedAt = time.Now().UTC()
		return res, err
	}

	cands := t.candidates(ctx, base, a)
	if len(cands) == 0 {
		res.Success = true
		res.Output = fmt.Sprintf("%s: no object-store or policy resource to inspect", base)
		res.FinishedAt = time.Now().UTC()
		return res, nil
	}

	var findings []state.Finding
	checked := 0
	for _, c := range cands {
		checked++
		if c.bucket {
			findings = append(findings, t.checkBucket(ctx, a, c.u)...)
		}
		if c.policy {
			findings = append(findings, t.checkPolicy(ctx, a, c.u)...)
		}
	}

	for i := range findings {
		findings[i].ID = fmt.Sprintf("CLOUDCONF-%s-%d", a.ID, i)
		findings[i].Tool = t.Name()
		findings[i].Validated = true
	}
	res.Findings = findings
	res.Success = true
	res.Output = fmt.Sprintf("%s: inspected %d cloud resource(s), %d misconfiguration(s)", base, checked, len(findings))
	res.FinishedAt = time.Now().UTC()
	return res, nil
}

// candidate is one URL worth inspecting, and what it is believed to be.
type candidate struct {
	u      string
	bucket bool
	policy bool
}

// candidates assembles the inspection set: an explicitly supplied list, the
// target itself when its own shape qualifies, and the same-host links the target
// page publishes. Discovery is one page deep — this is a misconfiguration check,
// not a crawler; webcrawl is the crawler, and an endpoint it discovered can be
// handed here as the target.
func (t *Tool) candidates(ctx context.Context, base *url.URL, a action.Action) []candidate {
	var out []candidate
	seen := map[string]bool{}
	add := func(raw string) {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return
		}
		if !strings.EqualFold(u.Host, base.Host) {
			return // never leave the authorized host
		}
		key := u.String()
		if seen[key] {
			return
		}
		b, p := classify(u)
		if !b && !p {
			return
		}
		seen[key] = true
		out = append(out, candidate{u: key, bucket: b, policy: p})
	}

	// An operator or the planner can name resources directly.
	for _, k := range []string{"bucket", "buckets", "policy", "policies", "urls", "resources"} {
		for _, raw := range strings.FieldsFunc(a.Params[k], func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
			add(strings.TrimSpace(raw))
		}
	}
	add(base.String())

	for _, l := range t.links(ctx, base, a.Cookie) {
		if len(out) >= maxCandidates {
			break
		}
		add(l)
	}

	sort.Slice(out, func(i, j int) bool { return out[i].u < out[j].u })
	if len(out) > maxCandidates {
		out = out[:maxCandidates]
	}
	return out
}

// classify decides whether a URL looks like an object store or a policy
// document, from its path and query alone.
func classify(u *url.URL) (bucket, policy bool) {
	s := strings.ToLower(u.Path + "?" + u.RawQuery)
	if s == "/?" || s == "?" {
		return false, false // the bare root is not a cloud resource
	}
	for _, h := range bucketHints {
		if strings.Contains(s, h) {
			bucket = true
			break
		}
	}
	// S3's own query shapes are decisive even when the path says nothing.
	q := u.Query()
	for _, k := range []string{"acl", "list-type", "versioning", "policy", "location"} {
		if _, ok := q[k]; ok && (bucket || k == "acl" || k == "list-type") {
			bucket = true
		}
	}
	for _, h := range policyHints {
		if strings.Contains(s, h) {
			policy = true
			break
		}
	}
	return bucket, policy
}

// links fetches the target page once and returns its same-host hrefs, absolute.
func (t *Tool) links(ctx context.Context, base *url.URL, cookie string) []string {
	body, _, ct, ok := t.get(ctx, base.String(), cookie)
	if !ok || (ct != "" && !strings.Contains(strings.ToLower(ct), "html")) {
		return nil
	}
	var out []string
	z := html.NewTokenizer(strings.NewReader(body))
	for len(out) < maxLinks {
		switch z.Next() {
		case html.ErrorToken:
			return out
		case html.StartTagToken, html.SelfClosingTagToken:
			tok := z.Token()
			if tok.Data != "a" {
				continue
			}
			for _, at := range tok.Attr {
				if at.Key != "href" {
					continue
				}
				ref, err := url.Parse(strings.TrimSpace(at.Val))
				if err != nil {
					continue
				}
				abs := base.ResolveReference(ref)
				abs.Fragment = ""
				if abs.Scheme == "http" || abs.Scheme == "https" {
					out = append(out, abs.String())
				}
			}
		}
	}
	return out
}

// ---------------------------------------------------------------- bucket ACL

// aclDoc is the S3 AccessControlPolicy shape (the same document Google Cloud
// Storage serves in its XML-compatible API).
type aclDoc struct {
	XMLName xml.Name  `xml:"AccessControlPolicy"`
	Owner   string    `xml:"Owner>ID"`
	Grants  []aclGran `xml:"AccessControlList>Grant"`
}

type aclGran struct {
	Grantee struct {
		Type        string `xml:"type,attr"`
		URI         string `xml:"URI"`
		ID          string `xml:"ID"`
		DisplayName string `xml:"DisplayName"`
	} `xml:"Grantee"`
	Permission string `xml:"Permission"`
}

// listingDoc is the anonymous bucket listing shape.
type listingDoc struct {
	XMLName  xml.Name `xml:"ListBucketResult"`
	Name     string   `xml:"Name"`
	Contents []struct {
		Key  string `xml:"Key"`
		Size int64  `xml:"Size"`
	} `xml:"Contents"`
}

func (t *Tool) checkBucket(ctx context.Context, a action.Action, raw string) []state.Finding {
	var findings []state.Finding
	bucket := bucketName(raw)

	// 1. The ACL. The grant is the authoritative statement of who may read.
	// The sub-resource is requested in both the bare form S3 itself documents
	// ("?acl") and the valued form ("?acl=1"), because a gateway that parses the
	// query with a blank-value-dropping parser only ever sees the second.
	for _, aclURL := range []string{withQuery(raw, "acl", ""), withQuery(raw, "acl", "1")} {
		body, status, _, ok := t.get(ctx, aclURL, a.Cookie)
		if !ok || status >= 400 {
			continue
		}
		var doc aclDoc
		if err := xml.Unmarshal([]byte(body), &doc); err == nil && len(doc.Grants) > 0 {
			var public []string
			for _, g := range doc.Grants {
				if label, isPublic := publicGroup(g.Grantee.URI); isPublic {
					public = append(public, fmt.Sprintf("%s granted %s", label, orUnknown(g.Permission)))
				}
			}
			if len(public) > 0 {
				findings = append(findings, state.Finding{
					Title:    fmt.Sprintf("Object-store bucket %q is public: ACL grants a predefined global group", bucket),
					Severity: state.SeverityHigh,
					Target:   raw,
					Description: fmt.Sprintf("The access control policy for bucket %q grants access to a predefined global group rather than to named principals: %s. "+
						"Anyone who can reach the endpoint has that permission on the bucket, with no credentials of this account. "+
						"The grant was read straight from the bucket's own ACL document, so this is the bucket's effective policy and not an inference from a directory listing.",
						bucket, strings.Join(public, "; ")),
					Evidence: fmt.Sprintf("GET %s\n--- response (%d) ---\n%s", aclURL, status, truncate(body, evidenceLimit)),
					Repro:    fmt.Sprintf("curl -s %q   # the Grantee URI names a global group, not a principal", aclURL),
					Impact: "Every object in the bucket is readable by anyone who learns or guesses its name, and backup/export buckets are where the whole dataset lives. " +
						"A WRITE or FULL_CONTROL grant to the same group is worse again: an anonymous caller can replace content the application serves. " +
						"Remediate by removing the global-group grants, enabling the account-level public-access block, and rotating anything that was exposed.",
				})
			}
			// The ACL answered; a second query form would re-read the same
			// document and double the finding.
			break
		}
	}

	// 2. The listing. A readable listing is a separate, directly observed fact:
	//    it turns "a public object if you know its key" into an index of keys.
	if body, status, _, ok := t.get(ctx, raw, a.Cookie); ok && status < 400 {
		var doc listingDoc
		if err := xml.Unmarshal([]byte(body), &doc); err == nil && len(doc.Contents) > 0 {
			keys := make([]string, 0, 5)
			for i, c := range doc.Contents {
				if i >= 5 {
					break
				}
				keys = append(keys, c.Key)
			}
			findings = append(findings, state.Finding{
				Title:    fmt.Sprintf("Object-store bucket %q returns its object listing to an anonymous caller", orUnknown(doc.Name)),
				Severity: state.SeverityMedium,
				Target:   raw,
				Description: fmt.Sprintf("A GET with no credentials returned a bucket listing naming %d object(s) (first: %s). "+
					"Listing permission removes the only thing protecting an otherwise-unindexed bucket — having to guess object keys.",
					len(doc.Contents), strings.Join(keys, ", ")),
				Evidence: fmt.Sprintf("GET %s\n--- response (%d) ---\n%s", raw, status, truncate(body, evidenceLimit)),
				Repro:    fmt.Sprintf("curl -s %q", raw),
				Impact: "An attacker does not have to guess key names: the bucket enumerates its own contents, including backup and export objects. " +
					"Remediate by removing LIST permission from any unauthenticated or global-group grant.",
			})
		}
	}
	return findings
}

func publicGroup(uri string) (string, bool) {
	u := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(uri, "/")))
	if label, ok := publicGroups[u]; ok {
		return label, true
	}
	// Match the group name at the end of any provider's group URI.
	for _, suffix := range []string{"allusers", "authenticatedusers"} {
		if strings.HasSuffix(u, "/"+suffix) {
			return publicGroups[suffix], true
		}
	}
	return "", false
}

// ---------------------------------------------------------------- IAM policy

// iamDoc is an IAM policy document, in the shapes a policy is actually served
// in: bare, wrapped in PolicyDocument, or wrapped in Policy.
type iamDoc struct {
	PolicyName     string          `json:"PolicyName"`
	Statement      json.RawMessage `json:"Statement"`
	PolicyDocument *struct {
		Statement json.RawMessage `json:"Statement"`
	} `json:"PolicyDocument"`
	Policy *struct {
		Statement json.RawMessage `json:"Statement"`
	} `json:"Policy"`
}

type iamStatement struct {
	Sid       string          `json:"Sid"`
	Effect    string          `json:"Effect"`
	Action    json.RawMessage `json:"Action"`
	NotAction json.RawMessage `json:"NotAction"`
	Resource  json.RawMessage `json:"Resource"`
	Principal json.RawMessage `json:"Principal"`
	Condition json.RawMessage `json:"Condition"`
}

func (t *Tool) checkPolicy(ctx context.Context, a action.Action, raw string) []state.Finding {
	body, status, _, ok := t.get(ctx, raw, a.Cookie)
	if !ok || status >= 400 {
		return nil
	}
	stmts, name, ok := parsePolicy(body)
	if !ok {
		return nil
	}
	var findings []state.Finding
	for _, s := range stmts {
		if !strings.EqualFold(strings.TrimSpace(s.Effect), "Allow") {
			continue
		}
		actions := strSlice(s.Action)
		resources := strSlice(s.Resource)
		reason, wide := tooWide(actions, resources)
		if !wide {
			continue
		}
		cond := ""
		if len(s.Condition) > 0 && string(s.Condition) != "null" && string(s.Condition) != "{}" {
			cond = " The statement carries a Condition block, which narrows but does not remove the grant; confirm what the condition actually constrains."
		}
		principal := ""
		if p := strSlice(s.Principal); len(p) > 0 {
			for _, v := range p {
				if v == "*" {
					principal = " The statement's Principal is \"*\", so the grant is not even limited to this account."
				}
			}
		}
		findings = append(findings, state.Finding{
			Title:    fmt.Sprintf("IAM policy %q has an Allow statement with a wildcard grant", orUnknown(name)),
			Severity: state.SeverityHigh,
			Target:   raw,
			Description: fmt.Sprintf("The policy document served at this endpoint contains an Allow statement (Sid %q) that %s. "+
				"Action=%s, Resource=%s. A wildcard Allow defeats least privilege: whatever identity this policy is attached to can perform the whole "+
				"matched action set on the whole matched resource set, so any compromise of that identity is an account-wide compromise.%s%s",
				orUnknown(s.Sid), reason, join(actions), join(resources), cond, principal),
			Evidence: fmt.Sprintf("GET %s\n--- response (%d) ---\n%s", raw, status, truncate(body, evidenceLimit)),
			Repro:    fmt.Sprintf("curl -s %q | jq '.Statement[] | select(.Effect==\"Allow\")'", raw),
			Impact: "Any credential that carries this policy — an instance role, a CI user, a leaked access key — is effectively account administrator. " +
				"It converts every other finding in this engagement from a local issue into a full cloud-account takeover, and it is also why an " +
				"instance-metadata credential leak is critical rather than merely serious. Remediate by replacing the wildcards with the specific " +
				"actions and resource ARNs the workload uses, and review CloudTrail for what the identity has actually called.",
		})
		// Serving the policy document anonymously is itself the reason we can
		// see this, and is worth exactly one note, not one per statement.
		break
	}
	return findings
}

// parsePolicy accepts the shapes an IAM policy is served in and returns its
// statements. It returns ok=false for anything that is not a policy document, so
// an arbitrary JSON endpoint produces nothing.
func parsePolicy(body string) (stmts []iamStatement, name string, ok bool) {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return nil, "", false
	}
	var doc iamDoc
	raw := json.RawMessage(nil)
	if err := json.Unmarshal([]byte(trimmed), &doc); err == nil {
		switch {
		case len(doc.Statement) > 0:
			raw = doc.Statement
		case doc.PolicyDocument != nil && len(doc.PolicyDocument.Statement) > 0:
			raw = doc.PolicyDocument.Statement
		case doc.Policy != nil && len(doc.Policy.Statement) > 0:
			raw = doc.Policy.Statement
		}
		name = doc.PolicyName
	}
	if len(raw) == 0 {
		return nil, "", false
	}
	// Statement is an array in canonical policies and an object in the
	// single-statement form both AWS and Azure accept.
	if err := json.Unmarshal(raw, &stmts); err != nil {
		var one iamStatement
		if err := json.Unmarshal(raw, &one); err != nil {
			return nil, "", false
		}
		stmts = []iamStatement{one}
	}
	// A document whose statements carry no Effect is not a policy.
	for _, s := range stmts {
		if strings.TrimSpace(s.Effect) != "" {
			return stmts, name, true
		}
	}
	return nil, "", false
}

// tooWide is the wildcard rule, deliberately narrow so a scoped-but-globbed
// action ("s3:Get*" on one bucket) is not reported as an account-wide grant.
func tooWide(actions, resources []string) (reason string, wide bool) {
	fullAction := false
	serviceAction := ""
	for _, a := range actions {
		switch s := strings.TrimSpace(a); {
		case s == "*" || s == "*:*":
			fullAction = true
		case strings.HasSuffix(s, ":*"):
			serviceAction = s
		}
	}
	allResources := false
	for _, r := range resources {
		if s := strings.TrimSpace(r); s == "*" || s == "arn:aws:*" || s == "arn:*" {
			allResources = true
		}
	}
	switch {
	case fullAction && allResources:
		return "grants EVERY action on EVERY resource (Action:\"*\" with Resource:\"*\") — this is an administrator grant", true
	case fullAction:
		return "grants EVERY action (Action:\"*\")", true
	case serviceAction != "" && allResources:
		return fmt.Sprintf("grants every action of a whole service (%s) on EVERY resource (Resource:\"*\")", serviceAction), true
	case allResources && len(actions) == 0:
		return "grants an unqualified Allow on EVERY resource (Resource:\"*\" with no Action constraint)", true
	}
	return "", false
}

// ---------------------------------------------------------------- plumbing

func (t *Tool) get(ctx context.Context, raw, cookie string) (body string, status int, contentType string, ok bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return "", 0, "", false
	}
	req.Header.Set("User-Agent", "tyto-cloudconf")
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	resp, err := t.http.Do(req)
	if err != nil {
		return "", 0, "", false
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return "", 0, "", false
	}
	return string(b), resp.StatusCode, resp.Header.Get("Content-Type"), true
}

// withQuery returns raw with one query key set (S3's sub-resources are valueless
// keys, e.g. "?acl", so an empty value is encoded as a bare key).
func withQuery(raw, key, value string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	q := u.Query()
	q.Del(key)
	var parts []string
	if value == "" {
		parts = append(parts, key)
	} else {
		parts = append(parts, key+"="+url.QueryEscape(value))
	}
	if enc := q.Encode(); enc != "" {
		parts = append(parts, enc)
	}
	u.RawQuery = strings.Join(parts, "&")
	return u.String()
}

// bucketName is a best-effort label for the report: the last non-empty path
// segment, which is the bucket in every common URL layout.
func bucketName(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	segs := strings.Split(strings.Trim(u.Path, "/"), "/")
	for i := len(segs) - 1; i >= 0; i-- {
		if segs[i] != "" {
			return segs[i]
		}
	}
	if h := strings.SplitN(u.Host, ".", 2); len(h) == 2 {
		return h[0]
	}
	return u.Host
}

// strSlice reads an IAM field that may be a string, a list of strings, or (for
// Principal) an object whose values are either.
func strSlice(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var one string
	if err := json.Unmarshal(raw, &one); err == nil {
		return []string{one}
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err == nil {
		return many
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err == nil {
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var out []string
		for _, k := range keys {
			out = append(out, strSlice(obj[k])...)
		}
		return out
	}
	return nil
}

func join(in []string) string {
	if len(in) == 0 {
		return "(absent)"
	}
	return `"` + strings.Join(in, `", "`) + `"`
}

func orUnknown(s string) string {
	if strings.TrimSpace(s) == "" {
		return "(unnamed)"
	}
	return s
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "\n... [truncated]"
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
