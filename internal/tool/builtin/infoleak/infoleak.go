// Package infoleak proves INTERNAL-TOPOLOGY DISCLOSURE by an unauthenticated
// info/status/health endpoint, and quotes the disclosed material.
//
// WHY THIS EXISTS, AND WHY IT IS NOT webdiscover. webdiscover already probes a
// curated path list and reports which ones answer — but it reads nothing except
// the status code, so to it a `/status` returning `{"status":"ok"}` and a
// `/status` returning the name, private address and port of every host behind
// the gateway are the same observation: "a status endpoint is reachable". That
// is a statement about the path, not about the target, and it is why a whole
// real-world finding class was invisible to this arsenal: an operator reads a
// chatty status page, learns the internal tier, and has their next five hosts.
// Nothing here could report that, so nothing here could chain off it.
//
// WHAT COUNTS AS THE DISCLOSURE. Not "the endpoint exists", and not "the
// endpoint is verbose". The finding is that the response names INFRASTRUCTURE
// THE CALLER COULD NOT OTHERWISE SEE:
//
//   - an address in a private, loopback, link-local or shared range (RFC1918,
//     127/8, 169.254/16, 100.64/10, IPv6 ULA and ::1) that is not the host the
//     operator already pointed this tool at;
//   - a hostname in an internal-use namespace (.internal, .intranet, .lan,
//     .local / .cluster.local, .corp, .svc, a reverse .arpa zone, localhost);
//   - either of those carrying a port, which is a service inventory.
//
// Deployment-tier and environment labels, and inventory keys like `peers` or
// `backends`, are recorded as SUPPORTING material and quoted beside the
// disclosure — but they never fire a finding on their own. `{"environment":
// "production","region":"us-east-1"}` is on half the health endpoints on the
// internet and tells an attacker nothing they had not already assumed. A
// detector that reported it would bury the one endpoint that really did hand
// over the internal tier. The repo's precision is 100% with zero false
// positives on the planted decoy corpus, and a noisy detector is a regression
// here even when it also finds the true positive.
//
// NO SIGNATURES, NO LAB TOKENS. Every test below is a property of the response
// text — an address range decided by net.IP, a DNS suffix, a key shape. There is
// no list of known products, no answer-key string, and nothing about any
// particular lab in this file, because the class it has to find is "a status
// endpoint this tool has never seen". A pattern naming a specific target would
// score on the benchmark and find nothing for a client.
//
// WHY IT NEVER SENDS THE SESSION. The engine injects an established session
// cookie into actions that want one (action.Action.Cookie). This adapter
// deliberately ignores it and sends no credential at all, because the claim is
// "an UNAUTHENTICATED caller receives this". Replaying an authenticated session
// and then reporting an unauthenticated disclosure would be a finding the client
// cannot reproduce, which is worse than no finding.
//
// Passive and GET-only (CategoryRecon / RiskLow), bounded body reads, and a
// catch-all guard before any probe. The client is built with a nil Transport
// like every other HTTP adapter, so evidence.Install archives the exchange for
// free; the state-side evidence contract (internal/state/proofcontract.go) is
// what decides whether the finding keeps its Validated claim. This adapter
// asserts direct observation and lets that boundary enforce it, rather than
// re-implementing the check and getting a second, disagreeing answer.
package infoleak

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// Tool implements internal-topology disclosure detection.
type Tool struct{ http *http.Client }

// New returns an infoleak Tool.
func New() *Tool {
	return &Tool{http: &http.Client{
		Timeout: 8 * time.Second,
		// Do not follow redirects: a 302 to a login page is the target REFUSING
		// to disclose, and following it would analyse the login page instead and
		// attribute whatever it says to the status endpoint.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (t *Tool) Name() string              { return "infoleak" }
func (t *Tool) Category() action.Category { return action.CategoryRecon }
func (t *Tool) MaxRisk() action.RiskLevel { return action.RiskLow }

const (
	maxBody      = 64 << 10 // body read cap per endpoint
	maxAssets    = 24       // internal hosts/services promoted to assets per run
	maxEndpoints = 6        // endpoints reported per run
)

// defaultPaths are the conventional mount points for an operational
// info/status/health document. The list is framework-neutral on purpose: the
// detection lives entirely in the response body, and this only decides where to
// look when the operator did not say.
var defaultPaths = []string{
	"/status", "/api/status", "/_status", "/status.json",
	"/health", "/healthz", "/api/health", "/health/detail",
	"/readyz", "/livez",
	"/info", "/api/info", "/server-info", "/serverinfo",
	"/actuator/health", "/actuator/info", "/actuator/env",
	"/debug/vars", "/stats", "/metrics",
	"/cluster/health", "/nodes", "/topology",
}

// benignProbe is a path that cannot legitimately exist. A server answering it
// with < 400 answers everything, so "a status endpoint is served here" would be
// meaningless and every body read afterwards would be the same catch-all page.
const benignProbe = "/tyto-infoleak-nonexistent-q7w3z"

func (t *Tool) Execute(ctx context.Context, a action.Action) (action.Result, error) {
	res := action.Result{ActionID: a.ID, Tool: t.Name(), StartedAt: time.Now().UTC()}
	base := strings.TrimRight(normalizeURL(a.Target), "/")
	self := selfRefs(base)

	code, _, err := t.fetch(ctx, base+benignProbe)
	if err != nil {
		res.Err = err.Error()
		res.Output = fmt.Sprintf("%s: no HTTP response (%v)", base, err)
		res.FinishedAt = time.Now().UTC()
		return res, nil
	}
	if code < 400 {
		return res.NothingToTest("%s: HTTP %d for a non-existent path, so a status "+
			"endpoint's content cannot be attributed to a real endpoint; skipped", base, code), nil
	}

	paths := operatorPaths(a.Params)
	if len(paths) == 0 {
		paths = defaultPaths
	}

	var (
		answered int
		reported int
		hosts    = map[string]string{} // internal host      -> endpoint that named it
		svcs     = map[string]string{} // internal host:port -> endpoint that named it
	)
	for _, p := range paths {
		if ctx.Err() != nil || reported >= maxEndpoints {
			break
		}
		u := base + p
		code, body, err := t.fetch(ctx, u)
		if err != nil || code < 200 || code >= 300 || strings.TrimSpace(body) == "" {
			continue
		}
		answered++

		d := analyze(body, self)
		if !d.discloses() {
			continue
		}
		reported++
		res.Findings = append(res.Findings, d.finding(a.ID, reported, u, p, code, t.Name()))
		for _, h := range d.hosts {
			if _, seen := hosts[h]; !seen {
				hosts[h] = u
			}
		}
		for _, s := range d.services {
			if _, seen := svcs[s]; !seen {
				svcs[s] = u
			}
		}
	}

	// Discovered internal hosts become assets so the asset graph and the coverage
	// ledger see them, which is what lets a later stage target them. Only hosts
	// the response literally NAMED are promoted: nothing is inferred and nothing
	// is resolved, so the graph grades them observed rather than derived.
	res.Assets = append(res.Assets, assetsFor(hosts, "host", a.ID, t.Name())...)
	res.Assets = append(res.Assets, assetsFor(svcs, "service", a.ID, t.Name())...)

	if reported == 0 {
		// No disclosure is a statement about the target that cost nothing to
		// make, but it is not a finding (see action.Result.NothingToTest).
		return res.NothingToTest("%s: %d info/status endpoint(s) answered, none disclosed "+
			"internal infrastructure; nothing to report", base, answered), nil
	}
	res.Success = true
	res.Output = fmt.Sprintf("%s: %d of %d info/status endpoint(s) disclose internal "+
		"infrastructure (%d host(s), %d service(s))", base, reported, answered, len(hosts), len(svcs))
	res.FinishedAt = time.Now().UTC()
	return res, nil
}

// operatorPaths reads an operator- or chain-supplied path list. It exists
// because most real status endpoints are not conventionally named, and a stage
// that already knows the path should not have to re-probe twenty-three of them.
func operatorPaths(params map[string]string) []string {
	raw := params["path"]
	if raw == "" {
		raw = params["paths"]
	}
	var out []string
	for _, p := range strings.Split(raw, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		out = append(out, p)
	}
	return out
}

func (t *Tool) fetch(ctx context.Context, u string) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("User-Agent", "tyto-infoleak")
	req.Header.Set("Accept", "application/json, text/plain, text/html;q=0.8")
	// No Cookie and no Authorization, on purpose: see the package comment.
	resp, err := t.http.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	return resp.StatusCode, string(body), nil
}

// selfRefs is every spelling of the host the operator already pointed this tool
// at. They are excluded from every test, because telling an operator that the
// host they targeted has the address they targeted it on is not a disclosure —
// and on a loopback engagement it would otherwise fire on almost every response.
func selfRefs(base string) map[string]bool {
	out := map[string]bool{}
	u, err := url.Parse(base)
	if err != nil {
		return out
	}
	h := strings.ToLower(u.Hostname())
	if h == "" {
		return out
	}
	out[h] = true
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		// A loopback engagement is aimed at one of several interchangeable
		// spellings of the operator's own machine. They know about the others.
		out["localhost"] = true
		out["127.0.0.1"] = true
		out["::1"] = true
	}
	return out
}

func assetsFor(m map[string]string, kind, actionID, tool string) []state.Asset {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) > maxAssets {
		keys = keys[:maxAssets]
	}
	now := time.Now().UTC()
	out := make([]state.Asset, 0, len(keys))
	for _, k := range keys {
		out = append(out, state.Asset{
			ID:    k,
			Type:  kind,
			Value: k,
			Attrs: map[string]string{
				"discovery":    "topology-disclosure",
				"disclosed_by": m[k],
				// Named by a disclosure is weaker than answered a probe, and the
				// attribute says so rather than letting a later stage assume the
				// host is reachable from where this ran.
				"reachability": "named by a disclosure, not probed",
			},
			FoundBy:   tool + ":" + actionID,
			FirstSeen: now,
		})
	}
	return out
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
