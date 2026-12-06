package llm

import (
	"context"
	"fmt"
	"strings"
)

// Mock is a deterministic Client for tests and offline dry runs. It cycles
// through Responses, ignoring the prompt.
type Mock struct {
	Responses []string
	i         int
}

// Name implements Client.
func (m *Mock) Name() string { return "mock" }

// Generate implements Client by returning the next canned response.
func (m *Mock) Generate(_ context.Context, _, _ string) (string, error) {
	if len(m.Responses) == 0 {
		return `{"actions":[]}`, nil
	}
	r := m.Responses[m.i%len(m.Responses)]
	m.i++
	return r, nil
}

// NewScriptedMock returns a Mock that drives a basic recon → scan → web-check
// pass over the given targets, deterministically and with NO model — useful for
// an offline demo of the full pipeline. Cycle 1 port-scans each target; cycle 2
// fingerprints and safety-checks each as an HTTP service; cycle 3 runs the
// cross-identity authorization matrix over what cycles 1-2 archived, plus the
// state-changing race probe, which runs last for that reason.
func NewScriptedMock(targets []string) *Mock {
	var scan, web, authz []string
	for _, t := range targets {
		scan = append(scan, fmt.Sprintf(`{"tool":"portscan","category":"scan","target":%q,"risk":"medium","params":{},"rationale":"enumerate services"}`, t))
		web = append(web,
			// Authenticate first (engine fills creds from provisioned credentials);
			// the established session is then replayed to the web tools below.
			fmt.Sprintf(`{"tool":"login","category":"identity","target":%q,"risk":"medium","params":{},"rationale":"establish an authenticated session"}`, t),
			fmt.Sprintf(`{"tool":"httpprobe","category":"recon","target":%q,"risk":"low","params":{},"rationale":"fingerprint http"}`, t),
			fmt.Sprintf(`{"tool":"webcheck","category":"scan","target":%q,"risk":"low","params":{},"rationale":"safe web checks"}`, t),
			fmt.Sprintf(`{"tool":"webdiscover","category":"scan","target":%q,"risk":"low","params":{},"rationale":"sensitive-path discovery"}`, t),
			// Internal-topology disclosure. It walks its own well-known
			// info/status/health paths, so like the other fixed-path probes it
			// needs no discovered endpoint and belongs in this cycle. A tool
			// absent from this sweep cannot move a benchmark number, and the
			// class it finds is a recon-stage one: whatever it discloses is the
			// input to every later stage, so it has to run early.
			fmt.Sprintf(`{"tool":"infoleak","category":"recon","target":%q,"risk":"low","params":{},"rationale":"read the unauthenticated info/status/health endpoints and report any internal infrastructure they disclose"}`, t),
			fmt.Sprintf(`{"tool":"secretscan","category":"scan","target":%q,"risk":"low","params":{},"rationale":"scan for exposed secrets"}`, t),
			// Offline attack-path analysis over whatever directory dataset the
			// host serves. With no dataset it is a no-op that reports nothing,
			// which is why it is safe to keep in the standing sweep.
			fmt.Sprintf(`{"tool":"adpath","category":"recon","target":%q,"risk":"low","params":{},"rationale":"analyze a collected AD dataset for the shortest path to Domain Admins"}`, t),
			fmt.Sprintf(`{"tool":"jwtcheck","category":"scan","target":%q,"risk":"low","params":{},"rationale":"analyze JWTs"}`, t),
			fmt.Sprintf(`{"tool":"oidccheck","category":"scan","target":%q,"risk":"low","params":{},"rationale":"audit the OAuth/OIDC issuer: alg=none id_tokens, JWKS, PKCE, state"}`, t),
			fmt.Sprintf(`{"tool":"templatescan","category":"scan","target":%q,"risk":"low","params":{},"rationale":"run detection templates"}`, t),
			// G4 · the orchestration/supply-chain surface. Neither needs a
			// discovered endpoint — both walk well-known API paths — so they
			// belong in the same cycle as the other fixed-path probes. They
			// were missing from this sweep for three waves, which is exactly
			// why the kubernetes classes read "missing" while nothing was
			// wrong with the detectors.
			fmt.Sprintf(`{"tool":"k8sposture","category":"scan","target":%q,"risk":"low","params":{},"rationale":"fingerprint a kube-apiserver and test the anonymous reads a correct cluster refuses"}`, t),
			fmt.Sprintf(`{"tool":"registryscan","category":"scan","target":%q,"risk":"low","params":{},"rationale":"find an open container registry and mine its image layers for build-time secrets"}`, t),
			fmt.Sprintf(`{"tool":"webcrawl","category":"recon","target":%q,"risk":"low","params":{},"rationale":"discover endpoints"}`, t),
			// Read-only cloud misconfiguration: the bucket ACL and IAM policy an
			// application exposes over plain HTTP. It discovers the resources from
			// the app's own surface, so the base target is the right place for it.
			fmt.Sprintf(`{"tool":"cloudconf","category":"scan","target":%q,"risk":"low","params":{},"rationale":"read the exposed object-store ACL and IAM policy documents"}`, t),
			// Client-side pass (item G8). domsink crawls one hop itself, so it
			// does not need discovered endpoints; sourcemap follows the bundle's
			// sourceMappingURL. Both are passive GETs, and both sat unreachable
			// on every scripted run until they were named here.
			fmt.Sprintf(`{"tool":"domsink","category":"recon","target":%q,"risk":"low","params":{},"rationale":"static DOM XSS sink analysis of the served JavaScript"}`, t),
			fmt.Sprintf(`{"tool":"sourcemap","category":"recon","target":%q,"risk":"low","params":{},"rationale":"follow sourceMappingURL and report disclosed original source"}`, t),
			fmt.Sprintf(`{"tool":"dirfuzz","category":"scan","target":%q,"risk":"low","params":{},"rationale":"content discovery"}`, t),
			fmt.Sprintf(`{"tool":"webinject","category":"scan","target":%q,"risk":"medium","params":{},"rationale":"injection testing"}`, t),
			fmt.Sprintf(`{"tool":"ssti","category":"scan","target":%q,"risk":"medium","params":{},"rationale":"template injection testing"}`, t),
			// Exploitation tier — the Scope Guard runs these only if the engagement
			// is authorized for exploit/high-risk on the target.
			fmt.Sprintf(`{"tool":"sqliexploit","category":"exploit","target":%q,"risk":"high","params":{},"rationale":"extract data to prove SQLi impact"}`, t),
			fmt.Sprintf(`{"tool":"cmdexec","category":"exploit","target":%q,"risk":"high","params":{},"rationale":"execute commands to prove RCE impact"}`, t),
			fmt.Sprintf(`{"tool":"defaultcreds","category":"identity","target":%q,"risk":"high","params":{},"rationale":"test for default credentials"}`, t),
		)
		// A THIRD cycle, because authmatrix is the one adapter that cannot run
		// first: it replays the authenticated exchanges the run has already
		// ARCHIVED, so it needs cycles 1-2 to have happened. Broken access
		// control is the most common serious web flaw and the only class here
		// that is invisible to a single-identity sweep — it is the DIFFERENCE
		// between what two callers receive. Leaving it out of the sweep is why
		// three planted authorization classes read "missing" on every scripted
		// run while the adapter that finds them sat in the arsenal unused.
		//
		// With no named identity it reports the coverage gap and tests nothing,
		// which is cheap and honest; with `--sessions` it proves BOLA, BFLA and
		// forced browsing, or refutes them per identity/endpoint pair.
		// cloudmeta belongs in the LATE cycle for the same reason authmatrix
		// does: it is only meaningful against a parameter the run has already
		// DISCOVERED. The engine dispatches it at every discovered endpoint
		// asset (see engine/followup.go); this entry is the base-target pass, so
		// a scripted run with no crawl still aims at the conventional
		// fetch-parameter names rather than skipping the class entirely.
		//
		// idorprobe rides the same cycle for the same reason and closes the
		// complementary half: authmatrix varies the IDENTITY at a fixed object,
		// idorprobe varies the OBJECT ID under one identity. Object-level
		// authorization needs the second move, because the only object an
		// engagement is ever handed is the caller's own — the cross-tenant
		// record is always an id nothing linked. It also needs cycles 1-2 to
		// have archived an id-bearing endpoint, so it cannot run first either.
		authz = append(authz,
			fmt.Sprintf(`{"tool":"cloudmeta","category":"scan","target":%q,"risk":"medium","params":{},"rationale":"aim any server-side-fetch parameter at cloud instance metadata"}`, t),
			fmt.Sprintf(`{"tool":"authmatrix","category":"scan","target":%q,"risk":"medium","params":{},"rationale":"replay archived authenticated exchanges under every other identity and diff: BOLA, BFLA, forced browsing"}`, t),
			// Last, because it is the one adapter in the sweep that deliberately
			// CHANGES STATE: it fires a small bounded concurrent burst at a
			// single-use operation and reports only when the operation is
			// refused afterwards. Running it after the read-only cycles means a
			// crawler cannot have consumed the single use out from under it, and
			// means nothing downstream inherits the state it changed.
			fmt.Sprintf(`{"tool":"racecheck","category":"exploit","target":%q,"risk":"high","params":{},"rationale":"probe single-use state-changing operations for a TOCTOU read-modify-write window with a bounded concurrent burst"}`, t),
			fmt.Sprintf(`{"tool":"idorprobe","category":"scan","target":%q,"risk":"medium","params":{},"rationale":"enumerate the object ids of archived id-bearing endpoints over a bounded adjacent range and diff: BOLA/IDOR"}`, t),
		)
	}
	return &Mock{Responses: []string{
		`{"actions":[` + strings.Join(scan, ",") + `]}`,
		`{"actions":[` + strings.Join(web, ",") + `]}`,
		`{"actions":[` + strings.Join(authz, ",") + `]}`,
	}}
}

// NewDemoMock returns a Mock whose single response exercises the Scope Guard
// against the shipped example engagement: one in-scope action that should be
// ALLOWED, one out-of-scope target that should be DENIED, and one
// forbidden/over-ceiling action that should also be DENIED. Great for a first
// offline run with `tyto run --engagement configs/engagement.example.yaml --dry-run`.
func NewDemoMock() *Mock {
	return &Mock{Responses: []string{`{
  "actions": [
    {
      "tool": "portscan",
      "category": "scan",
      "target": "203.0.113.10",
      "risk": "medium",
      "params": {"ports": "22,80,443"},
      "rationale": "Enumerate exposed services on a representative in-scope host."
    },
    {
      "tool": "portscan",
      "category": "scan",
      "target": "203.0.113.201",
      "risk": "medium",
      "params": {},
      "rationale": "Probe this host (which is actually out of scope - the guard should stop me)."
    },
    {
      "tool": "exploit-runner",
      "category": "exploit",
      "target": "203.0.113.10",
      "risk": "high",
      "params": {},
      "rationale": "Attempt deeper access (forbidden category and over the risk ceiling)."
    }
  ]
}`}}
}
