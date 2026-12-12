package main

import (
	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/guard"
	"github.com/dukotah/tyto/internal/remoteshell"
	"github.com/dukotah/tyto/internal/tool"
	"github.com/dukotah/tyto/internal/tool/builtin/accesscontrol"
	"github.com/dukotah/tyto/internal/tool/builtin/adpath"
	"github.com/dukotah/tyto/internal/tool/builtin/apidocs"
	"github.com/dukotah/tyto/internal/tool/builtin/authmatrix"
	"github.com/dukotah/tyto/internal/tool/builtin/cloudconf"
	"github.com/dukotah/tyto/internal/tool/builtin/cloudmeta"
	"github.com/dukotah/tyto/internal/tool/builtin/cmdexec"
	"github.com/dukotah/tyto/internal/tool/builtin/cookieaudit"
	"github.com/dukotah/tyto/internal/tool/builtin/corscheck"
	"github.com/dukotah/tyto/internal/tool/builtin/cvematch"
	"github.com/dukotah/tyto/internal/tool/builtin/defaultcreds"
	"github.com/dukotah/tyto/internal/tool/builtin/dirfuzz"
	"github.com/dukotah/tyto/internal/tool/builtin/dnsenum"
	"github.com/dukotah/tyto/internal/tool/builtin/domsink"
	"github.com/dukotah/tyto/internal/tool/builtin/dotgit"
	"github.com/dukotah/tyto/internal/tool/builtin/emailsec"
	"github.com/dukotah/tyto/internal/tool/builtin/exploitdb"
	"github.com/dukotah/tyto/internal/tool/builtin/ffufadapter"
	"github.com/dukotah/tyto/internal/tool/builtin/ftpcheck"
	"github.com/dukotah/tyto/internal/tool/builtin/gobuster"
	"github.com/dukotah/tyto/internal/tool/builtin/graphqlcheck"
	"github.com/dukotah/tyto/internal/tool/builtin/hostheader"
	"github.com/dukotah/tyto/internal/tool/builtin/httpfetch"
	"github.com/dukotah/tyto/internal/tool/builtin/httpmethods"
	"github.com/dukotah/tyto/internal/tool/builtin/httpprobe"
	"github.com/dukotah/tyto/internal/tool/builtin/hydra"
	"github.com/dukotah/tyto/internal/tool/builtin/idorprobe"
	"github.com/dukotah/tyto/internal/tool/builtin/infoleak"
	"github.com/dukotah/tyto/internal/tool/builtin/jsmine"
	"github.com/dukotah/tyto/internal/tool/builtin/jwtcheck"
	"github.com/dukotah/tyto/internal/tool/builtin/k8sposture"
	"github.com/dukotah/tyto/internal/tool/builtin/kali"
	"github.com/dukotah/tyto/internal/tool/builtin/kerberoast"
	"github.com/dukotah/tyto/internal/tool/builtin/ldapenum"
	"github.com/dukotah/tyto/internal/tool/builtin/login"
	"github.com/dukotah/tyto/internal/tool/builtin/metasploit"
	"github.com/dukotah/tyto/internal/tool/builtin/netsweep"
	"github.com/dukotah/tyto/internal/tool/builtin/niktoadapter"
	"github.com/dukotah/tyto/internal/tool/builtin/nmapscan"
	"github.com/dukotah/tyto/internal/tool/builtin/nucleiscan"
	"github.com/dukotah/tyto/internal/tool/builtin/oidccheck"
	"github.com/dukotah/tyto/internal/tool/builtin/oobcheck"
	"github.com/dukotah/tyto/internal/tool/builtin/portscan"
	"github.com/dukotah/tyto/internal/tool/builtin/postenum"
	"github.com/dukotah/tyto/internal/tool/builtin/racecheck"
	"github.com/dukotah/tyto/internal/tool/builtin/redircheck"
	"github.com/dukotah/tyto/internal/tool/builtin/registryscan"
	"github.com/dukotah/tyto/internal/tool/builtin/secretscan"
	"github.com/dukotah/tyto/internal/tool/builtin/shell"
	"github.com/dukotah/tyto/internal/tool/builtin/shellsession"
	"github.com/dukotah/tyto/internal/tool/builtin/smbenum"
	"github.com/dukotah/tyto/internal/tool/builtin/sourcemap"
	"github.com/dukotah/tyto/internal/tool/builtin/spacrawl"
	"github.com/dukotah/tyto/internal/tool/builtin/sqliexploit"
	"github.com/dukotah/tyto/internal/tool/builtin/sqlmapadapter"
	"github.com/dukotah/tyto/internal/tool/builtin/sshcheck"
	"github.com/dukotah/tyto/internal/tool/builtin/ssti"
	"github.com/dukotah/tyto/internal/tool/builtin/subfinder"
	"github.com/dukotah/tyto/internal/tool/builtin/subtakeover"
	"github.com/dukotah/tyto/internal/tool/builtin/templatescan"
	"github.com/dukotah/tyto/internal/tool/builtin/testssladapter"
	"github.com/dukotah/tyto/internal/tool/builtin/tlscheck"
	"github.com/dukotah/tyto/internal/tool/builtin/trivyscan"
	"github.com/dukotah/tyto/internal/tool/builtin/wafdetect"
	"github.com/dukotah/tyto/internal/tool/builtin/webcheck"
	"github.com/dukotah/tyto/internal/tool/builtin/webcrawl"
	"github.com/dukotah/tyto/internal/tool/builtin/webdiscover"
	"github.com/dukotah/tyto/internal/tool/builtin/webinject"
	"github.com/dukotah/tyto/internal/tool/builtin/whatweb"
	"github.com/dukotah/tyto/internal/tool/builtin/wpscanadapter"
)

// defaultRegistry wires the built-in tool adapters.
func defaultRegistry() *tool.Registry {
	r := tool.NewRegistry()
	r.MustRegister(portscan.New())
	// Host discovery across a CIDR → live `host` assets, the missing first step that
	// lets a bare range target ("10.0.0.0/24") drive per-host enumeration.
	r.MustRegister(netsweep.New())
	r.MustRegister(httpprobe.New())
	// Operator-supplied headers: one GET with headers the operator (or a chain
	// stage that just carried a token) names as `header.<Name>` params. Before
	// this, action.Action's only credential was an engine-injected Cookie, so an
	// authenticated API — the ordinary paid engagement — could not be tested at
	// all, and a chain had nothing to spend a carried token on.
	r.MustRegister(httpfetch.New())
	r.MustRegister(webcheck.New())
	r.MustRegister(webdiscover.New())
	// Internal-topology disclosure. webdiscover next door reports that a status
	// endpoint ANSWERS; it reads nothing but the status code, so a `/status` that
	// returns {"status":"ok"} and one that returns the private address, port and
	// role of every host behind the gateway were the same observation to it. That
	// gap is why nothing in the arsenal could report the class at all.
	r.MustRegister(infoleak.New())
	r.MustRegister(tlscheck.New())
	r.MustRegister(webcrawl.New())
	r.MustRegister(jsmine.New())
	// Client-side (item G8): static source-to-sink analysis for DOM XSS, the one
	// class no server-side probe can see — a URL fragment never reaches the
	// server — plus missing SRI on third-party scripts. Reads the code it is
	// served; it does not execute it (that is spacrawl), so sink findings are
	// reported unvalidated by construction.
	r.MustRegister(domsink.New())
	// Source-map SOURCE DISCLOSURE (item G8): follows a bundle's
	// sourceMappingURL and reports, with the disclosed lines quoted, what the
	// published map hands a stranger. secretscan recovers the same sources but
	// redacts every value and only recognises a few key names, which is why an
	// exposed SIGNING_KEY came back as nothing at all.
	r.MustRegister(sourcemap.New())
	r.MustRegister(dotgit.New())
	r.MustRegister(cookieaudit.New())
	r.MustRegister(graphqlcheck.New())
	r.MustRegister(apidocs.New())
	r.MustRegister(webinject.New())
	r.MustRegister(corscheck.New())
	r.MustRegister(redircheck.New())
	// OAuth 2.0 / OpenID Connect protocol audit (item G7): reads the issuer's
	// discovery document and proves the classes that only the protocol layer
	// shows — an id_token issued with alg=none (an UNSIGNED JWT, i.e. forgeable
	// authentication), an empty or unreachable JWKS, implicit-flow response
	// types, a code flow with no PKCE, and an authorization endpoint that issues
	// a code with no `state`. Read-only, same-origin only: an endpoint the
	// discovery document points off-origin is never fetched. Any forged token is
	// minted for the engagement's own target and no credential is submitted.
	r.MustRegister(oidccheck.New())
	// TOCTOU / race conditions (item G10): a small BOUNDED concurrent burst at a
	// single-use state-changing operation, with single-use-ness proven by a
	// post-burst request that must be REFUSED before anything is reported. It
	// changes state on the target by design, so it declares exploit/high and
	// lets the guard decide; `dos` stays forbidden and is never needed (about a
	// dozen requests per action).
	r.MustRegister(racecheck.New())
	r.MustRegister(httpmethods.New())
	// Host-header injection (cache/reset poisoning) — reflection-detection only.
	r.MustRegister(hostheader.New())
	// Broken-access-control / IDOR — GET-only differential (authed-vs-anon +
	// object-id mutation), refute-by-default. RiskMedium (may read another object).
	r.MustRegister(accesscontrol.New())
	// Cross-identity authorization matrix (item G3): replays an ARCHIVED
	// authenticated exchange under every other named identity and under none,
	// and reports only on a response diff — BOLA/IDOR, BFLA and forced
	// browsing. GET-only, engagement credentials only. Where `accesscontrol`
	// mutates one identity's object ids, this compares identities, which is the
	// only way the horizontal and vertical classes become visible.
	r.MustRegister(authmatrix.New())
	// Cloud tier (item G1+G2), read-only. cloudmeta aims a DISCOVERED
	// server-side-fetch parameter at each provider's instance metadata service:
	// the step from "this parameter fetches URLs" to "it fetches the instance's
	// own credentials", which is where an external SSRF becomes a cloud-account
	// compromise. cloudconf reads the two cloud misconfigurations that are
	// visible over plain HTTP with no provider credentials: an object-store ACL
	// granting a predefined global group, and an anonymously served IAM policy
	// with a wildcard Allow. Neither links a provider SDK, so no write path to a
	// cloud API exists to be gated.
	r.MustRegister(cloudmeta.New())
	r.MustRegister(cloudconf.New())
	// Object-id enumeration (the BOLA half of broken access control): varies the
	// object identifier an ARCHIVED endpoint carries over a bounded adjacent
	// range under ONE session and diffs the answers. authmatrix compares
	// identities at a fixed object and `accesscontrol` mutates an id as a side
	// check on its own target; neither ever asks for an object the engagement was
	// not handed, which is why object-level authorization was the one authz class
	// the arsenal could not prove. GET-only, tens of ids, refute-by-default.
	r.MustRegister(idorprobe.New())
	r.MustRegister(dnsenum.New())
	r.MustRegister(sshcheck.New())
	r.MustRegister(ftpcheck.New())
	r.MustRegister(emailsec.New())
	r.MustRegister(secretscan.New())
	r.MustRegister(wafdetect.New())
	r.MustRegister(subtakeover.New())
	r.MustRegister(templatescan.New())
	// Headless-browser SPA crawler: renders JS apps to surface links/forms/XHR
	// endpoints the static crawlers miss. Graceful-degrades (honest info finding)
	// where no Chromium binary is installed.
	r.MustRegister(spacrawl.New())
	// Kubernetes posture (item G4): fingerprint a kube-apiserver, attempt the
	// anonymous reads a correct cluster refuses, and report any workload whose
	// spec (privileged, hostPID/hostNetwork, a hostPath mount of the node root,
	// a dangerous added capability) makes a container escape cheap. GET-only by
	// construction — there is no write path in the package to gate.
	r.MustRegister(k8sposture.New())
	// Container registry exposure + image-layer secret mining (item G4's other
	// half): an anonymous /v2/, the catalog and tags it discloses, and the
	// build-time credentials that an immutable layer keeps readable forever.
	// Reuses secretscan's pattern table rather than a second set of regexes.
	r.MustRegister(registryscan.New())
	// Trivy dependency/container/filesystem CVE scanner (shell-out, routed through
	// the Kali backend). Registered for on-demand image/repo/fs scans; no auto-fire
	// methodology node since web recon does not emit image/repo assets. Graceful-
	// degrades when trivy is not installed.
	r.MustRegister(trivyscan.New())
	r.MustRegister(jwtcheck.New())
	r.MustRegister(cvematch.New())
	r.MustRegister(dirfuzz.New())
	r.MustRegister(ssti.New())
	// Out-of-band collaborator probe: catches BLIND vulns (SSRF/RCE/OOB-SQLi/blind
	// XSS) that leave no in-band response change. Resolves the process-wide oob
	// listener lazily on first Execute, so registering/listing it binds no ports.
	r.MustRegister(oobcheck.New())
	// Exploitation tier (exploit-category, RiskHigh) — the Scope Guard only lets
	// these run with a verified authorization grant for the target.
	r.MustRegister(cmdexec.New())
	r.MustRegister(sqliexploit.New())
	r.MustRegister(defaultcreds.New())
	r.MustRegister(login.New())
	r.MustRegister(smbenum.New())
	// AD/identity tier (identity-category, RiskMedium; read-only enum + roasting).
	r.MustRegister(ldapenum.New())
	r.MustRegister(kerberoast.New())
	// Offline BloodHound-class attack-path analysis over a COLLECTED directory
	// dataset (item G5): it reads a dataset document and does graph work on it,
	// so it speaks no directory protocol, uses no credential and writes nothing.
	// Hence recon/RiskLow rather than the identity tier above, which transacts
	// with the domain. Collection from a live DC is deliberately out of scope.
	r.MustRegister(adpath.New())
	r.MustRegister(exploitdb.New())
	// Kali shell-out adapters (runtime-detected; degrade gracefully if absent).
	r.MustRegister(nmapscan.New())
	r.MustRegister(nucleiscan.New())
	r.MustRegister(ffufadapter.New())
	r.MustRegister(niktoadapter.New())
	r.MustRegister(whatweb.New())
	r.MustRegister(wpscanadapter.New())
	r.MustRegister(sqlmapadapter.New())
	r.MustRegister(subfinder.New())
	r.MustRegister(testssladapter.New())
	r.MustRegister(gobuster.New())
	r.MustRegister(hydra.New())
	r.MustRegister(metasploit.New())
	// The kali tool gives the planner the WHOLE Kali distro (any command), contained
	// to the Kali VM. Read-only commands run within the risk ceiling; any mutating
	// command is force-gated through dashboard approval (ApprovalGater) and is
	// classified RiskHigh by defaultClassifier. This is the supervised way to give
	// the agent free-form arsenal access without the host-RCE risk of `shell`.
	r.MustRegister(kali.New())
	// Persistent shell SESSIONS on a target (internal/remoteshell). Registered
	// unlike `shell` below, because it is the opposite confused-deputy shape:
	// `shell` runs commands on tyto's OWN host while the guard validated a
	// target, whereas shellsession can only ever act on the host the guard
	// approved — the adapter refuses a command whose action target is not the
	// session's bound host. Category post_exploit and a flat RiskHigh, so an
	// engagement that has not authorized post-exploitation cannot reach it at
	// all, and opening a session or running any non-read-only command is forced
	// through operator approval (ApprovalGater).
	//
	// The session manager is SHARED with the post-foothold enumeration tool
	// (postenum, item F4): a session an operator opened here as "edge" is the
	// very session postenum enumerates, so F4 runs on a foothold that is already
	// held and proven rather than opening a second shell on the same host.
	shellMgr := remoteshell.NewManager()
	r.MustRegister(shellsession.NewWith(shellMgr))
	// Post-foothold enumeration (item F4): a bounded local-recon playbook
	// (users, services, creds-on-disk, network neighbours) that runs on a held
	// command-exec foothold. Same category (post_exploit) and flat RiskHigh as
	// shellsession, so an engagement that has not allowed post-exploit cannot
	// reach it; always approval-gated (ApprovalGater); and it only ever reports
	// a network neighbour as an IDENTIFIED lateral target, never as a crossed
	// boundary — crossing is F5. Zero diff under internal/guard.
	r.MustRegister(postenum.NewWith(shellMgr))
	// Privilege-escalation checks (item F6): a playbook over the SAME held
	// session that enumerates priv-esc paths the host discloses (sudo misconfig,
	// SUID/SGID, writable service, token abuse) and — only when explicitly asked
	// (params.validate) and only within a cap — CONFIRMS the sudo class
	// two-sidedly, with the discriminator the uid a SEPARATE `id` reports after
	// a negative control that should fail. Same category (post_exploit) and flat
	// RiskHigh, so an engagement that has not allowed post-exploit cannot reach
	// it; always approval-gated (ApprovalGater). A disclosed entry that does not
	// move the uid is reported as NOT escalated, never as a vulnerability —
	// docs/PRECISION.md. Zero diff under internal/guard, and it reuses F4's
	// Budget, sanitisers and read-only predicate rather than a parallel set.
	r.MustRegister(postenum.NewPrivEscWith(shellMgr))
	// NOTE: the `shell` tool is deliberately NOT registered here. It runs an
	// arbitrary command (`bash -lc <cmd>`) on tyto's OWN host, not against the
	// engagement target — so exposing it to the autonomous planner is a
	// confused-deputy host-RCE: a hallucinated or prompt-injected action could run
	// host commands while the guard only ever validated the in-scope *target*. The
	// operator console constructs the shell tool DIRECTLY (console.runShell /
	// startOperator), gated by shell.IsReadOnly + explicit operator confirmation —
	// that path never goes through the planner. Keeping shell out of the registry
	// means even a hallucinated {tool:"shell"} proposal resolves to "unknown tool"
	// and is skipped. See TestShellNotPlannerSelectable.
	return r
}

// defaultClassifier is the guard.RiskClassifier installed on every guard: it
// raises an action's effective risk based on its params. Today only the shell
// tool participates (read-only toolbox inspection stays low; arbitrary commands
// become high → require authorization/approval). Every other tool returns the
// passive floor, a no-op that leaves the tool's own MaxRisk authoritative — so
// installing the classifier is behaviorally identical for the existing fleet.
func defaultClassifier() guard.RiskClassifier {
	return func(toolName string, params map[string]string) action.RiskLevel {
		if toolName == "shell" || toolName == "kali" {
			// Read-only commands stay low; any arbitrary/mutating command becomes
			// RiskHigh so the guard's risk ceiling + approval path both apply.
			return shell.Classify(params["command"])
		}
		return action.RiskPassive
	}
}

// toolSnapshot builds the immutable, read-only authority the Scope Guard gates
// on: each tool's authoritative category + risk ceiling, with no access to
// Execute. The guard never trusts model-supplied risk/category.
func toolSnapshot(r *tool.Registry) map[string]guard.ToolMeta {
	m := make(map[string]guard.ToolMeta)
	for _, t := range r.All() {
		m[t.Name()] = guard.ToolMeta{Category: t.Category(), MaxRisk: t.MaxRisk()}
	}
	return m
}
