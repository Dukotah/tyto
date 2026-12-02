package cvss

import (
	"fmt"
	"strings"
)

// ── vulnerability-class vectors (H3) ─────────────────────────────────────────
//
// The scorer (H2) found that almost nothing tyto reports carries a CVSS vector:
// severity shipped as an adjective a client cannot audit. This file closes that
// gap WITHOUT inventing per-instance judgements.
//
// The distinction that makes this honest:
//
//   - An adapter-supplied vector is an assertion about THIS instance, made by
//     the code that observed it. It always wins.
//   - A class vector below is an assertion about the VULNERABILITY CLASS —
//     exactly the kind of statement the curated remediation and class-level
//     impact tables already make. Missing HSTS has the same attack
//     prerequisites wherever it occurs; that is a property of the class, not a
//     guess about a deployment.
//   - A band default is the weakest statement of the three: it encodes only
//     what the producing tool already declared through the finding's severity,
//     expressed as metrics instead of a word. It never claims more than the
//     severity the adapter set.
//
// Every vector derived here is flagged as derived all the way through to the
// report, so a reader always knows whether a vector is an observation or a
// class-level default. Nothing here overrides an adapter, and nothing here
// changes a finding's severity: the adapter's severity is still what the report
// prints.
//
// Informational findings get the genuine zero vector (C:N/I:N/A:N, base 0.0).
// That is not a filler value — "no confidentiality, integrity or availability
// impact" is the precise, auditable statement an informational finding makes,
// and most of them in a real run are negative results ("no GraphQL endpoint
// found"), where any non-zero vector would be a lie.

// Source says where a vector came from, so a report can be explicit about it.
type Source string

const (
	// SourceAdapter means the tool that observed the condition supplied it.
	SourceAdapter Source = "adapter"
	// SourceClass means it is this vulnerability class's curated vector.
	SourceClass Source = "class"
	// SourceSeverityBand means it was expressed from the declared severity
	// alone — the weakest of the three, and the one to go fix.
	SourceSeverityBand Source = "severity-band"
)

// Rule maps a finding class to its vector. Tool and Title are matched
// case-insensitively; an empty field matches anything. Rules are evaluated in
// order and the first match wins, so put the specific ones first.
type Rule struct {
	Tool  string
	Title string
	// Severity is the qualitative band this vector encodes. It is asserted
	// against the computed base score by TestClassRulesSelfConsistent, so a
	// table entry cannot drift from the score it claims.
	Severity string
	Vector   string
	// Why is the one-line justification of the metric choices, which is what
	// makes a class vector defensible to a client who disagrees with it.
	Why string
}

// classRules is the curated class table. Vectors are written on the technical
// merits of the class: what an attacker needs, and what they get.
var classRules = []Rule{
	// ── remote code execution / server-side evaluation ───────────────────────
	{Tool: "cmdexec", Severity: "critical", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Why: "unauthenticated command execution on the host: full read, write and availability impact"},
	{Tool: "ssti", Severity: "critical", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Why: "server-side template evaluation reaches the host runtime and in practice escalates to command execution"},
	{Tool: "metasploit", Severity: "critical", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Why: "a working exploit module ran against the target: treat as full compromise of the service"},
	{Tool: "sqliexploit", Severity: "critical", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Why: "data extracted through injection: the database is readable and writable without credentials"},
	{Tool: "sqlmapadapter", Severity: "critical", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Why: "confirmed injection point: the database is readable and writable without credentials"},

	// ── injection, reflected in a victim's browser ───────────────────────────
	{Tool: "webinject", Title: "sql injection", Severity: "critical", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Why: "injection into a database query: unauthenticated read and write of stored data"},
	{Tool: "webinject", Title: "xss", Severity: "high", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",
		Why: "script runs in the victim's origin (scope change) once they follow a crafted link: session and page data are readable"},
	{Tool: "webinject", Severity: "high", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
		Why: "attacker-controlled input is interpreted by the application rather than treated as data"},

	// ── authentication / authorization ───────────────────────────────────────
	{Tool: "defaultcreds", Severity: "critical", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Why: "a documented default credential grants administrative access with no exploitation required"},
	{Tool: "jwtcheck", Severity: "critical", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
		Why: "a forgeable token authenticates as any user, including an administrator: full read and write of user data"},
	{Tool: "oidccheck", Title: "unsigned", Severity: "critical", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
		Why: "an unsigned (alg=none) id_token is authentication by assertion: anyone can mint a token for any user, including an administrator"},
	{Tool: "oidccheck", Title: "accepted as authentication", Severity: "critical", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
		Why: "a forged token the server accepted is a demonstrated authentication bypass, with that identity's full read and write"},
	{Tool: "oidccheck", Title: "jwks", Severity: "high", Vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
		Why: "with no published key, no relying party can verify a signature, which is the precondition for accepting a forged token"},
	{Tool: "oidccheck", Severity: "medium", Vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
		Why: "an OAuth flow weakness (implicit response type, no PKCE, no state binding) needs a second condition or a user action to pay off"},
	{Tool: "hydra", Severity: "high", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
		Why: "a guessed credential yields that account's data and the writes that account can make"},
	{Tool: "accesscontrol", Severity: "high", Vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N",
		Why: "any authenticated user reads another tenant's object by changing an identifier: low privilege, and crossing the tenant boundary is a scope change"},
	{Tool: "kerberoast", Severity: "high", Vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
		Why: "a crackable service ticket obtained with any domain account yields that service account's privileges"},
	{Tool: "login", Severity: "medium", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		Why: "an exposed authentication endpoint leaks which accounts exist and invites credential stuffing"},

	// ── secrets and source exposure ──────────────────────────────────────────
	{Tool: "dotgit", Severity: "high", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		Why: "the full source history is downloadable by anyone: complete confidentiality loss of code and any committed credential"},
	{Tool: "secretscan", Title: "credential", Severity: "high", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		Why: "a credential served to every visitor is effectively public until rotated"},
	{Tool: "secretscan", Title: "key", Severity: "high", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		Why: "an API key served to every visitor is effectively public until rotated"},
	{Tool: "secretscan", Severity: "medium", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		Why: "a suspected secret in client-side content: limited confidentiality impact until the value is confirmed live"},
	{Tool: "jsmine", Severity: "high", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		Why: "a credential embedded in shipped JavaScript is readable by every visitor"},
	{Tool: "templatescan", Severity: "high", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		Why: "a recognised exposed-file signature: the file is retrievable by an unauthenticated request"},
	{Tool: "webdiscover", Title: ".env", Severity: "high", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		Why: "an environment file typically holds live credentials and is readable without authentication"},
	{Tool: "webdiscover", Title: ".git", Severity: "high", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		Why: "repository metadata exposes the source tree to an unauthenticated request"},

	// ── takeover / trust ─────────────────────────────────────────────────────
	{Tool: "subtakeover", Severity: "high", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N",
		Why: "attacker-served content on the organisation's own hostname: the integrity of what that hostname serves is fully lost"},
	{Tool: "hostheader", Severity: "medium", Vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
		Why: "host-header reflection poisons links and caches, but needs a cacheable path or a user following the result"},
	{Tool: "redircheck", Severity: "medium", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
		Why: "the victim must follow the link; the payoff is credible phishing from a trusted domain, not direct data access"},

	{Tool: "racecheck", Severity: "high", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
		Why: "a single-use operation performed repeatedly: once the endpoint is known, sending the same request in parallel is the whole attack (no special conditions, no user interaction), and the integrity of the balance the operation guards is lost; confidentiality is untouched, which is why this is I:H and not C:H"},

	// ── browser-trust boundaries ─────────────────────────────────────────────
	{Tool: "corscheck", Severity: "high", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N",
		Why: "any origin reads authenticated responses (scope change to the victim's session) once a logged-in user visits an attacker page"},
	{Tool: "cookieaudit", Severity: "medium", Vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
		Why: "a session cookie without its flags is reachable by injected script or by a network observer: an enabler, requiring a second condition"},
	{Tool: "webcheck", Title: "cookie", Severity: "medium", Vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
		Why: "a session cookie without its flags is reachable by injected script or by a network observer"},
	{Tool: "webcheck", Title: "missing security header", Severity: "medium", Vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
		Why: "a missing header removes a browser-side mitigation: it needs a second flaw or a user action to cause harm"},
	{Tool: "webcheck", Title: "disclosed", Severity: "low", Vector: "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
		Why: "version disclosure narrows an attacker's search; it grants no access by itself"},
	{Tool: "webcheck", Severity: "low", Vector: "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
		Why: "a weakened browser-side control: marginal confidentiality impact, and only with another flaw"},

	// ── transport ────────────────────────────────────────────────────────────
	{Tool: "tlscheck", Severity: "medium", Vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
		Why: "a network-positioned attacker can read or downgrade traffic; position and timing make it high-complexity"},
	{Tool: "testssladapter", Severity: "medium", Vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
		Why: "a network-positioned attacker can read or downgrade traffic; position and timing make it high-complexity"},
	{Tool: "sshcheck", Severity: "medium", Vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
		Why: "a weak host key or cipher is exploitable only from a network position, and yields session confidentiality"},
	{Tool: "emailsec", Severity: "medium", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
		Why: "missing sender authentication lets anyone send mail as this domain; the victim must act on the message"},

	// ── write access without authentication ──────────────────────────────────
	{Tool: "httpmethods", Severity: "medium", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
		Why: "an enabled write or trace method alters or echoes content without authentication: integrity, not confidentiality"},
	{Tool: "ftpcheck", Severity: "high", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
		Why: "anonymous FTP exposes stored files to unauthenticated reads, and often writes"},
	{Tool: "smbenum", Severity: "medium", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		Why: "a readable share or null session discloses file and account structure to an unauthenticated caller"},
	{Tool: "ldapenum", Severity: "medium", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		Why: "anonymous directory reads disclose accounts and group structure"},

	// ── known-vulnerable components ──────────────────────────────────────────
	{Tool: "cvematch", Severity: "high", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		Why: "a version match to a published CVE; the component's own CVSS supersedes this when the feed supplies one"},
	{Tool: "nucleiscan", Severity: "high", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		Why: "a template matched a known-vulnerable condition reachable without authentication"},
	{Tool: "trivyscan", Severity: "high", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		Why: "a vulnerable dependency is present; the advisory's own CVSS supersedes this where available"},
	{Tool: "exploitdb", Severity: "high", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		Why: "a published exploit exists for the identified version, so no novel attacker work is needed"},
	{Tool: "niktoadapter", Severity: "medium", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		Why: "a recognised misconfiguration or stale path: discloses information to an unauthenticated request"},
	{Tool: "wpscanadapter", Severity: "high", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		Why: "a vulnerable plugin or theme version is reachable without authentication"},

	// ── surface exposure (reachable-but-unintended paths) ────────────────────
	{Tool: "dirfuzz", Severity: "low", Vector: "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
		Why: "an unintended reachable path expands the attack surface; the impact is whatever the path serves, not access by itself"},
	{Tool: "webdiscover", Severity: "low", Vector: "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
		Why: "an unintended reachable path expands the attack surface; the impact is whatever the path serves"},
	{Tool: "gobuster", Severity: "low", Vector: "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
		Why: "an unintended reachable path expands the attack surface"},
	{Tool: "ffufadapter", Severity: "low", Vector: "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
		Why: "an unintended reachable path expands the attack surface"},
	{Tool: "apidocs", Severity: "low", Vector: "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
		Why: "published API documentation maps endpoints and parameters, including ones the UI never calls"},
	{Tool: "graphqlcheck", Severity: "medium", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		Why: "introspection and unguarded fields disclose data the UI does not expose"},
	{Tool: "portscan", Severity: "low", Vector: "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
		Why: "an exposed service is an entry point to patch and monitor; the port itself grants nothing"},
	{Tool: "nmapscan", Severity: "low", Vector: "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
		Why: "an exposed service is an entry point to patch and monitor"},
	{Tool: "oobcheck", Severity: "critical", Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
		Why: "an out-of-band callback proves the server fetches or executes attacker input, crossing a trust boundary"},
}

// severityBands is the last-resort table: the declared severity expressed as
// metrics. Each vector's computed base score lands inside its own band, which
// TestSeverityBandsLandInTheirOwnBand asserts — so a band default never
// contradicts the severity the adapter set.
var severityBands = map[string]string{
	"critical": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	"high":     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
	"medium":   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
	"low":      "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
	// An informational finding asserts no CIA impact. The zero vector says
	// exactly that, and is the honest vector for a negative result.
	"info": ZeroVector,
	"none": ZeroVector,
}

// ZeroVector is the "no impact" vector: base score 0.0, severity "none".
const ZeroVector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"

// Assessment is a finding's severity expressed as an auditable vector.
type Assessment struct {
	// Vector is always a parseable CVSS v3.1 vector — Classify never returns an
	// empty one, which is what makes "no finding ships without a vector" true.
	Vector string
	Score  float64
	// Severity is the vector's own qualitative band, which can legitimately
	// differ from the severity the producing tool declared. The report keeps the
	// tool's severity; this is what the metrics say.
	Severity string
	Source   Source
	// Why explains the metric choices (class rules) or the derivation (bands).
	Why string
	// ContextNote records an engagement-context adjustment, empty when none was
	// applied.
	ContextNote string
}

// Derived reports whether tyto filled this vector in rather than the tool that
// observed the condition supplying it.
func (a Assessment) Derived() bool { return a.Source != SourceAdapter }

// Classify returns an Assessment for a finding. An adapter vector wins whenever
// it parses; otherwise the class table is consulted, and failing that the
// declared severity is expressed as metrics.
//
// severity is the finding's declared severity word ("critical".."info"). An
// unrecognised severity falls back to the zero vector rather than overstating
// an impact nobody asserted.
func Classify(tool, title, severity, adapterVector string) Assessment {
	if v := strings.TrimSpace(adapterVector); v != "" {
		if score, err := BaseScore(v); err == nil {
			return Assessment{Vector: v, Score: score, Severity: Severity(score), Source: SourceAdapter,
				Why: "vector supplied by the tool that observed the condition"}
		}
	}

	lt, ltitle, sev := strings.ToLower(strings.TrimSpace(tool)), strings.ToLower(title), strings.ToLower(strings.TrimSpace(severity))

	// An informational finding is a statement of no impact. Taking the class
	// table for one would overstate it: "no GraphQL endpoint found" from
	// graphqlcheck is not a GraphQL exposure.
	if sev == "info" || sev == "informational" || sev == "none" || sev == "" {
		return bandAssessment("info")
	}

	for _, r := range classRules {
		if r.Tool != "" && strings.ToLower(r.Tool) != lt {
			continue
		}
		if r.Title != "" && !strings.Contains(ltitle, strings.ToLower(r.Title)) {
			continue
		}
		score, err := BaseScore(r.Vector)
		if err != nil {
			continue // a malformed table entry must never produce a bad vector
		}
		return Assessment{Vector: r.Vector, Score: score, Severity: Severity(score),
			Source: SourceClass, Why: r.Why}
	}
	return bandAssessment(sev)
}

// bandAssessment expresses a declared severity as metrics.
func bandAssessment(sev string) Assessment {
	v, ok := severityBands[sev]
	if !ok {
		v = ZeroVector
	}
	score, err := BaseScore(v)
	if err != nil {
		// Unreachable while the band table is self-consistent (asserted by test),
		// but a vector is load-bearing, so degrade to the zero vector rather than
		// returning nothing.
		return Assessment{Vector: ZeroVector, Score: 0, Severity: "none", Source: SourceSeverityBand,
			Why: "no class vector for this finding; declared severity could not be expressed"}
	}
	why := fmt.Sprintf("no class vector for this finding; the tool's declared %s severity expressed as metrics", sev)
	if v == ZeroVector {
		why = "informational finding: no confidentiality, integrity or availability impact asserted"
	}
	return Assessment{Vector: v, Score: score, Severity: Severity(score), Source: SourceSeverityBand, Why: why}
}

// ── engagement-context adjustment ────────────────────────────────────────────

// Context is the engagement-level deployment fact that changes what a vector
// means. It holds ONE adjustment deliberately: an adjustment that cannot be
// derived from the engagement file is a guess, and a guess in CVSS clothing is
// worse than no adjustment at all.
type Context struct {
	// InternalOnly is true when every in-scope target is a private, loopback or
	// link-local address — an engagement against a service that is not reachable
	// from the internet.
	InternalOnly bool
}

// Apply adjusts a vector for the engagement context and returns the adjusted
// Assessment. It never raises a score: the only adjustment is AV:N → AV:A on an
// internal-only engagement, which is what CVSS v3.1 means by Adjacent (an
// attacker must already be on the same network). An unparseable vector is
// returned untouched.
func (c Context) Apply(a Assessment) Assessment {
	if !c.InternalOnly || a.Vector == "" {
		return a
	}
	metrics, err := parseVector(a.Vector)
	if err != nil || metrics["AV"] != "N" {
		return a
	}
	adjusted := rewriteMetric(a.Vector, "AV", "A")
	score, err := BaseScore(adjusted)
	if err != nil {
		return a
	}
	a.Vector, a.Score, a.Severity = adjusted, score, Severity(score)
	a.ContextNote = "engagement context: every in-scope target is a private or loopback address, " +
		"so the attack vector is Adjacent (an attacker must already be on this network), not Network"
	return a
}

// rewriteMetric replaces one metric's value in a vector string, preserving the
// original ordering so the vector still reads as the operator wrote it.
func rewriteMetric(vector, metric, value string) string {
	parts := strings.Split(vector, "/")
	for i, p := range parts {
		if strings.HasPrefix(p, metric+":") {
			parts[i] = metric + ":" + value
		}
	}
	return strings.Join(parts, "/")
}

// ClassRules exposes the curated table for tests and for documentation
// rendering. The slice is copied so a caller cannot mutate the table.
func ClassRules() []Rule {
	out := make([]Rule, len(classRules))
	copy(out, classRules)
	return out
}

// SeverityBands exposes the band table for tests, copied for the same reason.
func SeverityBands() map[string]string {
	out := make(map[string]string, len(severityBands))
	for k, v := range severityBands {
		out[k] = v
	}
	return out
}
