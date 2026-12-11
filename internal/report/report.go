// Package report turns engagement state into a client-ready report — grouped
// Markdown or structured JSON. SARIF and Typst PDF are on the roadmap (v0.2+).
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/chain"
	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/state"
)

// Report is the structured form of an engagement's results (the JSON export and
// the source the Markdown renderer formats).
type Report struct {
	EngagementID string `json:"engagement_id"`
	Client       string `json:"client"`
	// Mode is the engagement profile this run was made under: "pentest" (the
	// default), "bounty", or "ctf". It is carried into every report, rendered in
	// the header, and checked by BuildClient — because the one thing a mode that
	// relaxes approvals must never be able to do is produce an artefact that
	// reads like contracted work. A reader should not have to ask.
	Mode string `json:"mode,omitempty"`
	// Contest names the competition when Mode is "ctf", so the artefact says
	// what it came from.
	Contest      string           `json:"contest,omitempty"`
	AuthorizedBy string           `json:"authorized_by"`
	Agreement    string           `json:"agreement_ref"`
	ScopeHash    string           `json:"scope_hash"`
	Totals       Totals           `json:"totals"`
	Findings     []FindingView    `json:"findings"`
	Assets       []AssetView      `json:"assets"`
	Credentials  []CredentialView `json:"credentials,omitempty"`
	// Chains holds the exploitation chains recorded during the run (F1). They
	// are attached by the driver with AttachChains rather than built from state,
	// because a chain is a sequence of ACTIONS, and state only remembers their
	// results. An empty list renders no section.
	Chains []*chain.Chain `json:"chains,omitempty"`
	// Capabilities is the run's capability ledger (F2): what the run can now DO,
	// derived from the typed facts in state plus whatever a recorded chain stage
	// actually gained. CapabilityDepth is the honest chain-depth measurement the
	// benchmark reads (F7) — sourced from this ledger, not from an answer key.
	Capabilities    []chain.Capability `json:"capabilities,omitempty"`
	CapabilityDepth *CapabilityDepth   `json:"capability_depth,omitempty"`
	// CapabilityGaps names every place where the ledger claims a capability that
	// no finding in THIS report supports. It is populated from the attached
	// chains, and an empty list is the expected state — the two halves of the
	// report agreeing about what the run proved. See CapabilityGaps.
	Gaps []CapabilityGap `json:"capability_gaps,omitempty"`
	// Withheld holds the findings the quality gate kept out of a CLIENT report
	// (H2), each carrying the score and the reason. It is populated only by
	// BuildClient, and it exists so blocking is visible: the operator's copy
	// shows exactly what the client did not receive, and why.
	Withheld []FindingView `json:"withheld,omitempty"`
	// ClientRefusal is set when BuildClient refused to produce a client
	// deliverable from this run, with the reason. Non-empty means the report in
	// your hands is NOT a client report, and it says so in its own text rather
	// than relying on the caller to have checked a return value.
	ClientRefusal string `json:"client_refusal,omitempty"`
	// Coverage is the coverage-ledger projection (item C3): what was checked,
	// on what asset, with what tool, when — and what was never tested. Nil when
	// the run recorded no coverage at all, so an older/empty run is unchanged.
	Coverage *CoverageView `json:"coverage,omitempty"`
	// ObservedOnly marks a report FilterObserved produced, so a reader can tell
	// a filtered deliverable from a complete one (item C6).
	ObservedOnly bool `json:"observed_only,omitempty"`
}

// CapabilityDepth is the measured chain depth and the per-rung detail behind it.
// Max is derived from the capability ladder, never written down here, so adding a
// rung cannot leave a stale total behind.
type CapabilityDepth struct {
	Depth int          `json:"depth"`
	Max   int          `json:"max"`
	Rungs []chain.Rung `json:"rungs"`
	// Source names where the number came from, so a reader of the JSON can tell
	// a ledger-derived measurement from the answer-key proxy it replaced.
	Source string `json:"source"`
}

// ledgerFor builds the run's ledger: the typed state facts, plus every
// capability a recorded chain stage actually gained.
func ledgerFor(st *state.State, chains []*chain.Chain) *chain.Ledger {
	l := chain.LedgerFromState(st)
	for _, c := range chains {
		for _, cp := range c.LedgerCaps {
			l.Grant(cp)
		}
	}
	return l
}

// CapabilityGap is one place where the capability ledger claims something the
// finding corpus cannot support: a chain stage granted a capability and no
// finding in the same report rests on that stage.
//
// It exists because this is a split that already happened once and nothing
// caught it. A run crossed to root, the ledger recorded `privileged_exec`, and
// the report's findings said nothing about it — so the chain table claimed a
// privilege no finding in the same document supported, and the only reason
// anyone noticed was a hand-scored answer key. A gap is not a bug in the ledger
// and not a bug in the adapters; it is the report declaring, in the deliverable
// itself, that its two halves do not agree.
type CapabilityGap struct {
	Kind   string `json:"kind"`
	Tier   string `json:"tier"`
	Target string `json:"target,omitempty"`
	// Source is the chain stage that granted it ("<chain>/<stage>").
	Source string `json:"source"`
	Why    string `json:"why"`
}

// CapabilityGaps scores a report's findings against the capabilities its own
// attached chains granted, and returns every claim the findings cannot support.
//
// A granted capability is supported when either:
//
//   - a finding is attributed to that stage (Origin == "<chain>/<stage>"), which
//     is what internal/chain's capability finding carries; or
//   - the stage's adapter spoke FRESHLY there (chain.AdapterSpokeFreshly: it
//     contributed a finding the chain had not already produced) and the report
//     holds that very finding, matched by the title the chain recorded. This is
//     the other half of the no-double-counting rule: when the adapter spoke for
//     the stage, its finding is the support and minting a second one would have
//     been the duplicate.
//
// Everything else is a gap. Note the two things deliberately NOT accepted as
// support, because each one would have reported the original defect as healthy:
// a finding that merely shares the capability's target (on the segmented lab the
// foothold RCE finding and the priv-esc capability sit on the same URL), and a
// finding the adapter re-reported from an earlier stage (cmdexec re-emits its
// RCE at every stage that reuses the shell, and the corpus folds them onto the
// one row the foothold already owned).
func CapabilityGaps(r Report) []CapabilityGap {
	var out []CapabilityGap
	for _, c := range r.Chains {
		if c == nil {
			continue
		}
		fresh := c.AdapterSpokeFreshly()
		for _, s := range c.Stages {
			if s == nil || len(s.Granted) == 0 {
				continue
			}
			if capabilitySupported(r.Findings, c.ID+"/"+s.ID, s, fresh[s.ID]) {
				continue
			}
			for _, g := range s.Granted {
				why := fmt.Sprintf("chain %s stage %s granted this capability and no finding in this report rests on that stage", c.ID, s.ID)
				if n := len(s.AdapterFindings); n > 0 && !fresh[s.ID] {
					why += fmt.Sprintf("; the stage's adapter (%s) reported %d finding(s) here, all of them repeats of findings earlier stages already produced",
						s.Action.Tool, n)
				}
				out = append(out, CapabilityGap{Kind: string(g.Kind), Tier: g.Tier,
					Target: g.Target, Source: c.ID + "/" + s.ID, Why: why})
			}
		}
	}
	return out
}

func capabilitySupported(fs []FindingView, source string, s *chain.Stage, adapterWasFresh bool) bool {
	for _, f := range fs {
		if f.Origin == source {
			return true
		}
	}
	if !adapterWasFresh {
		return false
	}
	// Matched by title, which is the identity the chain record kept: it names the
	// finding this stage's adapter actually contributed, rather than any finding
	// that happens to share a tool or a URL with it.
	for _, af := range s.AdapterFindings {
		if strings.TrimSpace(af.Title) == "" {
			continue
		}
		for _, f := range fs {
			if strings.EqualFold(f.Title, af.Title) {
				return true
			}
		}
	}
	return false
}

// setCapabilities recomputes the ledger view on the report. It is called at
// build time and again whenever chains are attached, so the two can never drift.
func (r *Report) setCapabilities(st *state.State) {
	l := ledgerFor(st, r.Chains)
	depth, max, rungs := l.Depth()
	r.Capabilities = l.Capabilities()
	r.CapabilityDepth = &CapabilityDepth{Depth: depth, Max: max, Rungs: rungs,
		Source: "capability ledger (internal/chain)"}
	r.Gaps = CapabilityGaps(*r)
}

// CredentialView is the report-facing projection of a recovered credential.
type CredentialView struct {
	Kind     string `json:"kind"`
	Username string `json:"username,omitempty"`
	Target   string `json:"target,omitempty"`
	Source   string `json:"source,omitempty"`
	Secret   string `json:"secret,omitempty"`
}

// Totals summarizes counts for the report header.
type Totals struct {
	Assets    int `json:"assets"`
	Findings  int `json:"findings"`
	Validated int `json:"validated"`
	// Proven counts validated findings that cite at least one captured
	// exchange — the number that survives a triager asking "show me". It is
	// only meaningful when the report was built against an archive.
	Proven int `json:"proven,omitempty"`
	// Unproven counts validated findings citing no exchange. Proven + Unproven
	// == Validated whenever an archive was supplied.
	Unproven int `json:"unproven,omitempty"`
	// ProvenByExchange and ProvenByArtefact split Proven by the KIND of proof
	// behind it. An archived request/response pair and a hashed command
	// transcript are both recomputable by a client, and both count as proof —
	// but they are not equally strong, and a reader of "21/23 proven" is
	// entitled to know which is which rather than have the two folded together.
	ProvenByExchange int `json:"proven_by_exchange,omitempty"`
	ProvenByArtefact int `json:"proven_by_artefact,omitempty"`
	Exchanges        int `json:"exchanges,omitempty"`
	// Artifacts counts the DISTINCT content hashes cited across every finding's
	// manifest. Distinct, not summed: one screenshot proving three findings is
	// one artefact, and a count that said three would overstate the evidence.
	Artifacts int `json:"artifacts,omitempty"`
	// ArtifactBytes is the total stored size of those distinct artefacts — what
	// shipping the full evidence set to the client costs.
	ArtifactBytes int64          `json:"artifact_bytes,omitempty"`
	BySeverity    map[string]int `json:"by_severity"`

	// ── finding quality (H2); set only on a scored/gated report ──────────────
	// QualityThreshold is the bar findings were scored against.
	QualityThreshold int `json:"quality_threshold,omitempty"`
	// ReportReady counts findings at or above the bar, Withheld those below.
	// On a gated report ReportReady == len(Findings) and Withheld == len(Withheld).
	ReportReady int `json:"report_ready,omitempty"`
	Withheld    int `json:"withheld,omitempty"`
	// MeanQuality is the mean score across every finding scored, gated or not —
	// the single number that says whether the deliverable is improving.
	MeanQuality int `json:"mean_quality,omitempty"`
	// ByGrade counts findings per letter grade, over the whole scored set.
	ByGrade map[string]int `json:"by_grade,omitempty"`

	// ── fact confidence (C6) ────────────────────────────────────────────────
	// How the findings in THIS report split by provenance-derived confidence.
	// Observed + Inferred + Unattributed == Findings.
	Observed     int `json:"observed,omitempty"`
	Inferred     int `json:"inferred,omitempty"`
	Unattributed int `json:"unattributed,omitempty"`
}

// FindingView is the report-facing projection of a finding.
type FindingView struct {
	Severity   string  `json:"severity"`
	Title      string  `json:"title"`
	Target     string  `json:"target"`
	Tool       string  `json:"tool"`
	Validated  bool    `json:"validated"`
	CVSS       float64 `json:"cvss,omitempty"`
	CVSSVector string  `json:"cvss_vector,omitempty"`
	// CVSSSeverity is the band the VECTOR scores, which can differ from
	// Severity above (what the producing tool declared). Both are printed: a
	// client is entitled to see where the metrics and the operator's judgement
	// disagree rather than having one quietly overwrite the other.
	CVSSSeverity string `json:"cvss_severity,omitempty"`
	// CVSSSource is "adapter" (the tool that observed the condition supplied the
	// vector), "class" (this vulnerability class's curated vector) or
	// "severity-band" (the declared severity expressed as metrics — the weakest,
	// and the one to go fix). CVSSDerived is true for the latter two.
	CVSSSource  string `json:"cvss_source,omitempty"`
	CVSSDerived bool   `json:"cvss_derived,omitempty"`
	// CVSSNote justifies the metric choices, plus any engagement-context
	// adjustment that was applied.
	CVSSNote    string `json:"cvss_note,omitempty"`
	Description string `json:"description,omitempty"`
	Repro       string `json:"repro,omitempty"`
	Impact      string `json:"impact,omitempty"`
	Evidence    string `json:"evidence,omitempty"`
	Remediation string `json:"remediation,omitempty"`
	// EvidenceRecords are the captured HTTP request/response pairs proving this
	// finding, attached by finding ID from an evidence.Store. Empty (and omitted
	// from JSON) when no store was supplied or the finding has no captured
	// traffic — so a report built without evidence renders exactly as before.
	EvidenceRecords []evidence.Record `json:"evidence_records,omitempty"`
	// Unproven marks a finding that CLAIMS to be validated but cites no
	// exchange. "Validated" in tyto means directly observed, so a validated
	// finding with nothing to show is either a bug in the producing tool or an
	// unearned claim — and either way a client must not be handed it as proven.
	// It is only ever set when the report was built against an archive; a report
	// built without one makes no claim either way.
	Unproven bool `json:"unproven,omitempty"`
	// ProofNote explains an Unproven flag in one line, so the gap is actionable
	// instead of merely marked.
	ProofNote string `json:"proof_note,omitempty"`
	// Manifest is the finding's verifiable artefact manifest (evidence v2, H1):
	// every proof this finding rests on, addressed by the SHA-256 of its own
	// content, with a hash over the set. It is what lets a client recompute our
	// evidence instead of trusting it, and it is nil when the report was built
	// without an artefact store — so a report built the old way is byte-identical.
	//
	// EvidenceRecords above and Manifest below are the same proof at two levels:
	// the records are the readable transcript, the manifest is the attestation.
	// A renderer shows the first; a verifier checks the second.
	Manifest *evidence.Manifest `json:"evidence_manifest,omitempty"`
	// Quality is the finding's quality score (H2), attached by BuildClient or
	// ScoreReport. Nil on an unscored report, so existing output is unchanged.
	Quality *Quality `json:"quality,omitempty"`
	// ReproDerived marks a Repro that tyto reconstructed from the recorded
	// exchange rather than one an operator wrote. ImpactDerived marks a
	// class-level impact statement rather than a client-specific one. Both are
	// surfaced in the report, because a reader is entitled to know which
	// sentences are an operator's judgement and which are tyto's rendering of a
	// recorded fact.
	ReproDerived  bool `json:"repro_derived,omitempty"`
	ImpactDerived bool `json:"impact_derived,omitempty"`
	// Fingerprint is the finding's stable cross-run identity (item C5), and
	// Param the input it is about. Occurrences/FirstSeen/LastSeen say how often
	// and over what span it was observed — the difference between "found once"
	// and "still there on every run", which a client and a retest both need.
	// Origin names the action that produced the finding, the tool it ran and
	// when (item C6), and Confidence is the grade DERIVED from that provenance:
	// observed (a tool saw it), inferred (a candidate, or an implied fact), or
	// unattributed. It is a label, never a gate — an inferred finding stays in
	// the report, said to be inferred.
	Origin          string    `json:"origin,omitempty"`
	OriginTool      string    `json:"origin_tool,omitempty"`
	OriginAt        time.Time `json:"origin_at,omitempty"`
	Confidence      string    `json:"confidence,omitempty"`
	ConfidenceScore int       `json:"confidence_score,omitempty"`
	Fingerprint     string    `json:"fingerprint,omitempty"`
	Param           string    `json:"param,omitempty"`
	Occurrences     int       `json:"occurrences,omitempty"`
	FirstSeen       time.Time `json:"first_seen,omitempty"`
	LastSeen        time.Time `json:"last_seen,omitempty"`
}

// ArtifactHashes returns the content hashes of every artefact this finding
// rests on, in manifest order. It is the "references artefacts by hash" surface
// a consumer (a gate, a test, an export) reads instead of walking the manifest.
func (f FindingView) ArtifactHashes() []string {
	if f.Manifest == nil {
		return nil
	}
	out := make([]string, 0, len(f.Manifest.Entries))
	for _, e := range f.Manifest.Entries {
		out = append(out, e.Hash)
	}
	return out
}

// remediationByTool maps a finding's producing tool to concrete remediation
// guidance, so every report finding ships with a fix — not just a description.
var remediationByTool = map[string]string{
	"dotgit":       "Block web access to the .git directory (deny /.git at the web server/proxy) and rotate any secrets found in the leaked history.",
	"cookieaudit":  "Set Secure, HttpOnly, and SameSite=Lax (or Strict) on all session cookies.",
	"graphqlcheck": "Disable GraphQL introspection in production, enforce per-field authorization, and add query depth/cost limits.",
	"webcheck":     "Add the missing security headers (Content-Security-Policy, X-Frame-Options/frame-ancestors, X-Content-Type-Options, HSTS).",
	"tlscheck":     "Disable deprecated TLS versions and weak ciphers; renew or repair the certificate chain.",
	"testssl":      "Disable deprecated TLS versions and weak ciphers; renew or repair the certificate chain.",
	"corscheck":    "Restrict Access-Control-Allow-Origin to a vetted allowlist; never reflect arbitrary origins together with credentials.",
	"secretscan":   "Remove the secret from client-delivered code and rotate it; serve secrets only from the server side.",
	"adpath":       "Break the shortest path first: remove the ACL or group membership that carries each hop (the DCSync-equivalent right above all), take service accounts out of privileged groups, and re-collect to confirm the path is gone.",
	"racecheck":    "Make the check and the state change one atomic step: a conditional UPDATE guarded by the remaining count, a SELECT ... FOR UPDATE inside the transaction, a unique constraint on (code, account) so a duplicate redemption cannot commit, or an idempotency key the client must reuse. Rate limiting is not a fix; it narrows the window without closing it.",
	"authmatrix":   "Authorize every request against the CALLER, not the identifier it supplies: check object ownership server-side on each object lookup, enforce the role on every privileged function, and require authentication on internal endpoints.",
	"jsmine":       "Remove the secret from JavaScript bundles and rotate it; keep credentials server-side.",
	"jwtcheck":     "Reject alg:none, sign with a strong key/secret, and validate every claim (exp, aud, iss).",
	"oidccheck":    "Never issue an unsigned JWT and reject alg=none unconditionally on verification; publish a real JWKS and pin the accepted algorithms server-side rather than reading them from the token header; validate iss, aud and exp on every token; retire the implicit flow, require PKCE (S256) for the code flow, and require a bound state parameter on every authorization request.",
	"sqliexploit":  "Use parameterized queries/prepared statements and validate input; never concatenate user input into SQL.",
	"webinject":    "Use parameterized queries and context-aware output encoding; validate and sanitize all input.",
	"redircheck":   "Validate redirect destinations against an allowlist; avoid user-controlled redirect targets.",
	"ssti":         "Never render user input as a template; use a sandboxed engine and context-aware escaping.",
	"httpmethods":  "Disable unused HTTP methods (PUT/DELETE/TRACE) at the server or proxy.",
	"jwt":          "Reject alg:none, sign with a strong key, and validate all claims.",
	"subtakeover":  "Remove the dangling DNS record or reclaim the referenced resource immediately.",
}

func remediationFor(toolName string) string { return remediationByTool[strings.ToLower(toolName)] }

// proofStatus decides whether a finding's proof claim is backed by traffic, and
// explains the gap when it is not. It is only called with a non-nil store: a
// report built without an archive makes no proof claim at all.
//
// Only VALIDATED findings can be unproven. A candidate finding is already
// labelled as unconfirmed, so citing no exchange is not a contradiction — but
// "validated" in tyto means directly observed, and an observation with nothing
// to show is a claim the report must not launder.
//
// The note distinguishes the two very different gaps, because the fix differs:
// a tool that spoke HTTP during the run but bound nothing to its finding is a
// wiring bug worth chasing, while a finding from a check that issues no HTTP at
// all (TLS, DNS, a port scan) is proven by a different artefact kind and is a
// known limit of an HTTP-only archive, not a defect.
func proofStatus(ev evidence.Store, f state.Finding, recs []evidence.Record, man *evidence.Manifest) (bool, string) {
	if len(recs) > 0 || !f.Validated {
		return false, ""
	}
	// AN ARTEFACT IS PROOF. This branch is the correction of a contradiction
	// between two definitions of the same word, which cost a real capability
	// its credit for several waves.
	//
	// internal/state decides whether a finding may be Validated at all by asking
	// evidence.HasProof, which counts an archived exchange OR a hashed artefact
	// — a command transcript, a retrieved file, a screenshot. internal/evidence
	// built RecordTranscript and BindTranscriptProof precisely so the half of
	// the arsenal that speaks no HTTP (a port scan, a TLS handshake, a DNS
	// lookup, a shell command, a chain's capability grant) could carry proof of
	// its own. But THIS function only ever looked at exchanges, so every one of
	// those findings was reported "validated but cites no exchange" and the
	// benchmark's proof gate refused to pay for it.
	//
	// The gate is not being lowered: an artefact is content-addressed by the
	// SHA-256 of its own bytes and carried in a manifest with a hash over the
	// set, which is what lets a client recompute our evidence instead of
	// trusting it. What changes is that the report now agrees with the contract
	// the rest of the engine enforces. The DISTINCTION is kept rather than
	// blurred: the note says which kind of proof this is, and Totals counts
	// exchange-proved and artefact-proved findings separately, so "15/15 proven"
	// can still be read for what it actually rests on.
	if man != nil && !man.Empty() {
		return false, "proven by " + plural(len(man.Entries), "hashed artefact") +
			" rather than an HTTP exchange; " + f.Tool + " issued no traffic this run"
	}
	if a, ok := ev.(evidence.Archive); ok && a != nil {
		if len(a.Query(evidence.Query{Tool: f.Tool, Limit: 1})) > 0 {
			return true, "validated but cites no exchange, although " + f.Tool +
				" did issue HTTP traffic in this run — the proof was not bound"
		}
		return true, "validated but cites no HTTP exchange and no artefact; " + f.Tool +
			" issued no HTTP traffic in this run, so nothing was captured that a client could recompute"
	}
	return true, "validated but cites no exchange and no artefact"
}

// plural renders a count with its noun, so a one-artefact note does not read
// "1 hashed artefacts".
func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// ProofGaps returns the validated-but-unproven findings in a built report, in
// report order. It is the machine-readable form of the Markdown warning — the
// benchmark and any gate call this rather than re-deriving the rule.
func ProofGaps(r Report) []FindingView {
	var out []FindingView
	for _, f := range r.Findings {
		if f.Unproven {
			out = append(out, f)
		}
	}
	return out
}

// artifactTotals counts the distinct artefact hashes cited across findings and
// their total stored size. Deduplicating by hash is the whole point of a
// content-addressed store: the same bytes cited by five findings are one
// artefact, and a header that claimed five would inflate the evidence count.
func artifactTotals(fs []FindingView) (int, int64) {
	seen := map[string]int64{}
	for _, f := range fs {
		if f.Manifest == nil {
			continue
		}
		for _, e := range f.Manifest.Entries {
			seen[e.Hash] = e.Size
		}
	}
	var bytes int64
	for _, sz := range seen {
		bytes += sz
	}
	return len(seen), bytes
}

// VerifyManifests re-verifies every manifest in a built report against the store
// that produced it, returning one error per finding whose proof does not check
// out. An empty result means every hash in the report is backed by bytes that
// hash to it — the property a client is actually being offered.
//
// It is exported because it is the honest form of the claim: the report says
// "manifest verifies", and this is the function that makes that falsifiable.
func VerifyManifests(r Report, store evidence.ArtifactStore) []error {
	if store == nil {
		return []error{fmt.Errorf("report: no artefact store supplied; manifests cannot be verified")}
	}
	var errs []error
	for _, f := range r.Findings {
		if f.Manifest == nil {
			continue
		}
		if err := store.VerifyManifest(*f.Manifest); err != nil {
			errs = append(errs, fmt.Errorf("finding %q: %w", f.Title, err))
		}
	}
	return errs
}

// writeManifest renders a finding's artefact manifest as a hash list under the
// finding. This is the line a client checks against the artefact bundle, so it
// shows the kind, the short hash and the size of every piece of proof, plus the
// manifest hash that covers the set.
func writeManifest(b *strings.Builder, m *evidence.Manifest) {
	if m == nil || m.Empty() {
		return
	}
	fmt.Fprintf(b, "  - evidence manifest `%s` (%d artefact(s), %d bytes)\n",
		evidence.ShortHash(m.Hash), len(m.Entries), m.TotalBytes)
	for _, e := range m.Entries {
		fmt.Fprintf(b, "    - %s `%s` %d bytes", e.Kind, evidence.ShortHash(e.Hash), e.Size)
		if e.Name != "" {
			fmt.Fprintf(b, " — %s", e.Name)
		}
		if e.Truncated {
			b.WriteString(" [truncated at capture]")
		}
		b.WriteByte('\n')
	}
}

// writeEvidenceRecords renders a finding's captured request/response pairs as a
// nested, fenced block under the finding. It emits nothing when there is no
// captured evidence, so findings without evidence render exactly as before.
func writeEvidenceRecords(b *strings.Builder, recs []evidence.Record) {
	for _, rec := range recs {
		fmt.Fprintf(b, "  - evidence (%s): %s %s -> %d\n", rec.EvidenceID, rec.Method, rec.URL, rec.Status)
		b.WriteString("    ```http\n")
		fmt.Fprintf(b, "    %s %s\n", rec.Method, rec.URL)
		writeEvidenceHeaders(b, rec.RequestHeaders)
		if rec.RequestBody != "" {
			writeEvidenceBody(b, rec.RequestBody, rec.RequestTruncated)
		}
		fmt.Fprintf(b, "    --- %d ---\n", rec.Status)
		writeEvidenceHeaders(b, rec.ResponseHeaders)
		if rec.ResponseBody != "" {
			writeEvidenceBody(b, rec.ResponseBody, rec.ResponseTruncated)
		}
		b.WriteString("    ```\n")
	}
}

func writeEvidenceHeaders(b *strings.Builder, h map[string][]string) {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range h[k] {
			fmt.Fprintf(b, "    %s: %s\n", k, v)
		}
	}
}

func writeEvidenceBody(b *strings.Builder, body string, truncated bool) {
	b.WriteString("    \n")
	for _, line := range strings.Split(body, "\n") {
		fmt.Fprintf(b, "    %s\n", strings.TrimRight(line, "\r"))
	}
	if truncated {
		b.WriteString("    [truncated]\n")
	}
}

// execSummary renders an auto-generated executive-summary paragraph from the
// report totals — the high-level "what was found and how bad" a client or triager
// reads first.
func execSummary(r Report) string {
	crit := r.Totals.BySeverity["critical"]
	high := r.Totals.BySeverity["high"]
	med := r.Totals.BySeverity["medium"]
	var b strings.Builder
	b.WriteString("## Executive summary\n\n")
	fmt.Fprintf(&b, "This authorized assessment evaluated %d in-scope asset(s) and recorded %d finding(s) (%d validated). ",
		r.Totals.Assets, r.Totals.Findings, r.Totals.Validated)
	switch {
	case crit > 0:
		fmt.Fprintf(&b, "**%d critical** and %d high-severity issue(s) require immediate remediation. ", crit, high)
	case high > 0:
		fmt.Fprintf(&b, "**%d high-severity** issue(s) require prompt remediation. ", high)
	case med > 0:
		fmt.Fprintf(&b, "%d medium-severity issue(s) were identified; no critical or high issues were found. ", med)
	case r.Totals.Findings > 0:
		b.WriteString("Only low/informational issues were identified. ")
	default:
		b.WriteString("No security issues were recorded. ")
	}
	b.WriteString("Each finding below includes evidence and concrete remediation guidance.\n\n")
	return b.String()
}

// AssetView is the report-facing projection of an asset.
type AssetView struct {
	Type  string            `json:"type"`
	Value string            `json:"value"`
	Attrs map[string]string `json:"attrs,omitempty"`
}

// Build assembles the structured Report from engagement state.
func Build(eng *engagement.Engagement, st *state.State) Report {
	return BuildWithEvidence(eng, st, nil)
}

// BuildWithEvidence assembles the Report and, when ev is non-nil, attaches each
// finding's captured HTTP request/response evidence (looked up by the finding's
// ID). A nil ev yields exactly the same Report as Build — no evidence is attached.
func BuildWithEvidence(eng *engagement.Engagement, st *state.State, ev evidence.Store) Report {
	findings := st.Findings()
	sort.SliceStable(findings, func(i, j int) bool { return findings[i].Severity > findings[j].Severity })

	r := Report{
		EngagementID: eng.ID,
		Mode:         engagementMode(eng),
		Contest:      contestSummary(eng),
		Client:       eng.Client,
		AuthorizedBy: eng.Authorization.AuthorizedBy,
		Agreement:    eng.Authorization.AgreementRef,
		ScopeHash:    eng.ScopeHash(),
		Totals:       Totals{Assets: len(st.Assets()), Findings: len(findings), BySeverity: map[string]int{}},
	}
	cctx := engagementCVSSContext(eng)
	for _, f := range findings {
		r.Totals.BySeverity[f.Severity.String()]++
		if f.Validated {
			r.Totals.Validated++
		}
		fv := FindingView{
			Severity: f.Severity.String(), Title: f.Title, Target: f.Target, Tool: f.Tool,
			Validated: f.Validated, Description: f.Description, Evidence: f.Evidence,
			Repro: f.Repro, Impact: f.Impact, Remediation: remediationFor(f.Tool),
			Fingerprint: f.Fingerprint, Param: f.Param, Occurrences: f.Occurrences,
			FirstSeen: f.FoundAt, LastSeen: f.LastSeen,
			Origin: f.Prov.Action, OriginTool: f.Prov.Tool, OriginAt: f.Prov.At,
			Confidence: string(f.Confidence()), ConfidenceScore: f.Confidence().Score(),
		}
		switch f.Confidence() {
		case state.ConfObserved:
			r.Totals.Observed++
		case state.ConfInferred:
			r.Totals.Inferred++
		default:
			r.Totals.Unattributed++
		}
		// H3: every finding carries a vector, adapter-supplied where one exists
		// and class- or severity-derived otherwise, labelled either way.
		a := assessFinding(f, cctx)
		fv.CVSS = a.Score
		fv.CVSSVector = a.Vector
		fv.CVSSSeverity = a.Severity
		fv.CVSSSource = string(a.Source)
		fv.CVSSDerived = a.Derived()
		fv.CVSSNote = a.Why
		if a.ContextNote != "" {
			fv.CVSSNote += "; " + a.ContextNote
		}
		if ev != nil {
			fv.EvidenceRecords = ev.For(f.ID)
			// The manifest is resolved BEFORE the proof decision, because an
			// artefact is one of the two things that can prove a finding (see
			// proofStatus). It used to be resolved after, which is why an
			// artefact-proved finding was reported as unproven.
			if as, ok := ev.(evidence.ArtifactStore); ok && as != nil {
				m := as.Manifest(f.ID)
				if !m.Empty() {
					fv.Manifest = &m
				}
			}
			fv.Unproven, fv.ProofNote = proofStatus(ev, f, fv.EvidenceRecords, fv.Manifest)
			if f.Validated {
				switch {
				case fv.Unproven:
					r.Totals.Unproven++
				case len(fv.EvidenceRecords) > 0:
					r.Totals.Proven++
					r.Totals.ProvenByExchange++
				default:
					r.Totals.Proven++
					r.Totals.ProvenByArtefact++
				}
			}
		}
		r.Findings = append(r.Findings, fv)
	}
	if a, ok := ev.(evidence.Archive); ok && a != nil {
		r.Totals.Exchanges = a.Len()
	}
	r.Totals.Artifacts, r.Totals.ArtifactBytes = artifactTotals(r.Findings)
	for _, c := range st.Credentials() {
		r.Credentials = append(r.Credentials, CredentialView{
			Kind: string(c.Kind), Username: c.Username, Target: c.Target, Source: c.Source, Secret: c.Secret,
		})
	}
	for _, a := range st.Assets() {
		r.Assets = append(r.Assets, AssetView{Type: a.Type, Value: a.Value, Attrs: a.Attrs})
	}
	if cv := BuildCoverage(st); cv.Anchors > 0 {
		r.Coverage = &cv
	}
	sort.SliceStable(r.Assets, func(i, j int) bool { return r.Assets[i].Value < r.Assets[j].Value })
	r.setCapabilities(st)
	return r
}

// AttachChains records the run's exploitation chains on the report. It is a
// setter rather than a Build argument so every existing Build/Render path keeps
// working untouched: a report with no chains renders exactly as it did before.
func (r *Report) AttachChains(cs []*chain.Chain) {
	r.Chains = append(r.Chains, cs...)
	l := chain.NewLedger()
	for _, cp := range r.Capabilities {
		l.Grant(cp)
	}
	for _, c := range cs {
		for _, cp := range c.LedgerCaps {
			l.Grant(cp)
		}
	}
	depth, max, rungs := l.Depth()
	r.Capabilities = l.Capabilities()
	r.CapabilityDepth = &CapabilityDepth{Depth: depth, Max: max, Rungs: rungs,
		Source: "capability ledger (internal/chain)"}
	// Recomputed here as well as at build time: the chains are what the gaps are
	// scored against, so attaching them without re-scoring would leave a report
	// asserting zero gaps on a ledger it had not yet seen.
	r.Gaps = CapabilityGaps(*r)
}

// RenderJSON returns the report as indented JSON.
func RenderJSON(eng *engagement.Engagement, st *state.State) ([]byte, error) {
	return json.MarshalIndent(Build(eng, st), "", "  ")
}

// RenderJSONWithEvidence is RenderJSON with captured request/response evidence
// attached to each finding (by finding ID) from ev. A nil ev is identical to
// RenderJSON.
func RenderJSONWithEvidence(eng *engagement.Engagement, st *state.State, ev evidence.Store) ([]byte, error) {
	return json.MarshalIndent(BuildWithEvidence(eng, st, ev), "", "  ")
}

// Render (Markdown) is the default human-readable report, grouped by target and
// separating validated findings from unvalidated candidates.
func Render(eng *engagement.Engagement, st *state.State) string {
	return RenderWithEvidence(eng, st, nil)
}

// RenderWithEvidence is Render with each finding's captured HTTP request/response
// evidence (by finding ID) rendered beneath it from ev. A nil ev renders exactly
// as Render — findings with no evidence are unchanged either way.
func RenderWithEvidence(eng *engagement.Engagement, st *state.State, ev evidence.Store) string {
	return RenderReport(BuildWithEvidence(eng, st, ev))
}

// RenderReport formats an already-built Report as Markdown. It is the seam the
// quality gate needs: BuildClient returns a Report, and a gated report has to
// render through exactly the same code as an ungated one so the two cannot drift
// into saying different things about the same findings.
func RenderReport(r Report) string {
	var b strings.Builder

	fmt.Fprintf(&b, "# Engagement report — %s\n\n", r.EngagementID)
	// The mode is in the header, always. A reader of an artefact should never
	// have to work out which rules produced it.
	if m := strings.TrimSpace(r.Mode); m != "" && !strings.EqualFold(m, "pentest") {
		fmt.Fprintf(&b, "> **Mode: %s.** ", strings.ToUpper(m))
		if strings.EqualFold(m, "ctf") {
			fmt.Fprintf(&b, "This run was made at a capture-the-flag event")
			if r.Contest != "" {
				fmt.Fprintf(&b, " (%s)", r.Contest)
			}
			b.WriteString(", where the approval gate is pre-cleared inside scope because " +
				"there is no operator awake to answer it. Scope, the denial-of-service " +
				"prohibition, the audit log and the evidence contract were NOT relaxed. " +
				"**This is not a client deliverable.**\n\n")
		} else {
			b.WriteString("\n\n")
		}
	}
	if r.ClientRefusal != "" {
		fmt.Fprintf(&b, "> %s\n\n", r.ClientRefusal)
	}
	fmt.Fprintf(&b, "**Client:** %s  \n", r.Client)
	fmt.Fprintf(&b, "**Authorized by:** %s  \n", r.AuthorizedBy)
	fmt.Fprintf(&b, "**Agreement:** %s  \n", r.Agreement)
	fmt.Fprintf(&b, "**Scope hash:** `%s`\n\n", r.ScopeHash)

	b.WriteString(execSummary(r))

	fmt.Fprintf(&b, "## Summary\n\n- Assets discovered: %d\n- Findings: %d (%d validated, %d candidate)\n",
		r.Totals.Assets, r.Totals.Findings, r.Totals.Validated, r.Totals.Findings-r.Totals.Validated)
	if r.Totals.Exchanges > 0 || r.Totals.Unproven > 0 {
		fmt.Fprintf(&b, "- HTTP exchanges archived: %d\n", r.Totals.Exchanges)
		fmt.Fprintf(&b, "- Validated findings backed by a captured exchange: %d of %d\n",
			r.Totals.Proven, r.Totals.Validated)
		if r.Totals.Unproven > 0 {
			fmt.Fprintf(&b, "- **%d validated finding(s) cite no exchange and are flagged UNPROVEN below.**\n",
				r.Totals.Unproven)
		}
	}
	if r.Totals.Artifacts > 0 {
		fmt.Fprintf(&b, "- Evidence artefacts (distinct, content-addressed): %d (%d bytes)\n",
			r.Totals.Artifacts, r.Totals.ArtifactBytes)
	}
	writeConfidence(&b, r)
	if r.Totals.QualityThreshold != 0 {
		fmt.Fprintf(&b, "- Finding quality: mean %d/100, bar %d/100",
			r.Totals.MeanQuality, r.Totals.QualityThreshold)
		if r.Totals.Withheld > 0 {
			fmt.Fprintf(&b, "; **%d finding(s) withheld from this report** (listed at the end for the operator)",
				r.Totals.Withheld)
		} else {
			b.WriteString("; every finding below clears the bar")
		}
		b.WriteByte('\n')
	}
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		if n := r.Totals.BySeverity[sev]; n > 0 {
			fmt.Fprintf(&b, "  - %s: %d\n", sev, n)
		}
	}
	b.WriteString("\n")

	// Exploitation chains come before the findings list on purpose: a chain is
	// the part of the run a reader cannot reconstruct from a flat finding list.
	b.WriteString(chain.Markdown(r.Chains))

	// A gap is printed in the deliverable, not kept for a scorer. A reader who
	// is handed a chain table claiming a privilege is entitled to be told, on the
	// same page, that no finding below supports it.
	if len(r.Gaps) > 0 {
		b.WriteString("### Capabilities no finding supports\n\n")
		b.WriteString("The capability ledger above claims these, and no finding in this report " +
			"rests on the stage that granted them. Treat the claim as unsupported until a " +
			"finding backs it.\n\n")
		for _, g := range r.Gaps {
			fmt.Fprintf(&b, "- **%s** (%s) on %s — %s\n", g.Kind, g.Tier, g.Target, g.Why)
		}
		b.WriteString("\n")
	}

	if len(r.Findings) == 0 {
		b.WriteString("No findings recorded.\n")
		return b.String()
	}

	writeFindings := func(heading string, validated bool) {
		var group []FindingView
		for _, f := range r.Findings {
			if f.Validated == validated {
				group = append(group, f)
			}
		}
		if len(group) == 0 {
			return
		}
		fmt.Fprintf(&b, "## %s\n", heading)
		// Group by target so the report reads host-by-host.
		byTarget := map[string][]FindingView{}
		var targets []string
		for _, f := range group {
			if _, ok := byTarget[f.Target]; !ok {
				targets = append(targets, f.Target)
			}
			byTarget[f.Target] = append(byTarget[f.Target], f)
		}
		sort.Strings(targets)
		for _, tgt := range targets {
			fmt.Fprintf(&b, "\n### %s\n", tgt)
			for _, f := range byTarget[tgt] {
				cvssTag := ""
				if f.CVSS > 0 {
					cvssTag = fmt.Sprintf(" — CVSS %.1f", f.CVSS)
				}
				proofTag := ""
				if f.Unproven {
					proofTag = " **[UNPROVEN]**"
				}
				fmt.Fprintf(&b, "- **[%s%s]** %s (`%s`)%s\n", strings.ToUpper(f.Severity), cvssTag, f.Title, f.Tool, proofTag)
				if f.ProofNote != "" {
					fmt.Fprintf(&b, "  - proof gap: %s\n", f.ProofNote)
				}
				if f.Description != "" {
					fmt.Fprintf(&b, "  - %s\n", f.Description)
				}
				if f.CVSSVector != "" {
					tag := ""
					if f.CVSSDerived {
						tag = " _(" + f.CVSSSource + "-level)_"
					}
					fmt.Fprintf(&b, "  - cvss%s: `%s` = %.1f (%s)\n", tag, f.CVSSVector, f.CVSS, f.CVSSSeverity)
					if f.CVSSNote != "" {
						fmt.Fprintf(&b, "    - %s\n", f.CVSSNote)
					}
				}
				if f.Impact != "" {
					tag := ""
					if f.ImpactDerived {
						tag = " _(class-level)_"
					}
					fmt.Fprintf(&b, "  - impact%s: %s\n", tag, f.Impact)
				}
				if f.Repro != "" {
					tag := ""
					if f.ReproDerived {
						tag = " _(reconstructed)_"
					}
					fmt.Fprintf(&b, "  - repro%s: %s\n", tag, f.Repro)
				}
				writeQuality(&b, f.Quality)
				if f.Evidence != "" {
					fmt.Fprintf(&b, "  - evidence: `%s`\n", f.Evidence)
				}
				if f.Remediation != "" {
					fmt.Fprintf(&b, "  - remediation: %s\n", f.Remediation)
				}
				writeManifest(&b, f.Manifest)
				writeEvidenceRecords(&b, f.EvidenceRecords)
			}
		}
		b.WriteString("\n")
	}

	writeCoverage(&b, r.Coverage)

	writeFindings("Validated findings", true)
	writeFindings("Candidate findings (unvalidated)", false)
	writeWithheld(&b, r)

	if len(r.Credentials) > 0 {
		fmt.Fprintf(&b, "## Recovered credentials (%d)\n", len(r.Credentials))
		for _, c := range r.Credentials {
			fmt.Fprintf(&b, "- **%s**", c.Kind)
			if c.Username != "" {
				fmt.Fprintf(&b, " %s", c.Username)
			}
			if c.Target != "" {
				fmt.Fprintf(&b, " @ %s", c.Target)
			}
			fmt.Fprintf(&b, " — `%s`", c.Secret)
			if c.Source != "" {
				fmt.Fprintf(&b, " (from %s)", c.Source)
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}

	b.WriteString("_The tamper-evident audit log records every decision and action; verify its hash chain to confirm this report matches what ran._\n")
	return b.String()
}

// engagementMode normalises the profile name for the report header. An empty
// mode is the default client profile and is reported as such rather than as
// nothing, so a reader never has to infer it.
func engagementMode(eng *engagement.Engagement) string {
	if eng == nil {
		return ""
	}
	switch {
	case eng.CTFMode():
		return "ctf"
	case eng.BountyMode():
		return "bounty"
	default:
		return "pentest"
	}
}

func contestSummary(eng *engagement.Engagement) string {
	if eng == nil || !eng.CTFMode() || eng.Contest == nil {
		return ""
	}
	return eng.Contest.Summary()
}
