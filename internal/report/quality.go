package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/dukotah/tyto/internal/evidence"
)

// ── Finding quality scorer (H2) ──────────────────────────────────────────────
//
// The deliverable is the product, and a report is only as good as its worst
// finding. A client who is handed "SQL injection — validated" with no bytes, no
// command to run and no statement of consequence cannot act on it, cannot
// verify it, and learns to discount everything next to it. One unactionable
// finding devalues the thirty good ones around it.
//
// So every finding is scored on the four things that make it usable, and a
// finding that does not clear the bar is held out of the CLIENT report and
// listed, with its exact gaps, in the operator's copy instead.
//
// Two design commitments, because this is a mechanism that can be used to hide
// things:
//
//   - Blocking is never silent. A withheld finding is counted in the totals and
//     printed in full in a "withheld" section with the reason it was withheld.
//     The gate exists to stop a weak finding reaching a client as if it were
//     strong, not to shrink the report.
//   - The gate is OPT-IN. Build and BuildWithEvidence still return every
//     finding, now carrying its score, so nothing that reads a tyto report
//     today silently loses data. BuildClient applies the gate.
//
// What the scorer does NOT do: it does not judge whether a finding is true. The
// proof gate (E3) and the Validated flag already speak to that. This scores
// whether a true finding has been written up well enough to hand over.

// Dimension is one axis of finding quality.
type Dimension string

const (
	// DimEvidence asks: can the client see the bytes? Content-addressed
	// artefacts (H1) are the full answer; free-text evidence is an assertion.
	DimEvidence Dimension = "evidence"
	// DimRepro asks: can the client reproduce it without us?
	DimRepro Dimension = "repro"
	// DimImpact asks: does it say what goes wrong for this client if ignored?
	DimImpact Dimension = "impact"
	// DimCVSS asks: is the severity defensible as a vector, not an adjective?
	DimCVSS Dimension = "cvss"
)

// Dimension weights. They sum to 100, and the split encodes a judgement worth
// stating: evidence is weighted highest because it is the one thing a client
// cannot supply for themselves, and CVSS lowest because a vector is a
// convenience over a well-described impact, not a substitute for one.
const (
	WeightEvidence = 40
	WeightRepro    = 25
	WeightImpact   = 20
	WeightCVSS     = 15
)

// DefaultThreshold is the score a finding must reach to go in a client report.
//
// 60 is chosen so that the two hardest-won dimensions carry a finding on their
// own: artefact-backed evidence plus a reconstructed repro plus an impact
// statement clears it (75), while a finding with no proof cannot reach it no
// matter how well written (35 at best). That is the right bias — a client report
// is a claim about what we observed, and a claim with nothing to show does not
// belong in it even when the prose is excellent.
const DefaultThreshold = 60

// EvidenceFloor is the minimum evidence-dimension score a finding must reach to
// be client-ready, WHATEVER its total.
//
// A weighted sum alone is not enough, and the first version of this scorer
// proved it: repro + impact + CVSS with nothing to show summed to exactly 60 and
// shipped. That is the one outcome the gate exists to prevent, so the proof
// requirement is a floor rather than a tradeable 40 points. The floor sits at
// "captured traffic or hashed artefacts", so free-text evidence — an assertion
// the client must take on faith — cannot buy a finding through.
const EvidenceFloor = WeightEvidence - 10

// Check is one scored dimension, with the reason for the points awarded. The
// note is the actionable half: a score tells an operator a finding is weak, the
// note tells them what to add.
type Check struct {
	Dimension Dimension `json:"dimension"`
	Points    int       `json:"points"`
	Max       int       `json:"max"`
	Note      string    `json:"note"`
}

// Full reports whether the dimension scored its maximum.
func (c Check) Full() bool { return c.Points >= c.Max }

// Quality is a finding's score and the reasoning behind it.
type Quality struct {
	// Score is 0..100, the sum of the dimension points.
	Score int `json:"score"`
	// Grade is a one-word label for a report line (A..F).
	Grade string `json:"grade"`
	// Threshold is the bar this finding was scored against, recorded so a
	// report is interpretable without knowing how it was configured.
	Threshold int `json:"threshold"`
	// ReportReady is Score >= Threshold: the finding may go to the client.
	ReportReady bool `json:"report_ready"`
	// Checks holds every dimension in a fixed order (evidence, repro, impact,
	// cvss), including the ones that scored zero — an absent dimension is the
	// information, so it is never omitted.
	Checks []Check `json:"checks"`
	// Missing names the dimensions that scored nothing, which is the summary a
	// withheld-findings table needs.
	Missing []Dimension `json:"missing,omitempty"`
	// BelowEvidenceFloor marks a finding that reached the numeric threshold on
	// prose alone and was held back by the evidence floor. It is recorded
	// separately because the remedy is different and specific: capture the
	// proof. No amount of better writing fixes it.
	BelowEvidenceFloor bool `json:"below_evidence_floor,omitempty"`
}

// Reason renders the one-line explanation of a sub-threshold score, for the
// withheld section and for an operator-facing warning.
func (q Quality) Reason() string {
	if q.ReportReady {
		return ""
	}
	if q.BelowEvidenceFloor {
		return fmt.Sprintf("score %d clears the %d threshold but the finding has no captured proof; "+
			"capture the exchange, file or transcript", q.Score, q.Threshold)
	}
	if len(q.Missing) == 0 {
		return fmt.Sprintf("score %d/%d below the %d threshold", q.Score, 100, q.Threshold)
	}
	names := make([]string, 0, len(q.Missing))
	for _, d := range q.Missing {
		names = append(names, string(d))
	}
	return fmt.Sprintf("score %d below the %d threshold; missing %s",
		q.Score, q.Threshold, strings.Join(names, ", "))
}

// grade maps a score to a letter. It exists so a report can show quality at a
// glance without a reader having to hold the weighting in their head.
func grade(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 75:
		return "B"
	case score >= 60:
		return "C"
	case score >= 40:
		return "D"
	default:
		return "F"
	}
}

// ScoreFinding scores one finding view against a threshold. A threshold of 0
// means DefaultThreshold.
//
// It reads only the FindingView, which is deliberate: the score is a property of
// the deliverable, derivable by anyone holding the report, so an operator and a
// client cannot disagree about it.
func ScoreFinding(f FindingView, threshold int) Quality {
	if threshold <= 0 {
		threshold = DefaultThreshold
	}
	q := Quality{Threshold: threshold}
	q.Checks = []Check{
		scoreEvidence(f),
		scoreRepro(f),
		scoreImpact(f),
		scoreCVSS(f),
	}
	for _, c := range q.Checks {
		q.Score += c.Points
		if c.Points == 0 {
			q.Missing = append(q.Missing, c.Dimension)
		}
	}
	q.Grade = grade(q.Score)
	q.ReportReady = q.Score >= threshold && q.Checks[0].Points >= EvidenceFloor
	q.BelowEvidenceFloor = q.Score >= threshold && q.Checks[0].Points < EvidenceFloor
	return q
}

// scoreEvidence grades the proof. The gradation is the point: hashed artefacts
// a client can recompute, free text they must take on faith, and nothing at all
// are three different deliverables and must not score alike.
func scoreEvidence(f FindingView) Check {
	c := Check{Dimension: DimEvidence, Max: WeightEvidence}
	switch {
	case f.Manifest != nil && !f.Manifest.Empty():
		n := len(f.Manifest.Entries)
		c.Points = WeightEvidence
		kinds := make([]string, 0, 4)
		for _, k := range f.Manifest.Kinds() {
			kinds = append(kinds, string(k))
		}
		c.Note = fmt.Sprintf("%d content-addressed artefact(s) (%s), manifest %s",
			n, strings.Join(kinds, "+"), evidence.ShortHash(f.Manifest.Hash))
	case len(f.EvidenceRecords) > 0:
		// Records without a manifest means the report was built against a store
		// that predates evidence v2. The traffic is real, so this is most of the
		// credit — but not all of it, because nothing attests to the bytes.
		c.Points = WeightEvidence - 10
		c.Note = fmt.Sprintf("%d captured exchange(s), but no verifiable artefact manifest", len(f.EvidenceRecords))
	case strings.TrimSpace(f.Evidence) != "":
		c.Points = 15
		c.Note = "free-text evidence only — an assertion the client cannot verify; capture the exchange, file or transcript"
	default:
		c.Note = "no evidence of any kind; this finding cannot be shown to a client"
	}
	return c
}

// scoreRepro grades reproducibility, distinguishing an operator-written
// procedure from one tyto reconstructed out of the recorded exchange.
//
// A reconstruction is real and runnable, so it earns most of the credit — but
// not all of it: the operator who found the issue knows the preconditions, the
// account state and the timing that a single request cannot express, and a
// scorer that paid the same for both would remove any reason to write them down.
func scoreRepro(f FindingView) Check {
	c := Check{Dimension: DimRepro, Max: WeightRepro}
	switch {
	case strings.TrimSpace(f.Repro) == "":
		c.Note = "no reproduction steps; the client cannot confirm this without us"
	case f.ReproDerived:
		c.Points = WeightRepro - 10
		c.Note = "runnable repro reconstructed from the recorded exchange; operator-written steps would add preconditions it cannot know"
	default:
		c.Points = WeightRepro
		c.Note = "operator-written reproduction steps"
	}
	return c
}

// scoreImpact grades the "so what". An impact line is what turns a finding into
// a decision someone can fund.
func scoreImpact(f FindingView) Check {
	c := Check{Dimension: DimImpact, Max: WeightImpact}
	switch {
	case strings.TrimSpace(f.Impact) == "":
		c.Note = "no impact statement; the client cannot prioritise this"
	case f.ImpactDerived:
		c.Points = WeightImpact - 5
		c.Note = "class-level impact statement; a client-specific consequence would be stronger"
	default:
		c.Points = WeightImpact
		c.Note = "finding-specific impact statement"
	}
	return c
}

// scoreCVSS grades severity defensibility. Only a vector that the CVSS parser
// accepted scores — BuildWithEvidence sets CVSSVector solely on a successful
// parse, so an unparseable vector reaches here as absent and is not credited.
//
// H3 made a vector universal, which would make this dimension free and
// therefore meaningless if every vector paid the same. It does not: a vector
// from the tool that OBSERVED the condition is an assertion about this
// instance and earns the maximum, while a class-level or severity-band vector
// (internal/cvss/classify.go) earns most of it. The gap is deliberately the
// same shape as the repro and impact dimensions — a derived answer is worth
// real credit and still worth replacing with an observed one.
func scoreCVSS(f FindingView) Check {
	c := Check{Dimension: DimCVSS, Max: WeightCVSS}
	if f.CVSSVector == "" {
		c.Note = "no CVSS vector; severity is an adjective a client cannot audit"
		return c
	}
	if f.CVSSDerived {
		c.Points = WeightCVSS - 5
		src := f.CVSSSource
		if src == "" {
			src = "derived"
		}
		c.Note = fmt.Sprintf("CVSS %.1f (%s) — %s vector, not observed per-instance", f.CVSS, f.CVSSVector, src)
		return c
	}
	c.Points = WeightCVSS
	c.Note = fmt.Sprintf("CVSS %.1f (%s)", f.CVSS, f.CVSSVector)
	return c
}

// ── enrichment: what tyto can fill in honestly ───────────────────────────────
//
// The scorer above is strict on purpose, and on the lab it found that almost no
// adapter writes a repro or an impact line. Two of those gaps tyto can close
// from facts it already holds, and one it must not.
//
// It CAN reconstruct a repro: a curl command rebuilt from the exchange that
// proved the finding is a rendering of a recorded fact, not an invention, and it
// is flagged as reconstructed so nobody mistakes it for an operator's notes.
//
// It CAN state a class-level impact: the consequence of exposed .git or of
// alg:none JWT acceptance is a property of the vulnerability class, which is
// exactly how remediationByTool above has always worked. Flagged as class-level.
//
// It must NOT invent a PER-INSTANCE CVSS vector. A vector that claims to encode
// the attack prerequisites of one specific deployment, guessed, would be a
// fabricated technical claim wearing a precise-looking format.
//
// H3 resolved that tension rather than crossing the line: a vector is now
// always present, but it is the vulnerability CLASS's vector (or, failing that,
// the declared severity expressed as metrics), carried with its source and its
// justification all the way into the report — the same curated, class-level
// footing as remediationByTool and impactByTool above. scoreCVSS pays less for
// one of those than for a vector the observing adapter supplied, so filling the
// gap did not make the dimension free.

// impactByTool is the class-level consequence of each finding class, in client
// language. Parallel to remediationByTool: curated, static, and about the class
// rather than the instance.
var impactByTool = map[string]string{
	"dotgit":       "The full source history is downloadable, which hands an attacker the application's logic plus any credentials ever committed to it.",
	"cookieaudit":  "Session cookies can be read by injected scripts or sent over plaintext, allowing an attacker to take over an authenticated session.",
	"graphqlcheck": "The schema and unguarded fields let an attacker enumerate and reach data the UI never exposes, and craft expensive queries that degrade the service.",
	"webcheck":     "Missing response headers leave users exposed to clickjacking, content-type confusion and script injection that the browser would otherwise block.",
	"tlscheck":     "Traffic can be downgraded or decrypted by an attacker positioned on the network, exposing credentials and session tokens in transit.",
	"testssl":      "Traffic can be downgraded or decrypted by an attacker positioned on the network, exposing credentials and session tokens in transit.",
	"corscheck":    "Any site a logged-in user visits can read authenticated responses from this application, turning a visit to an unrelated page into data theft.",
	"secretscan":   "A credential shipped to every visitor is effectively public; anyone who views the page can use it until it is rotated.",
	"racecheck":    "Anything the application rations once per customer — a discount, a voucher, a credit, a withdrawal — can be claimed repeatedly by sending the request in parallel, which is direct and repeatable financial loss rather than a one-off.",
	"authmatrix":   "Any logged-in user can read other customers' records, or reach administrative functions, simply by asking for them — the kind of flaw that is enumerated at scale and becomes a reportable data breach rather than a single incident.",
	"jsmine":       "A credential shipped to every visitor is effectively public; anyone who views the page can use it until it is rotated.",
	"jwtcheck":     "Tokens can be forged, letting an attacker authenticate as any user, including an administrator, without a password.",
	"oidccheck":    "The single sign-on layer cannot tell a real token from one an attacker typed, so any visitor can become any user, including an administrator, without a password.",
	"jwt":          "Tokens can be forged, letting an attacker authenticate as any user, including an administrator, without a password.",
	"sqliexploit":  "The database can be read and modified directly, which exposes every record the application stores and can lead to full server compromise.",
	"webinject":    "Injected input is executed by the application or a visitor's browser, allowing data theft, session takeover or unauthorised writes.",
	"redircheck":   "Links that appear to point at this domain can be made to land on an attacker's site, which makes phishing against these users markedly more credible.",
	"ssti":         "Template input is evaluated on the server, which typically escalates to arbitrary command execution on the host.",
	"httpmethods":  "Enabled write methods allow content to be modified or removed without authentication.",
	"subtakeover":  "An attacker can serve their own content from this organisation's hostname, inheriting its reputation, cookies and user trust.",
	"defaultcreds": "A documented default credential grants an attacker the same access as a legitimate administrator, with no exploitation required.",
	"dirfuzz":      "Administrative and backup paths that were not meant to be reachable expand the attack surface and often expose data directly.",
	"webdiscover":  "Administrative and backup paths that were not meant to be reachable expand the attack surface and often expose data directly.",
	"templatescan": "A recognised vulnerable component is reachable, so a published exploit can be used against this host without the attacker needing novel work.",
	"portscan":     "Each reachable service is an entry point that must be patched and monitored; services exposed unintentionally usually are neither.",
	"apidocs":      "Published API documentation hands an attacker a complete map of endpoints and parameters, including any the UI does not use.",
	"login":        "An exposed authentication endpoint is the target of credential stuffing and brute force, and its responses often reveal which usernames exist.",
	"httpprobe":    "The exposed service and its version identify which published exploits apply to this host.",
	"webcrawl":     "The reachable surface is larger than intended, and each additional route is somewhere a control can be missed.",
}

func impactFor(tool string) string { return impactByTool[strings.ToLower(tool)] }

// deriveRepro rebuilds a runnable curl command from the exchange that proved a
// finding. It returns "" when there is no exchange to rebuild from — a derived
// repro must never exist without the recorded request it came from.
//
// Headers are deliberately NOT replayed. They are stored redacted, so emitting
// them would produce a command that looks complete and fails, and a repro that
// does not run is worse than none. The command carries the method, the URL and
// any request body, and states the response the client should expect.
func deriveRepro(recs []evidence.Record) (string, bool) {
	if len(recs) == 0 {
		return "", false
	}
	rec := recs[0]
	if rec.URL == "" {
		return "", false
	}
	var b strings.Builder
	b.WriteString("curl -i")
	if m := strings.ToUpper(rec.Method); m != "" && m != "GET" {
		b.WriteString(" -X " + m)
	}
	if rec.RequestBody != "" {
		b.WriteString(" --data-raw " + shellQuote(rec.RequestBody))
	}
	b.WriteByte(' ')
	b.WriteString(shellQuote(rec.URL))
	fmt.Fprintf(&b, "  # expect HTTP %d", rec.Status)
	if rec.ResponseHash != "" {
		b.WriteString("; body sha256 " + strings.TrimPrefix(evidence.ShortHash(evidence.HashPrefix+rec.ResponseHash), evidence.HashPrefix))
	}
	fmt.Fprintf(&b, " (reconstructed from recorded exchange %s)", rec.EvidenceID)
	return b.String(), true
}

// shellQuote single-quotes a value for a POSIX shell so a URL with a query
// string or a body with spaces survives being pasted into a terminal.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ── the gate ─────────────────────────────────────────────────────────────────

// ClientOptions configures the client-facing report.
type ClientOptions struct {
	// Threshold is the minimum quality score for a finding to reach the client.
	// Zero means DefaultThreshold. A NEGATIVE threshold disables the gate while
	// keeping the scores, which is how an operator inspects what a gate would do
	// before letting it do it.
	Threshold int
	// Enrich fills a derived repro and a class-level impact where a finding has
	// neither, each clearly flagged. Off by default so BuildWithEvidence stays
	// byte-identical for existing callers.
	Enrich bool
}

// BuildClient assembles the client-facing report: every finding scored, and the
// sub-threshold ones moved out of Findings into Withheld with their reasons.
//
// It is the only function that drops a finding from Findings, and it never drops
// one quietly — the count is in Totals and the finding itself, with its gaps, is
// in Withheld. An operator reading the internal copy sees exactly what the
// client did not.
func BuildClient(r Report, opts ClientOptions) Report {
	// A CTF RUN CANNOT BECOME A CLIENT DELIVERABLE, and this refusal is the
	// property that makes ctf mode a mode rather than a backdoor.
	//
	// ctf mode pre-clears the approval prompt inside scope, because a
	// competition has no human awake to answer one. That is a reasonable trade
	// for a disposable challenge host and an indefensible one for a client's
	// production estate — so the two kinds of work must produce visibly
	// different artefacts. If a ctf-mode run could be rendered as a client
	// report, the mode would just be the client path with the brakes off, and
	// somebody would eventually use it that way to stop the prompts.
	//
	// The refusal is loud and in the artefact itself rather than a silent nil:
	// a caller that ignores it still ships something that says what it is.
	//
	// IT DOES NOT EMPTY THE REPORT, and that distinction cost a real bug before
	// it was understood. The quality gate is ON BY DEFAULT, so this function is
	// the ordinary path for every report tyto writes — including the operator's
	// own. Stripping the findings here produced a ctf-mode run that had found 62
	// things and reported none of them, which is not caution, it is data loss.
	//
	// So the refusal marks the artefact and leaves it useful: all the findings,
	// no client-oriented quality filtering (there is no client to withhold a
	// low-quality finding from), and a banner saying what this is not.
	if strings.EqualFold(strings.TrimSpace(r.Mode), "ctf") {
		r.ClientRefusal = "NOT A CLIENT DELIVERABLE: this run was made in ctf mode, where " +
			"the approval gate is pre-cleared inside scope because a competition has no " +
			"operator awake to answer it. The findings below are the operator's own working " +
			"record and have NOT been through the client quality gate. To produce something " +
			"a client can act on, re-run the engagement under mode: pentest with the " +
			"approvals actually answered."
		return r
	}
	threshold := opts.Threshold
	if threshold == 0 {
		threshold = DefaultThreshold
	}
	kept := make([]FindingView, 0, len(r.Findings))
	var withheld []FindingView
	r.Totals.QualityThreshold = threshold
	r.Totals.ByGrade = map[string]int{}
	sum := 0
	for _, f := range r.Findings {
		if opts.Enrich {
			f = enrich(f)
		}
		q := ScoreFinding(f, threshold)
		f.Quality = &q
		sum += q.Score
		r.Totals.ByGrade[q.Grade]++
		if threshold < 0 || q.ReportReady {
			kept = append(kept, f)
			continue
		}
		withheld = append(withheld, f)
	}
	if n := len(r.Findings); n > 0 {
		r.Totals.MeanQuality = sum / n
	}
	r.Totals.Withheld = len(withheld)
	r.Totals.ReportReady = len(kept)
	r.Findings = kept
	r.Withheld = withheld
	// The artefact totals described the ungated finding set; recount them over
	// what the client actually receives, or the header would promise evidence
	// that is not in the document.
	r.Totals.Artifacts, r.Totals.ArtifactBytes = artifactTotals(kept)
	return r
}

// ScoreReport attaches a quality score to every finding WITHOUT gating. It is
// the "score shown per finding" half of H2 on its own, for the internal report
// and for an operator who wants to see the bar before enforcing it.
func ScoreReport(r Report, opts ClientOptions) Report {
	opts.Threshold = -1
	scored := BuildClient(r, opts)
	// A disabled gate withholds nothing; restore the threshold it was measured
	// against so the report still says what the bar is.
	t := opts.Threshold
	if t < 0 {
		t = DefaultThreshold
	}
	scored.Totals.QualityThreshold = t
	for i := range scored.Findings {
		q := ScoreFinding(scored.Findings[i], t)
		scored.Findings[i].Quality = &q
	}
	scored.Totals.ReportReady = 0
	for _, f := range scored.Findings {
		if f.Quality != nil && f.Quality.ReportReady {
			scored.Totals.ReportReady++
		}
	}
	scored.Totals.Withheld = len(scored.Findings) - scored.Totals.ReportReady
	return scored
}

// enrich fills a derived repro and a class-level impact where the finding has
// none, flagging each. It never overwrites what an adapter wrote: an operator's
// own words always win over a reconstruction.
func enrich(f FindingView) FindingView {
	if strings.TrimSpace(f.Repro) == "" {
		if r, ok := deriveRepro(f.EvidenceRecords); ok {
			f.Repro, f.ReproDerived = r, true
		}
	}
	if strings.TrimSpace(f.Impact) == "" {
		if imp := impactFor(f.Tool); imp != "" {
			f.Impact, f.ImpactDerived = imp, true
		}
	}
	return f
}

// SubThreshold returns the findings in r.Findings that are below the quality
// bar. On a gated report this must be empty — it is the assertion H2 is
// measured by, so it is a function rather than a comment.
func SubThreshold(r Report) []FindingView {
	var out []FindingView
	for _, f := range r.Findings {
		if f.Quality != nil && !f.Quality.ReportReady {
			out = append(out, f)
		}
	}
	return out
}

// writeQuality renders a finding's score and its unmet dimensions.
func writeQuality(b *strings.Builder, q *Quality) {
	if q == nil {
		return
	}
	fmt.Fprintf(b, "  - quality: %d/100 (%s)", q.Score, q.Grade)
	var gaps []string
	for _, c := range q.Checks {
		if !c.Full() {
			gaps = append(gaps, fmt.Sprintf("%s %d/%d", c.Dimension, c.Points, c.Max))
		}
	}
	if len(gaps) > 0 {
		fmt.Fprintf(b, " — %s", strings.Join(gaps, ", "))
	}
	b.WriteByte('\n')
}

// writeWithheld renders the withheld-findings section: what was kept out of the
// client report, and precisely why. Blocking without this section would be
// hiding, which is the failure mode this feature has to avoid.
// withheldReason names why a finding is in the withheld section, whichever
// mechanism put it there.
func withheldReason(f FindingView) string {
	if f.Quality != nil {
		return f.Quality.Reason()
	}
	if f.ProofNote != "" {
		return f.ProofNote
	}
	if f.Confidence != "" {
		return "confidence " + f.Confidence
	}
	return "withheld"
}

func writeWithheld(b *strings.Builder, r Report) {
	if len(r.Withheld) == 0 {
		return
	}
	fmt.Fprintf(b, "## Withheld from the client report (%d)\n\n", len(r.Withheld))
	if r.Totals.QualityThreshold != 0 {
		b.WriteString("These findings did not reach the quality bar of ")
		fmt.Fprintf(b, "%d/100 and are listed here for the operator, not the client. ", r.Totals.QualityThreshold)
	} else {
		b.WriteString("These findings are listed here for the operator, not the client. ")
	}
	b.WriteString("Each is withheld because it cannot be acted on or verified as written — not because it is believed false. ")
	b.WriteString("Supply the missing dimension and it ships.\n\n")

	byReason := map[string][]FindingView{}
	var order []string
	for _, f := range r.Withheld {
		// A finding may be withheld by the quality gate (H2), which scores it,
		// or by the observed-only filter (C6), which does not. Group by
		// whichever reason the finding actually carries rather than assuming a
		// score is present.
		key := withheldReason(f)
		if _, ok := byReason[key]; !ok {
			order = append(order, key)
		}
		byReason[key] = append(byReason[key], f)
	}
	sort.Strings(order)
	for _, key := range order {
		fmt.Fprintf(b, "- **%s** (%d finding(s))\n", key, len(byReason[key]))
		for _, f := range byReason[key] {
			fmt.Fprintf(b, "  - [%s] %s (`%s`) — %s\n",
				strings.ToUpper(f.Severity), f.Title, f.Tool, f.Target)
		}
	}
	b.WriteString("\n")
}
