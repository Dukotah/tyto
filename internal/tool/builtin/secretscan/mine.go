package secretscan

// Mining a body somebody ELSE fetched
// -----------------------------------
// Execute owns the HTTP half of this package: it fetches a page, its same-host
// scripts, their source maps and a served .git, and reports what the patterns
// match. But the patterns themselves are the valuable part, and other adapters
// reach text this one can never fetch — a container image layer pulled out of a
// registry, a Kubernetes object, a file read through a different protocol.
//
// MineText is that half, exported: the same pattern table, the same dedup rule
// and the same second-opinion confirmation, over a string the caller already
// has. It deliberately returns BOTH the raw match and the redacted snippet and
// takes no view on which one belongs in a Finding, because that choice depends
// on what the caller is proving. secretscan's own findings carry the redacted
// form (the operator can re-fetch the page in one request); an adapter proving
// that a specific image layer leaked a specific build variable generally has to
// quote the line, the way trivy and trufflehog do, or the client cannot tell
// which build to rotate. Callers that do not need the raw value must use
// Redacted and never store Match.

import "github.com/dukotah/tyto/internal/state"

// Hit is one secret-pattern match in a block of text, already classified and
// already given its second opinion.
type Hit struct {
	// Pattern is the detector's name ("AWS access key ID", "hardcoded secret").
	Pattern string
	// Title is the finding title secretscan would use for this pattern.
	Title string
	// Severity is the pattern's severity after confirmation ranking: an
	// unconfirmed generic match is demoted exactly as it is in Execute.
	Severity state.Severity
	// Match is the raw matched text, secret material included.
	Match string
	// Redacted is the non-reversible snippet (type plus first 4 / last 2 chars).
	Redacted string
	// Confirmation is the operator-facing verdict string; it never contains the
	// secret.
	Confirmation string
	// Confirmed is true when a format validator or the entropy test backed the
	// match, rather than it resting on the keyword alone.
	Confirmed bool
}

// MineText runs every secretscan pattern over text and returns the deduped
// hits. It performs NO network access: the caller supplies the bytes, and a
// discovered credential is never used against anything. Generic
// keyword-assignment matches are capped per call the same way Execute caps them
// per source, so one noisy blob cannot flood a report.
func MineText(text string) []Hit {
	var out []Hit
	seen := map[string]bool{}
	for _, p := range patterns {
		generic := 0
		for _, m := range p.re.FindAllString(text, -1) {
			if p.generic && generic >= maxGenericPer {
				break
			}
			red := redact(p.name, m)
			key := p.name + "\x00" + red
			if seen[key] {
				continue
			}
			seen[key] = true
			if p.generic {
				generic++
			}
			c := confirm(p.name, m)
			out = append(out, Hit{
				Pattern:      p.name,
				Title:        p.title,
				Severity:     rankSeverity(p, p.severity, c),
				Match:        m,
				Redacted:     red,
				Confirmation: c.String(),
				Confirmed:    c.confirmed(),
			})
		}
	}
	return out
}
