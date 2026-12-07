package state

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"unicode"
)

// Finding identity (item C5)
// --------------------------
// A finding needs an identity that is STABLE ACROSS RUNS, because the same
// issue found again is the same issue: a re-run must update it (bump last_seen,
// count the occurrence) rather than append a second copy. tyto's original key
// was (target, title), which dedups well inside one run but says nothing about
// which instance of a class on which parameter was seen, so nothing downstream
// could track one finding over time, and a retest (H5) had nothing to key on.
//
// The fingerprint is the four things that make two observations the same issue:
//
//	class          what kind of problem it is  (the title, digit-masked)
//	asset          where it is                 (the target, normalized)
//	param          which input                 (the parameter, when known)
//	evidence shape the STRUCTURE of the proof  (not its bytes)
//
// Evidence SHAPE, not evidence: raw proof text carries run-specific noise — a
// session id, a timestamp, a row count — and hashing it verbatim would mint a
// new identity on every run, which is the exact failure this item exists to fix.
// shapeOf masks digit and hex runs and collapses whitespace, so "found 3 rows in
// 41ms" and "found 7 rows in 93ms" are one shape.
//
// The fingerprint NEVER weakens dedup. AddFinding keeps the legacy
// (target, title) key as a second index into the same finding, so a pair that
// used to collapse still collapses; the fingerprint only adds identity and the
// ability to split what the old key could not. That direction matters: a change
// here that silently doubled a report's finding count would be a regression
// dressed as a feature.

// fingerprintVersion prefixes every fingerprint. An algorithm change gets a new
// prefix, so an old stored fingerprint is visibly old rather than quietly
// mismatched.
const fingerprintVersion = "f1"

// ComputeFingerprint derives the finding's stable cross-run identity. It is
// deterministic, carries no secret material, and is safe to print. AddFinding
// calls it for any finding that arrives without one; the stored value lives in
// Finding.Fingerprint.
func (f Finding) ComputeFingerprint() string {
	parts := []string{
		fingerprintVersion,
		classOf(f),
		normalizeTarget(f.Target),
		normalizeRef(f.Param),
		shapeOf(f.Evidence),
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x1f")))
	return fingerprintVersion + ":" + hex.EncodeToString(sum[:])[:16]
}

// FingerprintParts returns the components the fingerprint was built from, in
// order, for diagnostics and tests. It is the honest form of the claim: a
// fingerprint that cannot be explained is a magic number.
func (f Finding) FingerprintParts() []string {
	return []string{classOf(f), normalizeTarget(f.Target), normalizeRef(f.Param), shapeOf(f.Evidence)}
}

// classOf derives the issue class from the title: lowercased, whitespace
// collapsed, digit runs masked. Masking digits is what keeps "3 missing
// security headers" and "5 missing security headers" one class.
func classOf(f Finding) string {
	return maskDigits(normalizeRef(f.Title))
}

// normalizeTarget canonicalizes a finding's target for identity: lowercase,
// trimmed, trailing slash and FQDN dot removed, so "http://h:8080/" and
// "http://h:8080" are one asset.
func normalizeTarget(s string) string {
	s = normalizeRef(s)
	for strings.HasSuffix(s, "/") {
		s = strings.TrimSuffix(s, "/")
	}
	return strings.TrimSuffix(s, ".")
}

// shapeOf reduces evidence text to its structure: lowercased, digit and hex
// runs masked, whitespace collapsed, capped. The cap bounds how much
// tool-controlled text feeds the hash; the tail of a 64 KiB body adds nothing to
// identity and would make the fingerprint hostage to a truncation boundary.
func shapeOf(evidence string) string {
	s := maskDigits(normalizeRef(evidence))
	if r := []rune(s); len(r) > shapeCap {
		s = string(r[:shapeCap])
	}
	return s
}

// shapeCap bounds the evidence prefix that contributes to identity.
const shapeCap = 240

// maskDigits replaces every run of digits (and every long hex run, which is how
// ids, hashes and tokens show up) with a single '#'. Runs collapse to one mark
// so a two-digit and a five-digit count are the same shape.
func maskDigits(s string) string {
	// A hex run only counts as an id when it is long: "ok" and "cafe" are
	// words, "deadbeefcafe" is an identifier.
	const hexRunIsID = 8
	var b strings.Builder
	b.Grow(len(s))
	runes := []rune(s)
	run := 0
	start := 0
	for i := 0; i <= len(runes); i++ {
		if i < len(runes) && isHexRune(runes[i]) {
			if run == 0 {
				start = i
			}
			run++
			continue
		}
		if run > 0 {
			seg := runes[start : start+run]
			if run >= hexRunIsID || allDigits(seg) {
				b.WriteByte('#')
			} else {
				b.WriteString(string(seg))
			}
			run = 0
		}
		if i < len(runes) {
			b.WriteRune(runes[i])
		}
	}
	return b.String()
}

func isHexRune(r rune) bool {
	return unicode.IsDigit(r) || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')
}

func allDigits(rs []rune) bool {
	for _, r := range rs {
		if !unicode.IsDigit(r) {
			return false
		}
	}
	return len(rs) > 0
}

// legacyFindingKey is the pre-C5 dedup key, (target, title) lowercased. It is
// kept as a SECOND index into the same finding so the fingerprint can never
// make dedup weaker than it was.
func legacyFindingKey(f Finding) string {
	return "legacy\x00" + strings.ToLower(f.Target) + "\x00" + strings.ToLower(f.Title)
}

// Identities returns EVERY key AddFinding indexes this finding under: its
// fingerprint and the legacy (target, title) key. Both, because a single shared
// key is enough to merge — so a caller asking "would the corpus treat these two
// observations as one row?" has to compare the whole set, and comparing the
// fingerprint alone answers a different and misleading question.
//
// It exists because exactly that mistake was made: internal/chain compared
// fingerprints to decide whether an adapter had already reported a stage's
// finding, and an adapter that re-reports the same issue with different output
// gets a different fingerprint and the same legacy key — so eight stages each
// looked like a fresh report while the corpus held one row. Exported here rather
// than reimplemented there, because a second copy of this rule would drift from
// the one AddFinding actually indexes on.
func (f Finding) Identities() []string {
	fp := f.Fingerprint
	if fp == "" {
		fp = f.ComputeFingerprint()
	}
	return []string{fp, legacyFindingKey(f)}
}
