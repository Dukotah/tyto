package secretscan

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strings"

	"github.com/dukotah/tyto/internal/state"
)

// Confirmation of a candidate secret, item G9.
//
// THE PROBLEM THIS SOLVES. A regex secret scanner's output is mostly wrong. A
// minified bundle is full of 24-character base-62 identifiers that match
// `secret\s*=\s*[A-Za-z0-9]{16,}` and are not secrets, and a report that lists
// forty of them next to one real AWS key has buried the finding it was hired to
// find. The fix is not a longer regex; it is a SECOND, independent opinion on
// every match:
//
//   - a SHAPE VALIDATOR, where the credential format has one: an AWS key ID is
//     AKIA plus exactly 16 upper-alphanumerics, a JWT's first segment must
//     base64url-decode to JSON carrying an "alg". A match that satisfies the
//     issuer's own format is confirmed by construction;
//   - SHANNON ENTROPY, where no format exists. A real random 32-char token
//     carries ~4-6 bits per character; the string "password_placeholder" carries
//     ~3.4 but fails the keyboard-word test; "aaaaaaaaaaaaaaaa" carries 0.
//
// WHAT CONFIRMATION DELIBERATELY IS NOT. It is never an authentication attempt.
// tyto does not call sts:GetCallerIdentity with a discovered AWS key, does not
// GET the Slack auth.test endpoint with a discovered token, and does not use a
// recovered credential against any third party — doing so would send a client's
// (or an unrelated party's) live credential to an out-of-scope host from an
// engagement that never authorized it. Everything in this file is a PURE
// function of the matched bytes: no network, no side effects, no I/O. The
// package test asserts that with a trip-wire transport.
//
// Confirmation never DROPS a match either. The scanner still reports what it
// read off the wire; confirmation annotates it, and only ever lowers the
// severity of an unconfirmed GENERIC match (the noisy class) so the real keys
// sort to the top of the report.

// confLevel is the strength of the second opinion on a candidate.
type confLevel string

const (
	// confValidated means a format validator for this credential type passed:
	// the match is the right shape to be a live credential of that kind.
	confValidated confLevel = "format-validated"
	// confEntropy means no format validator exists for this type, but the
	// match's Shannon entropy is in the random-token range.
	confEntropy confLevel = "high-entropy"
	// confWeak means neither: low entropy and no validator. Reported, ranked
	// down, never silently dropped.
	confWeak confLevel = "unconfirmed"
)

// entropyConfirm is the bits-per-character floor for calling a match random.
// Base64-ish random text sits near 4.5-6.0; English prose near 3.5-4.0 but
// fails the dictionary-ish checks below; a repeated placeholder sits under 2.
const entropyConfirm = 3.0

// confirmation is the verdict on one candidate match.
type confirmation struct {
	Level   confLevel
	Entropy float64
	Detail  string // operator-facing, never contains the secret
}

// String renders the verdict for a Finding's description/evidence. It is built
// only from the verdict fields, so no secret material can leak through it.
func (c confirmation) String() string {
	return fmt.Sprintf("%s (entropy %.2f bits/char; %s)", c.Level, c.Entropy, c.Detail)
}

// confirmed reports whether a second opinion backed the match.
func (c confirmation) confirmed() bool {
	return c.Level == confValidated || c.Level == confEntropy
}

// validator is a pure shape check for one credential type.
type validator func(match string) (bool, string)

// validators maps a pattern name to its format validator. A pattern with no
// entry falls through to the entropy test. Every function here is pure: it
// inspects the matched bytes and returns, with no network use whatsoever.
var validators = map[string]validator{
	"AWS access key ID":       validateAWSKeyID,
	"Google API key":          validateGoogleAPIKey,
	"Slack token":             validateSlackToken,
	"Stripe secret key":       validateStripeKey,
	"JSON Web Token":          validateJWT,
	"private key":             validatePrivateKeyBlock,
	"exposed credential pair": validateCredentialPair,
}

var (
	awsKeyRe    = regexp.MustCompile(`^AKIA[0-9A-Z]{16}$`)
	googleKeyRe = regexp.MustCompile(`^AIza[0-9A-Za-z\-_]{35}$`)
	slackRe     = regexp.MustCompile(`^xox[baprs]-[0-9A-Za-z-]{10,}$`)
	stripeRe    = regexp.MustCompile(`^(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}$`)
	jwtRe       = regexp.MustCompile(`^eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{3,}$`)
)

func validateAWSKeyID(m string) (bool, string) {
	if awsKeyRe.MatchString(m) {
		return true, "AKIA + 16 upper-alphanumerics, the AWS access-key-ID format"
	}
	return false, "not the AWS access-key-ID format"
}

func validateGoogleAPIKey(m string) (bool, string) {
	if googleKeyRe.MatchString(m) {
		return true, "AIza + 35 url-safe characters, the Google API-key format"
	}
	return false, "not the Google API-key format"
}

func validateSlackToken(m string) (bool, string) {
	if slackRe.MatchString(m) {
		return true, "xox[baprs]- prefixed, the Slack token format"
	}
	return false, "not the Slack token format"
}

func validateStripeKey(m string) (bool, string) {
	if !stripeRe.MatchString(m) {
		return false, "not the Stripe key format"
	}
	if strings.Contains(m, "_test_") {
		return true, "Stripe key format; TEST key (sk_test/rk_test), lower impact"
	}
	return true, "Stripe LIVE secret-key format (sk_live/rk_live)"
}

// validateJWT confirms the token by decoding its header locally and checking it
// is JSON carrying an "alg". It never sends the token anywhere, and it does not
// verify the signature (which would need the app's key, and proves nothing about
// exposure).
func validateJWT(m string) (bool, string) {
	if !jwtRe.MatchString(m) {
		return false, "not three base64url segments"
	}
	seg := strings.SplitN(m, ".", 3)
	raw, err := base64.RawURLEncoding.DecodeString(seg[0])
	if err != nil {
		return false, "header segment is not base64url"
	}
	var hdr map[string]any
	if err := json.Unmarshal(raw, &hdr); err != nil {
		return false, "header segment is not JSON"
	}
	alg, _ := hdr["alg"].(string)
	if alg == "" {
		return false, "JWT header carries no alg"
	}
	if strings.EqualFold(alg, "none") {
		return true, "JWT header decodes locally; alg=none (unsigned token)"
	}
	return true, "JWT header decodes locally to JSON with alg=" + alg
}

func validatePrivateKeyBlock(m string) (bool, string) {
	if strings.Contains(m, "PRIVATE KEY-----") {
		return true, "PEM private-key header present"
	}
	return false, "no PEM private-key header"
}

// validateCredentialPair confirms an account:secret pair by shape: a separator
// and a value long enough to be a password rather than a label.
func validateCredentialPair(m string) (bool, string) {
	i := strings.IndexAny(m, ":=")
	if i < 0 {
		return false, "no account/value separator"
	}
	val := strings.TrimSpace(m[i+1:])
	if len(val) < 6 {
		return false, "value too short to be a credential"
	}
	if placeholderish(val) {
		return false, "value looks like a placeholder, not a credential"
	}
	return true, "account/value pair with a credential-length value"
}

// placeholderRe catches the strings that mean "fill this in" rather than a
// secret. A match here is reported but never confirmed.
var placeholderRe = regexp.MustCompile(`(?i)^(x{3,}|y{3,}|a{3,}|0{3,}|1{3,}|\*{3,}|\.{3,}|` +
	`changeme|change_me|placeholder|example|examplekey|yourkey|your_key|your-key|` +
	`todo|tbd|none|null|undefined|secret|password|passwd|redacted|hidden|dummy|` +
	`test|testing|sample|insert[_-]?here|fill[_-]?me|<[^>]*>|\$\{[^}]*\}|\{\{[^}]*\}\})$`)

func placeholderish(s string) bool {
	return placeholderRe.MatchString(strings.Trim(s, `"'`))
}

// confirm returns the second opinion on a candidate match of the named pattern.
// It is pure: shape checks plus entropy, no network, no credential use.
func confirm(patternName, match string) confirmation {
	candidate := secretPortion(patternName, match)
	ent := shannonEntropy(candidate)
	if v, ok := validators[patternName]; ok {
		if ok, why := v(match); ok {
			return confirmation{Level: confValidated, Entropy: ent, Detail: why}
		} else if why != "" {
			return confirmation{Level: confWeak, Entropy: ent, Detail: why}
		}
	}
	switch {
	case placeholderish(candidate):
		return confirmation{Level: confWeak, Entropy: ent,
			Detail: "value looks like a placeholder, not a credential"}
	case ent >= entropyConfirm:
		return confirmation{Level: confEntropy, Entropy: ent,
			Detail: fmt.Sprintf("no format validator for this type; entropy >= %.1f, consistent with a random token", entropyConfirm)}
	default:
		return confirmation{Level: confWeak, Entropy: ent,
			Detail: fmt.Sprintf("no format validator and entropy < %.1f; may be an identifier, not a secret", entropyConfirm)}
	}
}

// secretPortion isolates the part of a match whose randomness is meaningful.
// For `api_key = "AbCd..."` the keyword and punctuation are not the secret, and
// measuring entropy over them drags a real token's score down.
func secretPortion(patternName, match string) string {
	switch patternName {
	case "private key":
		return match // a PEM header is a fixed string; entropy is not the signal
	}
	if i := strings.LastIndexAny(match, ":=\t "); i >= 0 && i+1 < len(match) {
		tail := strings.TrimSpace(match[i+1:])
		tail = strings.Trim(tail, `"'`+"`")
		if len(tail) >= 8 {
			return tail
		}
	}
	return strings.Trim(match, `"'`+"`")
}

// shannonEntropy returns the Shannon entropy of s in bits per character. An
// empty string is 0.
func shannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	counts := map[rune]int{}
	n := 0
	for _, r := range s {
		counts[r]++
		n++
	}
	var h float64
	for _, c := range counts {
		p := float64(c) / float64(n)
		h -= p * math.Log2(p)
	}
	return h
}

// rankSeverity applies the second opinion to a candidate's severity. It only
// ever moves a GENERIC (keyword-regex) match DOWN when nothing confirmed it —
// the noise class — and leaves every typed credential at the severity its
// pattern declared. Nothing is dropped: an unconfirmed match still ships, it
// just stops outranking a format-validated AWS key.
func rankSeverity(p pattern, declared state.Severity, c confirmation) state.Severity {
	if !p.generic || c.confirmed() {
		return declared
	}
	if declared == state.SeverityMedium {
		return state.SeverityLow
	}
	return declared
}
