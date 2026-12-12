package jsmine

import (
	"encoding/base64"
	"regexp"
	"strings"
)

// LOGIN CREDENTIALS IN A BUNDLE (item F3's capture half)
// ======================================================
//
// jsmine already finds standalone secrets in JavaScript — an AWS key id, a
// Stripe key, a JWT. None of those is something a login form accepts, and that
// gap is why "the credential in the bundle unlocks the admin panel" could not
// happen: the arsenal captured secrets it could not USE.
//
// What this adds is the one shape that is usable: a USERNAME AND PASSWORD PAIR,
// recovered whole, kept in the quarantined credential store (state.Credential),
// and therefore available to the credential-reuse engine.
//
// WHAT IS CLAIMED, AND WHAT IS NOT. This is direct observation of a literal in
// a file the server served: the claim is "a credential pair is hard-coded in
// client-side JavaScript", which is true whether or not the account still
// works. It does NOT claim the credential is valid — proving that is the
// credreuse adapter's job, two-sidedly. Keeping the two apart is deliberate: a
// capture that claimed validity would be asserting something it never tested,
// and that is the false-positive shape docs/PRECISION.md exists to stop.
//
// THE FALSE POSITIVES THIS HAS TO REFUSE, because a bundle is full of
// credential-SHAPED text that is not a credential:
//
//	const PASSWORD_FIELD = "password"      a field NAME
//	password: process.env.PORTAL_PASSWORD  an env reference
//	password: "${pw}"                      a template placeholder
//	password: "changeme"                   a placeholder value
//	password: ""                           empty
//	password: null / undefined / false     not a string
//	passwordPattern: "^[a-z]{8,}$"         a validator
//
// All of them are planted in proving-ground/lab-credreuse.py next to the real
// pair, so a regression here shows up as a captured decoy rather than as a
// quiet change in a count.

const (
	// maxCredPairs bounds what one page can contribute.
	maxCredPairs = 5
	// pairWindow is how far apart a username and a password literal may be and
	// still be read as one credential. One object literal or one adjacent pair
	// of assignments; wide enough for formatting, narrow enough that two
	// unrelated constants a screen apart are not married together.
	pairWindow = 240
	// minSecret is the shortest value treated as a password. Shorter literals
	// in a bundle are overwhelmingly flags and field names.
	minSecret = 6
)

// userLiteralRe matches a username-ish assignment to a string literal.
var userLiteralRe = regexp.MustCompile(
	`(?i)\b(?:user|username|userid|user_name|login|account|svc_user|service_user|email)\s*` +
		`[:=]\s*["']([^"'\n]{2,64})["']`)

// passLiteralRe matches a password-ish assignment to a string literal. Note the
// deliberate narrowness: `pass`/`password`/`passwd`/`pwd`/`secret`, and the
// value must be a quoted literal — `password: process.env.X` has no quotes and
// is not matched at all.
var passLiteralRe = regexp.MustCompile(
	`(?i)\b(?:pass|password|passwd|pwd|user_password|service_password)\s*` +
		`[:=]\s*["']([^"'\n]{1,128})["']`)

// basicAuthRe matches a hard-coded HTTP Basic credential.
var basicAuthRe = regexp.MustCompile(`(?i)\bBasic\s+([A-Za-z0-9+/]{12,}={0,2})`)

// placeholderValues are literals that LOOK like a password and are not. Lower-cased.
var placeholderValues = map[string]bool{
	"password": true, "passwd": true, "pass": true, "pwd": true, "secret": true,
	"changeme": true, "change_me": true, "changeit": true, "yourpassword": true,
	"your_password": true, "your-password": true, "examplepassword": true,
	"example": true, "placeholder": true, "todo": true, "tbd": true, "none": true,
	"null": true, "undefined": true, "true": true, "false": true, "string": true,
	"text": true, "hidden": true, "required": true, "optional": true,
	"xxx": true, "xxxx": true, "xxxxxx": true, "xxxxxxxx": true, "******": true,
	"********": true, "redacted": true, "unset": true, "empty": true,
}

// usableSecret reports whether a literal can be POSTED to a login form as a
// password. It fails toward rejection: a value this cannot vouch for is not
// captured, because a captured non-credential costs an attempt against a
// client's login form.
func usableSecret(v string) bool {
	s := strings.TrimSpace(v)
	if len([]rune(s)) < minSecret {
		return false
	}
	if placeholderValues[strings.ToLower(s)] {
		return false
	}
	// A template or interpolation reference is a hole where a secret goes, not
	// a secret: "${pw}", "{{ password }}", "<password>", "%s".
	if strings.Contains(s, "${") || strings.Contains(s, "{{") ||
		strings.HasPrefix(s, "<") || strings.Contains(s, "%s") {
		return false
	}
	// A value made of one repeated character is a mask, not a password.
	if oneRune(s) {
		return false
	}
	// A regexp-looking value is a validator, not a credential.
	if strings.ContainsAny(s, "^$\\") || strings.HasPrefix(s, "[") {
		return false
	}
	// A value that is only a field name repeated, or that contains whitespace
	// (a sentence in a comment), is not a credential.
	if strings.ContainsAny(s, " \t") {
		return false
	}
	return true
}

// usableUser reports whether a literal can be posted as a username.
func usableUser(v string) bool {
	s := strings.TrimSpace(v)
	if s == "" || len([]rune(s)) > 64 {
		return false
	}
	if placeholderValues[strings.ToLower(s)] {
		return false
	}
	if strings.Contains(s, "${") || strings.Contains(s, "{{") ||
		strings.HasPrefix(s, "<") || strings.ContainsAny(s, " \t") {
		return false
	}
	// "username" / "user" as a VALUE is a field name (the `name="username"`
	// shape), not an account.
	switch strings.ToLower(s) {
	case "username", "user", "userid", "login", "email", "account":
		return false
	}
	return true
}

func oneRune(s string) bool {
	r := []rune(s)
	for _, c := range r[1:] {
		if c != r[0] {
			return false
		}
	}
	return len(r) > 0
}

// credPair is one recovered login credential and where it was read from.
type credPair struct {
	User   string
	Secret string
	How    string // how it was recovered, for the finding's evidence
}

// mineCredPairs extracts usable login credentials from one JS/HTML blob.
//
// Pairing is by PROXIMITY, which is what a bundle actually looks like: the
// username and the password sit in one object literal or on two adjacent lines.
// Each password literal is married to the nearest username literal within
// pairWindow bytes, in either direction; a password with no username near it is
// NOT captured, because a password alone cannot be submitted to a login form
// and a guessed username would be this tool inventing a fact.
func mineCredPairs(blob string) []credPair {
	var out []credPair
	seen := map[string]bool{}

	users := userLiteralRe.FindAllStringSubmatchIndex(blob, -1)
	for _, pm := range passLiteralRe.FindAllStringSubmatchIndex(blob, -1) {
		if len(out) >= maxCredPairs {
			break
		}
		secret := blob[pm[2]:pm[3]]
		if !usableSecret(secret) {
			continue
		}
		best := -1
		bestDist := pairWindow + 1
		for _, um := range users {
			d := pm[0] - um[1]
			if d < 0 {
				d = um[0] - pm[1]
			}
			if d < 0 {
				d = 0
			}
			if d > pairWindow || d >= bestDist {
				continue
			}
			if !usableUser(blob[um[2]:um[3]]) {
				continue
			}
			best, bestDist = um[0], d
			// keep scanning: a nearer username wins
			_ = best
		}
		if best < 0 {
			continue
		}
		var user string
		for _, um := range users {
			if um[0] == best {
				user = blob[um[2]:um[3]]
			}
		}
		if user == "" {
			continue
		}
		key := user + "\x00" + secret
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, credPair{User: user, Secret: secret,
			How: "a username and password literal " + distance(bestDist) + " apart in the bundle"})
	}

	// Hard-coded HTTP Basic credentials. Precise by construction: the decoded
	// value must be exactly user:pass in printable characters.
	for _, bm := range basicAuthRe.FindAllStringSubmatch(blob, -1) {
		if len(out) >= maxCredPairs {
			break
		}
		raw, err := base64.StdEncoding.DecodeString(bm[1])
		if err != nil {
			continue
		}
		s := string(raw)
		i := strings.Index(s, ":")
		if i <= 0 || i == len(s)-1 || !printable(s) {
			continue
		}
		user, secret := s[:i], s[i+1:]
		if !usableUser(user) || !usableSecret(secret) {
			continue
		}
		key := user + "\x00" + secret
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, credPair{User: user, Secret: secret,
			How: "a hard-coded HTTP Basic credential, base64-decoded to user:password"})
	}
	return out
}

func printable(s string) bool {
	for _, r := range s {
		if r < 0x20 || r > 0x7e {
			return false
		}
	}
	return true
}

func distance(d int) string {
	if d <= 1 {
		return "immediately"
	}
	return "within " + itoa(d) + " bytes"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// maskSecret renders a recovered password for a FINDING: its length and nothing
// else that could be typed. The plaintext lives only in the quarantined
// Credential, which has no path into the planner prompt and is redacted at the
// audit, approval and archive boundaries.
func maskSecret(s string) string {
	return "[" + itoa(len([]rune(s))) + " chars, redacted]"
}
