package audit

import "strings"

// WHAT MUST NEVER REACH THE LOG.
//
// The audit log is the artefact tyto asks a client to trust, and both the
// engine and the MCP server record an action's PARAMS verbatim. Params are
// where credentials live: the login tool is handed a password, the shell
// session tool is handed a password or a private key, and a planner that
// recovered a token during a run will pass it to the next action as a
// parameter. Until this file existed, every one of those landed in the
// hash-chained log in cleartext, and `tyto audit export` would hand it to the
// client along with the evidence.
//
// That is the same defect wave 2 found in internal/evidence — redaction driven
// by a fixed list of names, so a secret in a field nobody listed went through
// verbatim — one layer up, in the record that is supposed to be the proof. The
// fix is the same shape, and deliberately shares its rule: a NAME that hints at
// a secret carries one until proven otherwise. The name always survives. "This
// action used a password" is a fact an audit reader is entitled to; the password
// is not.
//
// SecretNameParts is the shared rule. internal/evidence consults it for header
// names, this package for parameter names, so the two cannot drift apart —
// which is how the evidence table and the audit record came to disagree about
// what a secret was in the first place.
var SecretNameParts = []string{
	"auth", "token", "secret", "key", "password", "passwd", "passphrase",
	"credential", "cookie", "signature", "bearer", "jwt", "hmac",
}

// notSecretNames are names that MATCH a part above but name a location rather
// than a secret. Redacting them would cost real audit value — an operator
// reading the log needs to know which known_hosts file was consulted and which
// session a command ran in — and none of them can carry a credential.
var notSecretNames = map[string]bool{
	"known_hosts": true, "known_hosts_path": true,
	"keyfile": true, "key_file": true, "key_path": true, "keypath": true,
	"keyword": true, "keywords": true, "keys_url": true,
	"session": true, "session_name": true, "cookie_name": true,
	"token_header": true, "token_json_field": true, "authorization_header": true,
	// Host-key FLAGS, not host keys. insecure_host_key in particular must stay
	// readable: the whole point of making an unverified session opt-in is that
	// the audit log shows the operator chose it.
	"insecure_host_key": true, "host_key": true, "hostkey": true,
	"host_key_verified": true, "key_algorithms": true,
}

// IsSecretName reports whether a field with this name must have its VALUE
// redacted before it is logged. It fails toward redaction: an unlisted name
// that hints at a secret is treated as one, because over-redaction costs a
// re-run and under-redaction costs a client their credential.
func IsSecretName(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return false
	}
	if notSecretNames[n] {
		return false
	}
	// A name that ends in a locator suffix names where something lives, not the
	// something: private_key_path is a path, private_key is a key.
	for _, suf := range []string{"_path", "_file", "_url", "_dir", "_name"} {
		if strings.HasSuffix(n, suf) {
			return false
		}
	}
	for _, p := range SecretNameParts {
		if strings.Contains(n, p) {
			return true
		}
	}
	return false
}

// RedactParams prepares an action's params for the audit record: every value
// whose name hints at a secret is replaced by the RedactSecret handle, and
// everything else is kept exactly as it was. The result is what callers should
// log instead of the raw map.
//
// It returns a map even for a nil input, so a record always has the field and a
// reader never has to tell "no params" from "the field was dropped".
func RedactParams(params map[string]string) map[string]any {
	out := make(map[string]any, len(params))
	for k, v := range params {
		if v != "" && IsSecretName(k) {
			out[k] = RedactSecret(v)
			continue
		}
		out[k] = v
	}
	return out
}
