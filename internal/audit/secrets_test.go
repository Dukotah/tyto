package audit

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestRedactParams_TheLeakThisClosed records the defect directly: an action's
// params were recorded verbatim, so a password handed to a tool landed in the
// hash-chained log in cleartext and `tyto audit export` would hand it to the
// client.
func TestRedactParams_TheLeakThisClosed(t *testing.T) {
	params := map[string]string{
		"user":              "svc-deploy",
		"password":          "correct-horse-battery-staple",
		"private_key":       "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n",
		"key_passphrase":    "another-long-secret-value",
		"x-pivot-token":     "eyJhbGciOiJIUzI1NiJ9.payload.sig",
		"command":           "sudo -l",
		"session":           "edge",
		"known_hosts":       "/home/op/.ssh/known_hosts",
		"private_key_path":  "/home/op/.ssh/id_ed25519",
		"insecure_host_key": "true",
	}
	red := RedactParams(params)
	blob, err := json.Marshal(red)
	if err != nil {
		t.Fatal(err)
	}
	s := string(blob)
	for _, secret := range []string{
		"correct-horse-battery-staple", "BEGIN OPENSSH PRIVATE KEY",
		"another-long-secret-value", "eyJhbGciOiJIUzI1NiJ9",
	} {
		if strings.Contains(s, secret) {
			t.Errorf("a secret survived redaction: %q is in the record", secret)
		}
	}
	// The NAMES survive — "this action used a password" is a fact the audit
	// reader is entitled to.
	for _, name := range []string{"password", "private_key", "key_passphrase", "x-pivot-token"} {
		if _, ok := red[name]; !ok {
			t.Errorf("the name %q was dropped; redaction must keep it", name)
		}
	}
	// And the things that are NOT secrets are kept readable, because an audit
	// record of nothing but [redacted] cannot be reviewed.
	for name, want := range map[string]string{
		"user": "svc-deploy", "command": "sudo -l", "session": "edge",
		"known_hosts": "/home/op/.ssh/known_hosts",
		// A path that merely CONTAINS "key" names where a key lives, not the key.
		"private_key_path":  "/home/op/.ssh/id_ed25519",
		"insecure_host_key": "true",
	} {
		if got := red[name]; got != want {
			t.Errorf("param %q = %v, want it kept as %q", name, got, want)
		}
	}
}

func TestIsSecretName(t *testing.T) {
	secret := []string{"password", "passwd", "passphrase", "key_passphrase",
		"private_key", "api_key", "apikey", "token", "access_token", "secret",
		"client_secret", "authorization", "cookie", "bearer", "jwt", "hmac",
		"signature", "credential", "X-Pivot-Token", "PASSWORD"}
	for _, n := range secret {
		if !IsSecretName(n) {
			t.Errorf("IsSecretName(%q) = false; it names a secret", n)
		}
	}
	notSecret := []string{"user", "username", "command", "target", "port",
		"session", "session_name", "cookie_name", "known_hosts", "key_path",
		"keyfile", "keyword", "token_header", "insecure_host_key", "", "url",
		"token_json_field", "password_file"}
	for _, n := range notSecret {
		if IsSecretName(n) {
			t.Errorf("IsSecretName(%q) = true; it names a location or a label, and redacting it costs audit value", n)
		}
	}
}

// TestRedactParamsAlwaysReturnsAMap: a record must not be able to tell "no
// params" apart from "the field was dropped" by accident.
func TestRedactParamsAlwaysReturnsAMap(t *testing.T) {
	if RedactParams(nil) == nil {
		t.Fatal("RedactParams(nil) returned nil")
	}
	if len(RedactParams(nil)) != 0 {
		t.Fatal("RedactParams(nil) invented params")
	}
	// An empty value is not redacted into a handle: there is no secret there,
	// and a handle for "" would look like one.
	red := RedactParams(map[string]string{"password": ""})
	if red["password"] != "" {
		t.Fatalf("an empty password became %v", red["password"])
	}
}
