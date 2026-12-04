package engagement

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// A bug-bounty program's published policy IS the authorization record.
//
// In a client pentest the authorization is a signed agreement: a human
// countersigned the scope. In a bug-bounty engagement nobody signs anything for
// me, so the only thing standing between "authorized research" and "unsolicited
// attack traffic" is the program's own published policy. That makes the policy a
// first-class part of the engagement record, with two consequences this type
// encodes:
//
//  1. It is PINNED. A program can rewrite its policy at any time. What matters
//     after the fact is the policy as it read on the day of the run, so the
//     profile carries the URL, the capture date and a SHA-256 of the captured
//     text. A dispute is then settled by a hash, not by memory.
//  2. Its rules are ENFORCED FIELDS, not prose. max_rps, max_concurrent,
//     required_headers, forbidden_classes and automated_scanning are read by the
//     governor, the transport marker and the bounty gate. A rule that lives only
//     in a comment is a rule I will break at 3am on an unattended run.
//
// Validation fails CLOSED: a malformed program profile is a load error, so
// `tyto engagement validate` catches it before a run instead of during one.

// ScanStance is the program's published position on automated scanning. It is
// the single most important field in the profile, because it decides whether an
// unattended run may start at all.
type ScanStance string

const (
	// StanceAllowed — automated scanning is permitted. The full bounty-mode
	// arsenal is available (still under the proof-only ceiling).
	StanceAllowed ScanStance = "allowed"
	// StanceRestricted — automated scanning is tolerated within limits. Only the
	// light breadth classes the deterministic sweep uses are available.
	StanceRestricted ScanStance = "restricted"
	// StanceProhibited — automated scanning is banned. An unattended run refuses
	// to start; only passive classes (nothing sent to the target) are available.
	StanceProhibited ScanStance = "prohibited"
)

// AllScanStances returns every stance in canonical order.
func AllScanStances() []ScanStance {
	return []ScanStance{StanceAllowed, StanceRestricted, StanceProhibited}
}

// ParseScanStance parses a stance name. Unknown names are an error so a typo
// fails closed at load rather than silently reading as the permissive value.
func ParseScanStance(s string) (ScanStance, error) {
	switch ScanStance(strings.ToLower(strings.TrimSpace(s))) {
	case StanceAllowed:
		return StanceAllowed, nil
	case StanceRestricted:
		return StanceRestricted, nil
	case StanceProhibited:
		return StanceProhibited, nil
	default:
		return "", fmt.Errorf("unknown automated_scanning stance %q (want allowed|restricted|prohibited)", s)
	}
}

// Program is the bug-bounty program profile: the authorization record for a
// `mode: bounty` engagement, plus the program's rules as enforced fields.
type Program struct {
	// Platform is the host program platform ("hackerone", "bugcrowd", "direct").
	Platform string `yaml:"platform"`
	// Name is the program's name as published.
	Name string `yaml:"name"`
	// Handle is MY researcher handle with the program. It is required because it
	// is what the identifying header carries, i.e. what makes the traffic
	// attributable to a researcher instead of to an attacker.
	Handle string `yaml:"handle"`
	// PolicyURL is where the policy was read.
	PolicyURL string `yaml:"policy_url"`
	// PolicyHash is the SHA-256 of the policy TEXT as captured on the day of the
	// run, hex-encoded, optionally "sha256:"-prefixed. Compute it with
	// PolicyHash().
	PolicyHash string `yaml:"policy_hash"`
	// PolicyCapturedOn is the date the policy text was captured (YYYY-MM-DD or
	// RFC3339). "As it read the day of the run" is the whole point of pinning.
	PolicyCapturedOn string `yaml:"policy_captured_on"`

	// AutomatedScanning is the program's published stance. Required.
	AutomatedScanning ScanStance `yaml:"automated_scanning"`
	// MaxRPS is the program's per-host request ceiling. Required and > 0: an
	// unbounded unattended run against a third party is the thing that gets an
	// account banned.
	MaxRPS float64 `yaml:"max_rps"`
	// MaxConcurrent is the program's concurrent-request ceiling. Required and >= 1.
	MaxConcurrent int `yaml:"max_concurrent"`
	// RequiredHeaders are the identifying headers the program asks researchers to
	// send (e.g. X-Bug-Bounty: <handle>). At least one is REQUIRED in bounty
	// mode: unattributable traffic is indistinguishable from an attack, so there
	// is no "I forgot" path. Use the literal "<handle>" placeholder in a value to
	// have Handle substituted.
	RequiredHeaders map[string]string `yaml:"required_headers"`
	// ForbiddenClasses are finding/test classes the program bans (e.g. "dos",
	// "brute-force", "social-engineering"). Matched against tool names,
	// categories and a small alias table by the bounty gate.
	ForbiddenClasses []string `yaml:"forbidden_classes"`
}

// handlePlaceholder is substituted with Handle in a required-header value, so a
// profile cannot drift out of sync with the handle it declares.
const handlePlaceholder = "<handle>"

var hexHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

// PolicyHash returns the canonical hash of a captured policy text: SHA-256,
// hex-encoded. Capture the text, hash it with this, and pin the result in the
// profile.
func PolicyHash(policyText []byte) string {
	sum := sha256.Sum256(policyText)
	return hex.EncodeToString(sum[:])
}

// NormalizedPolicyHash returns the pinned hash without its optional algorithm
// prefix and lowercased, for comparison against PolicyHash output.
func (p Program) NormalizedPolicyHash() string {
	h := strings.ToLower(strings.TrimSpace(p.PolicyHash))
	return strings.TrimPrefix(h, "sha256:")
}

// MatchesPolicy reports whether policyText hashes to the pinned hash — i.e.
// whether the program's policy still reads as it did when it was captured.
func (p Program) MatchesPolicy(policyText []byte) bool {
	return p.NormalizedPolicyHash() == PolicyHash(policyText)
}

// Headers returns the identifying headers to inject on every outbound request,
// with the "<handle>" placeholder resolved. The map is a copy.
func (p Program) Headers() map[string]string {
	out := make(map[string]string, len(p.RequiredHeaders))
	for k, v := range p.RequiredHeaders {
		out[strings.TrimSpace(k)] = strings.ReplaceAll(strings.TrimSpace(v), handlePlaceholder, p.Handle)
	}
	return out
}

// Unattended reports whether an unattended (hands-off) run may start at all.
func (p Program) Unattended() bool { return p.AutomatedScanning != StanceProhibited }

// LightOnly reports whether only the light breadth classes are available.
func (p Program) LightOnly() bool { return p.AutomatedScanning == StanceRestricted }

// PassiveOnly reports whether only passive classes are available.
func (p Program) PassiveOnly() bool { return p.AutomatedScanning == StanceProhibited }

// ForbidsClass reports whether class is on the program's forbidden list
// (case-insensitive).
func (p Program) ForbidsClass(class string) bool {
	class = strings.ToLower(strings.TrimSpace(class))
	if class == "" {
		return false
	}
	for _, c := range p.ForbiddenClasses {
		if strings.ToLower(strings.TrimSpace(c)) == class {
			return true
		}
	}
	return false
}

// Summary is a one-line, deterministic rendering for CLI output and the digest.
func (p Program) Summary() string {
	forbidden := append([]string(nil), p.ForbiddenClasses...)
	sort.Strings(forbidden)
	f := "none"
	if len(forbidden) > 0 {
		f = strings.Join(forbidden, ",")
	}
	return fmt.Sprintf("program %q (%s) handle=%s automated_scanning=%s max_rps=%g max_concurrent=%d forbidden=%s policy=%s@%s",
		p.Name, p.Platform, p.Handle, p.AutomatedScanning, p.MaxRPS, p.MaxConcurrent, f,
		p.NormalizedPolicyHash(), p.PolicyCapturedOn)
}

func (p Program) validate() error {
	if strings.TrimSpace(p.Name) == "" {
		return fmt.Errorf("program.name is required")
	}
	if strings.TrimSpace(p.Handle) == "" {
		return fmt.Errorf("program.handle is required (it is what the identifying header carries)")
	}
	if err := p.validatePolicy(); err != nil {
		return err
	}
	if _, err := ParseScanStance(string(p.AutomatedScanning)); err != nil {
		return fmt.Errorf("program.automated_scanning: %w", err)
	}
	if p.MaxRPS <= 0 {
		return fmt.Errorf("program.max_rps must be > 0 (an unattended run with no rate ceiling is how an account gets banned)")
	}
	if p.MaxConcurrent < 1 {
		return fmt.Errorf("program.max_concurrent must be >= 1")
	}
	// The one rule that cannot be forgotten: bounty traffic must be attributable.
	if len(p.RequiredHeaders) == 0 {
		return fmt.Errorf("program.required_headers must declare at least one identifying header (e.g. X-Bug-Bounty: <handle>); unattributable bounty traffic is indistinguishable from an attack")
	}
	for k, v := range p.RequiredHeaders {
		if strings.TrimSpace(k) == "" {
			return fmt.Errorf("program.required_headers has an empty header name")
		}
		resolved := strings.ReplaceAll(strings.TrimSpace(v), handlePlaceholder, p.Handle)
		if resolved == "" {
			return fmt.Errorf("program.required_headers[%s] resolves to an empty value", k)
		}
	}
	for _, c := range p.ForbiddenClasses {
		if strings.TrimSpace(c) == "" {
			return fmt.Errorf("program.forbidden_classes has an empty entry")
		}
	}
	return nil
}

func (p Program) validatePolicy() error {
	raw := strings.TrimSpace(p.PolicyURL)
	if raw == "" {
		return fmt.Errorf("program.policy_url is required (in bounty mode the published policy IS the authorization record)")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("program.policy_url %q must be an absolute http(s) URL", p.PolicyURL)
	}
	if h := p.NormalizedPolicyHash(); !hexHash.MatchString(h) {
		return fmt.Errorf("program.policy_hash must be a hex SHA-256 of the captured policy text (64 hex chars, optional \"sha256:\" prefix); got %q", p.PolicyHash)
	}
	captured := strings.TrimSpace(p.PolicyCapturedOn)
	if captured == "" {
		return fmt.Errorf("program.policy_captured_on is required (the policy as it read the day of the run)")
	}
	if _, err := time.Parse("2006-01-02", captured); err != nil {
		if _, err2 := time.Parse(time.RFC3339, captured); err2 != nil {
			return fmt.Errorf("program.policy_captured_on %q must be YYYY-MM-DD or RFC3339", captured)
		}
	}
	return nil
}
