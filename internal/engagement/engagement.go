// Package engagement models the contract with the client as data: scope, rules
// of engagement, objectives, and — required — an authorization record. tyto
// refuses to run without a valid engagement.
package engagement

import (
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// Authorization records who approved the test and how. Without it, no run. The
// optional cryptographic fields (ClientPublicKeyB64 + Grants) let a client
// authorize high-consequence actions in a tamper-evident, attributable way; see
// authorization.go.
type Authorization struct {
	AuthorizedBy     string `yaml:"authorized_by"`
	AuthorizedOn     string `yaml:"authorized_on"`
	AgreementRef     string `yaml:"agreement_ref"`
	EmergencyContact string `yaml:"emergency_contact"`
	// Mode is how high/exploit actions are authorized:
	//   "" / "client-grant" — the default: high-risk or exploit-category actions
	//     require a client-signed Ed25519 grant (ClientPublicKeyB64 + Grants).
	//   "self-attested" — the OPERATOR attests authorization (bug-bounty /
	//     self-directed testing where no client signs). High/exploit actions are
	//     permitted WITHOUT a signed grant, but ONLY for in-scope targets — the
	//     scope/risk/category/window checks all still gate. The attestation is still
	//     recorded (AuthorizedBy + AgreementRef remain required in both modes).
	Mode string `yaml:"mode"`
	// ClientPublicKeyB64 is the client's Ed25519 public key, pinned out-of-band.
	ClientPublicKeyB64 string `yaml:"client_public_key"`
	// Grants are client-signed authorizations for high/exploit actions.
	Grants []AuthGrant `yaml:"grants"`
}

// SelfAttested reports whether this engagement uses operator self-attestation
// instead of a client-signed grant. In self-attested mode the guard treats the
// authorization gate as satisfied for IN-SCOPE targets; scope is still absolute.
func (a Authorization) SelfAttested() bool {
	return a.Mode == "self-attested"
}

func (a Authorization) validate() error {
	if a.AuthorizedBy == "" {
		return fmt.Errorf("authorization.authorized_by is required")
	}
	if a.AgreementRef == "" {
		return fmt.Errorf("authorization.agreement_ref is required")
	}
	switch a.Mode {
	case "", "client-grant", "self-attested":
	default:
		return fmt.Errorf("authorization.mode %q is invalid (want \"client-grant\" or \"self-attested\")", a.Mode)
	}
	return nil
}

// Engagement is a complete, authorized testing engagement.
type Engagement struct {
	ID            string        `yaml:"id"`
	Client        string        `yaml:"client"`
	Description   string        `yaml:"description"`
	Objectives    []string      `yaml:"objectives"`
	Authorization Authorization `yaml:"authorization"`
	Scope         Scope         `yaml:"scope"`
	RoE           RoE           `yaml:"rules_of_engagement"`
	// Mode is the engagement profile: "" / "pentest" (the default: a client
	// bought depth, exploitation is authorized), "bounty" (a published program
	// wildcard; breadth, unattended, proof-only ceiling — see program.go), or
	// "ctf" (a capture-the-flag event: the published rules are the authorization
	// record, approvals are pre-cleared inside scope, and the deliverable is a
	// flag rather than a client report — see contest.go).
	Mode string `yaml:"mode"`
	// Program is the bug-bounty program profile. REQUIRED in bounty mode, where
	// it IS the authorization record, and forbidden otherwise so program rules
	// can never be carried by an engagement that does not enforce them.
	Program *Program `yaml:"program"`
	// Contest is the capture-the-flag profile. REQUIRED in ctf mode, where it IS
	// the authorization record, and forbidden otherwise — a contest profile on a
	// client engagement would read like a justification for rules nothing here
	// enforces.
	Contest *Contest `yaml:"contest"`
	// ProvisionedCredentials are client-supplied test accounts for authenticated
	// testing (fed to the login tool by the engine, scoped per target).
	ProvisionedCredentials []ProvisionedCredential `yaml:"provisioned_credentials"`
}

// Load reads and validates an engagement file.
func Load(path string) (*Engagement, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read engagement: %w", err)
	}
	var e Engagement
	if err := yaml.Unmarshal(data, &e); err != nil {
		return nil, fmt.Errorf("parse engagement: %w", err)
	}
	// ORDER MATTERS HERE, and getting it wrong is how an operator validates one
	// engagement and runs a different one.
	//
	// The mode/profile pairing is checked FIRST, on its own, so the preset can
	// trust that a ctf-mode engagement has a valid contest profile behind it.
	// Then the preset resolves into the enforced fields. Then the WHOLE
	// engagement is validated — including everything the preset just wrote.
	//
	// So the file on disk may legitimately omit max_risk, the category lists and
	// the rate limits in ctf mode (that is the friction the mode exists to
	// remove), and what the guard, the governor and `tyto engagement validate`
	// all see afterwards is one fully-resolved engagement that had to pass the
	// same validation as a hand-written one. A preset that produced something
	// validation would have rejected on disk is a bug in the preset.
	if err := e.validateMode(); err != nil {
		return nil, fmt.Errorf("invalid engagement: %w", err)
	}
	e.ApplyCTFPreset()
	if err := e.Validate(); err != nil {
		return nil, fmt.Errorf("invalid engagement: %w", err)
	}
	return &e, nil
}

// Validate checks the engagement is complete enough to act on.
func (e *Engagement) Validate() error {
	if e.ID == "" {
		return fmt.Errorf("id is required")
	}
	if e.Client == "" {
		return fmt.Errorf("client is required")
	}
	if err := e.Authorization.validate(); err != nil {
		return err
	}
	if err := e.validateMode(); err != nil {
		return err
	}
	if err := e.Scope.validate(); err != nil {
		return err
	}
	return e.RoE.validate()
}

// BountyMode reports whether this engagement runs under a bug-bounty program
// profile. Validate guarantees Program is non-nil whenever this is true.
func (e *Engagement) BountyMode() bool {
	return strings.EqualFold(strings.TrimSpace(e.Mode), "bounty")
}

// validateMode enforces the mode/profile pairing. It fails closed in both
// directions: bounty mode without a program profile has no authorization record
// at all, and a program profile outside bounty mode is a set of program rules
// nothing enforces — which is worse than not having them, because it reads like
// compliance.
func (e *Engagement) validateMode() error {
	switch strings.ToLower(strings.TrimSpace(e.Mode)) {
	case "", "pentest", "client":
		if e.Program != nil {
			return fmt.Errorf("program is only valid with mode: bounty (a program profile outside bounty mode is never enforced)")
		}
		if e.Contest != nil {
			return fmt.Errorf("contest is only valid with mode: ctf (a contest profile outside ctf mode is never enforced)")
		}
		return nil
	case "ctf":
		if e.Contest == nil {
			return fmt.Errorf("mode: ctf requires a contest profile (in ctf mode the event's published rules ARE the authorization record)")
		}
		if e.Program != nil {
			return fmt.Errorf("program is only valid with mode: bounty")
		}
		// Nobody countersigns a scope for a competition, so the authorization
		// record is the operator's attestation plus the event's rules. A client
		// grant here would be a claim no client made.
		if !e.Authorization.SelfAttested() {
			return fmt.Errorf("mode: ctf requires authorization.mode: self-attested (no client signs a capture-the-flag entry)")
		}
		return e.Contest.validate()
	case "bounty":
		if e.Program == nil {
			return fmt.Errorf("mode: bounty requires a program profile (in bounty mode the published policy IS the authorization record)")
		}
		// In bounty mode nobody countersigns a scope, so the authorization record
		// is the operator's attestation plus the pinned policy. A client-grant
		// authorization here would be a claim nobody made.
		if !e.Authorization.SelfAttested() {
			return fmt.Errorf("mode: bounty requires authorization.mode: self-attested (no client signs a bug-bounty engagement)")
		}
		return e.Program.validate()
	default:
		return fmt.Errorf("mode %q is invalid (want \"pentest\", \"bounty\" or \"ctf\")", e.Mode)
	}
}
