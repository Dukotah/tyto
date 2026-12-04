package engagement

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validProgram() *Program {
	return &Program{
		Platform:          "hackerone",
		Name:              "Example",
		Handle:            "dukotah",
		PolicyURL:         "https://example.com/security/policy",
		PolicyHash:        PolicyHash([]byte("the policy text")),
		PolicyCapturedOn:  "2026-12-03",
		AutomatedScanning: StanceRestricted,
		MaxRPS:            1,
		MaxConcurrent:     2,
		RequiredHeaders:   map[string]string{"X-Bug-Bounty": "<handle>"},
		ForbiddenClasses:  []string{"dos"},
	}
}

func bountyEngagement(p *Program) *Engagement {
	return &Engagement{
		ID:     "b1",
		Client: "self-directed",
		Mode:   "bounty",
		Authorization: Authorization{
			Mode:         "self-attested",
			AuthorizedBy: "operator",
			AgreementRef: "program policy",
		},
		Scope:   Scope{InScope: []Target{{Type: "domain", Value: "example.com"}}},
		RoE:     RoE{MaxRisk: "medium"},
		Program: p,
	}
}

func TestPolicyHashIsPinnable(t *testing.T) {
	p := validProgram()
	if !p.MatchesPolicy([]byte("the policy text")) {
		t.Fatal("pinned hash must match the text it was computed from")
	}
	if p.MatchesPolicy([]byte("the policy text, rewritten")) {
		t.Fatal("a rewritten policy must NOT match the pinned hash")
	}
	// A "sha256:"-prefixed pin is the same pin.
	p.PolicyHash = "sha256:" + strings.ToUpper(PolicyHash([]byte("the policy text")))
	if !p.MatchesPolicy([]byte("the policy text")) {
		t.Fatal("prefixed/upper-case pin must normalize")
	}
}

func TestProgramHeadersResolveHandle(t *testing.T) {
	p := validProgram()
	got := p.Headers()
	if got["X-Bug-Bounty"] != "dukotah" {
		t.Fatalf("handle placeholder not substituted: %v", got)
	}
}

func TestProgramValidateRejectsMalformedProfiles(t *testing.T) {
	cases := map[string]func(p *Program){
		"no name":            func(p *Program) { p.Name = "" },
		"no handle":          func(p *Program) { p.Handle = "" },
		"no policy url":      func(p *Program) { p.PolicyURL = "" },
		"relative policy":    func(p *Program) { p.PolicyURL = "/policy" },
		"no policy hash":     func(p *Program) { p.PolicyHash = "" },
		"short policy hash":  func(p *Program) { p.PolicyHash = "abc123" },
		"no capture date":    func(p *Program) { p.PolicyCapturedOn = "" },
		"bad capture date":   func(p *Program) { p.PolicyCapturedOn = "last tuesday" },
		"bad stance":         func(p *Program) { p.AutomatedScanning = "maybe" },
		"no stance":          func(p *Program) { p.AutomatedScanning = "" },
		"zero rps":           func(p *Program) { p.MaxRPS = 0 },
		"negative rps":       func(p *Program) { p.MaxRPS = -1 },
		"zero concurrency":   func(p *Program) { p.MaxConcurrent = 0 },
		"no headers":         func(p *Program) { p.RequiredHeaders = nil },
		"empty headers":      func(p *Program) { p.RequiredHeaders = map[string]string{} },
		"empty header name":  func(p *Program) { p.RequiredHeaders = map[string]string{"": "x"} },
		"empty header value": func(p *Program) { p.RequiredHeaders = map[string]string{"X-Bug-Bounty": ""} },
		"empty class":        func(p *Program) { p.ForbiddenClasses = []string{" "} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p := validProgram()
			mutate(p)
			if err := p.validate(); err == nil {
				t.Fatalf("%s: expected a validation error, got none", name)
			}
		})
	}
}

// The header rule is the one that must never silently pass: a bounty run with no
// identifying header is unattributable traffic.
func TestBountyModeWithoutHeadersFailsToLoad(t *testing.T) {
	p := validProgram()
	p.RequiredHeaders = nil
	err := bountyEngagement(p).Validate()
	if err == nil {
		t.Fatal("bounty mode with no required_headers must fail validation")
	}
	if !strings.Contains(err.Error(), "required_headers") {
		t.Fatalf("error should name required_headers, got %v", err)
	}
}

func TestEngagementModePairing(t *testing.T) {
	t.Run("bounty without program", func(t *testing.T) {
		e := bountyEngagement(nil)
		if err := e.Validate(); err == nil {
			t.Fatal("bounty mode with no program profile must fail")
		}
	})
	t.Run("program without bounty mode", func(t *testing.T) {
		e := bountyEngagement(validProgram())
		e.Mode = ""
		if err := e.Validate(); err == nil {
			t.Fatal("a program profile outside bounty mode must fail (nothing would enforce it)")
		}
	})
	t.Run("bounty needs self-attested authorization", func(t *testing.T) {
		e := bountyEngagement(validProgram())
		e.Authorization.Mode = "client-grant"
		if err := e.Validate(); err == nil {
			t.Fatal("bounty mode must require self-attested authorization")
		}
	})
	t.Run("unknown mode", func(t *testing.T) {
		e := bountyEngagement(nil)
		e.Mode = "freestyle"
		if err := e.Validate(); err == nil {
			t.Fatal("an unknown mode must fail closed")
		}
	})
	t.Run("valid bounty engagement", func(t *testing.T) {
		e := bountyEngagement(validProgram())
		if err := e.Validate(); err != nil {
			t.Fatalf("valid bounty engagement rejected: %v", err)
		}
		if !e.BountyMode() {
			t.Fatal("BountyMode should be true")
		}
	})
	t.Run("pentest default stays valid", func(t *testing.T) {
		e := bountyEngagement(nil)
		e.Mode = ""
		e.Authorization.Mode = ""
		if err := e.Validate(); err != nil {
			t.Fatalf("a plain pentest engagement must still validate: %v", err)
		}
		if e.BountyMode() {
			t.Fatal("BountyMode should be false")
		}
	})
}

func TestStanceHelpers(t *testing.T) {
	p := validProgram()
	p.AutomatedScanning = StanceProhibited
	if p.Unattended() || !p.PassiveOnly() || p.LightOnly() {
		t.Fatal("prohibited: no unattended run, passive only")
	}
	p.AutomatedScanning = StanceRestricted
	if !p.Unattended() || !p.LightOnly() || p.PassiveOnly() {
		t.Fatal("restricted: unattended ok, light classes only")
	}
	p.AutomatedScanning = StanceAllowed
	if !p.Unattended() || p.LightOnly() || p.PassiveOnly() {
		t.Fatal("allowed: unattended ok, no class restriction")
	}
	if !p.ForbidsClass("DOS") || p.ForbidsClass("injection") || p.ForbidsClass("") {
		t.Fatalf("ForbidsClass is case-insensitive over the declared list")
	}
}

// The template must validate, or the one worked example in the tree is a trap.
func TestBountyTemplateLoadsAfterFillIn(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "configs", "bounty-program.example.yaml"))
	if err != nil {
		t.Fatalf("the bounty example profile must be in the repo: %v", err)
	}
	filled := string(raw)
	for placeholder, value := range map[string]string{
		"<64 hex chars>":              PolicyHash([]byte("captured policy text")),
		"<YYYY-MM-DD>":                "2026-12-03",
		"<example.com>":               "example.com",
		"<excluded.example.com>":      "excluded.example.com",
		"<your-handle>":               "dukotah",
		"<program name>":              "Example Program",
		"<hackerone|bugcrowd|direct>": "hackerone",
		"<your name>":                 "Operator",
		"<your email>":                "operator@example.com",
		"<program>":                   "example.com",
	} {
		filled = strings.ReplaceAll(filled, placeholder, value)
	}
	path := filepath.Join(t.TempDir(), "filled.yaml")
	if err := os.WriteFile(path, []byte(filled), 0o600); err != nil {
		t.Fatal(err)
	}
	eng, err := Load(path)
	if err != nil {
		t.Fatalf("filled-in template must load: %v", err)
	}
	if !eng.BountyMode() || eng.Program == nil {
		t.Fatal("template must produce a bounty engagement with a program profile")
	}
	if eng.Program.Headers()["X-Bug-Bounty"] != "dukotah" {
		t.Fatalf("template marker header unresolved: %v", eng.Program.Headers())
	}
}
