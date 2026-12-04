package bountygate

import (
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/engagement"
)

func program(stance engagement.ScanStance, forbidden ...string) engagement.Program {
	return engagement.Program{
		Name:              "Example",
		Handle:            "dukotah",
		PolicyURL:         "https://example.com/policy",
		PolicyHash:        engagement.PolicyHash([]byte("policy")),
		PolicyCapturedOn:  "2026-12-03",
		AutomatedScanning: stance,
		MaxRPS:            1,
		MaxConcurrent:     2,
		RequiredHeaders:   map[string]string{"X-Bug-Bounty": "<handle>"},
		ForbiddenClasses:  forbidden,
	}
}

func TestProhibitedRefusesToStartAndAllowsOnlyPassive(t *testing.T) {
	g := New(program(engagement.StanceProhibited))
	if err := g.StartUnattended(); err == nil {
		t.Fatal("a program that prohibits automated scanning must refuse an unattended start")
	}
	if d := g.Tool("subfinder", action.CategoryRecon, action.RiskPassive); !d.Allowed {
		t.Fatalf("passive classes must remain available: %s", d.Reason)
	}
	for _, name := range []string{"httpprobe", "templatescan", "webdiscover", "nucleiscan"} {
		if d := g.Tool(name, action.CategoryScan, action.RiskMedium); d.Allowed {
			t.Fatalf("%s is not passive and must be denied under a prohibited stance", name)
		}
	}
}

func TestRestrictedAllowsOnlyTheLightBreadthClasses(t *testing.T) {
	g := New(program(engagement.StanceRestricted))
	if err := g.StartUnattended(); err != nil {
		t.Fatalf("restricted still permits an unattended run: %v", err)
	}
	for _, name := range []string{"subfinder", "httpprobe", "subtakeover", "dotgit", "secretscan", "templatescan", "webdiscover"} {
		if d := g.Tool(name, action.CategoryScan, action.RiskMedium); !d.Allowed {
			t.Fatalf("%s is a light breadth class and must be allowed: %s", name, d.Reason)
		}
	}
	for _, name := range []string{"nucleiscan", "nmapscan", "sqlmapadapter", "webinject", "dirfuzz"} {
		if d := g.Tool(name, action.CategoryScan, action.RiskMedium); d.Allowed {
			t.Fatalf("%s is heavier than the light classes and must be denied under restricted", name)
		}
	}
}

// The proof-only ceiling is the one hard ceiling the redesign keeps: it holds
// even when the program says automated scanning is fully allowed.
func TestProofOnlyCeilingHoldsUnderAnAllowedStance(t *testing.T) {
	g := New(program(engagement.StanceAllowed))
	if err := g.StartUnattended(); err != nil {
		t.Fatalf("allowed permits an unattended run: %v", err)
	}

	t.Run("data pull", func(t *testing.T) {
		for _, name := range []string{"sqliexploit", "sqlmapadapter"} {
			if d := g.Tool(name, action.CategoryExploit, action.RiskHigh); d.Allowed {
				t.Fatalf("%s pulls data past a single proving record and must be denied", name)
			}
		}
	})
	t.Run("persistence and lateral movement", func(t *testing.T) {
		for _, name := range []string{"shell", "cmdexec", "metasploit", "adpath", "smbenum", "ldapenum"} {
			if d := g.Tool(name, action.CategoryExploit, action.RiskHigh); d.Allowed {
				t.Fatalf("%s is persistence/lateral movement and must be denied", name)
			}
		}
	})
	t.Run("whole categories", func(t *testing.T) {
		for cat, label := range map[action.Category]string{
			action.CategoryPostExploit: "post-exploit",
			action.CategoryDoS:         "dos",
			action.CategoryIdentity:    "identity",
		} {
			if d := g.Tool("some-new-adapter", cat, action.RiskMedium); d.Allowed {
				t.Fatalf("category %s must be denied past the proof ceiling", label)
			}
		}
	})
	t.Run("high risk outside the breadth classes", func(t *testing.T) {
		if d := g.Tool("some-new-adapter", action.CategoryExploit, action.RiskHigh); d.Allowed {
			t.Fatal("a high-risk tool is past a minimum demonstration")
		}
		if d := g.Tool("some-new-adapter", action.CategoryScan, action.RiskMedium); !d.Allowed {
			t.Fatalf("a medium-risk scan under an allowed stance should run: %s", d.Reason)
		}
	})
	t.Run("a denial always says why", func(t *testing.T) {
		d := g.Tool("metasploit", action.CategoryExploit, action.RiskHigh)
		if d.Allowed || strings.TrimSpace(d.Reason) == "" {
			t.Fatal("an unattended run's log is the only place the reason is read; it must be set")
		}
	})
}

func TestForbiddenClassesRemoveTools(t *testing.T) {
	g := New(program(engagement.StanceAllowed, "fuzzing", "port-scanning"))
	for _, name := range []string{"dirfuzz", "ffufadapter", "gobuster", "nmapscan", "portscan", "netsweep"} {
		if d := g.Tool(name, action.CategoryScan, action.RiskMedium); d.Allowed {
			t.Fatalf("%s is covered by a forbidden class and must be denied", name)
		}
	}
	// A class naming a tool directly, and a class naming a category, both match.
	direct := New(program(engagement.StanceAllowed, "nucleiscan"))
	if d := direct.Tool("nucleiscan", action.CategoryScan, action.RiskMedium); d.Allowed {
		t.Fatal("a forbidden class naming a tool must deny it")
	}
	byCategory := New(program(engagement.StanceAllowed, "scan"))
	if d := byCategory.Tool("whatweb", action.CategoryScan, action.RiskLow); d.Allowed {
		t.Fatal("a forbidden class naming a category must deny its tools")
	}
	// An unknown class name must not silently match everything.
	unknown := New(program(engagement.StanceAllowed, "nonsense-class"))
	if d := unknown.Tool("whatweb", action.CategoryScan, action.RiskLow); !d.Allowed {
		t.Fatalf("an unrecognised class must not deny unrelated tools: %s", d.Reason)
	}
}

func TestForOnlyAppliesInBountyMode(t *testing.T) {
	if _, ok := For(nil); ok {
		t.Fatal("no engagement, no gate")
	}
	pentest := &engagement.Engagement{ID: "p1", Mode: "pentest"}
	if _, ok := For(pentest); ok {
		t.Fatal("a client pentest bought the chain; no bounty ceiling applies")
	}
	p := program(engagement.StanceAllowed)
	bountyEng := &engagement.Engagement{ID: "b1", Mode: "bounty", Program: &p}
	g, ok := For(bountyEng)
	if !ok {
		t.Fatal("a bounty engagement must produce a gate")
	}
	if g.Program().Handle != "dukotah" {
		t.Fatalf("gate carries the wrong profile: %+v", g.Program())
	}
}

func TestPermittedIsDeterministic(t *testing.T) {
	g := New(program(engagement.StanceRestricted))
	meta := map[string]ToolMeta{
		"subtakeover": {Category: action.CategoryScan, Risk: action.RiskMedium},
		"dotgit":      {Category: action.CategoryScan, Risk: action.RiskLow},
		"metasploit":  {Category: action.CategoryExploit, Risk: action.RiskHigh},
		"hydra":       {Category: action.CategoryIdentity, Risk: action.RiskHigh},
	}
	allowed, denied := g.Permitted(meta)
	if len(allowed) != 2 || allowed[0] != "dotgit" || allowed[1] != "subtakeover" {
		t.Fatalf("allowed set wrong or unsorted: %v", allowed)
	}
	if len(denied) != 2 || denied["metasploit"] == "" || denied["hydra"] == "" {
		t.Fatalf("denials must be reported with reasons: %v", denied)
	}
}
