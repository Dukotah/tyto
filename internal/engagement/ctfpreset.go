package engagement

import (
	"fmt"
	"strings"
	"time"
)

// THE CTF PRESET — and the most important thing about it is what it is NOT.
//
// It is not a new path through the guard. Every relaxation below is written into
// fields the guard ALREADY reads and already tests: the category allowlist, the
// risk ceiling, the rate limits, and the always_allow policy list. The guard
// code is untouched by this file, which means ctf mode adds no new bypass
// surface — it configures the existing one, in a way that is recorded in the
// engagement, validated at load, and printed in every report.
//
// That distinction is the whole design. A mode that reached into the guard with
// `if ctf { skip }` would be a backdoor with a friendly name. A mode that
// resolves to an engagement an operator could have written by hand is a preset.
//
// SCOPE IS NOT IN THE LIST. always_allow has never been able to widen scope —
// an out-of-scope target is still denied with the same deny code, and
// TestAlwaysAllowNeverWidensEnforcement covers it. At a competition that
// boundary is the one that keeps you out of the scoreboard, the event's
// infrastructure and other teams' boxes, which is the difference between
// playing and being disqualified.
//
// DoS IS NOT IN THE LIST EITHER. It stays forbidden, for the same reason it is
// forbidden on an engagement.

// ctfMaxRPS and ctfMaxConcurrent are the relaxed rate limits. The defaults exist
// to protect a client's production service; a challenge container has nobody to
// protect. They are still FINITE, because an event's infrastructure is shared
// and a flood is how one competitor degrades everyone's game.
const (
	ctfMaxRPS        = 50.0
	ctfMaxConcurrent = 8
)

// ctfAlwaysAllowTools are the tools whose approval prompt ctf mode pre-clears.
//
// It is an explicit list rather than a wildcard, and that is deliberate: a
// listing decision should always name the thing it is about, which is the same
// reason PolicyEntry.Tool has no wildcard. A tool missing from this list is not
// blocked — it simply still asks, which is the correct default for anything
// nobody has thought about yet.
var ctfAlwaysAllowTools = []string{
	// Arbitrary command execution in the contained backend. This is the one that
	// matters most at a competition: it is how an operator reaches pwntools,
	// gdb, a decompiler, a solver script, or anything else tyto has no adapter
	// for. Without it, ctf mode would still be asking permission for every
	// single step of a reverse-engineering challenge.
	"kali",
	// Proven exploitation and post-exploitation on a challenge host.
	"cmdexec", "sqliexploit", "shellsession",
	// Credentialed work: a challenge's login is a target, not a client's.
	"login", "defaultcreds", "hydra",
	// The heavier scanners, which ask on a client engagement because they are
	// loud rather than because they are dangerous.
	"nucleiscan", "sqlmap", "metasploit", "ffuf", "dirfuzz", "gobuster",
	"webinject", "ssti", "oobcheck",
}

// ApplyCTFPreset resolves ctf mode into the enforced fields, in place, without
// overwriting anything the operator set deliberately.
//
// It is called at load time, after validation, so what the guard sees is a fully
// resolved engagement and `tyto engagement validate` prints the real numbers
// rather than the pre-preset ones. Every field is only filled when the operator
// left it empty: the preset is a floor to stand on, never a decision that
// overrides a human's.
func (e *Engagement) ApplyCTFPreset() {
	if e == nil || !e.CTFMode() {
		return
	}
	if strings.TrimSpace(e.RoE.MaxRisk) == "" {
		e.RoE.MaxRisk = "high"
	}
	if len(e.RoE.AllowedCategories) == 0 {
		// Everything the arsenal has, minus denial of service.
		e.RoE.AllowedCategories = []string{"recon", "scan", "exploit", "post-exploit", "identity"}
	}
	if len(e.RoE.ForbiddenCategories) == 0 {
		e.RoE.ForbiddenCategories = []string{"dos"}
	} else {
		// dos is forbidden in ctf mode whatever else the operator listed. An
		// event's infrastructure is shared, and taking it down is how one
		// competitor ends everybody's game.
		has := false
		for _, c := range e.RoE.ForbiddenCategories {
			if strings.EqualFold(strings.TrimSpace(c), "dos") {
				has = true
			}
		}
		if !has {
			e.RoE.ForbiddenCategories = append(e.RoE.ForbiddenCategories, "dos")
		}
	}
	if e.RoE.MaxRPS == 0 {
		e.RoE.MaxRPS = ctfMaxRPS
	}
	if e.RoE.MaxConcurrent == 0 {
		e.RoE.MaxConcurrent = ctfMaxConcurrent
	}
	// Pre-clear the approval prompt for the tools a competition actually needs,
	// at high risk, for anything ALREADY IN SCOPE. Entries the operator wrote
	// themselves are kept and never duplicated.
	have := map[string]bool{}
	for _, p := range e.RoE.AlwaysAllow {
		have[strings.ToLower(strings.TrimSpace(p.Tool))] = true
	}
	// The provenance on a preset entry is the operator's own attestation: in ctf
	// mode that attestation IS the authorization record, so the entry points at
	// it rather than inventing a second authority.
	by := strings.TrimSpace(e.Authorization.AuthorizedBy)
	if by == "" {
		by = "operator"
	}
	by += " (ctf mode preset)"
	at := presetTime(e.Authorization.AuthorizedOn)
	for _, name := range ctfAlwaysAllowTools {
		if have[name] {
			continue
		}
		e.RoE.AlwaysAllow = append(e.RoE.AlwaysAllow, PolicyEntry{
			Tool:    name,
			MaxRisk: "high",
			By:      by,
			At:      at,
			Reason: fmt.Sprintf("ctf mode (%s): approval pre-cleared INSIDE SCOPE — a "+
				"competition has no human awake to clear a prompt, and the target is a "+
				"disposable challenge host. Scope, the dos prohibition, the audit log and "+
				"the evidence contract are unchanged.", e.Contest.Event),
		})
	}
}

// presetTime dates a preset entry from the engagement's own authorization date,
// so a loaded engagement is byte-identical run to run. It falls back to now only
// when the date is unusable, which validation already refuses.
func presetTime(authorizedOn string) time.Time {
	if t, err := time.Parse("2006-01-02", strings.TrimSpace(authorizedOn)); err == nil {
		return t.UTC()
	}
	return time.Now().UTC()
}

// CTFNotice is the line a ctf-mode run prints on startup and writes into the
// audit head. An operator should never be unsure which mode they are in.
func (e *Engagement) CTFNotice() string {
	if e == nil || !e.CTFMode() {
		return ""
	}
	return fmt.Sprintf("CTF MODE — %s. Approvals are pre-cleared inside scope up to high risk; "+
		"scope, the dos prohibition, the audit log and the evidence contract are NOT relaxed. "+
		"This run cannot produce a client deliverable.", e.Contest.Summary())
}
