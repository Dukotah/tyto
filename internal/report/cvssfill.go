package report

import (
	"net"
	"net/url"
	"strings"

	"github.com/dukotah/tyto/internal/cvss"
	"github.com/dukotah/tyto/internal/engagement"
	"github.com/dukotah/tyto/internal/state"
)

// ── H3: a vector on every finding ────────────────────────────────────────────
//
// Before this, a report carried a CVSS vector only where an adapter happened to
// write one — two findings out of seventy-one on the lab — so severity shipped
// as an adjective and the quality scorer's CVSS dimension scored zero almost
// everywhere. assessFinding closes that by always producing a parseable vector,
// and by labelling where it came from so a client can tell an observation from
// a class-level default. See internal/cvss/classify.go for the judgement calls.

// assessFinding resolves a finding's CVSS assessment, applying the engagement
// context. The returned vector is never empty.
func assessFinding(f state.Finding, cctx cvss.Context) cvss.Assessment {
	a := cvss.Classify(f.Tool, f.Title, f.Severity.String(), f.CVSS)
	return cctx.Apply(a)
}

// engagementCVSSContext derives the deployment facts that change what a vector
// means from the engagement file itself. Only facts that are DERIVABLE count: a
// context metric nobody can check is a guess wearing a precise format.
//
// InternalOnly is true when every in-scope target resolves to a private,
// loopback or link-local address. That is checkable from the scope, and it is
// exactly the condition CVSS v3.1 calls Adjacent rather than Network.
func engagementCVSSContext(eng *engagement.Engagement) cvss.Context {
	if eng == nil {
		return cvss.Context{}
	}
	targets := eng.Scope.InScope
	if len(targets) == 0 {
		return cvss.Context{}
	}
	for _, t := range targets {
		if !isPrivateTarget(t) {
			return cvss.Context{}
		}
	}
	return cvss.Context{InternalOnly: true}
}

// isPrivateTarget reports whether a scope entry can only be reached from inside
// a network. A hostname is NOT treated as private: resolving it here would make
// a report depend on DNS at render time, and an unresolvable name must not be
// silently credited as internal.
func isPrivateTarget(t engagement.Target) bool {
	host := strings.TrimSpace(t.Value)
	switch t.Type {
	case engagement.TargetURL:
		u, err := url.Parse(host)
		if err != nil || u.Host == "" {
			return false
		}
		host = u.Hostname()
	case engagement.TargetCIDR:
		_, netw, err := net.ParseCIDR(host)
		if err != nil {
			return false
		}
		return isPrivateIP(netw.IP)
	case engagement.TargetDomain:
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return isPrivateIP(ip)
}

func isPrivateIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
}
