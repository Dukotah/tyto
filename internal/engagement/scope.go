package engagement

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// TargetType enumerates the kinds of scope entries.
type TargetType string

const (
	TargetCIDR   TargetType = "cidr"
	TargetIP     TargetType = "ip"
	TargetDomain TargetType = "domain"
	TargetURL    TargetType = "url"
)

// Target is a single in-scope or out-of-scope entry.
type Target struct {
	Type  TargetType `yaml:"type"`
	Value string     `yaml:"value"`
}

func (t Target) validate() error {
	if t.Value == "" {
		return fmt.Errorf("target value is empty")
	}
	switch t.Type {
	case TargetCIDR:
		if _, _, err := net.ParseCIDR(t.Value); err != nil {
			return fmt.Errorf("invalid cidr %q: %w", t.Value, err)
		}
	case TargetIP:
		if net.ParseIP(t.Value) == nil {
			return fmt.Errorf("invalid ip %q", t.Value)
		}
	case TargetDomain, TargetURL:
		// permissive — any non-empty string
	default:
		return fmt.Errorf("unknown target type %q", t.Type)
	}
	return nil
}

// matches reports whether the given target string falls under this entry.
func (t Target) matches(target string) bool {
	switch t.Type {
	case TargetURL:
		return urlInScope(t.Value, target)
	case TargetCIDR:
		_, ipnet, err := net.ParseCIDR(t.Value)
		if err != nil {
			return false
		}
		ip := net.ParseIP(hostOf(target))
		return ip != nil && ipnet.Contains(ip)
	case TargetIP:
		return hostOf(target) == t.Value
	case TargetDomain:
		h := hostOf(target)
		return h == t.Value || strings.HasSuffix(h, "."+t.Value)
	default:
		return false
	}
}

// Scope is the set of things you may and may not touch.
type Scope struct {
	InScope    []Target `yaml:"in_scope"`
	OutOfScope []Target `yaml:"out_of_scope"`
}

// Contains reports whether a target string is in scope. Out-of-scope always
// beats in-scope: if any out-of-scope entry matches, the answer is no.
func (s Scope) Contains(target string) bool {
	for _, t := range s.OutOfScope {
		if t.matches(target) {
			return false
		}
	}
	for _, t := range s.InScope {
		if t.matches(target) {
			return true
		}
	}
	return false
}

func (s Scope) validate() error {
	if len(s.InScope) == 0 {
		return fmt.Errorf("scope: at least one in_scope target is required")
	}
	for _, t := range s.InScope {
		if err := t.validate(); err != nil {
			return fmt.Errorf("scope.in_scope: %w", err)
		}
	}
	for _, t := range s.OutOfScope {
		if err := t.validate(); err != nil {
			return fmt.Errorf("scope.out_of_scope: %w", err)
		}
	}
	return nil
}

// urlInScope reports whether target falls under the scope URL: same host (and
// port, if the scope specifies one) and a path at or below the scope path,
// segment-aware. This replaces a naive strings.HasPrefix, which suffered
// prefix-confusion — e.g. it let "https://app.example.com.evil.com/" match a
// scope of "https://app.example.com/", and "/app-admin" match a scope path of
// "/app". The target may be a bare host[:port][/path] without a scheme.
func urlInScope(scope, target string) bool {
	su, err := url.Parse(scope)
	if err != nil || su.Hostname() == "" {
		return false
	}
	t := target
	if !strings.Contains(t, "://") {
		t = "//" + t // let url.Parse read a bare host[:port][/path] as authority
	}
	tu, err := url.Parse(t)
	if err != nil || tu.Hostname() == "" {
		return strings.EqualFold(hostOf(target), su.Hostname())
	}
	if !strings.EqualFold(tu.Hostname(), su.Hostname()) {
		return false
	}
	if su.Port() != "" && su.Port() != tu.Port() {
		return false
	}
	return pathUnder(su.EscapedPath(), tu.EscapedPath())
}

// pathUnder reports whether targetPath is at or below scopePath, comparing whole
// path segments (so "/app" covers "/app" and "/app/x" but not "/app-admin").
func pathUnder(scopePath, targetPath string) bool {
	sp := strings.Trim(scopePath, "/")
	tp := strings.Trim(targetPath, "/")
	if sp == "" {
		return true // scope is the whole host
	}
	return tp == sp || strings.HasPrefix(tp, sp+"/")
}

// hostOf extracts the bare host from a target that may be a URL or host:port.
//
// It must agree with net/url's Hostname(), which urlInScope uses, because two
// host parsers that disagree is a scope bypass: whichever one is more generous
// decides what gets tested. That is not hypothetical — this function used to
// keep the userinfo, so with in_scope "domain acme.example" and an explicit
// out_of_scope carve-out for "legacy.acme.example", the target
// "acme.example@legacy.acme.example" resolved to the host
// "acme.example@legacy.acme.example": it still ended in ".acme.example" so the
// broad in-scope entry matched, while the carve-out's suffix test wanted a "."
// where the "@" sat, so the exclusion missed. One character of prefix defeated
// an explicit client exclusion, in exactly the "all of X except these hosts"
// shape that most real exclusion lists take.
func hostOf(target string) string {
	t := target
	if i := strings.Index(t, "://"); i >= 0 {
		t = t[i+3:]
	}
	if i := strings.IndexAny(t, "/?#"); i >= 0 {
		t = t[:i]
	}
	// Drop any userinfo. Split at the LAST "@", as net/url does, so a "@" in
	// the userinfo cannot shift the host. Done before SplitHostPort, because a
	// ":" in a userinfo password would otherwise be read as the port separator.
	if i := strings.LastIndex(t, "@"); i >= 0 {
		t = t[i+1:]
	}
	if h, _, err := net.SplitHostPort(t); err == nil {
		t = h
	}
	return t
}
