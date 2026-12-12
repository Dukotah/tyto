package postfoothold

// Turning probe output into typed facts.
//
// THE RULE THIS FILE OBEYS. Everything here is a statement about what the far
// end PRINTED. A probe's output is untrusted input, so it is parsed into typed
// values and nothing else is inferred from it:
//
//   - a uid line is an identity, not a privilege claim;
//   - a NOPASSWD row is a DISCLOSED sudo policy, not a root shell. F6 is the
//     item that exploits it, and this playbook deliberately stops at "the host
//     said this";
//   - an address in a config file is a lateral TARGET, not a crossed boundary.
//     The playbook never contacts it. F5 crosses.
//
// And a value whose NAME says "path to a secret" is not a secret: the test for
// that is audit.IsSecretName, shared with the audit record, the approval queue
// and the HTTP archive, so this does not become a fourth list that drifts from
// the other three (CLAUDE.md, "Secrets are redacted by NAME at three
// boundaries").

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	// uid=1001(svc-deploy) gid=1001(svc-deploy) groups=...
	reIdentity = regexp.MustCompile(`uid=([0-9]+)\(([A-Za-z0-9._-]+)\)`)
	// "    (ALL) NOPASSWD: /usr/bin/tar"
	reNoPasswd = regexp.MustCompile(`(?i)NOPASSWD:[ \t]*([^\s,]+)`)
	// an /etc/passwd row
	rePasswdRow = regexp.MustCompile(`^([A-Za-z0-9._-]+):[^:]*:([0-9]+):([0-9]+):[^:]*:([^:]*):(.*)$`)
	// a listening socket, as ss and netstat both render it
	reListen = regexp.MustCompile(`(?i)\bLISTEN\b`)
	// KEY=value and key = value, as env files and ini files write them
	reAssign = regexp.MustCompile(`^[ \t]*([A-Za-z_][A-Za-z0-9_.-]*)[ \t]*=[ \t]*(.*?)[ \t]*$`)
	// a bare IPv4, optionally with a port
	reIPv4 = regexp.MustCompile(`\b((?:[0-9]{1,3}\.){3}[0-9]{1,3})(?::([0-9]{1,5}))?\b`)
	// a URL, which is where a config file usually names its peer
	reURL = regexp.MustCompile(`\b[a-zA-Z][a-zA-Z0-9+.-]*://([A-Za-z0-9._-]+|\[[0-9A-Fa-f:]+\])(?::([0-9]{1,5}))?`)
)

// Identity is who the foothold runs as, from the host's own answer.
type Identity struct {
	UID  string
	User string
}

// ParseIdentity reads the first uid=N(name) in the output.
func ParseIdentity(out string) (Identity, bool) {
	m := reIdentity.FindStringSubmatch(out)
	if m == nil {
		return Identity{}, false
	}
	return Identity{UID: m[1], User: m[2]}, true
}

// ParseSudoBinaries returns the binaries a NOPASSWD row named, deduped and
// sorted. It reports the POLICY — not that the policy was used.
func ParseSudoBinaries(out string) []string {
	seen := map[string]bool{}
	var bins []string
	for _, m := range reNoPasswd.FindAllStringSubmatch(out, -1) {
		b := strings.TrimSpace(m[1])
		if b == "" || seen[b] {
			continue
		}
		seen[b] = true
		bins = append(bins, b)
	}
	sort.Strings(bins)
	return bins
}

// LocalUser is one row of /etc/passwd worth reporting.
type LocalUser struct {
	Name  string
	UID   int
	Home  string
	Shell string
}

// Interactive reports whether the account has a login shell. A service account
// with /usr/sbin/nologin is a different kind of target from one with /bin/bash,
// and flattening the two loses the only thing the row was useful for.
func (u LocalUser) Interactive() bool {
	s := strings.ToLower(strings.TrimSpace(u.Shell))
	switch {
	case s == "", strings.HasSuffix(s, "/nologin"), strings.HasSuffix(s, "/false"),
		strings.HasSuffix(s, "/sync"), strings.HasSuffix(s, "/shutdown"):
		return false
	}
	return true
}

// ParseLocalUsers reads an /etc/passwd dump.
func ParseLocalUsers(out string) []LocalUser {
	var users []LocalUser
	for _, line := range strings.Split(out, "\n") {
		m := rePasswdRow.FindStringSubmatch(strings.TrimRight(line, "\r"))
		if m == nil {
			continue
		}
		uid, err := strconv.Atoi(m[2])
		if err != nil {
			continue
		}
		users = append(users, LocalUser{Name: m[1], UID: uid, Home: m[4], Shell: m[5]})
	}
	return users
}

// Endpoint is an address, with an optional port, that output named.
type Endpoint struct {
	Host string
	Port int
}

// String renders host or host:port.
func (e Endpoint) String() string {
	if e.Port == 0 {
		return e.Host
	}
	return net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
}

// ParseListeners reads the LISTEN rows out of ss/netstat output and returns the
// local addresses they are bound to.
func ParseListeners(out string) []Endpoint {
	var eps []Endpoint
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		if !reListen.MatchString(line) {
			continue
		}
		for _, e := range addressesIn(line) {
			if e.Port == 0 || seen[e.String()] {
				continue
			}
			seen[e.String()] = true
			eps = append(eps, e)
		}
	}
	sort.Slice(eps, func(i, j int) bool { return eps[i].String() < eps[j].String() })
	return eps
}

// Assignment is one KEY=value the output carried, with the verdict on whether
// its NAME says the value is a secret.
type Assignment struct {
	Key    string
	Value  string
	Secret bool
}

// ParseAssignments reads env-file and ini-file assignments. `secret` is decided
// by name via audit.IsSecretName (see the file header): a *_FILE or *_PATH name
// is a LOCATION and is deliberately not treated as a secret, which is why the
// playbook reports it as a file of interest rather than as a recovered
// credential it does not actually hold.
func ParseAssignments(out string, isSecretName func(string) bool) []Assignment {
	var as []Assignment
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") ||
			strings.HasPrefix(t, "[") {
			continue
		}
		m := reAssign.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		key := m[1]
		val := strings.Trim(strings.TrimSpace(m[2]), `"'`)
		if val == "" {
			continue
		}
		secret := false
		if isSecretName != nil {
			secret = isSecretName(key)
		}
		// A value that is plainly a filesystem path is a location whatever its
		// key is called. Calling it a recovered credential would be a claim
		// about something never read.
		if secret && strings.HasPrefix(val, "/") && !strings.ContainsAny(val, " \t") {
			secret = false
		}
		as = append(as, Assignment{Key: key, Value: val, Secret: secret})
	}
	return as
}

// addressesIn pulls every address (URL host or bare IPv4, with port when
// present) out of a line of output.
func addressesIn(s string) []Endpoint {
	var eps []Endpoint
	add := func(host, port string) {
		host = strings.Trim(strings.TrimSpace(host), "[]")
		if host == "" {
			return
		}
		p := 0
		if port != "" {
			n, err := strconv.Atoi(port)
			if err != nil || n <= 0 || n > 65535 {
				return
			}
			p = n
		}
		eps = append(eps, Endpoint{Host: host, Port: p})
	}
	for _, m := range reURL.FindAllStringSubmatch(s, -1) {
		add(m[1], m[2])
	}
	for _, m := range reIPv4.FindAllStringSubmatch(s, -1) {
		if net.ParseIP(m[1]) == nil {
			continue
		}
		add(m[1], m[2])
	}
	return eps
}

// Neighbour is another host this one named, with where it was named.
type Neighbour struct {
	Endpoint Endpoint
	// Source is the probe id whose output disclosed it.
	Source string
	// Context is the literal line it came from, so the operator can see the
	// claim's basis rather than take the parse on trust.
	Context string
}

// unroutable are addresses that name "here" or "anything", never a peer.
func unroutable(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	return false
}

// ParseNeighbours finds the OTHER hosts an output names. selfHosts are the
// addresses of the host the playbook is already standing on; they are excluded,
// because "I can reach myself" is not a lateral target.
//
// Deliberately conservative about what it will call a neighbour: a syntactic
// address in output the host printed. It is reported as IDENTIFIED. Whether it
// answers is a question only contacting it can settle, and contacting it is not
// this item's job.
func ParseNeighbours(probeID, out string, selfHosts map[string]bool) []Neighbour {
	var ns []Neighbour
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		for _, e := range addressesIn(line) {
			ip := net.ParseIP(e.Host)
			if ip != nil && unroutable(ip) {
				continue
			}
			if selfHosts[strings.ToLower(e.Host)] {
				continue
			}
			k := e.String()
			if seen[k] {
				continue
			}
			seen[k] = true
			ns = append(ns, Neighbour{Endpoint: e, Source: probeID,
				Context: strings.TrimSpace(line)})
		}
	}
	return ns
}

// ListingEntries returns the filenames in an `ls` dump that are safe to
// substitute into a command AND whose name says they carry credential or
// configuration material. Everything else is dropped — including, on purpose,
// a name that merely looks interesting but is not a plain filename.
//
// It returns the kept names and the dropped-as-unsafe ones, because a dropped
// name is a fact the report should carry: it is the playbook refusing to put
// target-chosen text into a shell, and silently discarding it would make that
// refusal invisible.
func ListingEntries(out string, max int) (keep, unsafe []string) {
	fields := strings.FieldsFunc(out, func(r rune) bool {
		return r == '\n' || r == '\r' || r == '\t' || r == ' '
	})
	seen := map[string]bool{}
	var cands []string
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f == "" || f == "." || f == ".." || seen[f] {
			continue
		}
		seen[f] = true
		if !LooksLikeCredFile(f) {
			continue
		}
		if !SafeFileName(f) {
			unsafe = append(unsafe, f)
			continue
		}
		cands = append(cands, f)
	}
	sort.Strings(cands)
	sort.Strings(unsafe)
	if max > 0 && len(cands) > max {
		cands = cands[:max]
	}
	return cands, unsafe
}

// JoinPath joins a sanitised directory and a sanitised filename. Both halves
// have already passed their gate; this only normalises the slash.
func JoinPath(dir, name string) string {
	return strings.TrimRight(dir, "/") + "/" + name
}

// firstLine is the one-line form of an output, for a finding's title.
func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	return s
}

// truncate caps a string for a finding's evidence field.
func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// plural renders "1 thing" / "2 things" without a second format string.
func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}
