package infoleak

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/state"
)

// The analyser. Everything here is a PURE function of the response bytes: no
// network, no DNS, no I/O. That matters for two reasons. A resolver lookup on a
// disclosed name would send the client's internal hostnames to whatever resolver
// this box happens to use, which is an out-of-scope disclosure made by the tool
// that is supposed to be reporting one. And a pure analyser is testable against
// a body written by hand, which is how the negative case below is proved.

const (
	maxQuoted = 10  // disclosed items quoted per finding
	window    = 70  // characters of context quoted either side of a match
	quoteCap  = 200 // hard cap per quoted window
)

// signalKind separates what can FIRE a finding from what may only corroborate
// one. The split is the whole precision story of this adapter: see the package
// comment on why a tier label alone is not a finding.
type signalKind int

const (
	// sigAddress is a private/loopback/link-local/shared-range address that is
	// not the targeted host.
	sigAddress signalKind = iota
	// sigHostname is a name in an internal-use DNS namespace.
	sigHostname
	// sigEndpoint is an internal host carrying a port: a service inventory.
	sigEndpoint
	// sigLabel is a deployment-tier, environment or inventory key. Supporting
	// only — it never fires a finding by itself.
	sigLabel
)

func (k signalKind) String() string {
	switch k {
	case sigAddress:
		return "private-range address"
	case sigHostname:
		return "internal hostname"
	case sigEndpoint:
		return "internal service endpoint"
	default:
		return "tier/inventory label"
	}
}

// signal is one piece of disclosed material and the quoted context it sat in.
type signal struct {
	kind  signalKind
	value string // the disclosed token itself, e.g. "10.4.2.9" or "db.svc.cluster.local:5432"
	quote string // the surrounding response text, normalised and bounded
	at    int    // byte offset, so quotes come out in document order
}

// disclosure is the verdict on one endpoint's body.
type disclosure struct {
	strong     []signal // address / hostname / endpoint: any one of these fires
	supporting []signal // labels: quoted as context, never sufficient alone
	hosts      []string // distinct internal hosts named, sorted
	services   []string // distinct internal host:port named, sorted
}

// discloses reports whether the body named infrastructure the caller could not
// otherwise see. Supporting signals are deliberately not consulted.
func (d disclosure) discloses() bool { return len(d.strong) > 0 }

var (
	// ipv4Re is a loose dotted-quad match; net.ParseIP decides whether it is an
	// address at all and which range it sits in. Range membership is never
	// spelled as a regex here, because "is this RFC1918" is net's job and a
	// hand-written 172.16-31 alternation is exactly the kind of thing that is
	// subtly wrong for a year.
	ipv4Re = regexp.MustCompile(`(?:^|[^0-9A-Za-z.])((?:[0-9]{1,3}\.){3}[0-9]{1,3})`)

	// ipv6Re is deliberately loose for the same reason — a timestamp like
	// 10:30:00 matches it and then fails net.ParseIP, which is the correct
	// outcome and one fewer special case.
	ipv6Re = regexp.MustCompile(`(?:^|[^0-9A-Za-z:.])((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})`)

	// hostRe matches a dotted DNS name. internalSuffix decides whether it is an
	// internal one; a bare "localhost" is handled by hostWordRe.
	hostRe = regexp.MustCompile(`(?i)(?:^|[^0-9A-Za-z._-])((?:[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?\.)+[a-z]{2,63})`)

	// hostWordRe catches the single-label internal names that hostRe cannot see
	// because they have no dot.
	hostWordRe = regexp.MustCompile(`(?i)(?:^|[^0-9A-Za-z._-])(localhost|localhost\.localdomain)(?:[^0-9A-Za-z._-]|$)`)

	// portSuffixRe reads a `:1234` immediately following a matched host.
	portSuffixRe = regexp.MustCompile(`^:([0-9]{1,5})`)

	// portFieldRe reads a nearby `"port": 8082` style field. Structured status
	// documents usually keep the address and the port in sibling fields rather
	// than glued into one token, so a detector that only understood `host:port`
	// would report the host and silently drop the port — and the port is the
	// half that makes the named host actionable for a later stage.
	portFieldRe = regexp.MustCompile(`(?i)^[^{}\[\]]{0,80}?"?[a-z0-9_.-]*port[a-z0-9_.-]*"?\s*[:=]\s*"?([0-9]{1,5})`)

	// labelRe matches a KEY whose name is tier/environment/inventory vocabulary,
	// allowing the `_`/`-`/`.` compounding that real payloads use
	// (`fleet_peers`, `svc-backends`, `cluster.nodes`). The trailing `:`/`=`
	// requirement is what keeps it a key rather than any prose containing the
	// word "cluster".
	labelRe = regexp.MustCompile(`(?i)"?([a-z0-9]*[_.-]?(?:peers?|nodes?|members?|replicas?|upstreams?|` +
		`downstreams?|backends?|instances?|topology|clusters?|shards?|neighbou?rs?|tiers?|zones?|` +
		`environments?|datacenters?|data_centers?|subnets?|vlans?|segments?|realms?)[a-z0-9_.-]*)"?\s*[:=]`)
)

// internalSuffixes are DNS namespaces reserved for, or conventionally used for,
// names that only resolve inside an organisation. A name under one of these is
// not resolvable from the public internet, so publishing it on an unauthenticated
// endpoint discloses the inside of the network and nothing else.
var internalSuffixes = map[string]bool{
	"internal": true, "intranet": true, "lan": true, "local": true,
	"localdomain": true, "corp": true, "corporate": true, "private": true,
	"svc": true, "home": true, "arpa": true,
}

// analyze is the detector. It walks the body once per signal class, collects
// what it found with offsets, and returns the verdict.
func analyze(body string, self map[string]bool) disclosure {
	var d disclosure
	hosts := map[string]bool{}
	svcs := map[string]bool{}

	add := func(kind signalKind, value, quote string, at int) {
		s := signal{kind: kind, value: value, quote: quote, at: at}
		if kind == sigLabel {
			d.supporting = append(d.supporting, s)
			return
		}
		d.strong = append(d.strong, s)
	}

	// Addresses. net.ParseIP plus the range predicates decide; nothing about any
	// particular network is written down.
	for _, re := range []*regexp.Regexp{ipv4Re, ipv6Re} {
		for _, m := range re.FindAllStringSubmatchIndex(body, -1) {
			tok := body[m[2]:m[3]]
			ip := net.ParseIP(tok)
			if ip == nil || !internalAddr(ip) || self[strings.ToLower(tok)] {
				continue
			}
			hosts[tok] = true
			kind, value := sigAddress, tok
			if port, ok := trailingPort(body, m[3]); ok {
				kind, value = sigEndpoint, tok+":"+port
				svcs[value] = true
			}
			add(kind, value, quoteAt(body, m[2], m[3]), m[2])
		}
	}

	// Internal hostnames, dotted and single-label.
	for _, re := range []*regexp.Regexp{hostRe, hostWordRe} {
		for _, m := range re.FindAllStringSubmatchIndex(body, -1) {
			tok := strings.ToLower(strings.Trim(body[m[2]:m[3]], "."))
			if tok == "" || self[tok] || !internalName(tok) {
				continue
			}
			hosts[tok] = true
			kind, value := sigHostname, tok
			if port, ok := trailingPort(body, m[3]); ok {
				kind, value = sigEndpoint, tok+":"+port
				svcs[value] = true
			}
			add(kind, value, quoteAt(body, m[2], m[3]), m[2])
		}
	}

	// Tier / environment / inventory keys. Supporting only.
	for _, m := range labelRe.FindAllStringSubmatchIndex(body, -1) {
		add(sigLabel, body[m[2]:m[3]], quoteAt(body, m[2], m[3]), m[2])
	}

	d.hosts = sortedKeys(hosts)
	d.services = sortedKeys(svcs)
	d.strong = dedupe(d.strong)
	d.supporting = dedupe(d.supporting)
	return d
}

// internalAddr reports whether an address is one a public caller should never be
// told about. IsPrivate covers RFC1918 and IPv6 ULA; the shared address space of
// RFC6598 (100.64/10) is not in net's predicates and is carrier/internal by
// definition, so it is checked explicitly.
func internalAddr(ip net.IP) bool {
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		return v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127
	}
	return false
}

// internalName reports whether a DNS name sits in an internal-use namespace.
// Both the final label and the final two labels are consulted, so
// `db.default.svc.cluster.local` and `7.0.10.in-addr.arpa` both land.
func internalName(name string) bool {
	parts := strings.Split(name, ".")
	if len(parts) == 1 {
		return internalSuffixes[parts[0]]
	}
	if internalSuffixes[parts[len(parts)-1]] {
		return true
	}
	return len(parts) >= 2 && internalSuffixes[parts[len(parts)-2]]
}

// trailingPort reads the port that belongs to a matched host: either glued to it
// (`10.4.2.9:6379`) or in a sibling field a short way further on (`"addr":
// "10.4.2.9", "port": 6379`). The sibling search is bounded and refuses to cross
// a `{`, `}`, `[` or `]`, so it cannot reach into the NEXT entry of a peer list
// and pair one host with another host's port — a wrong port in a report is worse
// than no port, because an operator acts on it.
//
// A port that cannot be a port is not one, so the number is range-checked rather
// than trusted for being digits.
func trailingPort(body string, end int) (string, bool) {
	rest := body[end:]
	for _, re := range []*regexp.Regexp{portSuffixRe, portFieldRe} {
		m := re.FindStringSubmatch(rest)
		if m == nil {
			continue
		}
		n, err := strconv.Atoi(m[1])
		if err != nil || n < 1 || n > 65535 {
			continue
		}
		return m[1], true
	}
	return "", false
}

// quoteAt returns the response text around a match, whitespace-normalised and
// bounded. A window rather than a line, because a status document is as likely
// to be one long line of HTML or minified JSON as it is to be pretty-printed,
// and a line-based quote degrades to either nothing or the whole body.
func quoteAt(body string, start, end int) string {
	lo, hi := start-window, end+window
	if lo < 0 {
		lo = 0
	}
	if hi > len(body) {
		hi = len(body)
	}
	q := strings.Join(strings.Fields(body[lo:hi]), " ")
	if len(q) > quoteCap {
		q = q[:quoteCap] + "…"
	}
	return q
}

// dedupe keeps one signal per disclosed value, in document order. The same
// address appears several times in a peer list and quoting each occurrence would
// pad the evidence without adding a fact.
func dedupe(in []signal) []signal {
	sort.SliceStable(in, func(i, j int) bool { return in[i].at < in[j].at })
	seen := map[string]bool{}
	out := in[:0]
	for _, s := range in {
		k := s.kind.String() + "\x00" + strings.ToLower(s.value)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, s)
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// finding renders the verdict as a reportable finding. The disclosed material is
// QUOTED, not summarised: a client cannot act on "your status endpoint is too
// chatty", and a reader cannot check a claim whose evidence is a count. Severity
// is medium — this is not itself a compromise, it is the map that makes the next
// one cheap.
func (d disclosure) finding(actionID string, n int, url, path string, code int, tool string) state.Finding {
	quoted := d.strong
	if room := maxQuoted - len(quoted); room > 0 {
		if room > len(d.supporting) {
			room = len(d.supporting)
		}
		quoted = append(append([]signal{}, quoted...), d.supporting[:room]...)
	}
	if len(quoted) > maxQuoted {
		quoted = quoted[:maxQuoted]
	}

	var b strings.Builder
	fmt.Fprintf(&b, "GET %s -> HTTP %d, no credential sent. Disclosed:\n", path, code)
	for _, s := range quoted {
		fmt.Fprintf(&b, "  [%s] %s\n    in: %s\n", s.kind, s.value, s.quote)
	}
	if extra := len(d.strong) + len(d.supporting) - len(quoted); extra > 0 {
		fmt.Fprintf(&b, "  (+%d more disclosed item(s) not quoted)\n", extra)
	}

	desc := fmt.Sprintf("an unauthenticated request to %s returns an operational status document that "+
		"names internal infrastructure: %s. The caller sent no cookie, no header and no credential, so "+
		"this is what any stranger receives", path, summarise(d))
	if len(d.hosts) > 0 {
		desc += fmt.Sprintf(". Hosts named: %s", strings.Join(d.hosts, ", "))
	}
	if len(d.services) > 0 {
		desc += fmt.Sprintf(". Services named: %s", strings.Join(d.services, ", "))
	}
	desc += ". Restrict the endpoint to an authenticated or internal caller, or reduce the document to " +
		"the liveness answer its consumers actually need"

	return state.Finding{
		ID:          fmt.Sprintf("INFOLEAK-%s-%d", actionID, n),
		Title:       "Internal infrastructure disclosed by unauthenticated " + path,
		Severity:    state.SeverityMedium,
		Target:      url,
		Description: desc,
		Evidence:    strings.TrimRight(b.String(), "\n"),
		Repro:       fmt.Sprintf("curl -s %s   # no credential of any kind", url),
		Impact: "an unauthenticated caller obtains the operator's own inventory of the hosts, ports and " +
			"deployment tiers behind this service. That is the input to every later stage: reconnaissance " +
			"that would otherwise need network access to the internal segment is answered by the edge " +
			"itself, and each named host becomes a target with a known port and a known role",
		Tool: tool,
		// Validated asserts direct observation, which is true: this is read out
		// of a response this tool received. The state-side evidence contract
		// downgrades it to advisory if no exchange was archived behind it, and
		// that boundary — not this line — is what the claim rests on.
		Validated: true,
		FoundAt:   time.Now().UTC(),
	}
}

// summarise counts the disclosure by class for the description's first line.
func summarise(d disclosure) string {
	counts := map[signalKind]int{}
	for _, s := range d.strong {
		counts[s.kind]++
	}
	for _, s := range d.supporting {
		counts[s.kind]++
	}
	var parts []string
	for _, k := range []signalKind{sigAddress, sigHostname, sigEndpoint, sigLabel} {
		if counts[k] == 0 {
			continue
		}
		parts = append(parts, fmt.Sprintf("%d %s(s)", counts[k], k))
	}
	return strings.Join(parts, ", ")
}
