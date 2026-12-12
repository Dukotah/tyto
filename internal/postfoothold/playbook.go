// Package postfoothold is the BOUNDED local-recon playbook that runs on a
// foothold the run has already proven (armada item F4).
//
// WHY A PACKAGE AND NOT A LOOP
// ----------------------------
// "Enumerate the box" is the single easiest thing in this codebase to turn into
// a liability. A shell plus a planner plus no budget is an unbounded command
// loop on a client's host, and the operator is the one who has to explain it
// afterwards. So the playbook is a DECLARED, FINITE list of probes with hard
// caps, written down here where a reviewer can read the whole of it in one
// screen, rather than a question the planner gets to answer at run time.
//
// What is bounded, and by what:
//
//   - the PROBES are a fixed list (Playbook()). Nothing appends to it at run
//     time except the derived probes below, and those are capped too.
//   - exactly ONE level of derivation. A probe may be built from a value an
//     earlier probe captured (the working directory, a filename in it), and a
//     derived probe may NOT derive another. There is no recursion and therefore
//     no depth to bound.
//   - Budget caps the probe count, the bytes kept per probe, the total bytes,
//     the per-probe timeout and the wall clock for the whole playbook. Every
//     one of them is enforced in Run and every one of them has a test.
//   - a derived value is SANITISED before it is ever part of a command. Target
//     output is untrusted input (docs/PRECISION.md, and the quarantine rule in
//     CLAUDE.md): a path that is not a plain absolute path, or a filename that
//     is not a plain filename, is DROPPED and recorded as dropped. It never
//     reaches a shell.
//
// WHAT IT CLAIMS
// --------------
// Nothing it did not read. The playbook reports what the far end printed, as
// findings, assets and credentials — and in particular a network neighbour it
// learns about is recorded as an ASSET and a "lateral target identified"
// finding. It is NOT a crossed boundary: the playbook never contacts it. F5 is
// the item that crosses, and conflating the two is exactly how a chain depth
// becomes a lie.
//
// This package speaks no network and holds no guard logic. It is handed an Exec
// closure by the adapter (internal/tool/builtin/postenum), which is the thing
// the Scope Guard, the approval gate and the audit log sit in front of.
package postfoothold

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Phase is one of the four questions F4 asks of a foothold. An operator can
// narrow the playbook to a subset; the order here is the order they run in.
type Phase string

const (
	// PhaseUsers: who am I, who else is on the box, what may I do.
	PhaseUsers Phase = "users"
	// PhaseServices: what is running and what is listening.
	PhaseServices Phase = "services"
	// PhaseCreds: credential material sitting on disk.
	PhaseCreds Phase = "creds"
	// PhaseNeighbours: what other hosts this one talks to.
	PhaseNeighbours Phase = "neighbours"
)

// Phases returns every phase in run order. Callers derive their totals from
// this rather than writing the count down twice.
func Phases() []Phase {
	return []Phase{PhaseUsers, PhaseServices, PhaseCreds, PhaseNeighbours}
}

// ParsePhases resolves a comma-separated phase list. An empty string means
// every phase. An unknown name is an error rather than a silent omission: a
// typo that quietly enumerates less than the operator asked for is worse than a
// refusal, because the gap is invisible in the report.
func ParsePhases(s string) ([]Phase, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Phases(), nil
	}
	known := map[string]Phase{}
	for _, p := range Phases() {
		known[string(p)] = p
	}
	seen := map[Phase]bool{}
	var out []Phase
	for _, part := range strings.Split(s, ",") {
		n := strings.ToLower(strings.TrimSpace(part))
		if n == "" {
			continue
		}
		p, ok := known[n]
		if !ok {
			names := make([]string, 0, len(known))
			for _, q := range Phases() {
				names = append(names, string(q))
			}
			return nil, fmt.Errorf("unknown post-foothold phase %q (have: %s)",
				part, strings.Join(names, ", "))
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return Phases(), nil
	}
	// Run order is the declared order, not the order the operator typed.
	sort.SliceStable(out, func(i, j int) bool {
		return phaseRank(out[i]) < phaseRank(out[j])
	})
	return out, nil
}

func phaseRank(p Phase) int {
	for i, q := range Phases() {
		if q == p {
			return i
		}
	}
	return len(Phases())
}

// Probe is one command the playbook may run. Every probe here is READ-ONLY on
// the target: it reads identity, policy, process and config state and writes
// nothing. That is not a convention — IsReadOnly over this list is asserted by
// a test, because the whole claim "enumeration, not action" rests on it.
type Probe struct {
	// ID is stable and is what the report and the transcript key on.
	ID string
	// Phase groups the probe.
	Phase Phase
	// Command is the literal command for a base probe. A derived probe's
	// command carries exactly one placeholder: ${cwd} or ${file}.
	Command string
	// Why is the operator-facing reason, so a transcript reads as a method and
	// not as a pile of commands.
	Why string
	// Derived marks a probe whose command needs a value captured earlier. A
	// derived probe may never produce another derived probe.
	Derived bool
}

// playbook is THE list. Adding a probe here is the only way to widen what F4
// does, which is the point: the widening shows up in a diff.
var playbook = []Probe{
	// ---- users -----------------------------------------------------------
	{ID: "identity", Phase: PhaseUsers, Command: "id",
		Why: "the uid/gid/groups the foothold actually runs as, from the host itself rather than from what the injection point looked like"},
	{ID: "whoami", Phase: PhaseUsers, Command: "whoami",
		Why: "the account name, which is what a later credential-reuse attempt would be spent on"},
	{ID: "local-users", Phase: PhaseUsers, Command: "cat /etc/passwd",
		Why: "the other accounts on the host: service accounts are where a reused password lands"},
	{ID: "sudo-policy", Phase: PhaseUsers, Command: "sudo -n -l",
		Why: "ask the host which binaries this user may run as root instead of guessing a known misconfiguration. -n so a password prompt cannot hang the session"},

	// ---- services --------------------------------------------------------
	{ID: "kernel", Phase: PhaseServices, Command: "uname -a",
		Why: "kernel and architecture, the denominator for any local exploit question"},
	{ID: "listeners", Phase: PhaseServices, Command: "ss -ltn 2>/dev/null || netstat -ltn 2>/dev/null",
		Why: "what this host listens on, including the services that are bound to localhost and therefore invisible from outside"},
	{ID: "processes", Phase: PhaseServices, Command: "ps -eo user,pid,args 2>/dev/null",
		Why: "what is running and as whom; a secret on a command line is a classic and is visible to every local user"},

	// ---- creds-on-disk ---------------------------------------------------
	{ID: "cwd", Phase: PhaseCreds, Command: "pwd",
		Why: "anchor the file hunt on where the foothold actually sits, rather than on a directory this playbook guessed"},
	{ID: "cwd-list", Phase: PhaseCreds, Command: "ls -a ${cwd}", Derived: true,
		Why: "list the application directory the foothold is in, so the files read next are files the host said are there"},
	{ID: "cred-file", Phase: PhaseCreds, Command: "cat ${file}", Derived: true,
		Why: "read a file whose NAME says it carries configuration or credential material; the name came from the listing above, not from this playbook"},

	// ---- network neighbours ---------------------------------------------
	{ID: "hosts-file", Phase: PhaseNeighbours, Command: "cat /etc/hosts",
		Why: "statically mapped names are the hosts this one was built to talk to"},
	{ID: "neighbour-cache", Phase: PhaseNeighbours, Command: "ip neigh 2>/dev/null || arp -an 2>/dev/null",
		Why: "the addresses this host has actually spoken to recently"},
	{ID: "resolver", Phase: PhaseNeighbours, Command: "cat /etc/resolv.conf",
		Why: "the resolver and search domain name the internal namespace this host belongs to"},
}

// Playbook returns the declared probes, filtered to the given phases. The
// returned slice is a copy, so a caller cannot mutate the playbook.
func Playbook(phases ...Phase) []Probe {
	want := map[Phase]bool{}
	if len(phases) == 0 {
		for _, p := range Phases() {
			want[p] = true
		}
	} else {
		for _, p := range phases {
			want[p] = true
		}
	}
	out := make([]Probe, 0, len(playbook))
	for _, p := range playbook {
		if want[p.Phase] {
			out = append(out, p)
		}
	}
	return out
}

// Budget is the hard ceiling on one playbook run. Zero values take the defaults
// below; a negative value is an error rather than "unlimited" — there is no way
// to ask this package for an unbounded run, which is deliberate.
type Budget struct {
	// MaxProbes caps how many commands run in total, derived ones included.
	MaxProbes int
	// MaxCredFiles caps how many files the creds phase reads.
	MaxCredFiles int
	// MaxOutputBytes caps what is KEPT per probe. Output past it is truncated
	// and marked, never silently cut.
	MaxOutputBytes int
	// MaxTotalBytes caps the kept output across the whole run.
	MaxTotalBytes int
	// ProbeTimeout bounds one command.
	ProbeTimeout time.Duration
	// TotalTimeout bounds the whole playbook.
	TotalTimeout time.Duration
}

// Default budget values. They are generous enough for a real host and small
// enough that a run cannot become an incident: 16 commands, 64 KiB, one minute.
const (
	DefaultMaxProbes      = 16
	DefaultMaxCredFiles   = 3
	DefaultMaxOutputBytes = 8 << 10
	DefaultMaxTotalBytes  = 64 << 10
	DefaultProbeTimeout   = 10 * time.Second
	DefaultTotalTimeout   = 60 * time.Second
)

// Normalize fills the zero values with the defaults and rejects a negative one.
func (b Budget) Normalize() (Budget, error) {
	if b.MaxProbes < 0 || b.MaxCredFiles < 0 || b.MaxOutputBytes < 0 ||
		b.MaxTotalBytes < 0 || b.ProbeTimeout < 0 || b.TotalTimeout < 0 {
		return b, fmt.Errorf("postfoothold: a negative budget is not an unlimited budget")
	}
	if b.MaxProbes == 0 {
		b.MaxProbes = DefaultMaxProbes
	}
	if b.MaxCredFiles == 0 {
		b.MaxCredFiles = DefaultMaxCredFiles
	}
	if b.MaxOutputBytes == 0 {
		b.MaxOutputBytes = DefaultMaxOutputBytes
	}
	if b.MaxTotalBytes == 0 {
		b.MaxTotalBytes = DefaultMaxTotalBytes
	}
	if b.ProbeTimeout == 0 {
		b.ProbeTimeout = DefaultProbeTimeout
	}
	if b.TotalTimeout == 0 {
		b.TotalTimeout = DefaultTotalTimeout
	}
	return b, nil
}

// ---- sanitising values that came from the target -------------------------

// safePath is a plain absolute path: no spaces, no shell metacharacters, no
// quoting, no traversal. A value that does not match this NEVER becomes part of
// a command.
var safePath = regexp.MustCompile(`^/[A-Za-z0-9._/-]{0,127}$`)

// safeName is a plain filename, as it would appear in a directory listing.
var safeName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// SafeAbsPath reports whether p may be substituted into a command. It is the
// single gate for target-supplied paths, and it fails closed.
func SafeAbsPath(p string) bool {
	p = strings.TrimSpace(p)
	if !safePath.MatchString(p) {
		return false
	}
	// "/.." and "/a/../b" are rejected outright. The playbook has no use for
	// traversal, and a path that needs it is a path that came from somewhere
	// other than a pwd.
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return false
		}
	}
	return true
}

// SafeFileName reports whether a listing entry may be substituted into a
// command. "." and ".." are rejected: they are directories, not files, and
// reading them proves nothing.
func SafeFileName(n string) bool {
	n = strings.TrimSpace(n)
	if n == "." || n == ".." {
		return false
	}
	return safeName.MatchString(n)
}

// ---- the playbook's own read-only guarantee ------------------------------
//
// shell.IsReadOnly is the right predicate for tyto's OWN host toolbox, but it
// deliberately excludes `sudo` and rejects any redirection, so it refuses the
// enumeration commands a foothold playbook must run (`sudo -n -l`, `ss -ltn
// 2>/dev/null`, `ps`, `ip neigh`). Those are read-only on the TARGET, so the
// playbook carries its own, equally conservative predicate: a leading binary
// from an enumeration allowlist, stderr redirection permitted, everything that
// can write or execute refused. A test asserts every probe passes it and that
// inserting a write is caught.

// readOnlyBins is the enumeration allowlist. Every one only reads: identity,
// policy, process, socket, neighbour and file state.
var readOnlyBins = map[string]bool{
	"id": true, "whoami": true, "uname": true, "pwd": true, "hostname": true,
	"cat": true, "ls": true, "head": true, "tail": true, "stat": true,
	"ss": true, "netstat": true, "ps": true, "ip": true, "arp": true,
	"getent": true, "env": true, "printenv": true,
	// F6 (privesc.go) needs two more readers: a bounded setuid search and the
	// file-capability dump. `find` is only a reader while it has no action
	// predicate, which findReadsOnly checks below.
	"find": true, "getcap": true,
	// sudo is allowed ONLY to LIST policy (`sudo -l`); isReadOnlyProbe checks
	// that below. sudo running any command is refused.
	"sudo": true,
}

// isReadOnlyProbe reports whether a command is confined to read-only
// enumeration. It fails closed: anything it does not positively recognise is
// refused. This is the playbook's half of the "enumeration, not action" claim.
func isReadOnlyProbe(cmd string) bool {
	c := strings.TrimSpace(cmd)
	if c == "" {
		return false
	}
	// Constructs that smuggle execution or writes regardless of the binary.
	for _, bad := range []string{"$(", "`", "<(", ">(", ">>", "${"} {
		if strings.Contains(c, bad) {
			return false
		}
	}
	norm := c
	for _, sep := range []string{"&&", "||", ";", "|"} {
		norm = strings.ReplaceAll(norm, sep, "\x00")
	}
	for _, seg := range strings.Split(norm, "\x00") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		// Stderr redirection to the bit bucket or to stdout is read-only; any
		// OTHER redirection writes a file and is refused.
		seg = strings.TrimSpace(reStderrRedir.ReplaceAllString(seg, " "))
		if strings.ContainsAny(seg, "><") {
			return false
		}
		if strings.Contains(seg, "&") { // leftover & = backgrounding
			return false
		}
		fields := strings.Fields(seg)
		if len(fields) == 0 {
			return false
		}
		bin := fields[0]
		if i := strings.LastIndex(bin, "/"); i >= 0 {
			bin = bin[i+1:]
		}
		if !readOnlyBins[bin] {
			return false
		}
		if bin == "sudo" && !sudoListsOnly(fields[1:]) {
			return false
		}
		if bin == "find" && !findReadsOnly(fields[1:]) {
			return false
		}
	}
	return true
}

var reStderrRedir = regexp.MustCompile(`2>(?:&1|&2|/dev/null)`)

// findReadsOnly reports whether a `find` invocation is confined to reading.
// find is a reader until it is given an ACTION predicate, at which point it is
// an execution primitive: `find / -exec sh -c ... ;` is a shell, not a search.
// The refused list is explicit and this fails closed on anything resembling one.
func findReadsOnly(args []string) bool {
	for _, a := range args {
		switch strings.ToLower(a) {
		case "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint",
			"-fprint0", "-fprintf", "-fls":
			return false
		}
	}
	return true
}

// sudoListsOnly reports whether a sudo invocation only LISTS policy: every
// argument is a flag, and -l (or --list) is present. `sudo <command>` is
// refused — this playbook reports the policy, it does not use it (F6 does).
func sudoListsOnly(args []string) bool {
	lists := false
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			return false // a bare token is a command for sudo to run
		}
		if a == "-l" || a == "--list" {
			lists = true
		}
	}
	return lists
}

// credFileNames are the basenames whose NAME says "configuration or credential
// material". Matching on the name is the whole rule: the playbook does not read
// a file to find out whether it is interesting, because that would make the
// file budget meaningless.
var credFileExact = []string{
	".env", ".netrc", ".pgpass", ".my.cnf", ".htpasswd", ".npmrc",
	"credentials", "db.ini", "database.ini", "config.ini", "settings.py",
	"id_rsa", "id_ed25519", "wp-config.php", "web.config",
}

var credFileSuffix = []string{".env", ".ini", ".pem", ".key", ".kdbx", ".jks", ".p12"}

var credFileContains = []string{"secret", "credential", "passwd", "password", "token"}

// LooksLikeCredFile reports whether a listing entry's NAME is worth one of the
// run's few file reads.
func LooksLikeCredFile(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return false
	}
	for _, e := range credFileExact {
		if n == e {
			return true
		}
	}
	for _, s := range credFileSuffix {
		if strings.HasSuffix(n, s) && len(n) > len(s) {
			return true
		}
	}
	for _, c := range credFileContains {
		if strings.Contains(n, c) {
			return true
		}
	}
	return false
}
