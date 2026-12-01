package authmatrix

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// The pure half of item G3: everything that decides WHETHER a cross-identity
// replay proved an authorization failure lives here, takes only recorded
// responses as input, and is unit-tested with no network.
//
// The discipline is response-diff, never inference. "This path is named /admin
// and a user could load it" is a guess. "Identity `bob` received byte-for-byte
// the response identity `alice` received for her own record, same status, same
// content hash" is an observation, and it is the only thing this tool reports.

// response is one recorded answer under one identity.
type response struct {
	identity string
	status   int
	body     string
	hash     string
	length   int
}

func newResponse(identity string, status int, body []byte) response {
	sum := sha256.Sum256(body)
	return response{
		identity: identity,
		status:   status,
		body:     string(body),
		hash:     hex.EncodeToString(sum[:]),
		length:   len(body),
	}
}

// kind is the authorization-failure class a diff proved.
type kind string

const (
	kindNone = kind("")
	// kindForcedBrowsing: an unauthenticated request got the authenticated
	// answer. The resource has no access control at all.
	kindForcedBrowsing = kind("forced-browsing")
	// kindBOLA: a different USER of the same privilege level got another user's
	// object. Broken object-level authorization (IDOR).
	kindBOLA = kind("bola")
	// kindBFLA: a LOWER-privileged identity got a higher-privileged identity's
	// answer for a function endpoint. Broken function-level authorization.
	kindBFLA = kind("bfla")
)

// verdict is the diff's conclusion about one (owner, replay) pair.
type verdict struct {
	Kind    kind
	Proven  bool
	Reason  string  // operator-facing; why this is or is not a finding
	Simil   float64 // body similarity, 0..1
	Identic bool    // identical content hash, the strongest form
}

// denied reports whether a status is an explicit authorization refusal.
func denied(status int) bool {
	return status == 401 || status == 403 || status == 407
}

// authErrRe spots a denial or login page served with a 200, which is how most
// sloppy apps refuse. A replay that lands on one of these is REFUTED, not
// reported.
var authErrRe = regexp.MustCompile(`(?i)(please (log|sign)[\s_-]?in|log[\s_-]?in to continue|` +
	`sign[\s_-]?in to continue|session (expired|invalid)|not (authori[sz]ed|permitted|allowed)|` +
	`unauthori[sz]ed|forbidden|access denied|permission denied|requires? (admin|elevated)|` +
	`insufficient (privileges|permissions)|authentication required|<form[^>]+login)`)

func hasAuthErrorSignature(body string) bool {
	head := body
	if len(head) > 4096 {
		head = head[:4096]
	}
	return authErrRe.MatchString(head)
}

// substantive reports whether a response is a real resource worth comparing: a
// 2xx with a body that is not a denial or a stub. Nothing can be proven by
// diffing two empty pages.
func substantive(r response) bool {
	if r.status < 200 || r.status > 299 {
		return false
	}
	if r.length < minBodyBytes {
		return false
	}
	return !hasAuthErrorSignature(r.body)
}

// objectRefRe matches an id-ish query parameter name.
var objectRefRe = regexp.MustCompile(`(?i)^(id|.*_id|.*id|uid|uuid|guid|key|ref|no|num|number|` +
	`account|acct|customer|user|tenant|org|invoice|order|record|doc|file|object)$`)

// numericSegmentRe matches a path segment that is an object id by convention.
var numericSegmentRe = regexp.MustCompile(`^([0-9]{1,12}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$`)

// objectRef returns the object reference a URL carries ("id=1001",
// "path segment 4711") and whether it has one. A horizontal (same-privilege)
// authorization failure is only reported as BOLA when the request actually
// names an object — otherwise two users seeing the same /api/products is
// correct behaviour, not a finding.
func objectRef(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	for name, vals := range u.Query() {
		if objectRefRe.MatchString(name) && len(vals) > 0 && vals[0] != "" {
			return name + "=" + vals[0], true
		}
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if numericSegmentRe.MatchString(seg) {
			return "path segment " + seg, true
		}
	}
	return "", false
}

// functionPathRe marks an endpoint that performs a privileged FUNCTION rather
// than serving an object. It is used only to label a proven vertical failure as
// BFLA; it never, on its own, causes anything to be reported.
var functionPathRe = regexp.MustCompile(`(?i)(/admin|/administrator|/manage|/management|/internal|` +
	`/staff|/console|/backoffice|/back-office|/ops|/operator|/root|/su/|/sudo|/privileged|` +
	`/users?$|/users?/|/roles?|/permissions?|/settings|/config|/audit|/reports?|/export|/billing)`)

// classify diffs a replay against the owner's response and decides what, if
// anything, was proven. owner is the identity whose own authenticated answer is
// the baseline; replay is the same request re-issued under another identity.
func classify(target string, owner, replay response, ownerPriv, replayPriv, replayAnon bool) verdict {
	sim := similarity(owner.body, replay.body)
	v := verdict{Simil: sim, Identic: owner.hash == replay.hash && owner.length > 0}

	if !substantive(owner) {
		v.Reason = fmt.Sprintf("baseline under %q is not a resource (status %d, %d bytes): nothing to diff against",
			owner.identity, owner.status, owner.length)
		return v
	}
	if denied(replay.status) {
		v.Reason = fmt.Sprintf("refuted: %q was denied (status %d)", replay.identity, replay.status)
		return v
	}
	if replay.status != owner.status {
		v.Reason = fmt.Sprintf("refuted: status differs (%s=%d, %s=%d)",
			owner.identity, owner.status, replay.identity, replay.status)
		return v
	}
	if hasAuthErrorSignature(replay.body) {
		v.Reason = fmt.Sprintf("refuted: %q got a denial/login body with status %d", replay.identity, replay.status)
		return v
	}
	if sim < simThreshold {
		v.Reason = fmt.Sprintf("refuted: %q received materially different content (%.0f%% similar) — the endpoint is "+
			"scoping its answer per identity", replay.identity, sim*100)
		return v
	}

	// A real authorization failure. Which one depends on WHO got in.
	ref, hasRef := objectRef(target)
	switch {
	case replayAnon:
		v.Kind, v.Proven = kindForcedBrowsing, true
		v.Reason = fmt.Sprintf("an UNAUTHENTICATED request received the same response as authenticated identity %q "+
			"(%.0f%% similar%s): the endpoint enforces no access control", owner.identity, sim*100, identicalNote(v.Identic))
	case hasRef && !isFunctionPath(target):
		// An endpoint that serves an OBJECT named in the request is an
		// object-level failure even when the identity that crossed the line
		// happens to be a lower role: the missing check is "does this object
		// belong to the caller", not "is the caller an admin". Labelling it
		// BFLA would send the client to fix the wrong line.
		v.Kind, v.Proven = kindBOLA, true
		v.Reason = fmt.Sprintf("identity %q received identity %q's object (%s) — %.0f%% similar%s: the endpoint "+
			"authenticates the caller but never checks that the object belongs to them",
			replay.identity, owner.identity, ref, sim*100, identicalNote(v.Identic))
	case ownerPriv && !replayPriv:
		v.Kind, v.Proven = kindBFLA, true
		v.Reason = fmt.Sprintf("lower-privileged identity %q received the same response as privileged identity %q "+
			"(%.0f%% similar%s): the function performs no role check", replay.identity, owner.identity, sim*100, identicalNote(v.Identic))
	case hasRef:
		v.Kind, v.Proven = kindBOLA, true
		v.Reason = fmt.Sprintf("identity %q received identity %q's object (%s) — %.0f%% similar%s: the endpoint "+
			"authenticates the caller but never checks that the object belongs to them",
			replay.identity, owner.identity, ref, sim*100, identicalNote(v.Identic))
	default:
		v.Reason = fmt.Sprintf("not reported: %q and %q see the same content but the request names no object and no "+
			"privilege boundary is crossed — a shared resource is not a finding", owner.identity, replay.identity)
	}
	return v
}

func identicalNote(identical bool) string {
	if identical {
		return ", identical content hash"
	}
	return ""
}

// privilegedName is the fallback role heuristic, used only when the operator
// did not say which identities are privileged. It affects the LABEL on a proven
// failure (BFLA vs BOLA), never whether one is reported.
var privilegedNameRe = regexp.MustCompile(`(?i)(^|[^a-z])(admin|administrator|root|superuser|super|staff|owner|manager|ops)([^a-z]|$)`)

// isFunctionPath reports whether a URL's PATH looks like a privileged function
// rather than an object endpoint. It only ever chooses the LABEL on a failure
// that is already proven by diff.
func isFunctionPath(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return functionPathRe.MatchString(raw)
	}
	return functionPathRe.MatchString(u.Path)
}

func looksPrivileged(name string) bool { return privilegedNameRe.MatchString(name) }

// similarity is a token-set Jaccard ratio over whitespace-normalised bodies: 1.0
// is identical content, 0.0 shares nothing. Two empty bodies are 1.0 by
// definition but never reach here, because substantive() rejects them.
func similarity(a, b string) float64 {
	if a == b {
		return 1
	}
	ta, tb := tokenSet(a), tokenSet(b)
	if len(ta) == 0 && len(tb) == 0 {
		return 1
	}
	if len(ta) == 0 || len(tb) == 0 {
		return 0
	}
	inter := 0
	for t := range ta {
		if tb[t] {
			inter++
		}
	}
	union := len(ta) + len(tb) - inter
	if union == 0 {
		return 1
	}
	return float64(inter) / float64(union)
}

var wsRe = regexp.MustCompile(`\s+`)

func tokenSet(s string) map[string]bool {
	out := map[string]bool{}
	for _, t := range strings.Fields(wsRe.ReplaceAllString(s, " ")) {
		if len(t) > 48 {
			t = t[:48]
		}
		out[t] = true
	}
	return out
}

// excerpt returns a short, single-line slice of a body for evidence. Response
// bodies here are a client's data, so only a bounded head is ever quoted.
func excerpt(body string, n int) string {
	s := wsRe.ReplaceAllString(strings.TrimSpace(body), " ")
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
