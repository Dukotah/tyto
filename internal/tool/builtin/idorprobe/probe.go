package idorprobe

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// The pure half of the object-id enumerator. Everything that decides WHETHER an
// enumerated id proved a broken ownership check lives here, takes only recorded
// responses as input, and is unit-tested with no network.
//
// The discipline is the same one authmatrix uses, moved from identities onto
// object ids: refute by default. A probed id is a finding only when the server
// answered it with a substantive 200 whose content is materially DIFFERENT from
// the caller's own record. A 403, a 404, a not-found body, the caller's own
// record returned again, or an unrelated page are each recorded as refutations
// and counted, because "we tried 20 ids and 19 were correctly refused" is the
// half of the result the client needs in order to believe the one that was not.

// response is one recorded answer for one object id.
type response struct {
	id     string
	status int
	body   string
	hash   string
	length int
}

func newResponse(id string, status int, body []byte) response {
	sum := sha256.Sum256(body)
	return response{
		id:     id,
		status: status,
		body:   string(body),
		hash:   hex.EncodeToString(sum[:]),
		length: len(body),
	}
}

const (
	// minBodyBytes is the floor below which a body proves nothing either way.
	minBodyBytes = 24
	// sameObjectSim is the similarity at or ABOVE which a probed id is treated
	// as the caller's own record served again (or the same stub): not a finding.
	sameObjectSim = 0.80
	// unrelatedSim is the similarity BELOW which the probed body is too
	// different to be a sibling record of the same kind — an unrelated page, an
	// error template the signature regex missed, a redirect body. Refuted,
	// because a sibling record of the baseline shares its structure.
	unrelatedSim = 0.08
	// defaultProbes is how many adjacent ids are tried per endpoint. Tens, not
	// thousands: this is a proof of a missing check, not a data-exfil sweep.
	defaultProbes = 20
	// maxProbes caps what the `ids` param may ask for.
	maxProbes = 40
	// maxCandidates bounds how many endpoints are enumerated per action.
	maxCandidates = 5
)

// outcome is what one probed id proved.
type outcome string

const (
	// outcomeDistinct is the only outcome that is a finding: a substantive 200
	// carrying someone else's record.
	outcomeDistinct = outcome("distinct-record")
	// outcomeRefused: the server said no (status, denial/not-found body, or a
	// body too small to be a record).
	outcomeRefused = outcome("refused")
	// outcomeSame: the id returned the caller's own record again, so the id is
	// not a second object and nothing crossed a boundary.
	outcomeSame = outcome("same-record")
	// outcomeUnrelated: a 200 whose content shares nothing with the baseline, so
	// it is not a sibling record of the same type.
	outcomeUnrelated = outcome("unrelated-content")
)

// probe is one enumerated id and the verdict on it.
type probe struct {
	id      string
	status  int
	length  int
	hash    string
	sim     float64
	outcome outcome
	reason  string
	excerpt string
	// ownerDiff names the ownership-bearing fields whose values differ from the
	// baseline record ("tenant", "contact"). It is the field that proves the
	// data belonged to someone else, which is what a report needs.
	ownerDiff []fieldDiff
}

func (p probe) proven() bool { return p.outcome == outcomeDistinct }

type fieldDiff struct {
	field string
	base  string
	probe string
}

func (d fieldDiff) String() string {
	return fmt.Sprintf("%s %q -> %q", d.field, d.base, d.probe)
}

// denialRe matches a denial / not-found / login body. A probed id whose body
// matches it is a REFUTATION: the server refused, which is correct behaviour.
var denialRe = regexp.MustCompile(`(?i)(not[\s_-]?found|no such|does not exist|doesn't exist|` +
	`forbidden|unauthori[sz]ed|access denied|permission denied|not[\s_-]?(authori[sz]ed|permitted|allowed)|` +
	`invalid (id|identifier|object|record|request|token)|authentication required|session (expired|invalid)|` +
	`please (log|sign)[\s_-]?in|sign[\s_-]?in to continue|<form[^>]+login)`)

func hasDenialSignature(body string) bool {
	head := body
	if len(head) > 4096 {
		head = head[:4096]
	}
	return denialRe.MatchString(head)
}

// denied reports whether a status is an explicit refusal of the probed id.
func denied(status int) bool {
	if status == 200 {
		return false
	}
	// Anything that is not a plain 200 is the server declining to serve this id
	// as a record: 3xx to a login, 400 bad id, 401/403 denied, 404 absent, 5xx.
	return true
}

// substantive reports whether a recorded answer is a real record worth diffing.
func substantive(r response) bool {
	if r.status != 200 {
		return false
	}
	if len(strings.TrimSpace(r.body)) < minBodyBytes {
		return false
	}
	return !hasDenialSignature(r.body)
}

// classify decides what one probed id proved against the caller's own record.
// baseline is the response for the id the caller actually holds.
func classify(baseline, got response) probe {
	p := probe{id: got.id, status: got.status, length: got.length, hash: got.hash,
		excerpt: excerpt(got.body, 480)}
	p.sim = similarity(baseline.body, got.body)

	switch {
	case denied(got.status):
		p.outcome, p.reason = outcomeRefused,
			fmt.Sprintf("refused: status %d", got.status)
	case len(strings.TrimSpace(got.body)) < minBodyBytes:
		p.outcome, p.reason = outcomeRefused,
			fmt.Sprintf("refused: 200 with a %d-byte body, not a record", got.length)
	case hasDenialSignature(got.body):
		p.outcome, p.reason = outcomeRefused,
			"refused: 200 carrying a not-found/denial body"
	case got.hash == baseline.hash:
		p.outcome, p.reason = outcomeSame,
			"not a finding: byte-identical to the caller's own record"
	case p.sim >= sameObjectSim:
		p.outcome, p.reason = outcomeSame,
			fmt.Sprintf("not a finding: %.0f%% similar to the caller's own record — the same object, or a template with no second record behind it", p.sim*100)
	case p.sim < unrelatedSim:
		p.outcome, p.reason = outcomeUnrelated,
			fmt.Sprintf("not a finding: only %.0f%% similar to the baseline record — unrelated content, not a sibling object", p.sim*100)
	default:
		p.outcome = outcomeDistinct
		p.ownerDiff = ownershipDiff(baseline.body, got.body)
		p.reason = fmt.Sprintf("status 200 with content %.0f%% similar to the baseline record: a DIFFERENT object of the same kind", p.sim*100)
		if len(p.ownerDiff) > 0 {
			p.reason += ", and its ownership fields name a different party"
		}
	}
	return p
}

// ownershipFieldRe pulls the fields that say WHOSE a record is out of a JSON or
// HTML body. It is used only to strengthen and explain a finding the response
// diff already proved; it never, on its own, causes anything to be reported.
var ownershipFieldRe = regexp.MustCompile(`(?i)"?\b(tenant|tenant_?id|owner|owner_?name|email|` +
	`account|account_?name|customer|customer_?name|user|user_?name|login|org|organi[sz]ation|` +
	`company|client|contact|holder|subscriber)"?\s*[:=]\s*"?([^",}\]\n<]{1,96})`)

// ownershipFields extracts field -> value for the ownership-bearing keys in a
// body, lowercasing the key and trimming the value.
func ownershipFields(body string) map[string]string {
	head := body
	if len(head) > 8192 {
		head = head[:8192]
	}
	out := map[string]string{}
	for _, m := range ownershipFieldRe.FindAllStringSubmatch(head, 64) {
		k := strings.ToLower(strings.TrimSpace(m[1]))
		v := strings.TrimSpace(strings.Trim(m[2], `"' `))
		if v == "" || out[k] != "" {
			continue
		}
		out[k] = v
	}
	return out
}

// ownershipDiff names the ownership fields present in BOTH records with
// different values — the "this row belongs to someone else" evidence.
func ownershipDiff(baseBody, gotBody string) []fieldDiff {
	a, b := ownershipFields(baseBody), ownershipFields(gotBody)
	var keys []string
	for k := range a {
		if _, ok := b[k]; ok && a[k] != b[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	out := make([]fieldDiff, 0, len(keys))
	for _, k := range keys {
		out = append(out, fieldDiff{field: k, base: a[k], probe: b[k]})
	}
	return out
}

// --- id detection and the enumeration plan ---

var (
	numericRe = regexp.MustCompile(`^\d{1,15}$`)
	uuidRe    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// idParamNames are conventional object-identifier parameter names.
var idParamNames = map[string]bool{
	"id": true, "uid": true, "pid": true, "oid": true, "gid": true, "sid": true,
	"user": true, "userid": true, "user_id": true,
	"account": true, "accountid": true, "account_id": true, "acct": true,
	"order": true, "orderid": true, "order_id": true,
	"invoice": true, "invoiceid": true, "invoice_id": true,
	"customer": true, "customerid": true, "customer_id": true,
	"doc": true, "docid": true, "document": true, "document_id": true,
	"record": true, "record_id": true, "object": true, "object_id": true,
	"file": true, "fileid": true, "file_id": true,
	"ticket": true, "ticket_id": true, "tenant": true, "tenant_id": true,
	"ref": true, "key": true, "msg": true, "message_id": true,
}

// paginationNames are numeric query parameters that are NOT object ids. They
// are excluded FIRST, even when they end in "id", because mutating a page or a
// limit yields a different-but-valid 200 that this heuristic would otherwise
// call an IDOR. This is the primary false-positive guard.
var paginationNames = map[string]bool{
	"page": true, "page_size": true, "pagesize": true, "per_page": true,
	"perpage": true, "limit": true, "offset": true, "start": true, "size": true,
	"count": true, "num": true, "number": true, "year": true, "month": true,
	"day": true, "week": true, "rows": true, "top": true, "skip": true,
	"page_token": true, "from": true, "to": true, "max": true, "min": true,
	"length": true, "depth": true, "level": true, "version": true, "v": true,
	"width": true, "height": true, "quality": true, "zoom": true, "radius": true,
	"timeout": true, "ttl": true, "port": true, "seed": true, "index": true,
}

// looksLikeObjectID reports whether a parameter name designates a stored object
// whose ownership the server is supposed to check.
func looksLikeObjectID(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" || paginationNames[low] {
		return false
	}
	if idParamNames[low] {
		return true
	}
	return strings.HasSuffix(low, "_id") || strings.HasSuffix(low, "id")
}

// objectIDParam returns the first id-bearing query parameter of a URL whose
// value is a numeric (therefore enumerable) identifier. Opaque and UUID values
// are reported as not enumerable rather than guessed at.
func objectIDParam(raw string) (name, value string, ok bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", false
	}
	q := u.Query()
	names := make([]string, 0, len(q))
	for n := range q {
		names = append(names, n)
	}
	sort.Strings(names) // deterministic choice
	for _, n := range names {
		v := strings.TrimSpace(q.Get(n))
		if v == "" || !looksLikeObjectID(n) {
			continue
		}
		if uuidRe.MatchString(v) || !numericRe.MatchString(v) {
			continue // not sequentially enumerable; skipped honestly
		}
		return n, v, true
	}
	return "", "", false
}

// enumerate returns the adjacent ids to try for a numeric id, walking outward
// from the caller's own id (+1, -1, +2, -2, ...) and stopping at n. Negative ids
// are skipped. The caller's own id is never re-probed.
func enumerate(value string, n int) []string {
	base, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n <= 0 {
		return nil
	}
	if n > maxProbes {
		n = maxProbes
	}
	// Preserve a zero-padded id's width ("007" -> "008"), which some apps
	// require and which a naive itoa would break.
	width := 0
	if strings.HasPrefix(value, "0") && len(value) > 1 {
		width = len(value)
	}
	out := make([]string, 0, n)
	seen := map[string]bool{value: true}
	for d := int64(1); len(out) < n && d <= int64(maxProbes); d++ {
		for _, cand := range []int64{base + d, base - d} {
			if len(out) >= n || cand < 0 {
				continue
			}
			s := strconv.FormatInt(cand, 10)
			if width > 0 && len(s) < width {
				s = strings.Repeat("0", width-len(s)) + s
			}
			if seen[s] {
				continue
			}
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// probeBudget resolves the `ids` param into a bounded probe count.
func probeBudget(param string) int {
	n, err := strconv.Atoi(strings.TrimSpace(param))
	if err != nil || n <= 0 {
		return defaultProbes
	}
	if n > maxProbes {
		return maxProbes
	}
	return n
}

// --- similarity ---

// similarity is a token-set Jaccard ratio over whitespace-normalised bodies.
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
	for _, t := range strings.Fields(wsRe.ReplaceAllString(strings.ToLower(s), " ")) {
		if len(t) > 48 {
			t = t[:48]
		}
		out[t] = true
	}
	return out
}

// excerpt returns a bounded, single-line slice of a body for evidence. These
// bodies are a client's data, so only a head is ever quoted.
func excerpt(body string, n int) string {
	s := wsRe.ReplaceAllString(strings.TrimSpace(body), " ")
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func short(hash string) string {
	if len(hash) > 12 {
		return hash[:12]
	}
	return hash
}

func shortPath(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Path != "" {
		if u.RawQuery != "" {
			return u.Path + "?" + u.RawQuery
		}
		return u.Path
	}
	return raw
}
