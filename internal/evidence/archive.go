package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Archive is the read surface over the whole captured exchange set, as opposed
// to Store, which is about one finding's proof. It is deliberately a superset of
// Store so the same MemStore satisfies both and a report can take the narrow one.
//
// Every method returns records in capture order (Seq ascending), which is the
// order an operator read them in and the order a HAR export must preserve.
type Archive interface {
	Store
	// All returns every archived exchange in capture order.
	All() []Record
	// Len returns how many exchanges are archived.
	Len() int
	// Query returns the exchanges matching q, in capture order.
	Query(q Query) []Record
	// Hosts returns the distinct hosts seen, sorted.
	Hosts() []string
	// SameRequest returns every exchange whose canonical request hash matches
	// that of the given evidence ID — i.e. the same question asked more than
	// once. It includes the record itself, so a length of 1 means "issued once".
	SameRequest(evidenceID string) []Record
	// BoundTo returns the finding IDs an exchange is cited by. An exchange bound
	// to nothing is traffic that proved nothing — useful on its own.
	BoundTo(evidenceID string) []string
}

// Query selects a subset of the archive. A zero Query matches everything; every
// field is an AND, and an empty/zero field is not a constraint. This is the one
// retrieval API — the CLI, the report and MCP all go through it rather than each
// growing its own filter loop.
type Query struct {
	// Host matches Record.Host exactly (host[:port], as captured).
	Host string
	// Method matches the HTTP method, case-insensitively.
	Method string
	// URLContains is a plain substring match on the full URL.
	URLContains string
	// Tool matches the issuing adapter's name exactly.
	Tool string
	// ActionID matches the engine action the exchange was issued under.
	ActionID string
	// FindingID restricts to exchanges bound to that finding.
	FindingID string
	// RequestHash / ResponseHash match a content hash exactly (hex, as stored).
	RequestHash  string
	ResponseHash string
	// StatusMin / StatusMax bound the response status inclusively. Zero means
	// unbounded on that side, so {StatusMin: 500} is "server errors".
	StatusMin int
	StatusMax int
	// Since / Until bound CapturedAt inclusively; zero times are unbounded.
	Since time.Time
	Until time.Time
	// Limit caps the number of records returned (0 = no cap). The cap is applied
	// AFTER ordering, so it is the first N exchanges, not an arbitrary N.
	Limit int
}

// All implements Archive.
func (s *MemStore) All() []Record {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.collect(s.order)
}

// Len implements Archive.
func (s *MemStore) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.order)
}

// Hosts implements Archive.
func (s *MemStore) Hosts() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.byHost))
	for h := range s.byHost {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// SameRequest implements Archive.
func (s *MemStore) SameRequest(evidenceID string) []Record {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.records[evidenceID]
	if !ok {
		return nil
	}
	return s.collect(s.byReqHash[rec.RequestHash])
}

// BoundTo implements Archive.
func (s *MemStore) BoundTo(evidenceID string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []string
	for fid, ids := range s.byFinding {
		for _, id := range ids {
			if id == evidenceID {
				out = append(out, fid)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// Query implements Archive. It narrows with an index where one applies (host,
// request hash, tool, finding) and only then scans, so the common "everything
// this tool sent to this host" stays cheap on a long run.
func (s *MemStore) Query(q Query) []Record {
	s.mu.RLock()
	defer s.mu.RUnlock()

	candidates := s.order
	switch {
	case q.FindingID != "":
		candidates = s.byFinding[q.FindingID]
	case q.RequestHash != "":
		candidates = s.byReqHash[q.RequestHash]
	case q.Host != "":
		candidates = s.byHost[q.Host]
	case q.Tool != "":
		candidates = s.byTool[q.Tool]
	}

	out := make([]Record, 0, len(candidates))
	for _, id := range candidates {
		rec, ok := s.records[id]
		if !ok || !q.matches(rec) {
			continue
		}
		if q.FindingID != "" {
			rec.FindingID = q.FindingID
		}
		out = append(out, rec)
	}
	sortBySeq(out)
	if q.Limit > 0 && len(out) > q.Limit {
		out = out[:q.Limit]
	}
	return out
}

// matches reports whether rec satisfies every constraint set on q.
func (q Query) matches(rec Record) bool {
	if q.Host != "" && rec.Host != q.Host {
		return false
	}
	if q.Method != "" && !strings.EqualFold(rec.Method, q.Method) {
		return false
	}
	if q.URLContains != "" && !strings.Contains(rec.URL, q.URLContains) {
		return false
	}
	if q.Tool != "" && rec.Tool != q.Tool {
		return false
	}
	if q.ActionID != "" && rec.ActionID != q.ActionID {
		return false
	}
	if q.RequestHash != "" && rec.RequestHash != q.RequestHash {
		return false
	}
	if q.ResponseHash != "" && rec.ResponseHash != q.ResponseHash {
		return false
	}
	if q.StatusMin > 0 && rec.Status < q.StatusMin {
		return false
	}
	if q.StatusMax > 0 && rec.Status > q.StatusMax {
		return false
	}
	if !q.Since.IsZero() && rec.CapturedAt.Before(q.Since) {
		return false
	}
	if !q.Until.IsZero() && rec.CapturedAt.After(q.Until) {
		return false
	}
	return true
}

// collect resolves evidence IDs to records in capture order. Callers hold the
// read lock.
func (s *MemStore) collect(ids []string) []Record {
	if len(ids) == 0 {
		return nil
	}
	out := make([]Record, 0, len(ids))
	for _, id := range ids {
		if rec, ok := s.records[id]; ok {
			out = append(out, rec)
		}
	}
	sortBySeq(out)
	return out
}

// sortBySeq orders records by capture ordinal, falling back to the timestamp for
// records that predate Seq assignment (hand-built fixtures).
func sortBySeq(recs []Record) {
	sort.SliceStable(recs, func(i, j int) bool {
		if recs[i].Seq != recs[j].Seq {
			return recs[i].Seq < recs[j].Seq
		}
		return recs[i].CapturedAt.Before(recs[j].CapturedAt)
	})
}

// HashBody returns the hex SHA-256 of b. An empty body hashes to "" rather than
// to the digest of nothing, so "no body" is distinguishable from "empty body I
// hashed" in a report.
func HashBody(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// HashRequest returns the hex SHA-256 of a canonical serialization of the
// request side of rec: method, URL, headers (name-sorted, values in order) and
// the captured request body. It is the exchange's identity.
//
// The hash is computed over the REDACTED headers as stored, which is deliberate:
// the hash must be reproducible from the record a client receives. Two requests
// differing only in a redacted credential therefore hash alike — the right
// answer for "is this the same request", and never used as a secret.
func HashRequest(rec Record) string {
	var b strings.Builder
	b.WriteString(strings.ToUpper(rec.Method))
	b.WriteByte('\n')
	b.WriteString(rec.URL)
	b.WriteByte('\n')
	keys := make([]string, 0, len(rec.RequestHeaders))
	for k := range rec.RequestHeaders {
		keys = append(keys, http.CanonicalHeaderKey(k))
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range rec.RequestHeaders.Values(k) {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteByte('\n')
		}
	}
	b.WriteByte('\n')
	b.WriteString(rec.RequestBody)
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// hostOf extracts host[:port] from a URL string. An unparseable URL yields "",
// which keeps it out of the host index rather than poisoning it with junk.
func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Host
}
