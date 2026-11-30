// Package evidence captures the exact HTTP request/response pairs behind a
// finding and binds them to that finding by its existing ID. A finding records
// *what* was observed; evidence records the *proof* — the literal traffic — so a
// report can show a triager the request tyto sent and the response that confirmed
// the issue.
//
// Evidence is stored separately from state.Finding and keyed by the finding's own
// ID string: nothing in this package mutates or depends on the Finding struct. A
// tool (or the engine) associates one or more evidence records with a finding by
// that ID after the fact.
//
// The capture path is decoupled from storage via a recording http.RoundTripper
// (see roundtripper.go): tyto's HTTP tools make ordinary requests and never learn
// where — or whether — the traffic is stored.
//
// Beyond per-finding proof, the same records form the engagement's HTTP ARCHIVE
// (see archive.go): a canonical, indexed, content-hashed store of every exchange
// tyto issued, queryable by host/tool/status/hash and exportable as HAR 1.2
// (har.go) for Burp, Chrome DevTools or a client who wants the raw traffic.
//
// Only the in-memory Store (MemStore) exists today; the Store interface is the
// seam a persistent (sqlstore-backed) implementation would satisfy later, and
// Archive is the narrower read surface the archive consumers need.
package evidence

import (
	"net/http"
	"sort"
	"strconv"
	"sync"
	"time"
)

// Record is one captured HTTP request/response pair. Header maps and bodies are
// size-capped and secret-redacted at capture time (see roundtripper.go), so a
// Record is safe to serialize into an operator-facing report. Bodies are kept as
// strings; the *Truncated flags mark where a cap was hit.
type Record struct {
	EvidenceID        string      `json:"evidence_id"`
	FindingID         string      `json:"finding_id,omitempty"`
	Method            string      `json:"method"`
	URL               string      `json:"url"`
	Status            int         `json:"status"`
	RequestHeaders    http.Header `json:"request_headers,omitempty"`
	RequestBody       string      `json:"request_body,omitempty"`
	RequestTruncated  bool        `json:"request_truncated,omitempty"`
	ResponseHeaders   http.Header `json:"response_headers,omitempty"`
	ResponseBody      string      `json:"response_body,omitempty"`
	ResponseTruncated bool        `json:"response_truncated,omitempty"`
	CapturedAt        time.Time   `json:"captured_at"`

	// ── archive fields (E1) ──────────────────────────────────────────────────
	// Every field below is additive and `omitempty`: a Record built before the
	// archive existed marshals byte-identically, so report fixtures are stable.

	// Seq is the archive-wide capture ordinal (1-based), assigned by the store.
	// It is the canonical ordering key when two exchanges share a timestamp.
	Seq int `json:"seq,omitempty"`
	// Host is the request's host[:port], indexed so a whole target's traffic is
	// retrievable without scanning every record.
	Host string `json:"host,omitempty"`
	// Proto is the response's HTTP version as reported by the transport
	// ("HTTP/1.1", "HTTP/2.0"); it is what a HAR export needs.
	Proto string `json:"proto,omitempty"`
	// StatusText is the response reason phrase ("404 Not Found" minus the code).
	StatusText string `json:"status_text,omitempty"`
	// RequestHash is the SHA-256 (hex) of the canonical request — method, URL,
	// sorted redacted headers and the captured body. It is the identity of an
	// exchange: two records with the same RequestHash asked the same question.
	RequestHash string `json:"request_hash,omitempty"`
	// ResponseHash is the SHA-256 (hex) of the captured response body bytes. It
	// proves the body in a report is the body that came off the wire, and it
	// makes "did this response change?" a string comparison.
	ResponseHash string `json:"response_hash,omitempty"`
	// RequestBodyBytes / ResponseBodyBytes are the FULL on-the-wire body sizes,
	// before truncation. The body text may be capped; these are not, so a report
	// can say honestly how much was elided.
	RequestBodyBytes  int64 `json:"request_body_bytes,omitempty"`
	ResponseBodyBytes int64 `json:"response_body_bytes,omitempty"`
	// DurationMS is the wall-clock round-trip time in milliseconds.
	DurationMS int64 `json:"duration_ms,omitempty"`
	// Tool and ActionID carry provenance: which adapter issued this exchange,
	// under which engine action. Populated from the Capture on the request
	// context (see WithCapture); empty for traffic issued outside an action.
	Tool     string `json:"tool,omitempty"`
	ActionID string `json:"action_id,omitempty"`
}

// Store records HTTP evidence and associates it with findings by finding ID. The
// zero value is not usable; construct a MemStore with NewMemStore. Implementations
// must be safe for concurrent use — tyto runs tools in parallel.
type Store interface {
	// Put stores a record, assigns and returns a fresh evidence ID. Any
	// EvidenceID already set on rec is ignored; the store owns ID assignment.
	Put(rec Record) string
	// Get returns the record for an evidence ID.
	Get(id string) (Record, bool)
	// Associate binds one or more evidence IDs to a finding ID. Unknown or
	// duplicate evidence IDs are ignored. Calling it again adds to the set.
	Associate(findingID string, evidenceIDs ...string)
	// For returns the records associated with a finding ID, each with its
	// FindingID populated, ordered by capture time. It returns nil when the
	// finding has no evidence.
	For(findingID string) []Record
}

// MemStore is an in-memory Store. It is the default for a single engagement run;
// a report is built from it before the process exits.
type MemStore struct {
	mu        sync.RWMutex
	seq       int
	records   map[string]Record
	byFinding map[string][]string
	// order is every evidence ID in capture order — the archive's spine. It is
	// what makes "the full exchange set of this run" an O(n) read instead of a
	// map walk with a sort.
	order []string
	// byHost / byReqHash / byTool are the archive indexes. Each holds evidence
	// IDs in capture order, so a lookup needs no re-sort.
	byHost    map[string][]string
	byReqHash map[string][]string
	byTool    map[string][]string
	// ── artefact store, evidence v2 (H1; see artifact.go) ────────────────────
	// artifacts and blobs are keyed by the content hash, which is what makes
	// storing the same proof twice a no-op. byFindingArt cites artefacts per
	// finding; exchange artefacts are NOT listed here — they are reached
	// through byFinding, so the two citation paths cannot disagree.
	artifacts    map[string]Artifact
	blobs        map[string][]byte
	byFindingArt map[string][]string
}

// NewMemStore returns an empty in-memory Store (and Archive).
func NewMemStore() *MemStore {
	return &MemStore{
		records:   map[string]Record{},
		byFinding: map[string][]string{},
		byHost:    map[string][]string{},
		byReqHash: map[string][]string{},
		byTool:    map[string][]string{},

		artifacts:    map[string]Artifact{},
		blobs:        map[string][]byte{},
		byFindingArt: map[string][]string{},
	}
}

// Put implements Store.
func (s *MemStore) Put(rec Record) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	id := evidenceID(s.seq)
	rec.EvidenceID = id
	rec.Seq = s.seq
	rec.FindingID = "" // association is tracked separately, not on the stored record
	if rec.CapturedAt.IsZero() {
		rec.CapturedAt = time.Now().UTC()
	}
	// Derive the archive's index keys from the record itself, so a Record handed
	// to Put by any producer (RoundTripper, a future proxy, a test) lands in the
	// index without the producer having to know about it.
	if rec.Host == "" {
		rec.Host = hostOf(rec.URL)
	}
	if rec.RequestHash == "" {
		rec.RequestHash = HashRequest(rec)
	}
	if rec.ResponseHash == "" && rec.ResponseBody != "" {
		rec.ResponseHash = HashBody([]byte(rec.ResponseBody))
	}
	s.records[id] = rec
	s.order = append(s.order, id)
	s.byHost[rec.Host] = append(s.byHost[rec.Host], id)
	s.byReqHash[rec.RequestHash] = append(s.byReqHash[rec.RequestHash], id)
	if rec.Tool != "" {
		s.byTool[rec.Tool] = append(s.byTool[rec.Tool], id)
	}
	return id
}

// Get implements Store.
func (s *MemStore) Get(id string) (Record, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.records[id]
	return rec, ok
}

// Associate implements Store.
func (s *MemStore) Associate(findingID string, evidenceIDs ...string) {
	if findingID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	existing := map[string]bool{}
	for _, id := range s.byFinding[findingID] {
		existing[id] = true
	}
	for _, id := range evidenceIDs {
		if id == "" || existing[id] {
			continue
		}
		if _, ok := s.records[id]; !ok {
			continue // never associate an ID we did not store
		}
		existing[id] = true
		s.byFinding[findingID] = append(s.byFinding[findingID], id)
	}
}

// For implements Store.
func (s *MemStore) For(findingID string) []Record {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := s.byFinding[findingID]
	if len(ids) == 0 {
		return nil
	}
	out := make([]Record, 0, len(ids))
	for _, id := range ids {
		if rec, ok := s.records[id]; ok {
			rec.FindingID = findingID
			out = append(out, rec)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CapturedAt.Before(out[j].CapturedAt) })
	return out
}

// evidenceID formats a sequential evidence identifier. Sequential (not random)
// keeps capture order legible in a report and reproducible in tests.
func evidenceID(seq int) string {
	return "EV-" + strconv.Itoa(seq)
}
