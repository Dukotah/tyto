package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ── Evidence store v2: content-addressed, typed artefacts (H1) ───────────────
//
// An exchange (archive.go) is one *kind* of proof. A real engagement also
// produces screenshots, retrieved files and command transcripts, and a client
// who is handed a finding is entitled to ask "which bytes, exactly?" — and to
// check the answer without trusting us.
//
// So evidence v2 stores every proof as an ARTEFACT addressed by the SHA-256 of
// its own content. Three properties follow directly from that choice:
//
//   - The hash is the name. Storing the same bytes twice stores them once, and
//     a report that cites `sha256:9f86d0…` cites something the client can
//     recompute from the bytes we gave them.
//   - Nothing is silently swappable. A manifest per finding lists the hashes
//     that finding rests on, and is itself hashed over that list, so neither an
//     artefact's bytes nor the *set* of artefacts can change without the
//     manifest failing verification.
//   - Exchanges need no migration. An archived Record IS an artefact: its
//     canonical serialization (CanonicalExchange) is the content, so the 501
//     exchanges E1 already captures become hashed artefacts with no change to
//     the engine, the tools or the capture path.
//
// This file adds storage and verification only. It does not decide what is
// *worth* storing, and it grants nothing: artefacts are produced by actions the
// Scope Guard already allowed, and recording them more rigorously is not a new
// capability.

// Kind is an artefact's type. The set is closed: a report renderer switches on
// it, and an unknown kind is rejected at Put rather than rendered as a mystery.
type Kind string

const (
	// KindExchange is one captured HTTP request/response pair, serialized by
	// CanonicalExchange. Produced from the archive, not by a caller.
	KindExchange Kind = "exchange"
	// KindScreenshot is a rendered image of a page or UI state (PNG/JPEG).
	KindScreenshot Kind = "screenshot"
	// KindFile is a file retrieved from a target, or a fragment of one — a
	// leaked config, a source file, a dumped table.
	KindFile Kind = "file"
	// KindTranscript is the recorded stdin/stdout/stderr of a command run
	// against a target: the proof for checks that never speak HTTP.
	KindTranscript Kind = "transcript"
)

// Valid reports whether k is one of the four known kinds.
func (k Kind) Valid() bool {
	switch k {
	case KindExchange, KindScreenshot, KindFile, KindTranscript:
		return true
	}
	return false
}

// HashPrefix is the algorithm label every artefact hash carries. Writing the
// algorithm into the identifier is what lets a future store add a second one
// without a client having to guess which digest it is holding.
const HashPrefix = "sha256:"

// Artifact is the metadata record for one stored proof. It never carries the
// content itself: bytes are fetched by hash (ArtifactBytes), so a report can
// hold a finding's whole manifest without holding its screenshots.
type Artifact struct {
	// Hash is "sha256:" + the hex digest of the content. It is the artefact's
	// identity and its storage key; PutArtifact computes it and ignores any
	// value a caller sets.
	Hash string `json:"hash"`
	// Kind is the artefact type (exchange / screenshot / file / transcript).
	Kind Kind `json:"kind"`
	// Name is a short human label for a report line ("GET /admin -> 200",
	// "login-page.png", "nmap -sV 127.0.0.1"). It is metadata, not identity:
	// two artefacts with the same bytes and different names are one artefact.
	Name string `json:"name,omitempty"`
	// MediaType is the IANA type of the content, defaulted per kind when empty.
	MediaType string `json:"media_type,omitempty"`
	// Size is the stored content length in bytes.
	Size int64 `json:"size"`
	// CapturedAt is when the proof was observed (not when it was stored).
	CapturedAt time.Time `json:"captured_at"`
	// Tool and ActionID carry provenance: which adapter produced this, under
	// which engine action.
	Tool     string `json:"tool,omitempty"`
	ActionID string `json:"action_id,omitempty"`
	// EvidenceID links an exchange artefact back to its archive record, so a
	// reader can pivot from a hash to the indexed exchange and its neighbours.
	EvidenceID string `json:"evidence_id,omitempty"`
	// Truncated marks content that was capped at capture time. A truncated
	// artefact is still verifiable — the hash is over what we actually kept —
	// but a report must say so rather than imply a complete capture.
	Truncated bool `json:"truncated,omitempty"`
	// Labels is open provenance metadata (target, parameter, payload id). It is
	// NOT part of the artefact's identity and NOT covered by the manifest hash:
	// annotating evidence later must not invalidate a client's verification.
	Labels map[string]string `json:"labels,omitempty"`
}

// defaultMediaType is the IANA type assumed for a kind when a caller gives none.
func defaultMediaType(k Kind) string {
	switch k {
	case KindExchange:
		return "message/http"
	case KindScreenshot:
		return "image/png"
	case KindTranscript:
		return "text/plain; charset=utf-8"
	default:
		return "application/octet-stream"
	}
}

// Manifest is the verifiable list of artefacts one finding rests on.
//
// It is deliberately free of timestamps and of any field a later annotation
// could change: a manifest is a function of (finding ID, artefact set), so the
// same evidence always yields the same manifest hash and a report snapshot is
// stable. Entries are ordered by (kind, hash) — total, content-derived, and
// therefore reproducible by anyone holding the same artefacts.
type Manifest struct {
	FindingID string     `json:"finding_id"`
	Entries   []Artifact `json:"entries"`
	// Hash is "sha256:" + the digest over the canonical entry list (see
	// manifestDigest). It changes if any artefact's bytes change, if an
	// artefact is added or removed, or if the finding ID changes.
	Hash string `json:"hash"`
	// TotalBytes is the summed size of the entries — what "all the proof for
	// this finding" costs to ship.
	TotalBytes int64 `json:"total_bytes"`
}

// Empty reports whether the manifest lists no artefacts. An empty manifest is a
// legitimate answer (a finding with no proof), and it still verifies — what it
// attests to is precisely that there is nothing.
func (m Manifest) Empty() bool { return len(m.Entries) == 0 }

// Kinds returns the distinct artefact kinds in the manifest, in entry order.
// A quality scorer wants "is there more than one *kind* of proof", which is a
// different question from "how many artefacts".
func (m Manifest) Kinds() []Kind {
	seen := map[Kind]bool{}
	var out []Kind
	for _, e := range m.Entries {
		if !seen[e.Kind] {
			seen[e.Kind] = true
			out = append(out, e.Kind)
		}
	}
	return out
}

// ArtifactStore is the evidence-v2 surface: typed, content-addressed artefacts
// and a verifiable manifest per finding. MemStore implements it alongside Store
// and Archive, so one object serves per-finding proof, the traffic archive and
// the artefact store without a caller having to hold three.
type ArtifactStore interface {
	// PutArtifact stores content under its own hash and returns the stored
	// artefact. The returned Hash and Size are authoritative; a caller's values
	// for them are ignored. Storing identical content twice is idempotent: the
	// first artefact's metadata is kept and returned, so a hash never changes
	// meaning. It errors on an unknown Kind or empty content.
	PutArtifact(a Artifact, content []byte) (Artifact, error)
	// Artifact returns the metadata for a hash.
	Artifact(hash string) (Artifact, bool)
	// ArtifactBytes returns the stored content for a hash.
	ArtifactBytes(hash string) ([]byte, bool)
	// BindArtifacts cites artefacts as proof of a finding. Unknown hashes and
	// duplicates are ignored; calling it again adds to the set.
	BindArtifacts(findingID string, hashes ...string)
	// ArtifactsFor returns the artefacts cited by a finding, in manifest order.
	// It includes the exchange artefacts derived from the finding's archived
	// exchanges, so a tool that bound evidence the old way gets artefacts for
	// free.
	ArtifactsFor(findingID string) []Artifact
	// Manifest returns the finding's verifiable artefact manifest.
	Manifest(findingID string) Manifest
	// VerifyManifest recomputes every entry's hash from the stored bytes and
	// recomputes the manifest hash. It returns nil only if every artefact is
	// present, every digest matches its content, and the manifest covers
	// exactly those entries.
	VerifyManifest(m Manifest) error
}

// Errors returned by PutArtifact and VerifyManifest. They are sentinel values so
// a caller can distinguish "the operator asked for something impossible" from
// "the evidence store has been tampered with", which are very different events.
var (
	// ErrUnknownKind means the artefact's Kind is not one of the four.
	ErrUnknownKind = errors.New("evidence: unknown artefact kind")
	// ErrEmptyContent means there were no bytes to address. An artefact with no
	// content proves nothing and would collide with every other empty one.
	ErrEmptyContent = errors.New("evidence: artefact content is empty")
	// ErrArtifactMissing means a manifest cites a hash the store cannot produce
	// bytes for — the proof is gone.
	ErrArtifactMissing = errors.New("evidence: manifest cites an artefact the store does not hold")
	// ErrContentMismatch means stored bytes do not hash to the cited hash — the
	// content changed under its own name.
	ErrContentMismatch = errors.New("evidence: artefact content does not match its hash")
	// ErrManifestMismatch means the manifest's own hash does not cover its
	// entries — the artefact *set* was altered.
	ErrManifestMismatch = errors.New("evidence: manifest hash does not match its entries")
)

// PutArtifact implements ArtifactStore.
func (s *MemStore) PutArtifact(a Artifact, content []byte) (Artifact, error) {
	if !a.Kind.Valid() {
		return Artifact{}, fmt.Errorf("%w: %q", ErrUnknownKind, a.Kind)
	}
	if len(content) == 0 {
		return Artifact{}, fmt.Errorf("%w: kind %s", ErrEmptyContent, a.Kind)
	}
	a.Hash = hashContent(content)
	a.Size = int64(len(content))
	if a.MediaType == "" {
		a.MediaType = defaultMediaType(a.Kind)
	}
	if a.CapturedAt.IsZero() {
		a.CapturedAt = time.Now().UTC()
	} else {
		a.CapturedAt = a.CapturedAt.UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.artifacts[a.Hash]; ok {
		// Content-addressed means a second Put of the same bytes is the same
		// artefact. Keeping the FIRST metadata (not the latest) is what makes a
		// hash in an already-issued report permanently mean one thing.
		return existing, nil
	}
	s.initArtifacts()
	blob := make([]byte, len(content))
	copy(blob, content)
	s.artifacts[a.Hash] = a
	s.blobs[a.Hash] = blob
	return a, nil
}

// initArtifacts lazily builds the artefact maps so a MemStore constructed before
// this file existed (or by a zero-value literal in a test) still works. Caller
// holds the write lock.
func (s *MemStore) initArtifacts() {
	if s.artifacts == nil {
		s.artifacts = map[string]Artifact{}
	}
	if s.blobs == nil {
		s.blobs = map[string][]byte{}
	}
	if s.byFindingArt == nil {
		s.byFindingArt = map[string][]string{}
	}
}

// Artifact implements ArtifactStore.
func (s *MemStore) Artifact(hash string) (Artifact, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.artifacts[hash]
	return a, ok
}

// ArtifactBytes implements ArtifactStore.
func (s *MemStore) ArtifactBytes(hash string) ([]byte, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.blobs[hash]
	if !ok {
		return nil, false
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out, true
}

// BindArtifacts implements ArtifactStore.
func (s *MemStore) BindArtifacts(findingID string, hashes ...string) {
	if findingID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.initArtifacts()
	seen := map[string]bool{}
	for _, h := range s.byFindingArt[findingID] {
		seen[h] = true
	}
	for _, h := range hashes {
		if h == "" || seen[h] {
			continue
		}
		if _, ok := s.artifacts[h]; !ok {
			continue // never cite a hash we cannot produce bytes for
		}
		seen[h] = true
		s.byFindingArt[findingID] = append(s.byFindingArt[findingID], h)
	}
}

// PutExchangeArtifact stores an archived exchange as an artefact of kind
// exchange, addressed by the hash of its canonical serialization. It is
// idempotent, which is what lets Manifest materialize exchange artefacts on
// demand instead of the capture path having to know artefacts exist.
func (s *MemStore) PutExchangeArtifact(rec Record) (Artifact, error) {
	return s.PutArtifact(Artifact{
		Kind:       KindExchange,
		Name:       exchangeName(rec),
		Size:       0, // recomputed from content
		CapturedAt: rec.CapturedAt,
		Tool:       rec.Tool,
		ActionID:   rec.ActionID,
		EvidenceID: rec.EvidenceID,
		Truncated:  rec.RequestTruncated || rec.ResponseTruncated,
		Labels:     exchangeLabels(rec),
	}, CanonicalExchange(rec))
}

// exchangeName is the one-line label an exchange artefact shows in a report.
func exchangeName(rec Record) string {
	return strings.ToUpper(rec.Method) + " " + rec.URL + " -> " + strconv.Itoa(rec.Status)
}

// exchangeLabels carries the archive's pivot keys onto the artefact, so a reader
// holding only a manifest can still find the exchange in the archive index.
func exchangeLabels(rec Record) map[string]string {
	l := map[string]string{}
	if rec.Host != "" {
		l["host"] = rec.Host
	}
	if rec.RequestHash != "" {
		l["request_hash"] = rec.RequestHash
	}
	if rec.ResponseHash != "" {
		l["response_hash"] = rec.ResponseHash
	}
	if len(l) == 0 {
		return nil
	}
	return l
}

// ArtifactsFor implements ArtifactStore.
func (s *MemStore) ArtifactsFor(findingID string) []Artifact {
	return s.Manifest(findingID).Entries
}

// Manifest implements ArtifactStore.
//
// It materializes an exchange artefact for each of the finding's archived
// exchanges before assembling the list. That is the bridge from E1's archive to
// evidence v2: no tool had to be rewritten, and a finding that bound an exchange
// ID already has a hashed artefact.
func (s *MemStore) Manifest(findingID string) Manifest {
	m := Manifest{FindingID: findingID}
	if findingID == "" {
		m.Hash = manifestDigest(m)
		return m
	}
	for _, rec := range s.For(findingID) {
		if _, err := s.PutExchangeArtifact(rec); err != nil {
			continue // an exchange we cannot serialize is not proof; skip it
		}
	}

	s.mu.RLock()
	seen := map[string]bool{}
	entries := make([]Artifact, 0, len(s.byFindingArt[findingID]))
	for _, h := range s.byFindingArt[findingID] {
		if a, ok := s.artifacts[h]; ok && !seen[h] {
			seen[h] = true
			entries = append(entries, a)
		}
	}
	// Exchange artefacts are cited through the archive association rather than
	// BindArtifacts, so collect them by the evidence IDs this finding owns.
	for _, id := range s.byFinding[findingID] {
		rec, ok := s.records[id]
		if !ok {
			continue
		}
		h := hashContent(CanonicalExchange(rec))
		if a, ok := s.artifacts[h]; ok && !seen[h] {
			seen[h] = true
			entries = append(entries, a)
		}
	}
	s.mu.RUnlock()

	sortArtifacts(entries)
	m.Entries = entries
	for _, e := range entries {
		m.TotalBytes += e.Size
	}
	m.Hash = manifestDigest(m)
	return m
}

// sortArtifacts imposes the manifest's total order: kind, then hash. Both are
// content-derived, so the order is reproducible by anyone holding the same
// artefacts — a requirement for the manifest hash to mean anything.
func sortArtifacts(as []Artifact) {
	sort.SliceStable(as, func(i, j int) bool {
		if as[i].Kind != as[j].Kind {
			return as[i].Kind < as[j].Kind
		}
		return as[i].Hash < as[j].Hash
	})
}

// VerifyManifest implements ArtifactStore.
func (s *MemStore) VerifyManifest(m Manifest) error {
	var total int64
	for _, e := range m.Entries {
		content, ok := s.ArtifactBytes(e.Hash)
		if !ok {
			return fmt.Errorf("%w: finding %s cites %s", ErrArtifactMissing, m.FindingID, e.Hash)
		}
		if got := hashContent(content); got != e.Hash {
			return fmt.Errorf("%w: finding %s entry %s hashes to %s", ErrContentMismatch, m.FindingID, e.Hash, got)
		}
		if int64(len(content)) != e.Size {
			return fmt.Errorf("%w: finding %s entry %s claims %d bytes, store holds %d",
				ErrContentMismatch, m.FindingID, e.Hash, e.Size, len(content))
		}
		total += e.Size
	}
	if total != m.TotalBytes {
		return fmt.Errorf("%w: finding %s claims %d total bytes, entries sum to %d",
			ErrManifestMismatch, m.FindingID, m.TotalBytes, total)
	}
	if got := manifestDigest(m); got != m.Hash {
		return fmt.Errorf("%w: finding %s manifest hashes to %s, not %s",
			ErrManifestMismatch, m.FindingID, got, m.Hash)
	}
	return nil
}

// hashContent returns the prefixed hex SHA-256 of content.
func hashContent(content []byte) string {
	sum := sha256.Sum256(content)
	return HashPrefix + hex.EncodeToString(sum[:])
}

// manifestDigest hashes the finding ID and the canonical entry list.
//
// It covers exactly the fields that make the manifest an attestation — the
// finding it belongs to, and each entry's identity, kind and size. It does NOT
// cover Name, Tool or Labels: those are annotations an operator may legitimately
// improve after a report is issued, and letting that break a client's
// verification would train everyone to ignore verification failures.
func manifestDigest(m Manifest) string {
	var b strings.Builder
	b.WriteString(m.FindingID)
	b.WriteByte('\n')
	for _, e := range m.Entries {
		b.WriteString(string(e.Kind))
		b.WriteByte('\t')
		b.WriteString(e.Hash)
		b.WriteByte('\t')
		b.WriteString(strconv.FormatInt(e.Size, 10))
		b.WriteByte('\n')
	}
	sum := sha256.Sum256([]byte(b.String()))
	return HashPrefix + hex.EncodeToString(sum[:])
}

// ShortHash renders a hash for a report line: the algorithm label plus the first
// 12 hex digits. 48 bits is plenty to spot a difference by eye, and the full
// hash is always one field away in the JSON export.
func ShortHash(hash string) string {
	hex := strings.TrimPrefix(hash, HashPrefix)
	if len(hex) > 12 {
		hex = hex[:12]
	}
	return HashPrefix + hex
}

// CanonicalExchange serializes an archived exchange into the bytes that ARE the
// artefact: request line, sorted headers, body, a status separator, response
// headers and body.
//
// It must stay byte-stable for the lifetime of a report, because the hash a
// client verifies is the hash of this output. Two consequences, both deliberate:
// headers are name-sorted (map iteration order is not stable), and only fields a
// client also receives are included (bodies are the REDACTED, capped text as
// stored — the artefact attests to what we kept, never to secrets we dropped).
func CanonicalExchange(rec Record) []byte {
	var b strings.Builder
	proto := rec.Proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	b.WriteString(strings.ToUpper(rec.Method))
	b.WriteByte(' ')
	b.WriteString(rec.URL)
	b.WriteByte(' ')
	b.WriteString(proto)
	b.WriteByte('\n')
	writeCanonicalHeaders(&b, rec.RequestHeaders)
	b.WriteByte('\n')
	if rec.RequestBody != "" {
		b.WriteString(rec.RequestBody)
		b.WriteByte('\n')
	}
	if rec.RequestTruncated {
		b.WriteString("[request body truncated]\n")
	}
	b.WriteString("--- ")
	b.WriteString(strconv.Itoa(rec.Status))
	if rec.StatusText != "" {
		b.WriteByte(' ')
		b.WriteString(rec.StatusText)
	}
	b.WriteString(" ---\n")
	writeCanonicalHeaders(&b, rec.ResponseHeaders)
	b.WriteByte('\n')
	if rec.ResponseBody != "" {
		b.WriteString(rec.ResponseBody)
		b.WriteByte('\n')
	}
	if rec.ResponseTruncated {
		b.WriteString("[response body truncated]\n")
	}
	return []byte(b.String())
}

// writeCanonicalHeaders writes name-sorted headers, values in their recorded
// order, one per line.
func writeCanonicalHeaders(b *strings.Builder, h map[string][]string) {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range h[k] {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteByte('\n')
		}
	}
}

// ── convenience producers for the three non-exchange kinds ───────────────────
//
// These exist so a tool adapter records proof in one line and never has to
// think about hashing, media types or binding order. Each stores the artefact
// AND cites it for the finding, because an artefact nobody cites is not
// evidence — it is a file we are holding for no stated reason.

// RecordScreenshot stores an image as proof of a finding and cites it.
func RecordScreenshot(s ArtifactStore, findingID, name string, png []byte, meta Artifact) (Artifact, error) {
	meta.Kind, meta.Name = KindScreenshot, name
	return recordAndBind(s, findingID, meta, png)
}

// RecordFile stores a file retrieved from a target as proof of a finding and
// cites it. mediaType may be empty, in which case it is treated as opaque bytes.
func RecordFile(s ArtifactStore, findingID, name, mediaType string, content []byte, meta Artifact) (Artifact, error) {
	meta.Kind, meta.Name, meta.MediaType = KindFile, name, mediaType
	return recordAndBind(s, findingID, meta, content)
}

// RecordTranscript stores the output of a command run against a target as proof
// of a finding and cites it. This is the proof path for checks that never speak
// HTTP — TLS, DNS, a port scan — which the exchange archive structurally cannot
// hold.
func RecordTranscript(s ArtifactStore, findingID, command string, output []byte, meta Artifact) (Artifact, error) {
	meta.Kind, meta.Name = KindTranscript, command
	return recordAndBind(s, findingID, meta, output)
}

// recordAndBind stores content and cites the resulting artefact for a finding.
// A failed store cites nothing: binding a hash whose bytes are absent would
// create a manifest that cannot verify.
func recordAndBind(s ArtifactStore, findingID string, meta Artifact, content []byte) (Artifact, error) {
	a, err := s.PutArtifact(meta, content)
	if err != nil {
		return Artifact{}, err
	}
	s.BindArtifacts(findingID, a.Hash)
	return a, nil
}
