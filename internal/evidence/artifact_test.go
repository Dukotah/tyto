package evidence

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

// exchange builds a Record good enough to archive.
func exchange(method, url string, status int, body string) Record {
	return Record{
		Method:          method,
		URL:             url,
		Status:          status,
		Proto:           "HTTP/1.1",
		StatusText:      "OK",
		RequestHeaders:  http.Header{"User-Agent": []string{"tyto"}, "Accept": []string{"*/*"}},
		ResponseHeaders: http.Header{"Content-Type": []string{"text/html"}},
		ResponseBody:    body,
		CapturedAt:      time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC),
		Tool:            "webcheck",
	}
}

func TestPutArtifactIsContentAddressed(t *testing.T) {
	s := NewMemStore()
	content := []byte("GET /admin returned the admin panel")

	a, err := s.PutArtifact(Artifact{Kind: KindFile, Name: "admin.html"}, content)
	if err != nil {
		t.Fatalf("PutArtifact: %v", err)
	}
	if !strings.HasPrefix(a.Hash, HashPrefix) {
		t.Fatalf("hash %q lacks the %q algorithm label", a.Hash, HashPrefix)
	}
	if a.Size != int64(len(content)) {
		t.Fatalf("size = %d, want %d", a.Size, len(content))
	}
	if a.MediaType == "" {
		t.Fatal("media type was not defaulted")
	}

	// Same bytes, different metadata: one artefact, and the FIRST metadata wins
	// so a hash already printed in a report never changes meaning.
	b, err := s.PutArtifact(Artifact{Kind: KindFile, Name: "renamed.html"}, content)
	if err != nil {
		t.Fatalf("second PutArtifact: %v", err)
	}
	if b.Hash != a.Hash {
		t.Fatalf("identical content got two hashes: %s vs %s", a.Hash, b.Hash)
	}
	if b.Name != "admin.html" {
		t.Fatalf("dedup replaced the original metadata: name = %q", b.Name)
	}

	// Different bytes must be a different artefact.
	c, err := s.PutArtifact(Artifact{Kind: KindFile, Name: "other"}, []byte("something else"))
	if err != nil {
		t.Fatalf("third PutArtifact: %v", err)
	}
	if c.Hash == a.Hash {
		t.Fatal("different content collided on one hash")
	}

	got, ok := s.ArtifactBytes(a.Hash)
	if !ok || string(got) != string(content) {
		t.Fatalf("ArtifactBytes round-trip failed: ok=%v got=%q", ok, got)
	}
}

func TestPutArtifactRejectsBadInput(t *testing.T) {
	s := NewMemStore()
	if _, err := s.PutArtifact(Artifact{Kind: "video"}, []byte("x")); !errors.Is(err, ErrUnknownKind) {
		t.Fatalf("unknown kind: err = %v, want ErrUnknownKind", err)
	}
	if _, err := s.PutArtifact(Artifact{Kind: KindFile}, nil); !errors.Is(err, ErrEmptyContent) {
		t.Fatalf("empty content: err = %v, want ErrEmptyContent", err)
	}
}

func TestAllFourKindsStoreAndVerify(t *testing.T) {
	s := NewMemStore()
	const fid = "F-1"

	// exchange — via the archive, with no artefact-aware code in the capture path
	id := s.Put(exchange("GET", "http://127.0.0.1:8080/admin", 200, "<h1>admin</h1>"))
	s.Associate(fid, id)

	if _, err := RecordScreenshot(s, fid, "admin-panel.png", []byte("\x89PNG\r\n\x1a\nfake"), Artifact{Tool: "browsershot"}); err != nil {
		t.Fatalf("RecordScreenshot: %v", err)
	}
	if _, err := RecordFile(s, fid, "config.php", "text/x-php", []byte("<?php $db_pass = '[REDACTED]';"), Artifact{Tool: "dotgit"}); err != nil {
		t.Fatalf("RecordFile: %v", err)
	}
	if _, err := RecordTranscript(s, fid, "nmap -sV 127.0.0.1", []byte("8080/tcp open http"), Artifact{Tool: "portscan"}); err != nil {
		t.Fatalf("RecordTranscript: %v", err)
	}

	m := s.Manifest(fid)
	if len(m.Entries) != 4 {
		t.Fatalf("manifest holds %d entries, want 4 (one per kind)", len(m.Entries))
	}
	kinds := map[Kind]bool{}
	for _, e := range m.Entries {
		kinds[e.Kind] = true
		if e.Hash == "" || e.Size == 0 {
			t.Fatalf("entry %+v is not addressed", e)
		}
	}
	for _, want := range []Kind{KindExchange, KindScreenshot, KindFile, KindTranscript} {
		if !kinds[want] {
			t.Fatalf("manifest is missing kind %q", want)
		}
	}
	if err := s.VerifyManifest(m); err != nil {
		t.Fatalf("freshly built manifest does not verify: %v", err)
	}
	if len(m.Kinds()) != 4 {
		t.Fatalf("Kinds() = %v, want 4 distinct", m.Kinds())
	}
}

func TestManifestIsDeterministic(t *testing.T) {
	build := func() Manifest {
		s := NewMemStore()
		const fid = "F-7"
		// Insert in a different order each time to prove the manifest's order
		// comes from content, not from insertion.
		ids := []string{
			s.Put(exchange("GET", "http://127.0.0.1:8080/a", 200, "aaa")),
			s.Put(exchange("GET", "http://127.0.0.1:8080/b", 404, "bbb")),
		}
		s.Associate(fid, ids[1], ids[0])
		if _, err := RecordFile(s, fid, "z.txt", "text/plain", []byte("zzz"), Artifact{}); err != nil {
			t.Fatalf("RecordFile: %v", err)
		}
		return s.Manifest(fid)
	}
	first, second := build(), build()
	if first.Hash != second.Hash {
		t.Fatalf("manifest hash is not deterministic: %s vs %s", first.Hash, second.Hash)
	}
	if first.TotalBytes != second.TotalBytes {
		t.Fatalf("total bytes differ: %d vs %d", first.TotalBytes, second.TotalBytes)
	}
	for i := range first.Entries {
		if first.Entries[i].Hash != second.Entries[i].Hash {
			t.Fatalf("entry %d differs between builds", i)
		}
	}
	// The order must be (kind, hash) ascending.
	for i := 1; i < len(first.Entries); i++ {
		p, c := first.Entries[i-1], first.Entries[i]
		if p.Kind > c.Kind || (p.Kind == c.Kind && p.Hash > c.Hash) {
			t.Fatalf("entries out of canonical order at %d: %v then %v", i, p, c)
		}
	}
}

func TestVerifyManifestCatchesTampering(t *testing.T) {
	s := NewMemStore()
	const fid = "F-2"
	a, err := RecordFile(s, fid, "leak.txt", "text/plain", []byte("the original bytes"), Artifact{})
	if err != nil {
		t.Fatalf("RecordFile: %v", err)
	}
	good := s.Manifest(fid)
	if err := s.VerifyManifest(good); err != nil {
		t.Fatalf("baseline manifest must verify: %v", err)
	}

	// 1. Content swapped under its own hash — the store was tampered with.
	s.blobs[a.Hash] = []byte("forged bytes of a different length")
	if err := s.VerifyManifest(good); !errors.Is(err, ErrContentMismatch) {
		t.Fatalf("swapped content: err = %v, want ErrContentMismatch", err)
	}
	s.blobs[a.Hash] = []byte("the original bytes")

	// 2. The artefact is gone — the proof cannot be produced.
	delete(s.blobs, a.Hash)
	if err := s.VerifyManifest(good); !errors.Is(err, ErrArtifactMissing) {
		t.Fatalf("missing artefact: err = %v, want ErrArtifactMissing", err)
	}
	s.blobs[a.Hash] = []byte("the original bytes")

	// 3. An entry was DROPPED from the manifest while its hash stayed. The set
	//    changed, so the manifest hash must no longer cover it.
	shrunk := good
	shrunk.Entries = nil
	if err := s.VerifyManifest(shrunk); !errors.Is(err, ErrManifestMismatch) {
		t.Fatalf("dropped entry: err = %v, want ErrManifestMismatch", err)
	}

	// 4. A size was edited to understate how much was captured.
	lied := Manifest{FindingID: good.FindingID, Hash: good.Hash, TotalBytes: good.TotalBytes,
		Entries: append([]Artifact(nil), good.Entries...)}
	lied.Entries[0].Size = 1
	if err := s.VerifyManifest(lied); !errors.Is(err, ErrContentMismatch) {
		t.Fatalf("edited size: err = %v, want ErrContentMismatch", err)
	}

	// 5. The manifest was re-pointed at a different finding.
	moved := good
	moved.FindingID = "F-999"
	if err := s.VerifyManifest(moved); !errors.Is(err, ErrManifestMismatch) {
		t.Fatalf("re-pointed finding: err = %v, want ErrManifestMismatch", err)
	}
}

func TestManifestAnnotationDoesNotBreakVerification(t *testing.T) {
	// Renaming an artefact or adding a label is an operator improving a report.
	// It must not invalidate a hash a client already verified, or verification
	// failures stop meaning anything.
	s := NewMemStore()
	const fid = "F-3"
	a, err := RecordFile(s, fid, "vague-name", "text/plain", []byte("proof bytes"), Artifact{})
	if err != nil {
		t.Fatalf("RecordFile: %v", err)
	}
	before := s.Manifest(fid)

	stored := s.artifacts[a.Hash]
	stored.Name = "a much clearer name"
	stored.Labels = map[string]string{"param": "id"}
	s.artifacts[a.Hash] = stored

	after := s.Manifest(fid)
	if after.Hash != before.Hash {
		t.Fatalf("annotation changed the manifest hash: %s -> %s", before.Hash, after.Hash)
	}
	if err := s.VerifyManifest(after); err != nil {
		t.Fatalf("annotated manifest must still verify: %v", err)
	}
}

func TestEmptyManifestVerifies(t *testing.T) {
	s := NewMemStore()
	m := s.Manifest("F-nothing")
	if !m.Empty() {
		t.Fatalf("manifest for a finding with no proof should be empty, got %d entries", len(m.Entries))
	}
	if err := s.VerifyManifest(m); err != nil {
		t.Fatalf("an empty manifest attests to nothing and must verify: %v", err)
	}
	// Two different findings with no proof must not share a manifest hash: the
	// attestation is about a specific finding.
	if other := s.Manifest("F-other"); other.Hash == m.Hash {
		t.Fatal("empty manifests for different findings share a hash")
	}
}

func TestCanonicalExchangeIsStableAndRedactionSafe(t *testing.T) {
	rec := exchange("get", "http://127.0.0.1:8080/login", 200, "welcome")
	rec.RequestHeaders.Set("Authorization", "[REDACTED]")
	rec.ResponseTruncated = true

	first := string(CanonicalExchange(rec))
	for i := 0; i < 20; i++ {
		if got := string(CanonicalExchange(rec)); got != first {
			t.Fatalf("CanonicalExchange is not stable across calls:\n%q\n%q", first, got)
		}
	}
	if !strings.HasPrefix(first, "GET http://127.0.0.1:8080/login HTTP/1.1\n") {
		t.Fatalf("request line is wrong: %q", strings.SplitN(first, "\n", 2)[0])
	}
	if !strings.Contains(first, "Accept: */*\nAuthorization: [REDACTED]\n") {
		t.Fatalf("headers are not name-sorted: %q", first)
	}
	if !strings.Contains(first, "[response body truncated]") {
		t.Fatal("a capped capture must say so inside the hashed content")
	}
	// A header-order permutation is the same exchange and must hash alike.
	permuted := exchange("GET", "http://127.0.0.1:8080/login", 200, "welcome")
	permuted.RequestHeaders = http.Header{"Authorization": {"[REDACTED]"}, "Accept": {"*/*"}, "User-Agent": {"tyto"}}
	permuted.ResponseTruncated = true
	if string(CanonicalExchange(permuted)) != first {
		t.Fatal("header map order leaked into the canonical form")
	}
}

func TestExchangeArtefactsNeedNoCapturePathChange(t *testing.T) {
	// The whole bridge from E1: a tool associates an evidence ID the old way and
	// gets a hashed, verifiable artefact with no artefact-aware code anywhere.
	s := NewMemStore()
	const fid = "F-4"
	id := s.Put(exchange("POST", "http://127.0.0.1:8080/search", 500, "SQL syntax error"))
	s.Associate(fid, id)

	m := s.Manifest(fid)
	if len(m.Entries) != 1 || m.Entries[0].Kind != KindExchange {
		t.Fatalf("expected one exchange artefact, got %+v", m.Entries)
	}
	e := m.Entries[0]
	if e.EvidenceID != id {
		t.Fatalf("artefact does not point back at its archive record: %q != %q", e.EvidenceID, id)
	}
	if e.Labels["request_hash"] == "" {
		t.Fatal("exchange artefact lost the archive pivot keys")
	}
	if err := s.VerifyManifest(m); err != nil {
		t.Fatalf("exchange manifest does not verify: %v", err)
	}
	// Calling Manifest repeatedly must not multiply artefacts.
	if again := s.Manifest(fid); len(again.Entries) != 1 || again.Hash != m.Hash {
		t.Fatalf("Manifest is not idempotent: %d entries, hash %s", len(again.Entries), again.Hash)
	}
}

func TestBindArtifactsIgnoresUnknownAndDuplicateHashes(t *testing.T) {
	s := NewMemStore()
	const fid = "F-5"
	a, err := s.PutArtifact(Artifact{Kind: KindFile, Name: "x"}, []byte("x"))
	if err != nil {
		t.Fatalf("PutArtifact: %v", err)
	}
	s.BindArtifacts(fid, a.Hash, a.Hash, "sha256:deadbeef", "")
	m := s.Manifest(fid)
	if len(m.Entries) != 1 {
		t.Fatalf("expected 1 entry after duplicate/unknown binds, got %d", len(m.Entries))
	}
	if err := s.VerifyManifest(m); err != nil {
		t.Fatalf("manifest must verify; binding a phantom hash would break it: %v", err)
	}
}

func TestMemStoreSatisfiesArtifactStore(t *testing.T) {
	var _ ArtifactStore = NewMemStore()
	var _ Archive = NewMemStore()
	var _ Store = NewMemStore()
}

func TestShortHash(t *testing.T) {
	full := HashPrefix + "0123456789abcdef0123"
	if got := ShortHash(full); got != HashPrefix+"0123456789ab" {
		t.Fatalf("ShortHash = %q", got)
	}
	if got := ShortHash(HashPrefix + "abc"); got != HashPrefix+"abc" {
		t.Fatalf("short input should pass through: %q", got)
	}
}
