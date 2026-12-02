package audit

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A nested STRUCT in a record payload used to break the chain: it marshalled in
// field order when written and in sorted-key order when read back, so an
// untouched log verified as tampered. This is the cross-lane shape — one lane
// put a struct in an audit payload (the B7 budget ledger), another lane shipped
// the verifier (H8), and neither could see the other.
func TestStructPayloadStillVerifies(t *testing.T) {
	type usage struct {
		Cycles    int           `json:"cycles"`
		Actions   int           `json:"actions"`
		StartedAt time.Time     `json:"started_at"`
		Elapsed   time.Duration `json:"elapsed"`
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "a.jsonl")
	log, closer, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Record("info", map[string]any{
		"event": "engagement_end",
		"usage": usage{Cycles: 1, Actions: 7, StartedAt: time.Now().UTC(), Elapsed: 89903145},
	}); err != nil {
		t.Fatal(err)
	}
	if err := closer(); err != nil {
		t.Fatal(err)
	}
	res, err := VerifyFile(path)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(res.Problems) != 0 {
		t.Fatalf("an untouched log with a struct payload failed verification: %+v", res.Problems)
	}
}

// Canonicalization must not move the hash of a payload that was ALREADY maps and
// scalars, or every audit log written before the fix would stop verifying.
func TestCanonicalizationDoesNotMoveExistingHashes(t *testing.T) {
	data := map[string]any{"tool": "httpprobe", "target": "http://127.0.0.1:8080",
		"params": map[string]any{"url": "http://127.0.0.1:8080", "depth": 2.0}}
	e := Entry{Seq: 3, Time: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		Kind: "action", Data: data, PrevHash: GenesisHash}
	before := hashEntry(e)
	canon, err := canonicalData(data)
	if err != nil {
		t.Fatal(err)
	}
	e.Data = canon
	if after := hashEntry(e); after != before {
		t.Fatalf("canonicalization changed a map-only payload's hash: %s -> %s", before, after)
	}
}

// A payload that cannot be canonicalized fails CLOSED: no record is written and
// the chain does not advance, rather than a record landing with a hash nobody
// can reproduce.
func TestUncanonicalizablePayloadFailsClosed(t *testing.T) {
	var buf bytes.Buffer
	log := NewLog(&buf)
	err := log.Record("info", map[string]any{"bad": func() {}})
	if err == nil {
		t.Fatal("a payload json cannot marshal was accepted")
	}
	if buf.Len() != 0 {
		t.Fatalf("a refused record was still written: %q", buf.String())
	}
	if log.Head() != GenesisHash {
		t.Fatal("the chain advanced on a refused record")
	}
}

// Every record this binary writes must read back verifiable, whatever a caller
// put in the payload. Derived from the log itself, not a list of kinds.
func TestEveryWrittenRecordVerifies(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.jsonl")
	log, closer, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	payloads := []map[string]any{
		{"scalar": 1},
		{"nested_map": map[string]any{"z": 1, "a": 2}},
		{"struct": struct {
			Z int `json:"z"`
			A int `json:"a"`
		}{1, 2}},
		{"slice_of_structs": []struct {
			Z int `json:"z"`
			A int `json:"a"`
		}{{1, 2}}},
		{"time": time.Now().UTC(), "dur": 5 * time.Second},
	}
	for i, p := range payloads {
		if err := log.Record("info", p); err != nil {
			t.Fatalf("payload %d: %v", i, err)
		}
	}
	if err := closer(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	n := len(bytes.Split(bytes.TrimRight(raw, "\n"), []byte("\n")))
	if n != len(payloads) {
		t.Fatalf("wrote %d records for %d payloads", n, len(payloads))
	}
	res, err := VerifyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Problems) != 0 {
		t.Fatalf("%d of %d written records do not verify: %+v", len(res.Problems), n, res.Problems)
	}
	var e Entry
	if err := json.Unmarshal(bytes.Split(bytes.TrimRight(raw, "\n"), []byte("\n"))[2], &e); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.Data["struct"].(map[string]any); !ok {
		t.Fatalf("a struct payload did not land as an object: %#v", e.Data["struct"])
	}
}

// The export bundle's selling point is that the CLIENT can redo the hash without
// tyto. Go's encoding/json HTML-escapes `<`, `>` and `&`, and tool output is full
// of `->`, so an algorithm description that omits that detail is not reproducible
// in any other language. This asserts the document names it.
func TestVerifyReadmeNamesTheEscapingAClientNeeds(t *testing.T) {
	doc := verifyReadme(Result{Records: 1, LastSeq: 0, Head: "deadbeef"})
	for _, want := range []string{`\u003e`, `\u003c`, `\u0026`, "sorted", "SHA-256"} {
		if !strings.Contains(doc, want) {
			t.Errorf("VERIFY.md does not mention %q, so a non-Go client cannot "+
				"reproduce the chain:\n%s", want, doc)
		}
	}
}

// A record whose payload contains the characters Go escapes must still verify,
// and must still verify through the DOCUMENTED preimage. This is the record
// shape that silently broke client-side reproduction.
func TestRecordWithEscapedCharactersVerifies(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.jsonl")
	log, closer, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Record("result", map[string]any{
		"output":  `http://127.0.0.1:8080 -> 200 OK & <script>alert(1)</script>`,
		"success": true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := closer(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`\u003e`)) {
		t.Fatal("expected Go's HTML escaping in the written record; the documented " +
			"algorithm describes it, so the writer must still produce it")
	}
	res, err := VerifyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Problems) != 0 {
		t.Fatalf("a record with escaped characters failed verification: %+v", res.Problems)
	}
}
