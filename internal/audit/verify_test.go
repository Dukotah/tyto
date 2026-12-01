package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeChain writes n chained records to a temp file and returns its path.
func writeChain(t *testing.T, n int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	log, closer, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	kinds := []string{"decision", "action", "result", "approval", "info"}
	for i := 0; i < n; i++ {
		if err := log.Record(kinds[i%len(kinds)], map[string]any{"i": i, "note": "record"}); err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
	}
	if err := closer(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return path
}

func readLines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return strings.Split(strings.TrimRight(string(data), "\n"), "\n")
}

func writeLines(t *testing.T, path string, lines []string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func TestVerifyIntactChain(t *testing.T) {
	path := writeChain(t, 12)
	res, err := VerifyFile(path)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !res.OK() {
		t.Fatalf("intact chain reported broken: %v", res.Problems)
	}
	if res.Records != 12 || res.FirstSeq != 0 || res.LastSeq != 11 {
		t.Errorf("unexpected shape: %+v", res)
	}
	if res.Head == "" || res.Head == GenesisHash {
		t.Errorf("no chain head reported: %q", res.Head)
	}
	// The kind counts must add up to the record count — derived, not hardcoded.
	total := 0
	for _, n := range res.Kinds {
		total += n
	}
	if total != res.Records {
		t.Errorf("kind counts sum to %d, not %d records", total, res.Records)
	}
	if !strings.Contains(res.Summary(), "chain intact") {
		t.Errorf("summary does not say the chain is intact: %q", res.Summary())
	}
}

// TestTamperedRecordIsDetectedAndLocalised is H8's done-when: one record is
// edited, and the verifier must name THAT record.
func TestTamperedRecordIsDetectedAndLocalised(t *testing.T) {
	path := writeChain(t, 10)
	lines := readLines(t, path)

	const victim = 4 // 0-based index → seq 4, file line 5
	var e Entry
	if err := json.Unmarshal([]byte(lines[victim]), &e); err != nil {
		t.Fatalf("unmarshal victim: %v", err)
	}
	if e.Seq != uint64(victim) {
		t.Fatalf("fixture assumption broken: line %d holds seq %d", victim+1, e.Seq)
	}
	// Edit the payload and leave the hash alone — exactly what an in-place
	// tamper looks like.
	e.Data["note"] = "quietly rewritten"
	edited, err := json.Marshal(e)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	lines[victim] = string(edited)
	writeLines(t, path, lines)

	res, err := VerifyFile(path)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if res.OK() {
		t.Fatal("a tampered record verified clean")
	}
	if res.Records != 10 {
		t.Errorf("verifier stopped early: read %d of 10 records", res.Records)
	}

	// Localisation: the content-hash mismatch must name seq 4, on line 5, and
	// nothing else may be accused of one.
	var mismatches []Problem
	for _, p := range res.Problems {
		if p.Kind == ProblemHashMismatch {
			mismatches = append(mismatches, p)
		}
	}
	if len(mismatches) != 1 {
		t.Fatalf("expected exactly 1 content-hash mismatch, got %d: %v", len(mismatches), res.Problems)
	}
	got := mismatches[0]
	if got.Seq != uint64(victim) {
		t.Errorf("mismatch localised to seq %d, want %d", got.Seq, victim)
	}
	if got.Line != victim+1 {
		t.Errorf("mismatch localised to line %d, want %d", got.Line, victim+1)
	}
	if !strings.Contains(got.Detail, "altered") {
		t.Errorf("problem detail is not actionable: %q", got.Detail)
	}
	// Records before the tampered one must not be implicated at all.
	for _, p := range res.Problems {
		if p.Seq < uint64(victim) {
			t.Errorf("record seq %d before the tamper was implicated: %s", p.Seq, p.Detail)
		}
	}
}

// TestDeletedRecordIsDetectedAndLocalised: removing a record breaks the link at
// the record that followed it, and the gap says how many went missing.
func TestDeletedRecordIsDetectedAndLocalised(t *testing.T) {
	path := writeChain(t, 8)
	lines := readLines(t, path)
	const removed = 3
	lines = append(lines[:removed], lines[removed+1:]...)
	writeLines(t, path, lines)

	res, err := VerifyFile(path)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if res.OK() {
		t.Fatal("a deleted record verified clean")
	}
	var link, gap *Problem
	for i := range res.Problems {
		switch res.Problems[i].Kind {
		case ProblemBrokenLink:
			if link == nil {
				link = &res.Problems[i]
			}
		case ProblemSeqGap:
			if gap == nil {
				gap = &res.Problems[i]
			}
		}
	}
	if link == nil || gap == nil {
		t.Fatalf("deletion not reported as a broken link plus a sequence gap: %v", res.Problems)
	}
	if link.Seq != uint64(removed)+1 {
		t.Errorf("broken link localised to seq %d, want %d (the record after the hole)", link.Seq, removed+1)
	}
	if gap.Seq != uint64(removed)+1 {
		t.Errorf("sequence gap localised to seq %d, want %d", gap.Seq, removed+1)
	}
	if !strings.Contains(gap.Detail, "1 record(s) are missing") {
		t.Errorf("gap does not quantify the loss: %q", gap.Detail)
	}
}

// TestReorderedRecordsAreDetected: a swap keeps every hash valid on its own, so
// only the links can catch it.
func TestReorderedRecordsAreDetected(t *testing.T) {
	path := writeChain(t, 6)
	lines := readLines(t, path)
	lines[2], lines[3] = lines[3], lines[2]
	writeLines(t, path, lines)

	res, err := VerifyFile(path)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if res.OK() {
		t.Fatal("reordered records verified clean")
	}
	for _, p := range res.Problems {
		if p.Kind == ProblemHashMismatch {
			t.Errorf("a reordered (not edited) record was reported as content-altered: %s", p)
		}
	}
	found := false
	for _, p := range res.Problems {
		if p.Kind == ProblemBrokenLink {
			found = true
		}
	}
	if !found {
		t.Errorf("reordering produced no broken-link problem: %v", res.Problems)
	}
}

// TestTruncatedRecordIsReported: a half-written line is unreadable, not silently
// skipped.
func TestTruncatedRecordIsReported(t *testing.T) {
	path := writeChain(t, 5)
	lines := readLines(t, path)
	lines[2] = lines[2][:len(lines[2])/2]
	writeLines(t, path, lines)

	res, err := VerifyFile(path)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if res.OK() {
		t.Fatal("a truncated record verified clean")
	}
	var unreadable *Problem
	for i := range res.Problems {
		if res.Problems[i].Kind == ProblemUnreadable {
			unreadable = &res.Problems[i]
		}
	}
	if unreadable == nil {
		t.Fatalf("truncation not reported as unreadable: %v", res.Problems)
	}
	if unreadable.Line != 3 {
		t.Errorf("truncation localised to line %d, want 3", unreadable.Line)
	}
}

func TestVerifyEmptyAndMissing(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.jsonl")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := VerifyFile(empty)
	if err != nil {
		t.Fatalf("verify empty: %v", err)
	}
	if !res.OK() || res.Records != 0 {
		t.Errorf("empty log: %+v", res)
	}
	if res.Summary() != "no audit records" {
		t.Errorf("empty summary: %q", res.Summary())
	}
	if _, err := VerifyFile(filepath.Join(dir, "nope.jsonl")); err == nil {
		t.Error("a missing log verified without error")
	}
}

// TestExportBundleIsSelfContained: the client's copy carries the log, the
// algorithm and the head hash.
func TestExportBundleIsSelfContained(t *testing.T) {
	path := writeChain(t, 7)
	dir := filepath.Join(t.TempDir(), "bundle")
	res, err := ExportVerificationBundle(path, dir)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if !res.OK() {
		t.Fatalf("export of an intact log reported problems: %v", res.Problems)
	}

	orig, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	copied, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatalf("bundle has no log copy: %v", err)
	}
	if string(orig) != string(copied) {
		t.Error("exported log is not a byte-for-byte copy")
	}

	readme, err := os.ReadFile(filepath.Join(dir, "VERIFY.md"))
	if err != nil {
		t.Fatalf("bundle has no VERIFY.md: %v", err)
	}
	for _, want := range []string{"SHA-256", "prev_hash", GenesisHash, res.Head, "seq"} {
		if !strings.Contains(string(readme), want) {
			t.Errorf("VERIFY.md does not mention %q, so the client cannot redo the computation", want)
		}
	}

	verdict, err := os.ReadFile(filepath.Join(dir, "verify.json"))
	if err != nil {
		t.Fatalf("bundle has no verify.json: %v", err)
	}
	var parsed Result
	if err := json.Unmarshal(verdict, &parsed); err != nil {
		t.Fatalf("verify.json is not valid JSON: %v", err)
	}
	if parsed.Head != res.Head || parsed.Records != res.Records {
		t.Errorf("verify.json disagrees with the verdict: %+v vs %+v", parsed, res)
	}

	// Re-verifying the exported copy must give the same answer: the bundle is
	// the artefact, so it has to stand on its own.
	again, err := VerifyFile(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatalf("re-verify bundle: %v", err)
	}
	if !again.OK() || again.Head != res.Head {
		t.Errorf("exported bundle does not re-verify: %+v", again)
	}
}

// TestExportOfATamperedLogStillNamesTheRecord: the bundle must not launder a
// broken chain into a clean-looking deliverable.
func TestExportOfATamperedLogStillNamesTheRecord(t *testing.T) {
	path := writeChain(t, 6)
	lines := readLines(t, path)
	var e Entry
	if err := json.Unmarshal([]byte(lines[2]), &e); err != nil {
		t.Fatal(err)
	}
	e.Data["note"] = "tampered"
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	lines[2] = string(b)
	writeLines(t, path, lines)

	dir := filepath.Join(t.TempDir(), "bundle")
	res, err := ExportVerificationBundle(path, dir)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if res.OK() {
		t.Fatal("tampered log exported as intact")
	}
	readme, err := os.ReadFile(filepath.Join(dir, "VERIFY.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(readme), "CHAIN BROKEN") {
		t.Error("VERIFY.md does not disclose that the chain is broken")
	}
	if !strings.Contains(string(readme), "record seq 2") {
		t.Errorf("VERIFY.md does not name the offending record:\n%s", readme)
	}
}

// TestVerifyDoesNotWriteToTheLog: a verifier that could modify the trail would
// defeat its own purpose.
func TestVerifyDoesNotWriteToTheLog(t *testing.T) {
	path := writeChain(t, 4)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFile(path); err != nil {
		t.Fatal(err)
	}
	if _, err := ExportVerificationBundle(path, filepath.Join(t.TempDir(), "b")); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("verification modified the audit log")
	}
}

// TestEveryProblemKindIsReachable derives the list of problem kinds from the
// constants and asserts each one is actually produced by some tamper, so a kind
// cannot be declared and never wired up.
func TestEveryProblemKindIsReachable(t *testing.T) {
	kinds := []string{ProblemUnreadable, ProblemHashMismatch, ProblemBrokenLink, ProblemSeqGap, ProblemBadGenesis}
	seen := map[string]bool{}

	record := func(res Result) {
		for _, p := range res.Problems {
			seen[p.Kind] = true
		}
	}

	// edit → hash mismatch
	p1 := writeChain(t, 5)
	l := readLines(t, p1)
	var e Entry
	if err := json.Unmarshal([]byte(l[1]), &e); err != nil {
		t.Fatal(err)
	}
	e.Data["note"] = "x"
	b, _ := json.Marshal(e)
	l[1] = string(b)
	writeLines(t, p1, l)
	r, _ := VerifyFile(p1)
	record(r)

	// delete → broken link + seq gap
	p2 := writeChain(t, 5)
	l2 := readLines(t, p2)
	writeLines(t, p2, append(l2[:2], l2[3:]...))
	r2, _ := VerifyFile(p2)
	record(r2)

	// truncate → unreadable
	p3 := writeChain(t, 3)
	l3 := readLines(t, p3)
	l3[1] = l3[1][:4]
	writeLines(t, p3, l3)
	r3, _ := VerifyFile(p3)
	record(r3)

	// rewritten genesis → bad genesis
	p4 := writeChain(t, 3)
	l4 := readLines(t, p4)
	var g Entry
	if err := json.Unmarshal([]byte(l4[0]), &g); err != nil {
		t.Fatal(err)
	}
	g.PrevHash = "not-genesis"
	g.Hash = hashEntry(g) // re-chained so ONLY the genesis check can catch it
	gb, _ := json.Marshal(g)
	l4[0] = string(gb)
	writeLines(t, p4, l4)
	r4, _ := VerifyFile(p4)
	record(r4)

	for _, k := range kinds {
		if !seen[k] {
			t.Errorf("problem kind %q is declared but no tamper produces it", k)
		}
	}
	if len(seen) != len(kinds) {
		t.Errorf("verifier produced %d kinds, %d are declared: %v", len(seen), len(kinds), seen)
	}
}
