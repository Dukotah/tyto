package evidence

import (
	"strings"
	"testing"
	"time"
)

func TestHasProofNeedsABinding(t *testing.T) {
	s := NewMemStore()
	id := s.Put(Record{Tool: "portscan", Host: "127.0.0.1:8080", CapturedAt: time.Now()})

	if HasProof(s, "F1") {
		t.Error("captured traffic that is not bound to the finding is not its proof")
	}
	s.Associate("F1", id)
	if !HasProof(s, "F1") {
		t.Error("a bound exchange is proof")
	}
	if HasProof(s, "") || HasProof(nil, "F1") {
		t.Error("no store and no id means no proof")
	}
}

func TestHasProofAcceptsAnArtefact(t *testing.T) {
	s := NewMemStore()
	if _, err := RecordTranscript(s, "F2", "nmap -sV 127.0.0.1",
		[]byte("8080/tcp open http"), Artifact{Tool: "portscan"}); err != nil {
		t.Fatalf("RecordTranscript: %v", err)
	}
	if !HasProof(s, "F2") {
		t.Error("a hashed artefact is proof for a tool that never speaks HTTP")
	}
}

func TestBindTranscriptProofOnlyFillsTheUnproven(t *testing.T) {
	s := NewMemStore()
	exID := s.Put(Record{Tool: "webcheck", Host: "127.0.0.1:8080", CapturedAt: time.Now()})
	s.Associate("F-http", exID)

	n := BindTranscriptProof(s, "portscan", "127.0.0.1", "A1",
		"8080/tcp open http\n", []string{"F-http", "F-scan", ""})
	if n != 1 {
		t.Fatalf("bound %d, want 1 (the finding that had nothing)", n)
	}
	if !HasProof(s, "F-scan") {
		t.Error("the non-HTTP finding must now cite its transcript")
	}
	arts := s.ArtifactsFor("F-scan")
	if len(arts) != 1 || arts[0].Kind != KindTranscript {
		t.Fatalf("want one transcript artefact, got %+v", arts)
	}
	if !strings.Contains(arts[0].Name, "portscan") {
		t.Errorf("the artefact must name the command that produced it: %q", arts[0].Name)
	}
	if got, ok := s.ArtifactBytes(arts[0].Hash); !ok || !strings.Contains(string(got), "8080/tcp") {
		t.Errorf("the stored bytes must be the tool's own output: %q", string(got))
	}
	// The manifest a client verifies must verify.
	if err := s.VerifyManifest(s.Manifest("F-scan")); err != nil {
		t.Errorf("manifest does not verify: %v", err)
	}
}

func TestBindTranscriptProofRefusesEmptyOutput(t *testing.T) {
	s := NewMemStore()
	if n := BindTranscriptProof(s, "portscan", "127.0.0.1", "A1", "   \n", []string{"F1"}); n != 0 {
		t.Fatalf("bound %d, want 0: there is nothing to show", n)
	}
	if HasProof(s, "F1") {
		t.Error("an empty transcript is not proof")
	}
}
