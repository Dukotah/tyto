package evidence

import (
	"fmt"
	"strings"
)

// The evidence contract (REDESIGN.md phase 4, archive side)
// --------------------------------------------------------
// internal/state owns the rule ("no proof, no Validated") and this file owns the
// answer to "is there proof?", because only the archive knows. The two meet
// through state.ProofOracle, which the run wiring builds from HasProof.

// HasProof reports whether findingID has anything bound to it that a client
// could recompute: an archived HTTP exchange, or a hashed artefact (a
// transcript, a screenshot, a retrieved file).
//
// It is deliberately a question about BINDING, not about existence. Traffic that
// the run captured but never associated with this finding is not this finding's
// proof — that distinction is the whole point of the contract, and conflating
// them is how "the tool issued some requests" became "the finding is validated".
func HasProof(s Store, findingID string) bool {
	if s == nil || findingID == "" {
		return false
	}
	if len(s.For(findingID)) > 0 {
		return true
	}
	if as, ok := s.(ArtifactStore); ok && as != nil {
		if len(as.ArtifactsFor(findingID)) > 0 {
			return true
		}
	}
	return false
}

// maxTranscriptBytes caps a stored transcript. A tool that printed megabytes is
// not better proof than one that printed its first 64 KiB, and the archive is
// held in memory for the length of a run.
const maxTranscriptBytes = 64 << 10

// BindTranscriptProof gives the honest-but-evidence-less adapters real evidence.
//
// Roughly half the arsenal never speaks HTTP — a port scan, a TLS handshake, a
// DNS lookup, a shell command in the Kali backend — so the exchange archive
// structurally cannot hold their proof, and their findings arrived with nothing
// bound. The quality gate then withheld them, which is the wrong answer: the fix
// for a finding with no evidence is to capture its evidence, never to lower the
// bar.
//
// The proof for those tools is the command and what it printed. RecordTranscript
// has stored exactly that since the last wave and nothing in the run path called
// it; this is the caller. It records ONE transcript per action and cites it for
// each finding that the action produced and that has no proof of its own, so a
// finding's manifest is the literal output a client can read, hash and recompute.
//
// It never overwrites better proof: a finding that already cites an exchange or
// an artefact is left alone.
func BindTranscriptProof(s Store, tool, target, actionID, output string, findingIDs []string) int {
	as, ok := s.(ArtifactStore)
	if !ok || as == nil || len(findingIDs) == 0 {
		return 0
	}
	body := strings.TrimSpace(output)
	if body == "" {
		return 0
	}
	if len(body) > maxTranscriptBytes {
		body = body[:maxTranscriptBytes] + "\n[truncated]"
	}
	need := make([]string, 0, len(findingIDs))
	for _, id := range findingIDs {
		if id == "" || HasProof(s, id) {
			continue
		}
		need = append(need, id)
	}
	if len(need) == 0 {
		return 0
	}
	// One stored blob, cited N times: the artefact store is content-addressed,
	// so storing the same transcript per finding would dedup to the same hash
	// anyway, and recording the command once keeps the manifest readable.
	command := fmt.Sprintf("%s %s", tool, target)
	bound := 0
	for _, id := range need {
		meta := Artifact{Tool: tool, ActionID: actionID, Labels: map[string]string{"target": target}}
		if _, err := RecordTranscript(as, id, command, []byte(body), meta); err != nil {
			continue
		}
		bound++
	}
	return bound
}
