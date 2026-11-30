package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/evidence"
)

// TestReportReferencesArtefactsByHash is H1's done-when, in two halves: the
// rendered report must cite proof by content hash, and every manifest it cites
// must verify against the store that produced it.
func TestReportReferencesArtefactsByHash(t *testing.T) {
	eng, st, arc := proofFixture(t)

	// Give the non-HTTP finding the artefact kind its proof actually lives in,
	// so the report is exercised across more than one artefact kind.
	if _, err := evidence.RecordTranscript(arc, "F-nonhttp",
		"openssl s_client -tls1 -connect 127.0.0.1:443",
		[]byte("Protocol  : TLSv1\nCipher    : AES128-SHA\n"), evidence.Artifact{Tool: "tlscheck"}); err != nil {
		t.Fatalf("RecordTranscript: %v", err)
	}
	if _, err := evidence.RecordScreenshot(arc, "F-proven", "error-page.png",
		[]byte("\x89PNG\r\n\x1a\nsql error page"), evidence.Artifact{Tool: "browsershot"}); err != nil {
		t.Fatalf("RecordScreenshot: %v", err)
	}

	r := BuildWithEvidence(eng, st, arc)

	// ── half one: the report references artefacts by hash ────────────────────
	proven := findViewByTitle(t, r, "SQL injection in id")
	if proven.Manifest == nil {
		t.Fatal("a proven finding carries no evidence manifest")
	}
	hashes := proven.ArtifactHashes()
	if len(hashes) != 2 {
		t.Fatalf("expected 2 artefact hashes (exchange + screenshot), got %d: %v", len(hashes), hashes)
	}
	for _, h := range hashes {
		if !strings.HasPrefix(h, evidence.HashPrefix) {
			t.Fatalf("artefact reference %q is not a labelled content hash", h)
		}
		if _, ok := arc.ArtifactBytes(h); !ok {
			t.Fatalf("report cites %s but the store holds no bytes for it", h)
		}
	}

	nonHTTP := findViewByTitle(t, r, "TLS 1.0 enabled")
	if nonHTTP.Manifest == nil || len(nonHTTP.Manifest.Entries) != 1 {
		t.Fatalf("the non-HTTP finding should carry exactly one transcript artefact, got %+v", nonHTTP.Manifest)
	}
	if k := nonHTTP.Manifest.Entries[0].Kind; k != evidence.KindTranscript {
		t.Fatalf("non-HTTP proof stored as kind %q, want %q", k, evidence.KindTranscript)
	}

	// A finding with no proof at all must carry no manifest rather than an
	// empty one dressed up as evidence.
	if unbound := findViewByTitle(t, r, "Reflected XSS"); unbound.Manifest != nil {
		t.Fatalf("a finding with no proof got a manifest: %+v", unbound.Manifest)
	}

	// Totals must count DISTINCT artefacts.
	if r.Totals.Artifacts != 3 {
		t.Fatalf("Totals.Artifacts = %d, want 3 distinct (1 bound exchange, 1 screenshot, 1 transcript)", r.Totals.Artifacts)
	}
	if r.Totals.ArtifactBytes == 0 {
		t.Fatal("Totals.ArtifactBytes was not computed")
	}

	// ── half two: the manifests verify ───────────────────────────────────────
	if errs := VerifyManifests(r, arc); len(errs) != 0 {
		t.Fatalf("manifests do not verify: %v", errs)
	}

	// And verification is not vacuous. Hand the same report to a store that does
	// not hold the artefacts — which is exactly what a client has if the bundle
	// is incomplete or substituted — and every cited manifest must fail, naming
	// the finding it belongs to.
	empty := evidence.NewMemStore()
	errs := VerifyManifests(r, empty)
	if len(errs) != 2 {
		t.Fatalf("against a store holding no artefacts, both cited manifests must fail; got %d: %v", len(errs), errs)
	}
	joined := errs[0].Error() + "\n" + errs[1].Error()
	if !strings.Contains(joined, "SQL injection in id") || !strings.Contains(joined, "TLS 1.0 enabled") {
		t.Fatalf("verification failures do not localise the findings: %v", errs)
	}
}

// TestManifestRendersInMarkdownAndJSON checks the hash reaches both deliverables.
func TestManifestRendersInMarkdownAndJSON(t *testing.T) {
	eng, st, arc := proofFixture(t)
	r := BuildWithEvidence(eng, st, arc)
	proven := findViewByTitle(t, r, "SQL injection in id")
	short := evidence.ShortHash(proven.Manifest.Hash)

	md := RenderWithEvidence(eng, st, arc)
	if !strings.Contains(md, short) {
		t.Fatalf("Markdown report does not print the manifest hash %s", short)
	}
	if !strings.Contains(md, "Evidence artefacts (distinct, content-addressed): ") {
		t.Fatal("Markdown summary does not report the artefact count")
	}
	if !strings.Contains(md, string(evidence.KindExchange)+" `"+evidence.HashPrefix) {
		t.Fatalf("Markdown report does not cite artefacts by kind and hash:\n%s", md)
	}

	b, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var round Report
	if err := json.Unmarshal(b, &round); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	rp := findViewByTitle(t, round, "SQL injection in id")
	if rp.Manifest == nil || rp.Manifest.Hash != proven.Manifest.Hash {
		t.Fatal("the manifest does not survive a JSON round-trip")
	}
	// The JSON export is what a client verifies against the artefact bundle, so
	// the manifest it carries must still check out after the round-trip.
	if err := arc.VerifyManifest(*rp.Manifest); err != nil {
		t.Fatalf("round-tripped manifest does not verify: %v", err)
	}
}

// TestNoArtefactStoreMeansNoManifest keeps the feature additive: a report built
// the old way must be unchanged, and VerifyManifests must say so rather than
// returning a misleading "all clear".
func TestNoArtefactStoreMeansNoManifest(t *testing.T) {
	eng, st, _ := proofFixture(t)
	r := Build(eng, st)
	for _, f := range r.Findings {
		if f.Manifest != nil {
			t.Fatalf("finding %q got a manifest with no store supplied", f.Title)
		}
	}
	if r.Totals.Artifacts != 0 || r.Totals.ArtifactBytes != 0 {
		t.Fatalf("artefact totals should be zero without a store: %d / %d", r.Totals.Artifacts, r.Totals.ArtifactBytes)
	}
	if errs := VerifyManifests(r, nil); len(errs) != 1 {
		t.Fatalf("VerifyManifests(nil store) must report that it could not verify, got %v", errs)
	}
}

func findViewByTitle(t *testing.T, r Report, title string) FindingView {
	t.Helper()
	for _, f := range r.Findings {
		if f.Title == title {
			return f
		}
	}
	t.Fatalf("no finding titled %q in the report", title)
	return FindingView{}
}
