package deserprobe

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/state"
)

// What the tightened decision rule STILL finds, and what it now declines. These
// sit beside signed_test.go: that file proves the false positive is gone, this
// one proves the detector was not deleted to get there.

// The error oracle: the same uniform-rejection shape as the MAC case, but the
// rejection quotes the FORMAT'S OWN deserialiser error. A MAC failure page does
// not contain "unserialize(): Error at offset", so this is the discriminator,
// and it must still produce a claim.
func TestUniformRejectionWithTheRuntimesOwnErrorIsStillAClaim(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, ok := cookieVal(r, "state")
		if !ok {
			http.SetCookie(w, &http.Cookie{Name: "state", Value: b64(profileBlob), Path: "/"})
			fmt.Fprint(w, "<h1>Desk</h1><p>state issued</p>")
			return
		}
		dec, err := base64.StdEncoding.DecodeString(raw)
		if err == nil {
			if _, derr := phpDecode(string(dec)); derr == nil {
				fmt.Fprint(w, "<h1>Desk</h1><p>state loaded</p>")
				return
			}
		}
		// ONE rejection path for every wrong input — but it is the runtime's
		// own complaint, which is what makes it a parse rather than a gate.
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, "<pre>Warning: unserialize(): Error at offset 14 of 61 bytes</pre>")
	}))
	t.Cleanup(srv.Close)

	res := run(t, srv.URL, nil)
	if len(res.Findings) == 0 {
		t.Fatalf("the runtime named itself in its own error and nothing was claimed (%s)", res.Output)
	}
	f := res.Findings[0]
	if f.Severity < state.SeverityMedium {
		t.Errorf("an error oracle establishes the parse; severity = %v", f.Severity)
	}
	if !strings.Contains(f.Title, "Insecure deserialization") {
		t.Errorf("the claim is missing from the title: %q", f.Title)
	}
	if !strings.Contains(f.Description, "unserialize()") {
		t.Errorf("the finding must quote the error it rests on:\n%s", f.Description)
	}
}

// A uniform rejection whose error is NOT the format's own (a generic 400, a WAF
// page) stays surface. This is the rule that carries the fix: the signature veto
// only helps when the target is talkative, and most are not.
func TestUniformRejectionWithAGenericErrorIsSurfaceOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, ok := cookieVal(r, "state")
		if !ok {
			http.SetCookie(w, &http.Cookie{Name: "state", Value: b64(profileBlob), Path: "/"})
			fmt.Fprint(w, "<h1>Desk</h1><p>state issued</p>")
			return
		}
		if raw == b64(profileBlob) {
			fmt.Fprint(w, "<h1>Desk</h1><p>state loaded</p>")
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, "<h1>Desk</h1><p>that request could not be processed</p>")
	}))
	t.Cleanup(srv.Close)

	res := run(t, srv.URL, nil)
	noVulnerabilityClaim(t, res.Findings, "uniform rejection, generic error")
	f := only(t, res)
	if !strings.Contains(f.Description, "cannot be told apart") {
		t.Errorf("the finding must say WHY no parse is claimed:\n%s", f.Description)
	}
}

// A format-header comparison is not a deserialiser, so it is surface too.
func TestFormatHeaderSniffIsSurfaceNotAParse(t *testing.T) {
	stream := javaStream("sniffed only")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, ok := cookieVal(r, "hint")
		if !ok {
			http.SetCookie(w, &http.Cookie{Name: "hint", Value: b64(string(stream)), Path: "/"})
			fmt.Fprint(w, "<h1>Hints</h1><p>issued</p>")
			return
		}
		b, err := base64.StdEncoding.DecodeString(raw)
		// Two bytes compared, nothing read, nothing parsed.
		if err != nil || len(b) < 2 || b[0] != 0xAC || b[1] != 0xED {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, "<h1>Hints</h1><p>unrecognised token</p>")
			return
		}
		fmt.Fprint(w, "<h1>Hints</h1><p>token shape ok</p>")
	}))
	t.Cleanup(srv.Close)

	res := run(t, srv.URL, nil)
	noVulnerabilityClaim(t, res.Findings, "two-byte magic comparison")
	f := only(t, res)
	if !strings.Contains(f.Description, "not a deserialiser") {
		t.Errorf("the finding must say a header comparison is not a parse:\n%s", f.Description)
	}
}

// The same blob in a cookie AND a response header, parsed in neither. Two
// candidates over identical bytes must not become two surface findings.
func TestTheSameUnprovenBlobInTwoPlacesIsReportedOnce(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Carry-State", b64(profileBlob))
		if _, ok := cookieVal(r, "carry"); !ok {
			http.SetCookie(w, &http.Cookie{Name: "carry", Value: b64(profileBlob), Path: "/"})
		}
		fmt.Fprint(w, "<h1>Flat</h1><p>nothing varies here</p>")
	}))
	t.Cleanup(srv.Close)

	res := run(t, srv.URL, nil)
	noVulnerabilityClaim(t, res.Findings, "one blob, two locations")
	if len(res.Findings) != 1 {
		t.Errorf("one blob in two places produced %d findings; a second unproven report of the "+
			"same bytes is noise: %+v", len(res.Findings), res.Findings)
	}
	if !strings.Contains(res.Output, "surface finding suppressed") {
		t.Errorf("the suppression must be stated, not silent: %q", res.Output)
	}
}

// The protocol-0 pickle rule. The shape alone matched prose; a value opcode is
// required too.
func TestProtocol0PickleRuleRefusesProse(t *testing.T) {
	// Real pickle.dumps({"user": "ana", "level": 3}, 0) output.
	real0 := "(dp0\nVuser\np1\nVana\np2\nsVlevel\np3\nI3\ns."
	if f, _, _, ok := classify(real0); !ok || f != fmtPickle {
		t.Errorf("a real protocol-0 pickle was not recognised: ok=%v format=%q", ok, f)
	}
	for _, prose := range []string{
		"class=x\np1\nfoo.",
		"constructor\np0\nend.",
		"(see the diagram)\np1\nreturn to page 4.",
	} {
		if f, _, _, ok := classify(prose); ok {
			t.Errorf("prose %q classified as %q; the shape rule alone is not a pickle", prose, f)
		}
	}
}
