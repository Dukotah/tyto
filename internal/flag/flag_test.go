package flag

import (
	"strings"
	"testing"
)

func mustNew(t *testing.T, extra string) *Extractor {
	t.Helper()
	e, err := New(extra)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestExtractFindsTheCommonShapesWithProvenance(t *testing.T) {
	e := mustNew(t, "")
	body := `<html><pre>uid=0(root)
cat /root/flag.txt
flag{th1s_is_the_answer}
</pre></html>`
	got := e.Extract(body, "shellsession", "10.0.0.5", "a-7")
	if len(got) != 1 {
		t.Fatalf("got %d candidates, want 1: %+v", len(got), got)
	}
	c := got[0]
	if c.Value != "flag{th1s_is_the_answer}" {
		t.Errorf("value = %q", c.Value)
	}
	// Provenance is the whole point: without it a flag is a string in a file and
	// the operator cannot tell which challenge it belongs to.
	if c.Tool != "shellsession" || c.Target != "10.0.0.5" || c.ActionID != "a-7" {
		t.Errorf("provenance lost: %+v", c)
	}
	if !strings.Contains(c.Context, "cat /root/flag.txt") {
		t.Errorf("context does not show where it came from: %q", c.Context)
	}
}

func TestExtractHandlesEventFormatsAndTheHexIdiom(t *testing.T) {
	e := mustNew(t, `EXAMPLE\{[^}]+\}`)
	cases := map[string]string{
		"EXAMPLE{custom_event_format}":           "EXAMPLE{custom_event_format}",
		"HTB{machine_rooted}":                    "HTB{machine_rooted}",
		"picoCTF{beginner}":                      "picoCTF{beginner}",
		"ctf{lowercase_variant}":                 "ctf{lowercase_variant}",
		"flag: 0123456789abcdef0123456789abcdef": "0123456789abcdef0123456789abcdef",
	}
	for body, want := range cases {
		got := e.Extract(body, "t", "x", "a")
		if len(got) == 0 {
			t.Errorf("%q matched nothing", body)
			continue
		}
		found := false
		for _, c := range got {
			if c.Value == want {
				found = true
			}
		}
		if !found {
			t.Errorf("%q -> %+v, want a candidate %q", body, got, want)
		}
	}
	// The hex idiom must require its label, or every MD5 on the wire becomes a
	// flag candidate.
	if got := e.Extract("etag: 0123456789abcdef0123456789abcdef", "t", "x", "a"); len(got) != 0 {
		t.Errorf("a bare 32-hex string was collected as a flag: %+v", got)
	}
}

// THE MOST COMMON FALSE FLAG at a competition is your own payload coming back.
// A challenge that echoes input will happily echo flag{test} at you.
func TestEchoedPayloadIsMarkedNotCelebrated(t *testing.T) {
	e := mustNew(t, "")
	e.NoteSent("search=flag{test_probe}")
	got := e.Extract("results for flag{test_probe}: none found", "webinject", "10.0.0.5", "a-1")
	if len(got) != 1 {
		t.Fatalf("got %d, want 1", len(got))
	}
	if !got[0].Echo {
		t.Fatal("a reflected payload was not marked as an echo — this is the mistake that " +
			"makes an operator submit their own input to a scoreboard")
	}
	if !strings.Contains(NewSetWith(got...).Render(), "coming back") {
		t.Error("the rendered listing does not warn about the echo")
	}
}

// A real sighting of a value beats an echoed one: if the flag was both
// reflected from our payload somewhere and produced by the target elsewhere,
// the second sighting is the interesting one.
func TestSetPrefersARealSightingOverAnEcho(t *testing.T) {
	s := NewSet()
	s.Add(Candidate{Value: "flag{x}", Tool: "webinject", Echo: true})
	s.Add(Candidate{Value: "flag{x}", Tool: "shellsession", Echo: false})
	all := s.All()
	if len(all) != 1 {
		t.Fatalf("deduplication failed: %d entries", len(all))
	}
	if all[0].Echo || all[0].Tool != "shellsession" {
		t.Errorf("the echo sighting won: %+v", all[0])
	}
}

func TestAllPutsEchoesLastAndIsDeterministic(t *testing.T) {
	s := NewSet()
	s.Add(Candidate{Value: "flag{zeta}", Echo: false})
	s.Add(Candidate{Value: "flag{alpha}", Echo: true})
	s.Add(Candidate{Value: "flag{beta}", Echo: false})
	got := []string{}
	for _, c := range s.All() {
		got = append(got, c.Value)
	}
	want := "flag{beta} flag{zeta} flag{alpha}"
	if strings.Join(got, " ") != want {
		t.Errorf("order = %v, want %q (non-echoes first, then sorted)", got, want)
	}
}

// Nothing found is a real answer and must say so, rather than reading as a
// failure of the run.
func TestEmptySetSaysSoHonestly(t *testing.T) {
	out := NewSet().Render()
	if !strings.Contains(out, "no flag-shaped strings") {
		t.Errorf("empty render = %q", out)
	}
	if !strings.Contains(out, "real answer") {
		t.Error("the empty case should state that nothing-found is a result, not an error")
	}
}

// A candidate is a CANDIDATE. The listing must never read as a confirmed capture
// — the format is public, so a challenge's own instructions match it too.
func TestRenderRefusesToOverclaim(t *testing.T) {
	out := NewSetWith(Candidate{Value: "flag{a}", Tool: "dirfuzz", Target: "h"}).Render()
	if !strings.Contains(out, "CANDIDATE") {
		t.Error("the listing does not say these are candidates")
	}
	if !strings.Contains(out, "Nothing is submitted for you") {
		t.Error("the listing does not say it submits nothing")
	}
}

func TestNewRefusesAnUncompilablePattern(t *testing.T) {
	if _, err := New("[unclosed"); err == nil {
		t.Fatal("an uncompilable contest pattern was accepted, so the operator who typed it " +
			"would believe their format was covered")
	}
}
