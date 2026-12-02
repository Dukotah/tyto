package idorprobe

import (
	"strings"
	"testing"
)

func TestLooksLikeObjectID(t *testing.T) {
	for _, name := range []string{"id", "ID", "user_id", "invoice", "accountId", "tenant_id", "ref"} {
		if !looksLikeObjectID(name) {
			t.Errorf("%q should read as an object identifier", name)
		}
	}
	// Pagination and view parameters are numeric but not identifiers. They are
	// rejected FIRST, which is the main false-positive guard: mutating ?page=
	// returns a different valid 200 every time.
	for _, name := range []string{"page", "limit", "offset", "per_page", "year", "size", "v", "index", "", "   "} {
		if looksLikeObjectID(name) {
			t.Errorf("%q must not be enumerated as an object identifier", name)
		}
	}
}

func TestObjectIDParamPicksTheEnumerableID(t *testing.T) {
	name, val, ok := objectIDParam("http://h/api/invoice?page=2&id=1001")
	if !ok || name != "id" || val != "1001" {
		t.Errorf("got (%q, %q, %v), want (id, 1001, true)", name, val, ok)
	}
	// Opaque and UUID ids have no adjacent value, so they are skipped rather
	// than guessed at.
	for _, raw := range []string{
		"http://h/api/invoice?id=3f2504e0-4f89-11d3-9a0c-0305e82c3301",
		"http://h/api/invoice?id=aGVsbG8td29ybGQ",
		"http://h/api/invoice?page=3",
		"http://h/api/invoice",
	} {
		if _, _, ok := objectIDParam(raw); ok {
			t.Errorf("%s should yield no enumerable object id", raw)
		}
	}
}

func TestEnumerateWalksOutwardAndStaysBounded(t *testing.T) {
	got := enumerate("1001", 6)
	want := []string{"1002", "1000", "1003", "999", "1004", "998"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("enumerate(1001, 6) = %v, want %v", got, want)
	}
	if n := len(enumerate("1001", 10_000)); n != maxProbes {
		t.Errorf("enumerate must cap at %d, produced %d", maxProbes, n)
	}
	// No negative ids, and the caller's own id is never in the list.
	for _, id := range enumerate("2", 20) {
		if id == "2" || strings.HasPrefix(id, "-") {
			t.Errorf("enumerate(2, 20) produced %q", id)
		}
	}
	// A zero-padded id keeps its width, which some apps require.
	if got := enumerate("007", 2); got[0] != "008" || got[1] != "006" {
		t.Errorf("enumerate(007, 2) = %v, want [008 006]", got)
	}
	if enumerate("not-a-number", 5) != nil {
		t.Error("a non-numeric id has no adjacent range")
	}
}

func TestProbeBudgetIsBounded(t *testing.T) {
	cases := map[string]int{"": defaultProbes, "0": defaultProbes, "-3": defaultProbes,
		"junk": defaultProbes, "5": 5, "1000": maxProbes}
	for in, want := range cases {
		if got := probeBudget(in); got != want {
			t.Errorf("probeBudget(%q) = %d, want %d", in, got, want)
		}
	}
}

// classify is where refute-by-default lives, so each bucket gets a case.
func TestClassifyBuckets(t *testing.T) {
	base := newResponse("1001", 200, []byte(labInvoiceBodies["1001"]))

	cases := []struct {
		name string
		got  response
		want outcome
	}{
		{"another tenant's record", newResponse("1002", 200, []byte(labInvoiceBodies["1002"])), outcomeDistinct},
		{"404", newResponse("1003", 404, []byte(`{"error": "no such invoice"}`)), outcomeRefused},
		{"403", newResponse("1003", 403, []byte(`{"error": "forbidden"}`)), outcomeRefused},
		{"302 to login", newResponse("1003", 302, []byte("redirect to /login")), outcomeRefused},
		{"200 not-found body", newResponse("1003", 200,
			[]byte(`{"error": "no such invoice", "tenant": null, "detail": "record not found"}`)), outcomeRefused},
		{"200 empty", newResponse("1003", 200, []byte(`{}`)), outcomeRefused},
		{"caller's own record again", newResponse("1003", 200, []byte(labInvoiceBodies["1001"])), outcomeSame},
		{"unrelated page", newResponse("1003", 200,
			[]byte(strings.Repeat("<div>marketing copy about shipping and logistics</div>", 8))), outcomeUnrelated},
	}
	for _, c := range cases {
		p := classify(base, c.got)
		if p.outcome != c.want {
			t.Errorf("%s: outcome %q, want %q (reason: %s)", c.name, p.outcome, c.want, p.reason)
		}
		if p.proven() != (c.want == outcomeDistinct) {
			t.Errorf("%s: proven()=%v for outcome %q", c.name, p.proven(), p.outcome)
		}
		if p.reason == "" {
			t.Errorf("%s: every verdict needs an operator-facing reason", c.name)
		}
	}
}

// The ownership diff is the field that proves the record belonged to someone
// else — the half of the evidence that survives triage.
func TestOwnershipDiffNamesTheOtherParty(t *testing.T) {
	d := ownershipDiff(labInvoiceBodies["1001"], labInvoiceBodies["1002"])
	if len(d) == 0 {
		t.Fatal("expected the tenant/contact fields to differ")
	}
	joined := ""
	for _, f := range d {
		joined += f.String() + " "
	}
	for _, want := range []string{"tenant", "northwind", "contoso"} {
		if !strings.Contains(joined, want) {
			t.Errorf("ownership diff %q should mention %q", joined, want)
		}
	}
	// Identical records share their ownership fields, so there is nothing to say.
	if d := ownershipDiff(labInvoiceBodies["1001"], labInvoiceBodies["1001"]); len(d) != 0 {
		t.Errorf("identical records have no ownership diff, got %v", d)
	}
}

func TestExcerptQuotesTheCanaryButStaysBounded(t *testing.T) {
	e := excerpt(labInvoiceBodies["1002"], 480)
	if !strings.Contains(e, labCanary) {
		t.Errorf("a record excerpt must carry its distinguishing content; got %q", e)
	}
	if n := len(excerpt(strings.Repeat("x", 10_000), 480)); n > 484 {
		t.Errorf("excerpt is unbounded: %d bytes", n)
	}
}
