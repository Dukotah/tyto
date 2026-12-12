package engagement

import (
	"fmt"
	"strings"
	"testing"
)

// TestParseHMStrict pins the strictness of a testing-window bound, in the same
// spirit as TestRoECategoryValidation: a control the loader cannot really read
// fails CLOSED at load rather than silently meaning something else.
//
// The first group of invalid bounds below all LOADED before this fix — as
// 22:00, 10:00, 01:02, 09:05 and 01:02 respectively — with no signal to the
// operator. Each strictness decision is deliberate; the comment says why.
func TestParseHMStrict(t *testing.T) {
	valid := map[string]int{
		"00:00": 0,          // midnight
		"0:00":  0,          // a single-digit hour is ordinary, and loaded before: keep it
		"9:05":  9*60 + 5,   // ditto
		"09:05": 9*60 + 5,   // leading zero
		"23:59": 23*60 + 59, // the last minute of the day
		"22:00": 22 * 60,    // the wrapping-window start the guard tests use
	}
	for s, want := range valid {
		got, err := parseHM(s)
		if err != nil {
			t.Errorf("parseHM(%q) failed, want %d: %v", s, want, err)
			continue
		}
		if got != want {
			t.Errorf("parseHM(%q) = %d, want %d", s, got, want)
		}
	}

	invalid := []struct{ in, why string }{
		// The K1 finding: fmt.Sscanf("%d:%d") does not require the whole input
		// to be consumed, so trailing junk was dropped on the floor.
		{"22:0O", "letter O for a zero — loaded as 22:00"},
		{"10:00xyz", "trailing junk — loaded as 10:00"},
		{"1:2:3", "a second colon — loaded as 01:02"},
		{"9:5junk", "junk after a one-digit minute — loaded as 09:05"},
		{"+1:+2", "signs are not part of a clock time — loaded as 01:02"},
		// The other face of the same typo: this already failed to parse, which
		// silently SHUT the window instead of mis-setting it. Now it is named.
		{"22:O0", "letter O for a zero in the tens-of-minutes place"},
		// Deliberate strictness decisions.
		{"9:5", "a one-digit minute is ambiguous; minutes are always two digits"},
		{" 9:05", "fmt skipped leading whitespace; a quoted YAML bound with a space is a typo"},
		{"9:05 ", "trailing whitespace, same reasoning"},
		{" 10:00", "fmt skipped ANY Unicode space, including U+00A0"},
		{"24:00", "an hour is 00-23; the day ends at 00:00 and wrapping windows are supported"},
		{"23:60", "a minute is 00-59"},
		{"-1:00", "a negative hour is not a time"},
		{"", "an empty bound is not a window"},
		{"0900", "no colon"},
		{"9:05:00", "seconds are not part of the model"},
		{"٠٩:٠٥", "non-ASCII digits"},
		{"1e1:00", "not base-10 digits"},
	}
	for _, tc := range invalid {
		got, err := parseHM(tc.in)
		if err == nil {
			t.Errorf("parseHM(%q) = %d with no error, want a refusal (%s)", tc.in, got, tc.why)
			continue
		}
		// The whole defect was the absence of a signal, so the error must name
		// the offending value.
		if !strings.Contains(err.Error(), fmt.Sprintf("%q", tc.in)) {
			t.Errorf("parseHM(%q) error does not name the bad value: %v", tc.in, err)
		}
	}
}

// TestRoETimeWindowValidationFailsClosed is the load-time half: a malformed
// bound must stop the engagement from loading, and the error must name both the
// field (so the operator can find it in the file) and the value.
func TestRoETimeWindowValidationFailsClosed(t *testing.T) {
	good := RoE{MaxRisk: "medium", TimeWindows: []TimeWindow{{Start: "22:00", End: "02:00"}}}
	if err := good.validate(); err != nil {
		t.Fatalf("a well-formed window should load, got: %v", err)
	}

	for _, tc := range []struct {
		w     TimeWindow
		field string
	}{
		{TimeWindow{Start: "22:0O", End: "23:59"}, "time_windows[0].start"},
		{TimeWindow{Start: "22:00", End: "23:59xyz"}, "time_windows[0].end"},
	} {
		r := RoE{MaxRisk: "medium", TimeWindows: []TimeWindow{tc.w}}
		err := r.validate()
		if err == nil {
			t.Errorf("malformed window %+v loaded without error", tc.w)
			continue
		}
		if !strings.Contains(err.Error(), tc.field) {
			t.Errorf("error for %+v does not name the field %q: %v", tc.w, tc.field, err)
		}
		if !strings.Contains(err.Error(), "22:0O") && !strings.Contains(err.Error(), "23:59xyz") {
			t.Errorf("error for %+v does not name the bad value: %v", tc.w, err)
		}
	}

	// The index is real: the second window is named as [1], not [0].
	r := RoE{MaxRisk: "medium", TimeWindows: []TimeWindow{
		{Start: "01:00", End: "05:00"},
		{Start: "22:00", End: "2:0O"},
	}}
	err := r.validate()
	if err == nil || !strings.Contains(err.Error(), "time_windows[1].end") {
		t.Errorf("want the offending window named as time_windows[1].end, got: %v", err)
	}
}
