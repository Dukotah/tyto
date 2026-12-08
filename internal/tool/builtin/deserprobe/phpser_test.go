package deserprobe

import (
	"strings"
	"testing"
)

// The re-emitter is the load-bearing part of the field proof: if it produced a
// blob a real deserialiser rejects, every "the endpoint parsed my edit" result
// would be an accident. So it is checked against hand-written literals, which
// are ground truth independent of the reader that produced them.
func TestPHPRoundTripsByteForByte(t *testing.T) {
	for _, in := range []string{
		`s:5:"guest";`,
		`a:2:{s:4:"name";s:5:"guest";s:4:"rows";i:250;}`,
		`O:7:"Profile":3:{s:4:"name";s:5:"guest";s:8:"greeting";s:12:"welcome back";s:4:"role";s:6:"viewer";}`,
		`a:3:{i:0;N;i:1;b:1;i:2;d:1.5;}`,
		`a:1:{s:4:"nest";a:1:{s:1:"k";s:6:"deeper";}}`,
		// A value containing the delimiter characters: the format carries no
		// escaping, so this must survive unchanged. A re-emitter that quoted
		// the contents would corrupt it.
		`s:9:"a";b:"c:d";`,
	} {
		v, err := phpDecode(in)
		if err != nil {
			t.Fatalf("phpDecode(%q): %v", in, err)
		}
		if got := phpEmit(v); got != in {
			t.Errorf("round trip changed the bytes:\n in  %s\n out %s", in, got)
		}
	}
}

// Strictness is also the detector: classify() calls a blob PHP-serialized only
// when the reader consumes it whole. Each case below is a blob a loose reader
// would accept, and accepting any of them would make the adapter probe garbage.
func TestPHPReaderRefusesWhatItCannotRoundTrip(t *testing.T) {
	for _, in := range []string{
		`s:4:"guest";`,                      // declared length short of the data
		`s:9:"guest";`,                      // declared length past the data
		`a:2:{s:4:"name";s:5:"guest";}`,     // fewer items than declared
		`O:7:"Profile":1:{s:4:"name";}`,     // a key with no value
		`s:5:"guest";s:5:"extra";`,          // trailing bytes
		`R:1;`,                              // a reference: not round-trippable
		`i:nope;`,                           // not an integer
		`a:1:{a:0:{}s:1:"v";}`,              // a non-scalar key
		`s:5:"guest"`,                       // unterminated
		`i: see page 3 of the manual then;`, // prose that starts like a scalar
	} {
		if _, err := phpDecode(in); err == nil {
			t.Errorf("phpDecode(%q) succeeded; a reader that accepts this cannot be the detector", in)
		}
	}
}

// The length lie is the differential probe for this format. It must stay the
// right FORMAT (so the endpoint still recognises it) and be invalid (so a
// parser objects, with an offset).
func TestLengthLieStaysInFormatAndIsRejected(t *testing.T) {
	const in = `O:7:"Profile":2:{s:4:"name";s:5:"guest";s:4:"role";s:6:"viewer";}`
	out, ok := phpLengthLie(in)
	if !ok {
		t.Fatal("phpLengthLie found no string length to overstate")
	}
	if out == in {
		t.Fatal("phpLengthLie changed nothing")
	}
	if !strings.HasPrefix(out, `O:7:"Profile"`) {
		t.Errorf("the format header must survive so the endpoint still recognises the format: %s", out)
	}
	err := func() error { _, e := phpDecode(out); return e }()
	if err == nil {
		t.Fatalf("the lie must be invalid, but it parsed: %s", out)
	}
	if !strings.Contains(err.Error(), "offset") {
		t.Errorf("the rejection should name an offset (that is what makes the oracle legible): %v", err)
	}
	// And the lie must not have moved any actual data: a parser's complaint has
	// to be about the length, not about different bytes.
	if strings.Count(out, `"guest"`) != 1 || strings.Count(out, `"viewer"`) != 1 {
		t.Errorf("the lie altered the data as well as a length: %s", out)
	}
}

func TestSubstLongestStringValueOnlyTouchesValues(t *testing.T) {
	const in = `O:7:"Profile":2:{s:11:"description";s:21:"a long free-text field";s:4:"role";s:6:"viewer";}`
	v, err := phpDecode(strings.Replace(in, `s:21:`, `s:22:`, 1))
	if err != nil {
		t.Fatalf("phpDecode: %v", err)
	}
	if !phpSubstLongestString(&v, "NONCE") {
		t.Fatal("no string value found to substitute")
	}
	out := phpEmit(v)
	if !strings.Contains(out, `s:5:"NONCE";`) {
		t.Errorf("the nonce is not present with a corrected length: %s", out)
	}
	// Keys and the class name are structure: rewriting them would change WHICH
	// property the application reads.
	for _, structural := range []string{`"Profile"`, `"description"`, `"role"`} {
		if !strings.Contains(out, structural) {
			t.Errorf("structural token %s was rewritten; only values may change: %s", structural, out)
		}
	}
	// The longest value went, the shorter one stayed.
	if !strings.Contains(out, `s:6:"viewer";`) {
		t.Errorf("the shorter value should be untouched: %s", out)
	}
	if _, err := phpDecode(out); err != nil {
		t.Errorf("the rewritten blob must be valid or no endpoint would read it: %v", err)
	}
}
