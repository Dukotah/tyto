package deserprobe

import (
	"fmt"
	"strconv"
	"strings"
)

// A minimal, strict reader/writer for PHP's serialize() wire format.
//
// WHY THIS IS HERE AT ALL. Recognising a serialized blob is cheap; PROVING the
// endpoint deserialises it is the capability, and the cheapest honest proof is a
// structure-preserving edit: take the blob the application itself issued, change
// ONE harmless string value inside it to a nonce, hand it back, and see whether
// the nonce comes out the other side in a place the blob never appeared. An
// endpoint that merely stores or echoes the blob cannot do that, because it
// never looked inside. PHP's format is the only one of the six this adapter
// recognises that can be rewritten safely and generically from the outside,
// because it is self-describing text with explicit lengths — so it is the only
// one with a re-emitter. The other formats fall back to the differential probe,
// and that limit is stated in the package comment rather than hidden.
//
// NOTHING HERE EXECUTES ANYTHING. The reader builds a value tree out of
// strings, integers, floats, booleans, nulls, arrays and object *headers*. It
// never resolves a class name, never constructs anything, and has no notion of
// a magic method. An "object" here is a class name plus a property map, which is
// all the wire format carries.
//
// The grammar implemented (the subset that appears in real session payloads):
//
//	N;                          null
//	b:0;  b:1;                  bool
//	i:123;                      int
//	d:1.5;                      float
//	s:3:"abc";                  string, LEN is the BYTE length and must be exact
//	a:2:{<key><val><key><val>}  array
//	O:4:"User":2:{...}          object: class name, then property count
//
// Strictness is the point. The reader is also the format DETECTOR (classify()
// only calls a blob PHP-serialized when the reader consumes it whole with no
// error), so a loose reader would mean every string starting with "i:" became a
// serialized object and the adapter would probe garbage. Unsupported type tags
// (R/r references, C custom, E enum) are rejected rather than skipped: a blob
// this reader cannot round-trip exactly is a blob it must not rewrite.

type phpKind byte

const (
	phpNull   phpKind = 'N'
	phpBool   phpKind = 'b'
	phpInt    phpKind = 'i'
	phpFloat  phpKind = 'd'
	phpString phpKind = 's'
	phpArray  phpKind = 'a'
	phpObject phpKind = 'O'
)

// phpVal is one node of the value tree.
type phpVal struct {
	kind  phpKind
	num   string // raw text for bool/int/float, kept verbatim so emit round-trips
	str   string // string contents, or the class name for an object
	items []phpItem
}

type phpItem struct{ key, val phpVal }

// phpParse reads exactly one value starting at off and returns it plus the
// offset just past it. Errors carry the byte offset, which is what a real
// deserialiser reports and what makes the error oracle legible in evidence.
func phpParse(s string, off int) (phpVal, int, error) {
	if off >= len(s) {
		return phpVal{}, off, fmt.Errorf("unexpected end of input at offset %d", off)
	}
	switch s[off] {
	case 'N':
		if !strings.HasPrefix(s[off:], "N;") {
			return phpVal{}, off, fmt.Errorf("malformed null at offset %d", off)
		}
		return phpVal{kind: phpNull}, off + 2, nil
	case 'b', 'i', 'd':
		kind := phpKind(s[off])
		if off+1 >= len(s) || s[off+1] != ':' {
			return phpVal{}, off, fmt.Errorf("expected ':' at offset %d", off+1)
		}
		end := strings.IndexByte(s[off+2:], ';')
		if end < 0 {
			return phpVal{}, off, fmt.Errorf("unterminated scalar at offset %d", off)
		}
		raw := s[off+2 : off+2+end]
		if err := checkScalar(kind, raw, off+2); err != nil {
			return phpVal{}, off, err
		}
		return phpVal{kind: kind, num: raw}, off + 2 + end + 1, nil
	case 's':
		n, p, err := readLen(s, off, "s")
		if err != nil {
			return phpVal{}, off, err
		}
		// The declared length is in BYTES and must be exact. This is the check a
		// length-lie probe trips, and the reason that probe is a valid oracle:
		// no echo can produce an offset-bearing complaint about it.
		if p >= len(s) || s[p] != '"' {
			return phpVal{}, off, fmt.Errorf("expected '\"' at offset %d", p)
		}
		p++
		if p+n > len(s) {
			return phpVal{}, off, fmt.Errorf("string of declared length %d truncated at offset %d", n, p)
		}
		val := s[p : p+n]
		p += n
		if !strings.HasPrefix(s[p:], "\";") {
			return phpVal{}, off, fmt.Errorf("string length %d does not match the data at offset %d", n, p)
		}
		return phpVal{kind: phpString, str: val}, p + 2, nil
	case 'a':
		n, p, err := readLen(s, off, "a")
		if err != nil {
			return phpVal{}, off, err
		}
		items, p, err := readItems(s, p, n)
		if err != nil {
			return phpVal{}, off, err
		}
		return phpVal{kind: phpArray, items: items}, p, nil
	case 'O':
		n, p, err := readLen(s, off, "O")
		if err != nil {
			return phpVal{}, off, err
		}
		if p >= len(s) || s[p] != '"' {
			return phpVal{}, off, fmt.Errorf("expected '\"' at offset %d", p)
		}
		p++
		if p+n > len(s) {
			return phpVal{}, off, fmt.Errorf("class name of declared length %d truncated at offset %d", n, p)
		}
		class := s[p : p+n]
		p += n
		if !strings.HasPrefix(s[p:], "\":") {
			return phpVal{}, off, fmt.Errorf("class name length %d does not match the data at offset %d", n, p)
		}
		p += 2
		cnt, p2, err := readCount(s, p)
		if err != nil {
			return phpVal{}, off, err
		}
		items, p3, err := readItems(s, p2, cnt)
		if err != nil {
			return phpVal{}, off, err
		}
		return phpVal{kind: phpObject, str: class, items: items}, p3, nil
	default:
		return phpVal{}, off, fmt.Errorf("unsupported type tag %q at offset %d", s[off], off)
	}
}

func checkScalar(kind phpKind, raw string, off int) error {
	switch kind {
	case phpBool:
		if raw != "0" && raw != "1" {
			return fmt.Errorf("bool is neither 0 nor 1 at offset %d", off)
		}
	case phpInt:
		if _, err := strconv.ParseInt(raw, 10, 64); err != nil {
			return fmt.Errorf("int is not an integer at offset %d", off)
		}
	case phpFloat:
		switch raw {
		case "NAN", "INF", "-INF":
			return nil
		}
		if _, err := strconv.ParseFloat(raw, 64); err != nil {
			return fmt.Errorf("float is not a number at offset %d", off)
		}
	}
	return nil
}

// readLen reads `<tag>:<n>:` and returns n plus the offset after the second
// colon.
func readLen(s string, off int, tag string) (int, int, error) {
	if !strings.HasPrefix(s[off:], tag+":") {
		return 0, off, fmt.Errorf("expected %q at offset %d", tag+":", off)
	}
	p := off + len(tag) + 1
	end := strings.IndexByte(s[p:], ':')
	if end < 0 {
		return 0, off, fmt.Errorf("unterminated length at offset %d", p)
	}
	n, err := strconv.Atoi(s[p : p+end])
	if err != nil || n < 0 || n > len(s) {
		return 0, off, fmt.Errorf("bad length at offset %d", p)
	}
	return n, p + end + 1, nil
}

// readCount reads `<n>:` (an object's property count).
func readCount(s string, off int) (int, int, error) {
	end := strings.IndexByte(s[off:], ':')
	if end < 0 {
		return 0, off, fmt.Errorf("unterminated property count at offset %d", off)
	}
	n, err := strconv.Atoi(s[off : off+end])
	if err != nil || n < 0 || n > len(s) {
		return 0, off, fmt.Errorf("bad property count at offset %d", off)
	}
	return n, off + end + 1, nil
}

// readItems reads `{` n key/value pairs `}`.
func readItems(s string, off, n int) ([]phpItem, int, error) {
	if off >= len(s) || s[off] != '{' {
		return nil, off, fmt.Errorf("expected '{' at offset %d", off)
	}
	p := off + 1
	items := make([]phpItem, 0, n)
	for i := 0; i < n; i++ {
		k, p1, err := phpParse(s, p)
		if err != nil {
			return nil, p, err
		}
		// Only ints and strings can be keys; anything else means the declared
		// count and the data disagree.
		if k.kind != phpInt && k.kind != phpString {
			return nil, p, fmt.Errorf("non-scalar key at offset %d", p)
		}
		v, p2, err := phpParse(s, p1)
		if err != nil {
			return nil, p1, err
		}
		items = append(items, phpItem{key: k, val: v})
		p = p2
	}
	if p >= len(s) || s[p] != '}' {
		return nil, p, fmt.Errorf("expected '}' at offset %d after %d item(s)", p, n)
	}
	return items, p + 1, nil
}

// phpDecode parses a whole blob and insists nothing is left over. This is the
// detector: a trailing byte means the reader did not understand the blob, and a
// blob it does not understand is one it must not claim or rewrite.
func phpDecode(s string) (phpVal, error) {
	v, n, err := phpParse(s, 0)
	if err != nil {
		return phpVal{}, err
	}
	if n != len(s) {
		return phpVal{}, fmt.Errorf("%d trailing byte(s) after the value at offset %d", len(s)-n, n)
	}
	return v, nil
}

// phpEmit writes the value back out. Round-tripping an unmodified tree must
// reproduce the input byte for byte; a test asserts that, because a re-emitter
// that is subtly wrong would make every probe below meaningless.
func phpEmit(v phpVal) string {
	var b strings.Builder
	emit(&b, v)
	return b.String()
}

func emit(b *strings.Builder, v phpVal) {
	switch v.kind {
	case phpNull:
		b.WriteString("N;")
	case phpBool, phpInt, phpFloat:
		b.WriteByte(byte(v.kind))
		b.WriteString(":" + v.num + ";")
	case phpString:
		// NOT %q. The format carries no escaping at all: the declared byte
		// length is what delimits the data, so Go-quoting the contents would
		// change both the bytes and the length and produce a blob no PHP
		// deserialiser accepts.
		fmt.Fprintf(b, "s:%d:\"%s\";", len(v.str), v.str)
	case phpArray:
		fmt.Fprintf(b, "a:%d:{", len(v.items))
		for _, it := range v.items {
			emit(b, it.key)
			emit(b, it.val)
		}
		b.WriteByte('}')
	case phpObject:
		fmt.Fprintf(b, "O:%d:\"%s\":%d:{", len(v.str), v.str, len(v.items))
		for _, it := range v.items {
			emit(b, it.key)
			emit(b, it.val)
		}
		b.WriteByte('}')
	}
}

// phpSubstLongestString replaces the longest STRING VALUE in the tree with
// nonce and reports whether it found one.
//
// Values only: a key or a class name is structure, and rewriting either would
// change which property the application reads rather than what it reads, so a
// non-echo could then look like an echo (or vice versa). The LONGEST value is
// chosen because a long free-text field is the one most likely to be rendered
// back to the caller, which is exactly the signal the proof reads — and because
// "longest" is a property of the blob rather than a guess about any particular
// application's field names. Nothing about field names is written down anywhere
// in this adapter.
func phpSubstLongestString(v *phpVal, nonce string) bool {
	best := longestStringValue(v)
	if best == nil {
		return false
	}
	best.str = nonce
	return true
}

func longestStringValue(v *phpVal) *phpVal {
	var best *phpVal
	if v.kind == phpString {
		best = v
	}
	for i := range v.items {
		if c := longestStringValue(&v.items[i].val); c != nil {
			if best == nil || len(c.str) > len(best.str) {
				best = c
			}
		}
	}
	return best
}

// phpLengthLie overstates one declared string length without changing the data,
// producing a blob that is the right FORMAT and the wrong CONTENT. A real
// deserialiser complains, with an offset; a store-and-echo endpoint cannot tell
// the difference, which is precisely why the two can be told apart.
//
// The lie is +7 for no reason other than that it is small enough to stay inside
// the blob's own byte range and large enough that no plausible off-by-one makes
// it accidentally correct.
func phpLengthLie(s string) (string, bool) {
	i := strings.Index(s, "s:")
	for i >= 0 {
		rest := s[i+2:]
		end := strings.IndexByte(rest, ':')
		if end > 0 {
			if n, err := strconv.Atoi(rest[:end]); err == nil {
				return s[:i+2] + strconv.Itoa(n+7) + s[i+2+end:], true
			}
		}
		j := strings.Index(s[i+2:], "s:")
		if j < 0 {
			break
		}
		i = i + 2 + j
	}
	return s, false
}
