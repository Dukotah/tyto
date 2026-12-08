package deserprobe

import (
	"encoding/base64"
	"net/url"
	"regexp"
	"strings"
)

// Format recognition.
//
// Every rule below is a property of a PUBLICLY DOCUMENTED WIRE FORMAT: a magic
// header, a protocol opcode, a self-describing grammar. None of it is a
// signature of any product, framework, parameter name or lab. That distinction
// is the whole difference between a detector and a cheat: a magic header is how
// the format identifies itself to its own runtime, so recognising it is reading
// the target's answer rather than recalling ours.
//
// Recognition alone is NEVER a vulnerability claim. An application is perfectly
// entitled to hand a client an opaque blob it has signed, and plenty do. What
// this file produces is a candidate; deserprobe.go is what decides whether the
// endpoint actually deserialises it, and only that decision can raise a finding
// about deserialisation.

// format names a serialization wire format. The string is report-facing.
type format string

const (
	fmtJava      format = "Java serialization"
	fmtPHP       format = "PHP serialize()"
	fmtPickle    format = "Python pickle"
	fmtNodeSer   format = "Node node-serialize"
	fmtDotNetBF  format = ".NET BinaryFormatter"
	fmtViewState format = "ASP.NET ViewState"
	fmtRuby      format = "Ruby Marshal"
)

// rewritable reports whether this adapter can edit a value inside the structure
// and re-emit it. Only PHP's format qualifies (see phpser.go). For every other
// format the proof falls back to the differential probe, which is weaker — it
// shows the endpoint parses the structure, not which field it read.
func (f format) rewritable() bool { return f == fmtPHP }

// encoding records how the blob was carried, so a probe can be re-encoded the
// same way the application expects it.
type encoding int

const (
	encRaw encoding = iota
	encBase64
	encURLBase64 // percent-encoded base64
)

func (e encoding) String() string {
	switch e {
	case encBase64:
		return "base64"
	case encURLBase64:
		return "url-encoded base64"
	default:
		return "raw"
	}
}

// encode renders decoded bytes back onto the wire in the same shape the blob
// arrived in. A probe sent in a different encoding than the original would be
// rejected by the transport layer rather than by the deserialiser, and the
// differential would then measure base64 validation instead of parsing.
func (e encoding) encode(b []byte) string {
	switch e {
	case encBase64:
		return base64.StdEncoding.EncodeToString(b)
	case encURLBase64:
		return url.QueryEscape(base64.StdEncoding.EncodeToString(b))
	default:
		return string(b)
	}
}

// nodeFuncMarker is node-serialize's own tag for a serialized function. It is in
// the library's output format, not a payload: the library writes it when it
// serializes a function and looks for it when it deserializes one.
const nodeFuncMarker = "_$$ND_FUNC$$_"

// pickle0Re matches protocol-0 pickle, which is printable and therefore the one
// that turns up unencoded in a cookie. The memo line (`p<N>\n`) plus a STOP at
// the very end is the shape; a bare "(" is not.
//
// The shape ALONE is too loose, and it was: `"class=x\np1\nfoo."` and
// `"constructor\np0\nend."` both satisfy it, because a leading `c` is the GLOBAL
// opcode and any trailing full stop is a STOP. Narrow in a cookie, wrong in a
// multi-line hidden field. So a value opcode is required as well — a line that
// only pickle writes: a quoted STRING, a UNICODE, or an INT/LONG/FLOAT followed
// immediately by a digit or a sign. Prose does not contain one.
//
// This can MISS a pickle with no scalar in it at all (nested empty containers).
// That is the right way round to be wrong: classification raises no finding on
// its own, so a miss costs a candidate while a loose match costs precision.
var (
	pickle0Re    = regexp.MustCompile(`(?s)^[(cdl}].*\np[0-9]+\n.*\.$`)
	pickle0Value = regexp.MustCompile(`(?m)^(S'|S"|V|[ILF]-?[0-9])`)
)

// classify decides whether a wire value is a serialized object graph, and in
// what format. It returns the decoded bytes and the encoding the value was
// carried in, so probes can be rebuilt and re-encoded faithfully.
//
// The decodings are tried widest-first because a base64 blob is also a valid
// "raw" string, and a format test on the undecoded text would miss it.
func classify(wire string) (format, []byte, encoding, bool) {
	wire = strings.TrimSpace(wire)
	if wire == "" {
		return "", nil, encRaw, false
	}
	type cand struct {
		b   []byte
		enc encoding
	}
	var cands []cand

	// url-encoded base64 first: it is the most specific shape.
	if un, err := url.QueryUnescape(wire); err == nil && un != wire {
		if b, ok := decodeB64(un); ok {
			cands = append(cands, cand{b, encURLBase64})
		}
		cands = append(cands, cand{[]byte(un), encRaw})
	}
	if b, ok := decodeB64(wire); ok {
		cands = append(cands, cand{b, encBase64})
	}
	cands = append(cands, cand{[]byte(wire), encRaw})

	for _, c := range cands {
		if f, ok := formatOf(c.b); ok {
			return f, c.b, c.enc, true
		}
	}
	return "", nil, encRaw, false
}

// decodeB64 accepts standard and URL alphabets with or without padding, which
// is how cookies carry binary in the wild.
func decodeB64(s string) ([]byte, bool) {
	if len(s) < 8 {
		return nil, false
	}
	for _, e := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if b, err := e.DecodeString(s); err == nil && len(b) > 0 {
			return b, true
		}
	}
	return nil, false
}

// formatOf is the actual recognition. Order matters only where one format's
// header could be a prefix of another's; it cannot here.
func formatOf(b []byte) (format, bool) {
	// Java: STREAM_MAGIC 0xACED followed by a stream version. The two bytes are
	// java.io.ObjectStreamConstants.STREAM_MAGIC.
	if len(b) >= 4 && b[0] == 0xAC && b[1] == 0xED {
		return fmtJava, true
	}
	// .NET BinaryFormatter: SerializationHeaderRecord — record type 0
	// (SerializedStreamHeader) then rootId=1, headerId=-1 as little-endian
	// int32s.
	if len(b) >= 9 && b[0] == 0x00 &&
		b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00 && b[4] == 0x00 &&
		b[5] == 0xFF && b[6] == 0xFF && b[7] == 0xFF && b[8] == 0xFF {
		return fmtDotNetBF, true
	}
	// ASP.NET ViewState: an ObjectStateFormatter stream begins with the format
	// marker 0xFF and the version marker 0x01.
	if len(b) >= 4 && b[0] == 0xFF && b[1] == 0x01 {
		return fmtViewState, true
	}
	// Ruby Marshal: major 4, minor 8.
	if len(b) >= 4 && b[0] == 0x04 && b[1] == 0x08 {
		return fmtRuby, true
	}
	// Python pickle, binary protocols: PROTO opcode 0x80, a protocol number in
	// the range the opcode exists for, and a STOP (".") as the final byte.
	if len(b) >= 4 && b[0] == 0x80 && b[1] >= 0x02 && b[1] <= 0x05 && b[len(b)-1] == '.' {
		return fmtPickle, true
	}
	s := string(b)
	// node-serialize: the library's own function tag.
	if strings.Contains(s, nodeFuncMarker) {
		return fmtNodeSer, true
	}
	// Python pickle, protocol 0 (printable).
	if pickle0Re.MatchString(s) && pickle0Value.MatchString(s) {
		return fmtPickle, true
	}
	// PHP: the grammar reader is the test. It must consume the whole blob with
	// no error, and it rejects every type tag it cannot round-trip, so "i:1;"
	// is a serialized value and "i: see page 3" is not.
	if looksPHP(s) {
		if _, err := phpDecode(s); err == nil {
			return fmtPHP, true
		}
	}
	return "", false
}

// looksPHP is a cheap gate in front of the parser. It also refuses the degenerate
// scalars: a lone `i:1;` or `b:1;` is a serialized value, but it carries no
// structure, so probing it could never distinguish parsing from comparison, and
// reporting it would be noise. A structure (string, array or object) is the
// smallest thing worth probing.
func looksPHP(s string) bool {
	if len(s) < 6 {
		return false
	}
	switch {
	case strings.HasPrefix(s, "a:"), strings.HasPrefix(s, "O:"), strings.HasPrefix(s, "s:"):
		return strings.HasSuffix(s, "}") || strings.HasSuffix(s, ";")
	}
	return false
}

// corrupt returns a blob that is unmistakably of the SAME FORMAT and is not
// valid: the header the format identifies itself by is preserved and the body is
// broken. Together with a same-length non-format blob it forms the three-way
// differential deserprobe.go reads.
//
// For PHP the corruption is a length lie, which is a content error inside a
// structurally complete blob — the most specific kind, because only a parser
// that tracks declared lengths can object to it. For the binary formats the
// corruption is a tail truncation, which is what a length-prefixed stream
// cannot survive.
func corrupt(f format, b []byte) ([]byte, string, bool) {
	if f == fmtPHP {
		if out, ok := phpLengthLie(string(b)); ok {
			return []byte(out), "declared string length overstated by 7 (format intact, content invalid)", true
		}
	}
	// Keep enough of the head that the format is still identifiable, drop the
	// tail. A stream that declares its own lengths cannot be read to the end.
	head := len(b) * 3 / 4
	if head < 4 {
		head = 4
	}
	if head >= len(b) {
		head = len(b) - 1
	}
	if head < 2 {
		return nil, "", false
	}
	return b[:head], "stream truncated to its first 3/4 (header intact, body incomplete)", true
}

// unformatted returns a blob of the SAME LENGTH that is deliberately not of the
// format: deterministic filler with no magic header and no grammar. It is the
// third leg of the differential — the thing that tells "this endpoint rejects
// anything malformed" apart from "this endpoint knows this format".
//
// Deterministic rather than random so a run is reproducible and two runs against
// the same target compare.
func unformatted(n int) []byte {
	if n < 8 {
		n = 8
	}
	out := make([]byte, n)
	for i := range out {
		out[i] = "qwrtypsdfghjklzxcvbnm"[i%21]
	}
	return out
}
