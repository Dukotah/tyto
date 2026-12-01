package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

// ── H8: verifying the chain, and letting the client verify it too ────────────
//
// The audit log has always been hash-chained, but nothing read the chain back.
// A tamper-evident log nobody verifies is a tamper-evident log in name only, so
// this file does two things:
//
//   - Verify walks the file and either proves the chain unbroken or says
//     exactly WHICH record broke it and how. Localisation is the whole point:
//     "the log is damaged" is not a usable answer during a dispute, and
//     "record 41's hash does not match its contents" is.
//   - Export writes a self-contained bundle whose README states the algorithm
//     in full, so the client can recompute it themselves with sha256sum and a
//     JSON tool rather than taking tyto's word for the result.
//
// Honest framing, carried over from the package doc: on a single offline
// machine an operator can still rewrite the whole file from scratch, re-chaining
// as they go. What the chain proves is that no record was edited or removed IN
// PLACE without detection. The exported head hash is what closes the remaining
// gap, and only if the client records it when it is handed over — which is why
// the export prints it and the README says so.

// Problem is one defect found in a chain, bound to the record it is in.
type Problem struct {
	// Line is the 1-based line number in the file, which is what an operator
	// greps for. Seq is the record's own sequence number, which is what the
	// report and the client's copy refer to. Both are given because a deleted
	// record makes them disagree, and that disagreement is itself evidence.
	Line int    `json:"line"`
	Seq  uint64 `json:"seq"`
	Kind string `json:"kind"`
	// Detail says what is wrong in terms a non-engineer can act on.
	Detail string `json:"detail"`
}

func (p Problem) String() string {
	return fmt.Sprintf("line %d (record seq %d): %s — %s", p.Line, p.Seq, p.Kind, p.Detail)
}

// Problem kinds. They are strings rather than an enum so the JSON result is
// readable by whatever the client uses to look at it.
const (
	// ProblemUnreadable: the line is not a decodable audit entry.
	ProblemUnreadable = "unreadable-record"
	// ProblemHashMismatch: the record's contents do not hash to its own Hash —
	// the record itself was edited.
	ProblemHashMismatch = "content-hash-mismatch"
	// ProblemBrokenLink: the record's PrevHash is not the previous record's
	// Hash — a record was removed, reordered or inserted.
	ProblemBrokenLink = "broken-chain-link"
	// ProblemSeqGap: sequence numbers are not consecutive — a record was
	// removed, or two logs were concatenated.
	ProblemSeqGap = "sequence-gap"
	// ProblemBadGenesis: the first record does not start the chain at genesis.
	ProblemBadGenesis = "bad-genesis"
)

// Result is the verdict on one audit file.
type Result struct {
	// Records is the number of entries read.
	Records int `json:"records"`
	// FirstSeq/LastSeq bound the range covered, so a client can tell whether the
	// bundle they hold is the whole engagement.
	FirstSeq uint64 `json:"first_seq"`
	LastSeq  uint64 `json:"last_seq"`
	// Head is the chain head: the last record's Hash. This is the single value
	// worth recording out of band at handover, because it pins every record
	// before it.
	Head string `json:"head"`
	// Kinds counts entries per kind, which is the one-line shape of the
	// engagement (how many decisions, actions, approvals).
	Kinds map[string]int `json:"kinds,omitempty"`
	// Problems is empty on an intact chain. Each problem names its record.
	Problems []Problem `json:"problems,omitempty"`
}

// OK reports whether the chain verified with no defects.
func (r Result) OK() bool { return len(r.Problems) == 0 }

// Summary renders the one-line verdict.
func (r Result) Summary() string {
	if r.Records == 0 {
		return "no audit records"
	}
	if r.OK() {
		return fmt.Sprintf("chain intact: %d record(s), seq %d..%d, head %s",
			r.Records, r.FirstSeq, r.LastSeq, r.Head)
	}
	return fmt.Sprintf("CHAIN BROKEN: %d problem(s) across %d record(s)", len(r.Problems), r.Records)
}

// SortedKinds returns the kind counts in a stable order for printing.
func (r Result) SortedKinds() []string {
	out := make([]string, 0, len(r.Kinds))
	for k := range r.Kinds {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Verify walks a JSONL audit stream and reports every defect it finds, each
// bound to the record it is in.
//
// It keeps going after the first problem on purpose: an operator handed "the
// chain broke at record 12" when records 12, 40 and 41 were all altered would
// fix one and believe the rest was clean.
func Verify(rd io.Reader) (Result, error) {
	res := Result{Kinds: map[string]int{}}
	sc := bufio.NewScanner(rd)
	// Audit entries can carry large tool parameters; allow a generous line.
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)

	var (
		line     int
		prev     *Entry
		haveAny  bool
		prevHash = GenesisHash
	)
	for sc.Scan() {
		line++
		raw := bytes.TrimSpace(sc.Bytes())
		if len(raw) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal(raw, &e); err != nil {
			res.Problems = append(res.Problems, Problem{
				Line: line, Kind: ProblemUnreadable,
				Detail: fmt.Sprintf("line is not a decodable audit entry (%v); a record was truncated or edited", err),
			})
			// An unreadable line cannot be chained through. Stop asserting links
			// against it, but keep reading so later damage is still reported.
			prev, prevHash = nil, ""
			continue
		}
		res.Records++
		res.Kinds[e.Kind]++
		if !haveAny {
			res.FirstSeq = e.Seq
			haveAny = true
			if e.PrevHash != GenesisHash && e.Seq == 0 {
				res.Problems = append(res.Problems, Problem{
					Line: line, Seq: e.Seq, Kind: ProblemBadGenesis,
					Detail: fmt.Sprintf("the first record declares prev_hash %q instead of %q", e.PrevHash, GenesisHash),
				})
			}
		}
		res.LastSeq = e.Seq
		res.Head = e.Hash

		// 1. Does the record hash to what it says it does?
		if want := hashEntry(e); want != e.Hash {
			res.Problems = append(res.Problems, Problem{
				Line: line, Seq: e.Seq, Kind: ProblemHashMismatch,
				Detail: fmt.Sprintf("this record's contents hash to %s but it carries %s: the record itself was altered",
					short(want), short(e.Hash)),
			})
		}

		// 2. Does it point at the record before it?
		if prev != nil {
			if e.PrevHash != prevHash {
				res.Problems = append(res.Problems, Problem{
					Line: line, Seq: e.Seq, Kind: ProblemBrokenLink,
					Detail: fmt.Sprintf("declares prev_hash %s but record seq %d hashes to %s: a record was removed, reordered or inserted here",
						short(e.PrevHash), prev.Seq, short(prevHash)),
				})
			}
			if e.Seq != prev.Seq+1 {
				res.Problems = append(res.Problems, Problem{
					Line: line, Seq: e.Seq, Kind: ProblemSeqGap,
					Detail: fmt.Sprintf("follows record seq %d, so this should be seq %d: %d record(s) are missing from the file",
						prev.Seq, prev.Seq+1, int64(e.Seq)-int64(prev.Seq)-1),
				})
			}
		}

		cur := e
		prev, prevHash = &cur, e.Hash
	}
	if err := sc.Err(); err != nil {
		return res, fmt.Errorf("audit: read log: %w", err)
	}
	return res, nil
}

// VerifyFile verifies an audit log on disk.
func VerifyFile(path string) (Result, error) {
	f, err := os.Open(path)
	if err != nil {
		return Result{}, err
	}
	defer f.Close()
	return Verify(f)
}

// short abbreviates a hash for a human-readable problem line. The full hashes
// stay in the file; this is for the message.
func short(h string) string {
	if h == "" {
		return "(none)"
	}
	if len(h) <= 12 {
		return h
	}
	return h[:12] + "…"
}

// ── client-verifiable export ─────────────────────────────────────────────────

// ExportVerificationBundle writes a self-contained bundle to dir:
//
//	audit.jsonl   — a byte-for-byte copy of the log
//	VERIFY.md     — the algorithm, in full, plus the head hash and the verdict
//	verify.json   — tyto's own machine-readable verdict at export time
//
// The point of the README is that it does not ask the client to trust tyto: it
// states the hash preimage exactly, so the computation can be redone with any
// SHA-256 implementation. It returns the verdict it recorded.
func ExportVerificationBundle(logPath, dir string) (Result, error) {
	data, err := os.ReadFile(logPath)
	if err != nil {
		return Result{}, err
	}
	res, err := Verify(bytes.NewReader(data))
	if err != nil {
		return res, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return res, err
	}
	if err := os.WriteFile(joinPath(dir, "audit.jsonl"), data, 0o600); err != nil {
		return res, err
	}
	verdict, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return res, err
	}
	if err := os.WriteFile(joinPath(dir, "verify.json"), append(verdict, '\n'), 0o600); err != nil {
		return res, err
	}
	if err := os.WriteFile(joinPath(dir, "VERIFY.md"), []byte(verifyReadme(res)), 0o600); err != nil {
		return res, err
	}
	return res, nil
}

// joinPath avoids importing path/filepath purely for a two-segment join, and
// keeps the separator the one Go's os package accepts on every platform.
func joinPath(dir, name string) string {
	if dir == "" {
		return name
	}
	if strings.HasSuffix(dir, "/") || strings.HasSuffix(dir, `\`) {
		return dir + name
	}
	return dir + string(os.PathSeparator) + name
}

func verifyReadme(res Result) string {
	var b strings.Builder
	b.WriteString("# Verifying this audit log yourself\n\n")
	b.WriteString("`audit.jsonl` is the append-only record of every decision and action taken\n")
	b.WriteString("during the engagement, one JSON object per line. Each record is chained to\n")
	b.WriteString("the one before it, so editing or removing any single record is detectable.\n")
	b.WriteString("You do not have to take our word for that: the algorithm is below in full.\n\n")

	b.WriteString("## What tyto found at export time\n\n")
	fmt.Fprintf(&b, "- Records: **%d** (seq %d..%d)\n", res.Records, res.FirstSeq, res.LastSeq)
	fmt.Fprintf(&b, "- Chain head: `%s`\n", res.Head)
	fmt.Fprintf(&b, "- Verdict: **%s**\n", res.Summary())
	if !res.OK() {
		b.WriteString("\nProblems, each bound to the record it is in:\n\n")
		for _, p := range res.Problems {
			fmt.Fprintf(&b, "- %s\n", p.String())
		}
	}
	if len(res.Kinds) > 0 {
		b.WriteString("\nRecords by kind: ")
		parts := make([]string, 0, len(res.Kinds))
		for _, k := range res.SortedKinds() {
			parts = append(parts, fmt.Sprintf("%s=%d", k, res.Kinds[k]))
		}
		b.WriteString(strings.Join(parts, ", ") + "\n")
	}

	b.WriteString("\n## The algorithm\n\n")
	b.WriteString("For each record, in file order:\n\n")
	b.WriteString("1. Take the record's JSON object and remove the `hash` field. The remaining\n")
	b.WriteString("   fields are, in this exact order: `seq`, `time`, `kind`, `data` (omitted\n")
	b.WriteString("   when empty), `prev_hash`.\n")
	b.WriteString("2. Serialise that object as compact JSON (no spaces after `:` or `,`) with\n")
	b.WriteString("   object keys sorted lexicographically at EVERY level, and no trailing\n")
	b.WriteString("   newline. Two details matter, because tyto writes this with Go's\n")
	b.WriteString("   `encoding/json` and your library probably does not do them by default:\n")
	b.WriteString("     - the characters `<`, `>` and `&` are escaped as `\\u003c`, `\\u003e` and\n")
	b.WriteString("       `\\u0026` (Go HTML-escapes these unless told otherwise). Tool output\n")
	b.WriteString("       routinely contains `->`, so most records depend on this.\n")
	b.WriteString("     - all other non-ASCII is emitted as literal UTF-8, not `\\uXXXX`.\n")
	b.WriteString("3. `hash` must equal the lowercase hex SHA-256 of those bytes.\n")
	b.WriteString("4. `prev_hash` must equal the previous record's `hash`. The first record's\n")
	fmt.Fprintf(&b, "   `prev_hash` is the literal string `%s`.\n", GenesisHash)
	b.WriteString("5. `seq` must increase by exactly 1 from one record to the next.\n\n")
	b.WriteString("Any mismatch names the record it occurs in: that is where the log was altered.\n\n")

	b.WriteString("## What the chain does and does not prove\n\n")
	b.WriteString("It proves no record was edited, removed or reordered **in place**: any such\n")
	b.WriteString("change breaks the chain at that record, and the check above finds it.\n\n")
	b.WriteString("It does not, by itself, prove the whole file was not rewritten from scratch\n")
	b.WriteString("with a consistent chain. What closes that gap is the chain head: if you\n")
	b.WriteString("recorded the head hash at handover (it is printed above and by\n")
	b.WriteString("`tyto audit verify`), a rewritten log cannot reproduce it. We state this\n")
	b.WriteString("plainly rather than overclaiming, because an accountability record that\n")
	b.WriteString("oversells itself is worth less than one that does not.\n")
	return b.String()
}

// ErrBrokenChain is returned by callers that treat a broken chain as a failure
// (the CLI does). It is a sentinel so a caller can distinguish "the log is
// damaged" from "the log could not be read".
var ErrBrokenChain = errors.New("audit chain verification failed")
