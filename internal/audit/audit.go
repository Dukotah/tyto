// Package audit writes an append-only, hash-chained JSONL record of every
// decision and action. This is the accountability trail you hand the client to
// prove what was — and was not — done, and that the engagement stayed in scope.
//
// Tamper-evidence: each entry carries a Seq, the previous entry's Hash, and its
// own Hash = SHA256 over its chained fields. Editing or deleting any past entry
// breaks the chain at that point, which a verifier detects. Honest framing: on a
// single offline machine the operator can still rewrite the whole file from
// scratch — what the chain guarantees is that the log is *not silently
// self-modifiable in place* and that any tampering is *detectable*, not that it
// is impossible. Writes fail CLOSED: a write error is returned, never swallowed,
// so the engine can halt rather than act without an audit record.
package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// GenesisHash is the PrevHash of the first entry in a chain.
const GenesisHash = "GENESIS"

// Entry is one line in the audit log.
type Entry struct {
	Seq      uint64         `json:"seq"`
	Time     time.Time      `json:"time"`
	Kind     string         `json:"kind"` // decision | action | result | approval | info
	Data     map[string]any `json:"data,omitempty"`
	PrevHash string         `json:"prev_hash"`
	Hash     string         `json:"hash"`
}

// Approval is the typed per-action human sign-off record. It is distinct from the
// engagement-level Authorization (who approved the whole test): this records who
// approved one specific high-consequence action and what the guard said about it.
type Approval struct {
	Approver    string
	ApprovedAt  time.Time
	ActionID    string
	GuardReason string
	Approved    bool
}

// Log is a concurrency-safe, append-only, hash-chained writer.
type Log struct {
	mu       sync.Mutex
	enc      *json.Encoder
	syncer   interface{ Sync() error } // non-nil when the sink can fsync (a file)
	seq      uint64
	prevHash string
}

// NewLog writes entries to w, starting a fresh chain at the genesis hash. If w can
// fsync (i.e. it is a file), each record is durably flushed — see Record.
func NewLog(w io.Writer) *Log {
	l := &Log{enc: json.NewEncoder(w), prevHash: GenesisHash}
	if s, ok := w.(interface{ Sync() error }); ok {
		l.syncer = s
	}
	return l
}

// Open opens (creating/appending) a JSONL audit file. If the file already has
// entries, the chain is resumed from the last one so appends continue it across
// process restarts. A corrupt trailing entry is a hard error (fail closed). The
// returned closer must be called when the engagement ends.
func Open(path string) (*Log, func() error, error) {
	seq, prev := uint64(0), GenesisHash
	if data, err := os.ReadFile(path); err == nil && len(bytes.TrimSpace(data)) > 0 {
		lines := bytes.Split(bytes.TrimRight(data, "\n"), []byte("\n"))
		var last Entry
		if err := json.Unmarshal(lines[len(lines)-1], &last); err != nil {
			return nil, nil, fmt.Errorf("audit log %s is corrupt (last entry unreadable): %w", path, err)
		}
		seq, prev = last.Seq+1, last.Hash
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, nil, err
	}
	l := NewLog(f)
	l.seq, l.prevHash = seq, prev
	return l, f.Close, nil
}

// Record appends a hash-chained entry. It returns any write/encode error instead
// of swallowing it: the audit trail is load-bearing, so the caller must be able
// to fail closed. The chain is only advanced after a successful write.
func (l *Log) Record(kind string, data map[string]any) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	// Canonicalize the payload BEFORE hashing (and before writing). A caller may
	// hand us a nested Go struct — the B7 budget ledger does — and a struct
	// marshals in FIELD-DECLARATION order while the same object decoded back out
	// of the log is a map, which marshals in SORTED key order. The record would
	// then hash to one thing when written and another when read, so `tyto audit
	// verify` reported an untouched log as tampered at exactly the records that
	// carried a struct. Hashing the round-tripped form makes the written bytes
	// and the verifier's preimage the same bytes by construction.
	//
	// This does NOT change the hash of any record whose data is already maps and
	// scalars (the round trip is a no-op for those), so logs written before this
	// fix still verify. It is a canonicalization fix, not a weakening: nothing is
	// omitted from the preimage, and a payload that cannot be canonicalized is a
	// hard error rather than a silently unhashed record.
	canon, err := canonicalData(data)
	if err != nil {
		return fmt.Errorf("audit: entry %d payload is not canonicalizable: %w", l.seq, err)
	}
	e := Entry{Seq: l.seq, Time: time.Now().UTC(), Kind: kind, Data: canon, PrevHash: l.prevHash}
	e.Hash = hashEntry(e)
	if err := l.enc.Encode(e); err != nil {
		return fmt.Errorf("audit: write entry %d: %w", e.Seq, err)
	}
	// Fail closed on a durability failure: an entry the OS hasn't committed to disk
	// is not a real audit record. fsync per entry guarantees a crash can't silently
	// drop the trailing (pre-crash) records while leaving an intact-looking chain.
	if l.syncer != nil {
		if err := l.syncer.Sync(); err != nil {
			return fmt.Errorf("audit: fsync entry %d: %w", e.Seq, err)
		}
	}
	// Advance the chain only after the entry is durably written.
	l.seq++
	l.prevHash = e.Hash
	return nil
}

// RecordApproval chains a typed per-action approval entry.
func (l *Log) RecordApproval(ap Approval) error {
	return l.Record("approval", map[string]any{
		"approver":     ap.Approver,
		"approved_at":  ap.ApprovedAt.UTC(),
		"action_id":    ap.ActionID,
		"guard_reason": ap.GuardReason,
		"approved":     ap.Approved,
	})
}

// Head returns the current chain head (the latest entry's Hash, or GenesisHash on
// a fresh log). Print/anchor it to bind the trail to a point in time.
func (l *Log) Head() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.prevHash
}

// canonicalData round-trips a record payload through JSON so its in-memory shape
// is the same shape a reader of the log sees: every nested struct becomes a map
// whose keys encoding/json will sort. nil stays nil so an empty payload is still
// omitted from the preimage by `json:"data,omitempty"`.
func canonicalData(data map[string]any) (map[string]any, error) {
	if data == nil {
		return nil, nil
	}
	b, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// hashEntry is the SHA256 hex over the canonical JSON of an entry's chained
// fields (everything except Hash itself). encoding/json sorts map keys, so this
// is deterministic.
func hashEntry(e Entry) string {
	chained := struct {
		Seq      uint64         `json:"seq"`
		Time     time.Time      `json:"time"`
		Kind     string         `json:"kind"`
		Data     map[string]any `json:"data,omitempty"`
		PrevHash string         `json:"prev_hash"`
	}{e.Seq, e.Time, e.Kind, e.Data, e.PrevHash}
	b, _ := json.Marshal(chained)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// RedactSecret turns a secret into a loggable handle: a stable SHA256 and the
// last 4 characters, never the plaintext. Use it for anything sensitive that
// must be referenced in the audit trail.
func RedactSecret(v string) map[string]any {
	sum := sha256.Sum256([]byte(v))
	out := map[string]any{
		"handle": "redacted",
		"sha256": hex.EncodeToString(sum[:]),
	}
	// The last 4 characters exist so an operator can correlate two records
	// about the same credential. For a SHORT secret they are most of it: a
	// 6-character password reduced to its last 4 is a leak with a redaction
	// label on it. Below 12 characters the hash alone does the correlating.
	if len(v) >= 12 {
		out["last4"] = v[len(v)-4:]
	}
	return out
}
