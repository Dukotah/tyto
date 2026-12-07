// Package approval is the durable approval queue (item D1) and the operator
// question channel (item A9) that sit UNDER the Scope Guard's approval gate.
//
// What problem this solves. Before this package, "this action needs human
// sign-off" was an in-flight boolean: the gate returned BLOCKED, and the only
// way to clear it was for the same driver, in the same process, on the same
// connection, to re-call the same tool with approve:true. Kill the driver, lose
// the context window, reconnect — and the owner answered the same question
// again. Nothing recorded WHO cleared it, WHEN, or WHAT exactly they cleared.
//
// What it does NOT do, by construction:
//
//   - It never widens what may run. Nothing enters this queue unless the Scope
//     Guard already returned RequireApproval (or a tool's own ApprovalGater
//     fired) for it, and the guard is re-evaluated from scratch before an
//     approved request executes. A hard-denied, out-of-scope, over-ceiling or
//     out-of-window action is denied by the guard and never reaches the queue;
//     an approval record for it could not make it run.
//   - It adds no new gate. Exactly the same set of actions is gated as before.
//     The only change is that the answer is now a persisted record instead of a
//     parameter on one call.
//   - An approval is single-use. Clearing one request authorises one execution;
//     it is marked consumed when the action runs, so a record cannot be replayed
//     into a standing permission. Standing permissions are item D5's explicit,
//     provenance-carrying always-allow list, written in the engagement file by a
//     human — not a side effect of this queue.
//
// Durability: one JSON file, written atomically (temp + rename) on every
// mutation, loadable by a different process. That is what lets the owner clear a
// request from the CLI while the driver is dead, and what lets the driver pick
// the decision up when it reconnects.
package approval

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dukotah/tyto/internal/audit"
)

// Status is where a request stands. The zero value is StatusPending so a
// half-written record is never mistaken for a cleared one.
type Status string

const (
	// StatusPending: asked, nobody has answered yet. The action may not run.
	StatusPending Status = "pending"
	// StatusApproved: a human cleared it and the action has not run yet.
	StatusApproved Status = "approved"
	// StatusDenied: a human refused it. The action may not run.
	StatusDenied Status = "denied"
	// StatusExecuted: an approval that has been consumed by one execution.
	StatusExecuted Status = "executed"
)

// Request is one persisted approval record: who asked, the exact request, what
// the guard said, why it is gated, how far the blast radius reaches, and — once
// answered — who cleared it and when.
type Request struct {
	ID           string            `json:"id"`
	Engagement   string            `json:"engagement"`
	ActionID     string            `json:"action_id"`
	Tool         string            `json:"tool"`
	Target       string            `json:"target"`
	Params       map[string]string `json:"params,omitempty"`
	Category     string            `json:"category"`
	Risk         string            `json:"risk"`
	Rationale    string            `json:"rationale,omitempty"`
	GuardReason  string            `json:"guard_reason,omitempty"`
	BlastRadius  string            `json:"blast_radius,omitempty"`
	RequestedBy  string            `json:"requested_by"`
	RequestedAt  time.Time         `json:"requested_at"`
	Status       Status            `json:"status"`
	DecidedBy    string            `json:"decided_by,omitempty"`
	DecidedAt    time.Time         `json:"decided_at,omitempty"`
	DecisionNote string            `json:"decision_note,omitempty"`
	ExecutedAt   time.Time         `json:"executed_at,omitempty"`
	// Asks counts how many times this exact request shape has been asked. It is
	// the friction metric: >1 means the owner was about to be asked twice.
	Asks int `json:"asks"`
}

// Question is one persisted operator question (item A9): the driver asks instead
// of inventing a credential or a scope assumption, and the run blocks on it.
type Question struct {
	ID       string    `json:"id"`
	Kind     string    `json:"kind"` // credential | scope | go_no_go | other
	Question string    `json:"question"`
	Context  string    `json:"context,omitempty"`
	AskedBy  string    `json:"asked_by"`
	AskedAt  time.Time `json:"asked_at"`
	Answer   string    `json:"answer,omitempty"`
	// AnswerSecret marks an answer that must never be echoed into the audit log
	// in plaintext (a credential). The answer itself still lives only in this
	// file, which is written 0600.
	AnswerSecret bool      `json:"answer_secret,omitempty"`
	AnsweredBy   string    `json:"answered_by,omitempty"`
	AnsweredAt   time.Time `json:"answered_at,omitempty"`
}

// Answered reports whether an operator has answered.
func (q Question) Answered() bool { return !q.AnsweredAt.IsZero() }

// KindCredential and friends are the question kinds. Any other string is
// accepted and normalised to KindOther, so a driver cannot fail a call by
// guessing the taxonomy wrong.
const (
	KindCredential = "credential"
	KindScope      = "scope"
	KindGoNoGo     = "go_no_go"
	KindOther      = "other"
)

// NormalizeKind maps a free-form kind onto the taxonomy.
func NormalizeKind(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case KindCredential, "cred", "creds", "password", "secret":
		return KindCredential
	case KindScope, "target", "clarification":
		return KindScope
	case KindGoNoGo, "go/no-go", "gonogo", "go-no-go":
		return KindGoNoGo
	default:
		return KindOther
	}
}

// file is the on-disk shape. Both queues share one file so one path makes a
// whole engagement's out-of-band traffic durable.
type file struct {
	Version   int         `json:"version"`
	Requests  []*Request  `json:"requests"`
	Questions []*Question `json:"questions"`
}

const fileVersion = 1

// Queue is a durable approval queue plus question channel over one JSON file.
// All methods are safe for concurrent use. A Queue with an empty path is
// in-memory only (used by tests and by a caller that explicitly wants no
// persistence); persistence is what makes the restart property hold, so the
// real server always passes a path.
type Queue struct {
	mu   sync.Mutex
	path string
	reqs []*Request
	qs   []*Question
	now  func() time.Time
}

// Open loads the queue at path, creating nothing until the first write. A
// corrupt file is a hard error: silently starting from an empty queue would
// discard decisions the owner has already made.
func Open(path string) (*Queue, error) {
	q := &Queue{path: strings.TrimSpace(path), now: time.Now}
	if q.path == "" {
		return q, nil
	}
	data, err := os.ReadFile(q.path)
	if err != nil {
		if os.IsNotExist(err) {
			return q, nil
		}
		return nil, fmt.Errorf("approval queue %s: %w", q.path, err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return q, nil
	}
	var f file
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("approval queue %s is corrupt: %w", q.path, err)
	}
	q.reqs, q.qs = f.Requests, f.Questions
	return q, nil
}

// NewMemory returns an unpersisted queue. Decisions in it do not survive the
// process, so it is only for tests and for callers with no engagement path.
func NewMemory() *Queue { return &Queue{now: time.Now} }

// Path reports the backing file ("" for an in-memory queue).
func (q *Queue) Path() string { return q.path }

// Fingerprint is the stable identity of a request SHAPE: engagement, tool,
// target and the exact params. Asking for the same shape twice finds the same
// record, which is the whole point — the owner answers once.
func Fingerprint(engagement, tool, target string, params map[string]string) string {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(engagement + "\x00" + tool + "\x00" + target)
	for _, k := range keys {
		b.WriteString("\x00" + k + "=" + params[k])
	}
	sum := sha256.Sum256([]byte(b.String()))
	return "apr-" + hex.EncodeToString(sum[:])[:12]
}

// Ask records (or re-finds) an approval request for this exact shape.
//
// It returns the live record and whether it was newly created. If a record for
// the shape already exists and is still actionable — pending, approved or denied
// — that record is returned with its Asks counter incremented and its decision
// intact: a reconnecting driver picks up the answer instead of re-asking. Once a
// record has been consumed by an execution (StatusExecuted), the next ask starts
// a fresh pending request, so one sign-off never authorises two runs.
func (q *Queue) Ask(req Request) (Request, bool, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	// Secrets never enter the queue. A request is PERSISTED to disk, printed to
	// the operator and handed back to the driver in the BLOCKED reply, and the
	// params it carries are where credentials live — a session's password, a
	// recovered token. Redacting here rather than at each call site makes it one
	// choke point nobody can forget, and it costs the operator nothing: they
	// still see WHICH credential-shaped parameter the action carries, which is
	// all the sign-off turns on. The dispatch executes from the caller's own
	// params, never from this record, so nothing downstream needs the value.
	req.Params = RedactParams(req.Params)
	req.ID = Fingerprint(req.Engagement, req.Tool, req.Target, req.Params)
	if cur := q.find(req.ID); cur != nil && cur.Status != StatusExecuted {
		cur.Asks++
		// Refresh only the non-decision context, so a later ask can carry a better
		// rationale without touching who decided what.
		if req.Rationale != "" {
			cur.Rationale = req.Rationale
		}
		cur.ActionID = req.ActionID
		out := *cur
		return out, false, q.save()
	}
	rec := req
	rec.Status = StatusPending
	rec.Asks = 1
	rec.RequestedAt = q.now().UTC()
	rec.DecidedBy, rec.DecisionNote = "", ""
	rec.DecidedAt, rec.ExecutedAt = time.Time{}, time.Time{}
	if rec.RequestedBy == "" {
		rec.RequestedBy = "driver"
	}
	// A superseded, already-consumed record for the same shape is replaced: the
	// audit log, not this queue, is the permanent history.
	q.reqs = append(q.reqs, &rec)
	q.compact(rec.ID)
	return rec, true, q.save()
}

// Decide records a human decision on a request. approve=false records a refusal,
// which is as load-bearing as an approval: it is persisted, so a reconnecting
// driver is told "the owner said no" instead of asking again.
func (q *Queue) Decide(id, by string, approve bool, note string) (Request, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	r := q.find(strings.TrimSpace(id))
	if r == nil {
		return Request{}, fmt.Errorf("no approval request %q in the queue", id)
	}
	if r.Status == StatusExecuted {
		return *r, fmt.Errorf("approval %s was already consumed by an execution at %s", r.ID, r.ExecutedAt.Format(time.RFC3339))
	}
	if approve {
		r.Status = StatusApproved
	} else {
		r.Status = StatusDenied
	}
	if by == "" {
		by = "operator"
	}
	r.DecidedBy, r.DecidedAt, r.DecisionNote = by, q.now().UTC(), note
	return *r, q.save()
}

// Consume marks an approved request as spent by one execution. It fails unless
// the record is currently approved, so an execution can never claim an approval
// that does not exist or has already been used.
func (q *Queue) Consume(id string) (Request, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	r := q.find(strings.TrimSpace(id))
	if r == nil {
		return Request{}, fmt.Errorf("no approval request %q in the queue", id)
	}
	if r.Status != StatusApproved {
		return *r, fmt.Errorf("approval %s is %s, not approved", r.ID, r.Status)
	}
	r.Status = StatusExecuted
	r.ExecutedAt = q.now().UTC()
	return *r, q.save()
}

// Get returns one record by id.
func (q *Queue) Get(id string) (Request, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if r := q.find(strings.TrimSpace(id)); r != nil {
		return *r, true
	}
	return Request{}, false
}

// Pending returns every request still awaiting a human, oldest first.
func (q *Queue) Pending() []Request {
	q.mu.Lock()
	defer q.mu.Unlock()
	var out []Request
	for _, r := range q.reqs {
		if r.Status == StatusPending {
			out = append(out, *r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RequestedAt.Before(out[j].RequestedAt) })
	return out
}

// All returns every request, newest activity last.
func (q *Queue) All() []Request {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make([]Request, 0, len(q.reqs))
	for _, r := range q.reqs {
		out = append(out, *r)
	}
	return out
}

// ---- question channel (A9) ------------------------------------------------

// AskQuestion records an operator question and returns it. Identical questions
// (same kind + text) de-duplicate onto the existing record so a retrying driver
// does not spam the owner; an already-answered question is returned answered.
func (q *Queue) AskQuestion(kind, question, context, by string) (Question, bool, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	kind = NormalizeKind(kind)
	question = strings.TrimSpace(question)
	id := questionID(question)
	if cur := q.findQ(id); cur != nil {
		out := *cur
		return out, false, nil
	}
	if by == "" {
		by = "driver"
	}
	rec := Question{ID: id, Kind: kind, Question: question, Context: strings.TrimSpace(context), AskedBy: by, AskedAt: q.now().UTC()}
	q.qs = append(q.qs, &rec)
	return rec, true, q.save()
}

// Answer records the operator's answer to a question. secret=true marks the
// answer as never-to-be-logged-in-plaintext (a credential).
func (q *Queue) Answer(id, answer, by string, secret bool) (Question, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	rec := q.findQ(strings.TrimSpace(id))
	if rec == nil {
		return Question{}, fmt.Errorf("no operator question %q in the queue", id)
	}
	if by == "" {
		by = "operator"
	}
	rec.Answer, rec.AnsweredBy, rec.AnsweredAt, rec.AnswerSecret = answer, by, q.now().UTC(), secret
	return *rec, q.save()
}

// GetQuestion returns one question by id.
func (q *Queue) GetQuestion(id string) (Question, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if rec := q.findQ(strings.TrimSpace(id)); rec != nil {
		return *rec, true
	}
	return Question{}, false
}

// OpenQuestions returns every question with no answer yet, oldest first.
func (q *Queue) OpenQuestions() []Question {
	q.mu.Lock()
	defer q.mu.Unlock()
	var out []Question
	for _, rec := range q.qs {
		if !rec.Answered() {
			out = append(out, *rec)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AskedAt.Before(out[j].AskedAt) })
	return out
}

// Questions returns every question.
func (q *Queue) Questions() []Question {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make([]Question, 0, len(q.qs))
	for _, rec := range q.qs {
		out = append(out, *rec)
	}
	return out
}

// questionID is derived from the question TEXT alone, so a driver that re-asks
// the same thing — with the kind omitted, or guessed differently the second time
// — polls the one record instead of queueing the operator a duplicate.
func questionID(question string) string {
	sum := sha256.Sum256([]byte(question))
	return "ask-" + hex.EncodeToString(sum[:])[:12]
}

// ---- internals ------------------------------------------------------------

func (q *Queue) find(id string) *Request {
	for _, r := range q.reqs {
		if r.ID == id {
			return r
		}
	}
	return nil
}

func (q *Queue) findQ(id string) *Question {
	for _, r := range q.qs {
		if r.ID == id {
			return r
		}
	}
	return nil
}

// compact drops every record for id except the last (the live one), so a shape
// re-asked after an execution leaves one actionable record, not a growing pile.
func (q *Queue) compact(id string) {
	last := -1
	for i, r := range q.reqs {
		if r.ID == id {
			last = i
		}
	}
	if last < 0 {
		return
	}
	kept := make([]*Request, 0, len(q.reqs))
	for i, r := range q.reqs {
		if r.ID == id && i != last {
			continue
		}
		kept = append(kept, r)
	}
	q.reqs = kept
}

// save writes the whole queue atomically: a temp file in the same directory,
// fsynced, then renamed over the target. A crash mid-write leaves the previous
// decisions intact rather than a truncated file.
func (q *Queue) save() error {
	if q.path == "" {
		return nil
	}
	b, err := json.MarshalIndent(file{Version: fileVersion, Requests: q.reqs, Questions: q.qs}, "", "  ")
	if err != nil {
		return fmt.Errorf("approval queue: encode: %w", err)
	}
	b = append(b, '\n')
	dir := filepath.Dir(q.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("approval queue: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".approvals-*.tmp")
	if err != nil {
		return fmt.Errorf("approval queue: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil && !os.IsNotExist(err) {
		tmp.Close()
		return fmt.Errorf("approval queue: %w", err)
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return fmt.Errorf("approval queue: write: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("approval queue: fsync: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("approval queue: close: %w", err)
	}
	if err := os.Rename(name, q.path); err != nil {
		return fmt.Errorf("approval queue: rename: %w", err)
	}
	return nil
}

// RedactParams withholds the value of every param whose NAME hints at a secret,
// using the same rule the audit log applies (internal/audit.IsSecretName), so
// the queue and the log cannot disagree about what a secret is.
func RedactParams(params map[string]string) map[string]string {
	if params == nil {
		return nil
	}
	out := make(map[string]string, len(params))
	for k, v := range params {
		if v != "" && audit.IsSecretName(k) {
			out[k] = "[redacted]"
			continue
		}
		out[k] = v
	}
	return out
}
