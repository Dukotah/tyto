package core

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/dukotah/tyto/internal/audit"
)

// Store is the storage port: the durable home of one or more engagements' event
// logs. It is deliberately tiny — three methods — because the only thing core
// needs from storage is "give me somewhere to append" and "read it all back in
// order".
//
// One implementation ships this wave: FileStore, a directory of hash-chained
// JSONL logs, which is the default and needs no setup. The seam is here for a
// SQLite backend (indexes, many engagements, concurrent readers), which is NOT
// built this wave on purpose: internal/store and internal/sqlstore already
// persist state snapshots, and adding a third storage thing before the event log
// is proven would be inventing work.
//
// A SQLite implementation is a row per record holding the record's own JSON
// line, which is why Reader returns bytes rather than a decoded slice: the chain
// verifier (audit.Verify) checks the literal bytes, and a port that handed back
// re-encoded structs would make the chain unverifiable through it.
type Store interface {
	// Kind names the backend for operator-facing output ("file").
	Kind() string
	// Appender opens the engagement's log for appending, resuming its existing
	// hash chain. The returned closer must be called when done.
	Appender(engagementID string) (*audit.Log, func() error, error)
	// Reader streams the engagement's log as it was written, oldest record
	// first. It returns fs.ErrNotExist for an engagement with no log.
	Reader(engagementID string) (io.ReadCloser, error)
}

var _ Store = (*FileStore)(nil)

// FileStore keeps one hash-chained JSONL log per engagement under a directory.
type FileStore struct {
	root string
}

// NewFileStore returns a file-backed store rooted at dir, creating it if needed.
func NewFileStore(dir string) (*FileStore, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("core: file store needs a directory")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("core: file store %s: %w", dir, err)
	}
	return &FileStore{root: dir}, nil
}

// Kind implements Store.
func (f *FileStore) Kind() string { return "file" }

// Path is the log file one engagement's events live in.
func (f *FileStore) Path(engagementID string) (string, error) {
	name, err := logFileName(engagementID)
	if err != nil {
		return "", err
	}
	return filepath.Join(f.root, name), nil
}

// Appender implements Store.
func (f *FileStore) Appender(engagementID string) (*audit.Log, func() error, error) {
	path, err := f.Path(engagementID)
	if err != nil {
		return nil, nil, err
	}
	return audit.Open(path)
}

// Reader implements Store.
func (f *FileStore) Reader(engagementID string) (io.ReadCloser, error) {
	path, err := f.Path(engagementID)
	if err != nil {
		return nil, err
	}
	return os.Open(path)
}

// safeID is the engagement-ID vocabulary a file name may be built from. An ID
// arrives from an engagement file, which is operator-authored but not
// necessarily careful, so the store refuses anything that could escape its root
// rather than sanitizing it into something the operator did not ask for.
var safeID = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

func logFileName(engagementID string) (string, error) {
	id := strings.TrimSpace(engagementID)
	if id == "" {
		return "", fmt.Errorf("core: engagement id is empty")
	}
	if !safeID.MatchString(id) || strings.HasPrefix(id, ".") {
		return "", fmt.Errorf("core: engagement id %q is not usable as a log file name (allowed: letters, digits, dot, dash, underscore)", engagementID)
	}
	return id + ".events.jsonl", nil
}
