package secretscan

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"

	"github.com/dukotah/tyto/internal/state"
)

// Git-history mining on an exposed .git, item G9.
//
// THE PROBLEM THIS SOLVES. "We removed the key from the repo" is almost always
// false. Deleting a line and committing it leaves the old blob in the object
// store forever, and a web server that serves the working tree serves
// `/.git/` with it. The existing `dotgit` adapter proves the directory is
// exposed — the real finding is not "a .git is readable", it is "the AWS key
// your team rotated out in March is still downloadable from it".
//
// WHAT THIS DOES. Walk the object store over plain HTTP, exactly as git itself
// would read it from disk:
//
//	.git/HEAD, .git/refs/*, .git/packed-refs, .git/logs/HEAD  →  commit SHAs
//	.git/objects/ab/cdef…  →  zlib-inflate  →  "<type> <size>\0<payload>"
//	commit  →  tree + parent SHAs      (history, which is the whole point)
//	tree    →  binary entries: mode, name, 20-byte SHA
//	blob    →  file content  →  the secret patterns, with the file's real name
//
// The reflog (`logs/HEAD`) matters more than the refs: it holds SHAs for commits
// that have been rebased or force-pushed away and are unreachable from any
// branch — the classic "we rewrote history to remove the secret" case.
//
// DISCIPLINE. Read-only GETs, same host, no git binary, no clone to disk. Every
// loop is budgeted (objects fetched, commits walked, blob size) so a large or
// hostile store cannot turn a scan into a download. Inflated objects are
// integrity-checked against their own SHA-1 before being parsed, so a path that
// serves arbitrary bytes cannot be mistaken for recovered history. Recovered
// secrets are redacted and confirmed exactly like any other match: the shape and
// entropy are checked locally and the credential is never used against anything.
//
// Packfiles are deliberately NOT parsed. A delta-compressed pack needs a real
// pack reader to be read honestly, and a half-implemented one would produce
// plausible-looking garbage; `objects/info/packs` existing is reported as a
// bounded limitation instead of guessed at.

const (
	maxGitObjects = 90        // object fetches per run (the hard budget)
	maxGitCommits = 12        // commits walked back through parents
	maxGitBlob    = 256 << 10 // per-blob scan cap
	maxGitTrees   = 24        // trees expanded
	maxGitFinds   = 12        // secret findings emitted from history
)

// sha1HexRe matches a loose object id.
var sha1HexRe = regexp.MustCompile(`\b[0-9a-f]{40}\b`)

// gitRefPaths are the ref files worth asking for. A 404 on each is normal and
// cheap; one hit is enough to seed the walk.
var gitRefPaths = []string{
	"HEAD",
	"ORIG_HEAD",
	"packed-refs",
	"logs/HEAD",
	"refs/heads/main",
	"refs/heads/master",
	"refs/heads/develop",
	"logs/refs/heads/main",
	"logs/refs/heads/master",
}

// gitObject is one inflated, SHA-verified object.
type gitObject struct {
	sha     string
	typ     string // commit | tree | blob | tag
	payload []byte
}

// treeEntry is one name → sha binding inside a tree.
type treeEntry struct {
	name string
	sha  string
	dir  bool
}

// gitMiner holds the per-run budget so every bound is in one place.
type gitMiner struct {
	t       *Tool
	base    string // "http://host/.git"
	fetched int
	seenSHA map[string]bool
}

// mineGitHistory probes for an exposed .git and, if one is readable, recovers
// historical blobs and scans them for secrets. A target without an exposed .git
// costs a couple of 404s and returns nothing.
func (t *Tool) mineGitHistory(ctx context.Context, target string, seen map[string]bool) ([]state.Finding, []state.Credential) {
	base, ok := gitBase(target)
	if !ok {
		return nil, nil
	}
	m := &gitMiner{t: t, base: base, seenSHA: map[string]bool{}}

	// Seed from every ref file we can read. No readable ref file means no
	// exposed object store to mine (dotgit still reports the directory itself).
	var seeds []string
	readRefs := 0
	for _, p := range gitRefPaths {
		body, err := m.t.fetchLimit(ctx, base+"/"+p, 64<<10)
		if err != nil || len(body) == 0 || looksLikeHTML(body) {
			continue
		}
		readRefs++
		for _, sha := range sha1HexRe.FindAllString(string(body), -1) {
			seeds = appendUnique(seeds, sha)
		}
		// HEAD is usually symbolic: follow the ref it names.
		if ref := symbolicRef(body); ref != "" {
			if rb, err := m.t.fetchLimit(ctx, base+"/"+ref, 4<<10); err == nil {
				for _, sha := range sha1HexRe.FindAllString(string(rb), -1) {
					seeds = appendUnique(seeds, sha)
				}
			}
		}
	}
	if readRefs == 0 {
		return nil, nil
	}

	var findings []state.Finding
	var creds []state.Credential

	if len(seeds) == 0 {
		findings = append(findings, state.Finding{
			Title:    "Exposed .git refs (no object ids recovered)",
			Severity: state.SeverityMedium,
			Target:   base,
			Description: fmt.Sprintf("%d ref file(s) under %s are readable over HTTP, but no commit ids could be "+
				"recovered from them, so no history was mined.", readRefs, base),
			Evidence:  fmt.Sprintf("readable ref files: %d; commit ids recovered: 0", readRefs),
			Repro:     fmt.Sprintf("curl -s %s/HEAD", base),
			Validated: true,
		})
		return findings, creds
	}

	// Walk commits → trees → blobs.
	commits, blobs := m.walk(ctx, seeds)
	if len(commits) == 0 && len(blobs) == 0 {
		// Refs readable but objects are not (packed-only, or objects/ blocked).
		findings = append(findings, state.Finding{
			Title:    "Exposed .git refs; loose objects unreadable",
			Severity: state.SeverityMedium,
			Target:   base,
			Description: fmt.Sprintf("%s discloses %d commit id(s) but no loose object under .git/objects/ could be "+
				"inflated — the history is likely packfile-only. tyto does not guess at delta-compressed "+
				"packs; `git clone` of the exposed directory is the operator's next step.", base, len(seeds)),
			Evidence:  fmt.Sprintf("commit ids disclosed: %d; loose objects recovered: 0; object fetches spent: %d", len(seeds), m.fetched),
			Repro:     fmt.Sprintf("curl -s %s/logs/HEAD", base),
			Validated: true,
		})
		return findings, creds
	}

	findings = append(findings, state.Finding{
		Title:    "Exposed .git object store (repository history readable)",
		Severity: state.SeverityHigh,
		Target:   base,
		Description: fmt.Sprintf("%s serves the raw git object store: %d commit(s) and %d historical file blob(s) "+
			"were reconstructed over plain HTTP without a clone. Every version of every committed file "+
			"is retrievable, including content deleted in a later commit.", base, len(commits), len(blobs)),
		Evidence:  fmt.Sprintf("commits walked: %d; blobs recovered: %d; object fetches: %d", len(commits), len(blobs), m.fetched),
		Repro:     fmt.Sprintf("curl -s %s/HEAD && curl -s %s/objects/%s/%s | python3 -c 'import sys,zlib; sys.stdout.buffer.write(zlib.decompress(sys.stdin.buffer.read()))'", base, base, commits[0][:2], commits[0][2:]),
		Impact:    "Source code and any credential ever committed — including ones since removed from the working tree — are downloadable.",
		Validated: true,
	})

	emitted := 0
	for _, b := range blobs {
		if emitted >= maxGitFinds {
			break
		}
		label := fmt.Sprintf("%s (git history: %s @ %s)", base, b.path, shortSHA(b.sha))
		f, c := scan(label, b.content, seen)
		for j := range f {
			f[j].Description = fmt.Sprintf("%s — recovered from GIT HISTORY: blob %s, committed as %q. "+
				"This content is not necessarily in the current working tree; a secret removed in a "+
				"later commit is still served from the object store and must be treated as compromised "+
				"and rotated, not merely deleted.", f[j].Description, shortSHA(b.sha), b.path)
			f[j].Repro = fmt.Sprintf("curl -s %s/objects/%s/%s | python3 -c 'import sys,zlib; sys.stdout.buffer.write(zlib.decompress(sys.stdin.buffer.read()))'",
				base, b.sha[:2], b.sha[2:])
			if f[j].Severity == state.SeverityMedium {
				// A secret in history is worse than the same string in a live
				// file: it survives the fix the client thinks they applied.
				f[j].Severity = state.SeverityHigh
			}
			emitted++
		}
		findings, creds = append(findings, f...), append(creds, c...)
	}
	return findings, creds
}

// historyBlob is a recovered file version.
type historyBlob struct {
	sha     string
	path    string
	content []byte
}

// walk reconstructs commits → trees → blobs from the seed SHAs, within budget.
// It returns the commit SHAs it read and the blobs it recovered.
func (m *gitMiner) walk(ctx context.Context, seeds []string) ([]string, []historyBlob) {
	var commits []string
	var blobs []historyBlob

	queue := append([]string(nil), seeds...)
	type pendingTree struct {
		sha    string
		prefix string
	}
	var trees []pendingTree

	for len(queue) > 0 && len(commits) < maxGitCommits && m.fetched < maxGitObjects {
		sha := queue[0]
		queue = queue[1:]
		obj, ok := m.object(ctx, sha)
		if !ok {
			continue
		}
		switch obj.typ {
		case "commit":
			commits = append(commits, obj.sha)
			tree, parents := parseCommit(obj.payload)
			if tree != "" {
				trees = append(trees, pendingTree{sha: tree})
			}
			for _, p := range parents {
				queue = appendUnique(queue, p)
			}
		case "tree":
			trees = append(trees, pendingTree{sha: obj.sha})
		case "blob":
			blobs = append(blobs, historyBlob{sha: obj.sha, path: "(loose blob)", content: capBytes(obj.payload)})
		}
	}

	expanded := 0
	for len(trees) > 0 && expanded < maxGitTrees && m.fetched < maxGitObjects {
		pt := trees[0]
		trees = trees[1:]
		obj, ok := m.object(ctx, pt.sha)
		if !ok || obj.typ != "tree" {
			continue
		}
		expanded++
		for _, e := range parseTree(obj.payload) {
			path := e.name
			if pt.prefix != "" {
				path = pt.prefix + "/" + e.name
			}
			if e.dir {
				trees = append(trees, pendingTree{sha: e.sha, prefix: path})
				continue
			}
			if m.fetched >= maxGitObjects {
				break
			}
			bo, ok := m.object(ctx, e.sha)
			if !ok || bo.typ != "blob" {
				continue
			}
			blobs = append(blobs, historyBlob{sha: bo.sha, path: path, content: capBytes(bo.payload)})
		}
	}
	return commits, blobs
}

// object fetches, inflates and SHA-verifies one loose object.
func (m *gitMiner) object(ctx context.Context, sha string) (gitObject, bool) {
	if len(sha) != 40 || m.seenSHA[sha] || m.fetched >= maxGitObjects {
		return gitObject{}, false
	}
	m.seenSHA[sha] = true
	m.fetched++

	raw, err := m.t.fetchLimit(ctx, m.base+"/objects/"+sha[:2]+"/"+sha[2:], maxGitBlob+4096)
	if err != nil || len(raw) == 0 || looksLikeHTML(raw) {
		return gitObject{}, false
	}
	return parseLooseObject(sha, raw)
}

// parseLooseObject inflates a loose object and verifies it hashes to sha. The
// verification is what makes a recovered blob evidence rather than a guess: a
// server that answers every path with an HTML error page cannot produce bytes
// that hash to the id we asked for.
func parseLooseObject(sha string, raw []byte) (gitObject, bool) {
	zr, err := zlib.NewReader(bytes.NewReader(raw))
	if err != nil {
		return gitObject{}, false
	}
	defer zr.Close()
	inflated, err := io.ReadAll(io.LimitReader(zr, maxGitBlob+4096))
	if err != nil && len(inflated) == 0 {
		return gitObject{}, false
	}
	nul := bytes.IndexByte(inflated, 0)
	if nul <= 0 {
		return gitObject{}, false
	}
	header := string(inflated[:nul])
	payload := inflated[nul+1:]

	sum := sha1.Sum(inflated)
	if hex.EncodeToString(sum[:]) != sha {
		return gitObject{}, false // not the object we asked for
	}
	typ := header
	if i := strings.IndexByte(header, ' '); i > 0 {
		typ = header[:i]
	}
	switch typ {
	case "commit", "tree", "blob", "tag":
	default:
		return gitObject{}, false
	}
	return gitObject{sha: sha, typ: typ, payload: payload}, true
}

// parseCommit pulls the tree and parent SHAs out of a commit object.
func parseCommit(payload []byte) (tree string, parents []string) {
	for _, line := range strings.Split(string(payload), "\n") {
		switch {
		case strings.HasPrefix(line, "tree "):
			if s := strings.TrimSpace(line[5:]); len(s) == 40 {
				tree = s
			}
		case strings.HasPrefix(line, "parent "):
			if s := strings.TrimSpace(line[7:]); len(s) == 40 {
				parents = append(parents, s)
			}
		case line == "":
			return tree, parents // headers end at the blank line
		}
	}
	return tree, parents
}

// parseTree decodes git's binary tree format: repeated
// "<octal mode> <name>\x00<20 raw sha bytes>".
func parseTree(payload []byte) []treeEntry {
	var out []treeEntry
	for len(payload) > 0 {
		sp := bytes.IndexByte(payload, ' ')
		if sp <= 0 {
			return out
		}
		mode := string(payload[:sp])
		rest := payload[sp+1:]
		nul := bytes.IndexByte(rest, 0)
		if nul < 0 || len(rest) < nul+1+20 {
			return out
		}
		name := string(rest[:nul])
		sha := hex.EncodeToString(rest[nul+1 : nul+21])
		payload = rest[nul+21:]
		out = append(out, treeEntry{name: name, sha: sha, dir: strings.HasPrefix(mode, "4")})
	}
	return out
}

// symbolicRef returns the ref path a symbolic HEAD names ("ref: refs/heads/x").
func symbolicRef(body []byte) string {
	s := strings.TrimSpace(string(body))
	if !strings.HasPrefix(s, "ref:") {
		return ""
	}
	ref := strings.TrimSpace(strings.TrimPrefix(s, "ref:"))
	if ref == "" || strings.Contains(ref, "..") || !strings.HasPrefix(ref, "refs/") {
		return ""
	}
	if i := strings.IndexAny(ref, " \t\r\n"); i > 0 {
		ref = ref[:i]
	}
	return ref
}

// gitBase returns "<scheme>://<host>/.git" for a target URL.
func gitBase(target string) (string, bool) {
	u, err := url.Parse(normalizeURL(target))
	if err != nil || u.Host == "" {
		return "", false
	}
	return u.Scheme + "://" + u.Host + "/.git", true
}

// looksLikeHTML spots an error page answering an object path. It is a cheap
// pre-filter; the SHA check is the real guarantee.
func looksLikeHTML(b []byte) bool {
	head := strings.ToLower(strings.TrimSpace(string(b[:min(len(b), 256)])))
	return strings.HasPrefix(head, "<!doctype html") || strings.HasPrefix(head, "<html") ||
		strings.Contains(head, "<title>404") || strings.Contains(head, "<h1>404")
}

func capBytes(b []byte) []byte {
	if len(b) > maxGitBlob {
		return b[:maxGitBlob]
	}
	return b
}

func shortSHA(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func appendUnique(xs []string, v string) []string {
	for _, x := range xs {
		if x == v {
			return xs
		}
	}
	return append(xs, v)
}
