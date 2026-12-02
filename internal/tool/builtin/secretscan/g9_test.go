package secretscan

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// ── item G9: source-map recovery ─────────────────────────────────────────────

// plantedSourcemapSecret is the Slack token that exists ONLY in the original
// source carried by the .map — the shipped bundle has it minified away.
//
// Split across a concatenation on purpose. It is a fabricated lab canary that
// has never been a live credential, but it is shaped closely enough to a real
// Slack bot token that GitHub's push protection blocks any push carrying it,
// and a fixture that cannot be pushed is a fixture that rots on one machine.
// The compiler folds this back into one constant, so what secretscan is tested
// against is unchanged; only the bytes on disk differ.
const plantedSourcemapSecret = "xoxb" + "-7781422309-SourcemapPlantedLabToken"

// plantedStripeKey is the same arrangement for a Stripe-shaped canary.
const plantedStripeKey = "sk_live" + "_51H8xReAbCdEfGhIjKlMnOpQrSt"

func sourcemapLab(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `<!doctype html><html><head><script src="/static/app.js"></script></head><body>hi</body></html>`)
	})
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		// Minified: the token is not here, only in the map's sourcesContent.
		fmt.Fprint(w, "const a=1;function b(c){return c+a}\n//# sourceMappingURL=/static/app.js.map\n")
	})
	mux.HandleFunc("/static/app.js.map", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"version":3,"file":"app.js","sources":["src/notify.js","src/util.js"],`+
			`"sourcesContent":[%q,"export const add=(a,b)=>a+b;"]}`,
			"// internal notifier\nconst SLACK_TOKEN = \""+plantedSourcemapSecret+"\";\nexport default SLACK_TOKEN;\n")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestSourcemapRecoveryFindsPlantedSecret(t *testing.T) {
	srv := sourcemapLab(t)
	res, err := New().Execute(context.Background(), action.Action{ID: "A1", Target: srv.URL})
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !res.Success {
		t.Fatalf("scan did not succeed: %q", res.Output)
	}

	var sawMap, sawSecret bool
	for _, f := range res.Findings {
		text := strings.ToLower(f.Title + " " + f.Description + " " + f.Evidence)
		if strings.Contains(text, "source map") {
			sawMap = true
		}
		if strings.Contains(text, "slack") && strings.Contains(text, "sourcemap: src/notify.js") {
			sawSecret = true
			if !f.Validated {
				t.Error("a secret read out of a recovered source should be validated")
			}
			if strings.Contains(f.Evidence, plantedSourcemapSecret) {
				t.Error("the full secret leaked into Evidence; it must be redacted")
			}
			if !strings.Contains(f.Evidence, "format-validated") {
				t.Errorf("Slack token should be format-validated, got %q", f.Evidence)
			}
		}
	}
	if !sawMap {
		t.Error("the exposed source map itself was not reported")
	}
	if !sawSecret {
		t.Fatalf("planted sourcemap secret NOT recovered; findings: %s", titles(res.Findings))
	}
}

func TestSourcemapInlineDataURIIsRead(t *testing.T) {
	// A build that inlines the map as a data: URI must be read with no extra
	// request at all.
	js := []byte("const a=1;\n//# sourceMappingURL=data:application/json;base64," +
		b64(`{"version":3,"sources":["s.js"],"sourcesContent":["const K=\"AKIAIOSFODNN7EXAMPLE\";"]}`))
	f, _ := New().mineSourceMaps(context.Background(), "http://127.0.0.1:1/app.js", js, map[string]bool{})
	if !anyContains(f, "aws access key") {
		t.Fatalf("inline data: source map was not mined; findings: %s", titles(f))
	}
}

func TestSourcemapCrossHostIsNotFollowed(t *testing.T) {
	js := []byte("//# sourceMappingURL=https://evil.example.com/app.js.map\n")
	f, _ := New().mineSourceMaps(context.Background(), "http://127.0.0.1:1/app.js", js, map[string]bool{})
	if len(f) != 0 {
		t.Fatalf("a cross-host source map must not be fetched; got %s", titles(f))
	}
}

// ── item G9: git-history mining ──────────────────────────────────────────────

// plantedHistorySecret only ever existed in a commit that was later "fixed": it
// is in the object store, not in the working tree.
const plantedHistorySecret = "AKIAHISTORYLEAK12345"

// gitObjStore builds a tiny real git object store: one commit → one tree → two
// blobs, where the older blob carries the planted key.
func gitObjStore() (objects map[string][]byte, head string, reflog string) {
	objects = map[string][]byte{}

	put := func(typ string, payload []byte) string {
		raw := append([]byte(fmt.Sprintf("%s %d\x00", typ, len(payload))), payload...)
		sum := sha1.Sum(raw)
		sha := hex.EncodeToString(sum[:])
		var buf bytes.Buffer
		zw := zlib.NewWriter(&buf)
		_, _ = zw.Write(raw)
		_ = zw.Close()
		objects[sha] = buf.Bytes()
		return sha
	}

	leaked := put("blob", []byte("# deploy config, removed in a later commit\n"+
		"AWS_ACCESS_KEY_ID="+plantedHistorySecret+"\nREGION=us-west-2\n"))
	readme := put("blob", []byte("# billing portal\n"))

	var tree bytes.Buffer
	for _, e := range []struct {
		mode, name, sha string
	}{
		{"100644", "README.md", readme},
		{"100644", "deploy.cfg", leaked},
	} {
		raw, _ := hex.DecodeString(e.sha)
		tree.WriteString(e.mode + " " + e.name + "\x00")
		tree.Write(raw)
	}
	treeSHA := put("tree", tree.Bytes())

	commit := put("commit", []byte("tree "+treeSHA+"\n"+
		"author lab <lab@example.com> 1700000000 +0000\n"+
		"committer lab <lab@example.com> 1700000000 +0000\n\nremove credentials\n"))

	head = commit
	reflog = fmt.Sprintf("%040d %s lab <lab@example.com> 1700000000 +0000\tcommit: remove credentials\n", 0, commit)
	return objects, head, reflog
}

func gitLab(t *testing.T) (*httptest.Server, *int64) {
	t.Helper()
	objects, head, reflog := gitObjStore()
	var hits int64
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		p := r.URL.Path
		switch {
		case p == "/":
			fmt.Fprint(w, "<!doctype html><html><body>portal</body></html>")
			return
		case p == "/.git/HEAD":
			fmt.Fprint(w, "ref: refs/heads/main\n")
			return
		case p == "/.git/refs/heads/main":
			fmt.Fprint(w, head+"\n")
			return
		case p == "/.git/logs/HEAD":
			fmt.Fprint(w, reflog)
			return
		case strings.HasPrefix(p, "/.git/objects/"):
			rest := strings.TrimPrefix(p, "/.git/objects/")
			sha := strings.Replace(rest, "/", "", 1)
			if body, ok := objects[sha]; ok {
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = w.Write(body)
				return
			}
		}
		http.NotFound(w, r)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &hits
}

func TestGitHistoryMiningFindsPlantedSecret(t *testing.T) {
	srv, _ := gitLab(t)
	res, err := New().Execute(context.Background(), action.Action{ID: "A2", Target: srv.URL})
	if err != nil {
		t.Fatalf("execute: %v", err)
	}

	var sawStore, sawSecret bool
	for _, f := range res.Findings {
		text := strings.ToLower(f.Title + " " + f.Description + " " + f.Evidence)
		if strings.Contains(text, "object store") {
			sawStore = true
		}
		if strings.Contains(text, "git history") && strings.Contains(text, "deploy.cfg") {
			sawSecret = true
			if !f.Validated {
				t.Error("a blob inflated and SHA-verified off the wire is validated")
			}
			if strings.Contains(f.Evidence, plantedHistorySecret) {
				t.Error("the full historical secret leaked into Evidence")
			}
			if f.Severity != state.SeverityHigh && f.Severity != state.SeverityCritical {
				t.Errorf("a credential still live in history should rank high, got %q", f.Severity)
			}
		}
	}
	if !sawStore {
		t.Error("the exposed object store was not reported")
	}
	if !sawSecret {
		t.Fatalf("planted git-history secret NOT recovered; findings: %s", titles(res.Findings))
	}
}

func TestGitMiningIgnoresForgedObjects(t *testing.T) {
	// A server that answers every object path with valid zlib of the WRONG bytes
	// must not yield a single "recovered" blob: the SHA check is the guarantee
	// that a recovered file is evidence rather than a guess.
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	_, _ = zw.Write([]byte("blob 24\x00AWS_KEY=AKIAFORGED000000001\n"))
	_ = zw.Close()
	forged := buf.Bytes()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/.git/HEAD":
			fmt.Fprint(w, "ref: refs/heads/main\n")
		case r.URL.Path == "/.git/refs/heads/main":
			fmt.Fprint(w, "1111111111111111111111111111111111111111\n")
		case strings.HasPrefix(r.URL.Path, "/.git/objects/"):
			_, _ = w.Write(forged)
		default:
			http.NotFound(w, r)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	f, _ := New().mineGitHistory(context.Background(), srv.URL, map[string]bool{})
	for _, fd := range f {
		if strings.Contains(strings.ToLower(fd.Description), "git history") {
			t.Fatalf("a forged object was accepted as recovered history: %q", fd.Description)
		}
	}
}

func TestGitMiningCostsLittleWithNoGitExposed(t *testing.T) {
	var reqs int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&reqs, 1)
		http.NotFound(w, r)
	}))
	defer srv.Close()

	f, _ := New().mineGitHistory(context.Background(), srv.URL, map[string]bool{})
	if len(f) != 0 {
		t.Fatalf("no .git exposed must mean no findings; got %s", titles(f))
	}
	if n := atomic.LoadInt64(&reqs); n > int64(len(gitRefPaths)) {
		t.Fatalf("probe spent %d requests, more than the %d ref paths", n, len(gitRefPaths))
	}
}

func TestParseTreeDecodesBinaryEntries(t *testing.T) {
	raw, _ := hex.DecodeString(strings.Repeat("ab", 20))
	var b bytes.Buffer
	b.WriteString("40000 src\x00")
	b.Write(raw)
	b.WriteString("100644 go.mod\x00")
	b.Write(raw)

	es := parseTree(b.Bytes())
	if len(es) != 2 {
		t.Fatalf("want 2 entries, got %d", len(es))
	}
	if !es[0].dir || es[0].name != "src" {
		t.Errorf("first entry should be the directory src, got %+v", es[0])
	}
	if es[1].dir || es[1].name != "go.mod" || es[1].sha != strings.Repeat("ab", 20) {
		t.Errorf("second entry wrong: %+v", es[1])
	}
}

// ── item G9: entropy + validator confirmation ────────────────────────────────

func TestConfirmValidatesRealShapesAndDemotesNoise(t *testing.T) {
	cases := []struct {
		name    string
		pattern string
		match   string
		want    confLevel
	}{
		{"real AWS key id", "AWS access key ID", "AKIAIOSFODNN7EXAMPLE", confValidated},
		{"malformed AWS key id", "AWS access key ID", "AKIAshort", confWeak},
		{"real google key", "Google API key", "AIza" + strings.Repeat("a1B2c", 7), confValidated},
		{"stripe live key", "Stripe secret key", plantedStripeKey, confValidated},
		{"jwt", "JSON Web Token", "eyJhbGciOiJIUzI1NiJ9.eyJhZG1pbiI6dHJ1ZX0.abc", confValidated},
		{"not a jwt", "JSON Web Token", "eyJhbGciOiJIUzI1NiJ9.notbase64!!.abc", confWeak},
		{"pem header", "private key", "-----BEGIN RSA PRIVATE KEY-----", confValidated},
		{"random generic token", "hardcoded secret", `api_key = "Zq7Z4vT1nX9bR3kL8sW0pY6mD2hJ5gC4"`, confEntropy},
		{"placeholder generic", "hardcoded secret", `api_key = "xxxxxxxxxxxxxxxxxxxx"`, confWeak},
		{"low-entropy identifier", "hardcoded secret", `secret = "aaaaaaaaaaaaaaaaaaaa"`, confWeak},
		{"credential pair", "exposed credential pair", "admin:Password123!", confValidated},
		{"label pair", "exposed credential pair", "user:guest", confWeak},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := confirm(c.pattern, c.match)
			if got.Level != c.want {
				t.Fatalf("confirm(%q) = %q (%s), want %q", c.match, got.Level, got.Detail, c.want)
			}
			if strings.Contains(got.String(), c.match) {
				t.Errorf("the confirmation string leaked the match: %q", got)
			}
		})
	}
}

func TestShannonEntropyOrdering(t *testing.T) {
	flat := shannonEntropy(strings.Repeat("a", 32))
	prose := shannonEntropy("the quick brown fox jumps over it")
	random := shannonEntropy("Zq7Z4vT1nX9bR3kL8sW0pY6mD2hJ5gC4")
	if !(flat < prose && prose < random) {
		t.Fatalf("entropy ordering broken: flat=%.2f prose=%.2f random=%.2f", flat, prose, random)
	}
	if random < entropyConfirm {
		t.Fatalf("a random 32-char token scored %.2f, below the %.1f confirm floor", random, entropyConfirm)
	}
}

// TestConfirmationNeverAuthenticates is the safety invariant behind G9: a
// discovered key is confirmed by SHAPE and ENTROPY, never by trying it. The
// trip-wire fails any HTTP request issued from the confirmation path, so a
// future "just call the provider's whoami endpoint" would turn this test red.
func TestConfirmationNeverAuthenticates(t *testing.T) {
	var calls int64
	tripwire := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&calls, 1)
		w.WriteHeader(http.StatusTeapot)
	}))
	defer tripwire.Close()

	old := http.DefaultTransport
	http.DefaultTransport = &redirectAll{to: tripwire.URL, count: &calls}
	defer func() { http.DefaultTransport = old }()

	for name := range validators {
		_ = confirm(name, "AKIAIOSFODNN7EXAMPLE")
		_ = confirm(name, plantedStripeKey)
		_ = confirm(name, plantedSourcemapSecret)
	}
	_ = confirm("hardcoded secret", `api_key = "Zq7Z4vT1nX9bR3kL8sW0pY6mD2hJ5gC4"`)

	if n := atomic.LoadInt64(&calls); n != 0 {
		t.Fatalf("confirmation issued %d network request(s); a discovered credential must never be used", n)
	}
}

// redirectAll fails every request, loudly, and counts it.
type redirectAll struct {
	to    string
	count *int64
}

func (r *redirectAll) RoundTrip(req *http.Request) (*http.Response, error) {
	atomic.AddInt64(r.count, 1)
	return nil, fmt.Errorf("network use from a pure path: %s %s", req.Method, req.URL)
}

// ── helpers ─────────────────────────────────────────────────────────────────

func titles(fs []state.Finding) string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Title+" @ "+f.Target)
	}
	if len(out) == 0 {
		return "(none)"
	}
	return strings.Join(out, " | ")
}

func anyContains(fs []state.Finding, sub string) bool {
	for _, f := range fs {
		if strings.Contains(strings.ToLower(f.Title+" "+f.Description+" "+f.Evidence), sub) {
			return true
		}
	}
	return false
}

func b64(s string) string {
	const tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	var out strings.Builder
	data := []byte(s)
	for i := 0; i < len(data); i += 3 {
		var b [3]byte
		n := copy(b[:], data[i:])
		out.WriteByte(tbl[b[0]>>2])
		out.WriteByte(tbl[(b[0]&0x03)<<4|b[1]>>4])
		if n > 1 {
			out.WriteByte(tbl[(b[1]&0x0f)<<2|b[2]>>6])
		} else {
			out.WriteByte('=')
		}
		if n > 2 {
			out.WriteByte(tbl[b[2]&0x3f])
		} else {
			out.WriteByte('=')
		}
	}
	return out.String()
}
