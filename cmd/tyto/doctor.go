package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/dukotah/tyto/internal/pgstore"
	"github.com/dukotah/tyto/internal/planner/llm"
	"github.com/dukotah/tyto/internal/sqlstore"
	"github.com/dukotah/tyto/internal/sysinfo"
	"github.com/dukotah/tyto/pkg/version"
)

// doctor is tyto's onboarding diagnostic. A new operator runs `tyto doctor` and
// gets a plain-language account of what works right now, what's optional, and the
// exact command to fix each gap. It is strictly READ-ONLY: it probes PATH, pings
// the local Ollama daemon, and stats ~/.tyto — it never installs, pulls, writes,
// or touches a target. The scope guard and audit path are untouched; doctor knows
// nothing about engagements.

type checkStatus int

const (
	statusOK checkStatus = iota
	statusInfo
	statusWarn
	statusMissing
)

func (s checkStatus) label() string {
	switch s {
	case statusOK:
		return "ok  "
	case statusInfo:
		return "info"
	case statusWarn:
		return "warn"
	default:
		return "----"
	}
}

func (s checkStatus) glyph() string {
	switch s {
	case statusOK:
		return "[+]"
	case statusInfo:
		return "[i]"
	case statusWarn:
		return "[!]"
	default:
		return "[ ]"
	}
}

type check struct {
	name   string
	detail string
	fix    string // optional copy-paste remediation
	status checkStatus
}

type section struct {
	title  string
	checks []check
}

// doctorEnv is the set of host facts doctor evaluates. It is populated by gather()
// from the real environment, or by a test with fixed values, so evaluate() stays a
// pure function of its input.
type doctorEnv struct {
	version      string
	homeTytoPath string
	homeExists   bool

	ollamaBin    string          // path to the ollama binary, or "" if not on PATH
	ollamaURL    string          // base URL probed
	ollamaUp     bool            // daemon answered /api/tags
	pulledModels map[string]bool // model names reported by the daemon
	ramBytes     uint64          // detected physical RAM
	ramOK        bool            // RAM detection succeeded
	recommended  llm.ModelChoice // model doctor recommends for this box

	cveIndex bool // ~/.tyto/feeds/cve-index.db present
	nvdDir   bool // ~/.tyto/feeds/nvd present with feeds

	arsenal map[string]string // external tool name -> resolved path ("" = absent)
	wsl     bool              // a WSL distro is available (Windows Kali backend)

	goBin       string // `go` as resolved on PATH, or "" if not on PATH
	goStashed   string // a go binary found off-PATH (the /usr/local/go/bin trap), or ""
	goVersion   string // output of `go version`, best effort
	adapters    int    // tools registered in the default registry (derived, never a literal)
	sqliteOK    bool   // the embedded SQLite backend opened and migrated cleanly
	sqliteErr   string // why it did not, if it did not
	pgDSNSet    bool   // TYTO_PG_DSN is set (optional Postgres backend)
	demoEngage  string // path to a usable loopback engagement, or ""
	demoFixture string // path to the committed fixture to copy from, or ""
}

// goPathTrapDirs are the standard install locations a `go` binary hides in when
// the shell's PATH was never extended. Hitting this cost several operators ~20
// minutes each, so doctor names the exact export line instead of "install Go".
var goPathTrapDirs = []string{
	"/usr/local/go/bin",
	"/usr/lib/go/bin",
	"/opt/go/bin",
	filepath.Join(os.Getenv("HOME"), "go", "bin"),
	filepath.Join(os.Getenv("HOME"), "sdk", "go", "bin"),
}

// demoEngagementPaths are where a runnable loopback engagement lives, in order of
// preference. The second is the committed test fixture, which doubles as the
// source to copy from when the first is absent (it is gitignored by design).
var (
	demoEngagementPath = filepath.Join("configs", "localhost.engagement.yaml")
	demoFixturePath    = filepath.Join("cmd", "tyto", "testdata", "localhost.engagement.yaml")
)

// arsenalItem describes one optional external tool and what it unlocks. The order
// here is the order doctor prints them in.
type arsenalItem struct {
	// probe is the list of acceptable binary names; the first found satisfies it.
	probe   []string
	unlocks string
}

var arsenalCatalog = []struct {
	key  string
	item arsenalItem
}{
	{"nmap", arsenalItem{[]string{"nmap"}, "deeper port/service scan (builtin portscan works without it)"}},
	{"nuclei", arsenalItem{[]string{"nuclei"}, "full Nuclei engine + community templates (builtin templatescan works without it)"}},
	{"searchsploit", arsenalItem{[]string{"searchsploit"}, "Exploit-DB lookup (exploitdb tool)"}},
	{"sqlmap", arsenalItem{[]string{"sqlmap"}, "advanced SQLi (builtin sqliexploit covers error/UNION)"}},
	{"ffuf/gobuster", arsenalItem{[]string{"ffuf", "gobuster"}, "content/dir fuzzing (builtin dirfuzz works without it)"}},
	{"subfinder", arsenalItem{[]string{"subfinder"}, "passive subdomain enumeration"}},
	{"netexec", arsenalItem{[]string{"nxc", "netexec", "crackmapexec"}, "AD/identity tier (smbenum, ldapenum, kerberoast)"}},
	{"hydra", arsenalItem{[]string{"hydra"}, "online credential attacks (approval-gated)"}},
}

func newDoctorCmd() *cobra.Command {
	var ollamaURL string
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Check your environment and report exactly what's ready and what to fix",
		Long: "doctor inspects your machine and reports, in plain language, what tyto\n" +
			"can do right now and what each optional piece unlocks. It is read-only:\n" +
			"it installs nothing, pulls nothing, and never touches a target.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			env := gather(cmd.Context(), ollamaURL)
			renderDoctor(cmd.OutOrStdout(), evaluate(env), env.demoEngage)
			return nil
		},
	}
	cmd.Flags().StringVar(&ollamaURL, "ollama-url", "http://localhost:11434", "ollama base URL to probe")
	return cmd
}

// gather probes the real environment. Every probe is best-effort and non-fatal: a
// failure becomes a WARN/MISSING check, never an error.
func gather(ctx context.Context, ollamaURL string) doctorEnv {
	env := doctorEnv{
		version:      "tyto " + version.Version,
		homeTytoPath: homeTyto(),
		ollamaURL:    ollamaURL,
		pulledModels: map[string]bool{},
		arsenal:      map[string]string{},
	}

	if fi, err := os.Stat(env.homeTytoPath); err == nil && fi.IsDir() {
		env.homeExists = true
	}

	env.ollamaBin, _ = exec.LookPath("ollama")
	env.ollamaUp, env.pulledModels = probeOllama(ctx, ollamaURL)

	ram, derr := sysinfo.TotalRAMBytes()
	env.ramBytes, env.ramOK = ram, derr == nil
	env.recommended = llm.DefaultModel(ram, derr == nil)

	if fi, err := os.Stat(filepath.Join(env.homeTytoPath, "feeds", "cve-index.db")); err == nil && !fi.IsDir() {
		env.cveIndex = true
	}
	if entries, err := os.ReadDir(filepath.Join(env.homeTytoPath, "feeds", "nvd")); err == nil && len(entries) > 0 {
		env.nvdDir = true
	}

	for _, a := range arsenalCatalog {
		for _, bin := range a.item.probe {
			if p, err := exec.LookPath(bin); err == nil && p != "" {
				env.arsenal[a.key] = p
				break
			}
		}
	}

	env.wsl = probeWSL(ctx)

	env.goBin, _ = exec.LookPath("go")
	if env.goBin == "" {
		for _, dir := range goPathTrapDirs {
			cand := filepath.Join(dir, "go")
			if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
				env.goStashed = cand
				break
			}
		}
	}
	if bin := env.goBin; bin != "" {
		env.goVersion = strings.TrimSpace(runBrief(ctx, bin, "version"))
	}

	env.adapters = len(defaultRegistry().Names())
	env.sqliteOK, env.sqliteErr = probeSQLite()
	env.pgDSNSet = pgstore.DSNFromEnv() != ""

	if fi, err := os.Stat(demoEngagementPath); err == nil && !fi.IsDir() {
		env.demoEngage = demoEngagementPath
	}
	if fi, err := os.Stat(demoFixturePath); err == nil && !fi.IsDir() {
		env.demoFixture = demoFixturePath
		if env.demoEngage == "" {
			// The fixture is loadable directly, so a fresh clone is never stuck.
			env.demoEngage = demoFixturePath
		}
	}
	return env
}

// runBrief runs a short, read-only command and returns its combined output.
func runBrief(ctx context.Context, bin string, args ...string) string {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, args...).Output()
	if err != nil {
		return ""
	}
	return string(out)
}

// probeSQLite opens a throwaway SQLite store in a temp dir and applies migrations,
// which is the same path a real run takes. It writes only inside os.MkdirTemp and
// removes it, and never touches an engagement store.
func probeSQLite() (bool, string) {
	dir, err := os.MkdirTemp("", "tyto-doctor-")
	if err != nil {
		return false, "cannot create a temp dir: " + err.Error()
	}
	defer os.RemoveAll(dir)
	st, err := sqlstore.Open(filepath.Join(dir, "doctor-probe.db"))
	if err != nil {
		return false, err.Error()
	}
	defer st.Close()
	if _, err := st.Status(context.Background()); err != nil {
		return false, err.Error()
	}
	return true, ""
}

// probeOllama returns whether the daemon answered and the set of model names it
// reports as locally available.
func probeOllama(ctx context.Context, baseURL string) (bool, map[string]bool) {
	models := map[string]bool{}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(baseURL, "/")+"/api/tags", nil)
	if err != nil {
		return false, models
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false, models
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, models
	}
	var body struct {
		Models []struct {
			Name string `json:"name"`
		} `json:"models"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil {
		return true, models // daemon is up, we just couldn't parse the list
	}
	for _, m := range body.Models {
		models[m.Name] = true
	}
	return true, models
}

// probeWSL reports whether at least one WSL distro is registered (the Windows path
// to a Kali execution backend). Non-Windows hosts simply won't have `wsl`.
func probeWSL(ctx context.Context) bool {
	if _, err := exec.LookPath("wsl"); err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "wsl", "-l", "-q").Output()
	if err != nil {
		return false
	}
	// WSL emits UTF-16; strip NULs so a distro name is detectable either way.
	return strings.TrimSpace(strings.ReplaceAll(string(out), "\x00", "")) != ""
}

// modelPulled reports whether a model matching want is already available. Match is
// tolerant of the implicit ":latest" tag Ollama applies.
func modelPulled(pulled map[string]bool, want string) bool {
	if pulled[want] {
		return true
	}
	base := want
	if i := strings.IndexByte(want, ':'); i >= 0 {
		base = want[:i]
	}
	for name := range pulled {
		if name == want || name == base+":latest" || name == base {
			return true
		}
	}
	return false
}

// evaluate turns host facts into the report. Pure: no I/O, no globals touched.
func evaluate(env doctorEnv) []section {
	var secs []section

	// --- core ---
	core := section{title: "Core"}
	core.checks = append(core.checks, check{
		name: "tyto binary", detail: env.version, status: statusOK,
	})
	if env.homeExists {
		core.checks = append(core.checks, check{
			name: "data dir", detail: env.homeTytoPath + " present", status: statusOK,
		})
	} else {
		core.checks = append(core.checks, check{
			name: "data dir", detail: env.homeTytoPath + " not created yet (optional; only offline feeds live here)",
			status: statusInfo,
		})
	}
	core.checks = append(core.checks, check{
		name: "detection templates", detail: "embedded pure-Go pack available (no download required)", status: statusOK,
	})
	core.checks = append(core.checks, check{
		name: "tool adapters", detail: fmt.Sprintf("%d registered in the default registry", env.adapters),
		status: statusOK,
	})
	if env.adapters == 0 {
		// Only reachable if the registry failed to build — the binary is unusable.
		core.checks[len(core.checks)-1].status = statusMissing
		core.checks[len(core.checks)-1].detail = "no adapters registered — this binary cannot act"
		core.checks[len(core.checks)-1].fix = "rebuild from a clean tree: make build"
	}
	switch {
	case env.demoEngage == demoEngagementPath:
		core.checks = append(core.checks, check{
			name: "demo engagement", detail: env.demoEngage + " (loopback, self-owned)", status: statusOK,
		})
	case env.demoEngage != "":
		core.checks = append(core.checks, check{
			name: "demo engagement", detail: "using the committed fixture " + env.demoEngage, status: statusInfo,
			fix: "for a copy you can edit: cp " + env.demoFixture + " " + demoEngagementPath,
		})
	default:
		core.checks = append(core.checks, check{
			name: "demo engagement", detail: "no loopback engagement found in this tree", status: statusMissing,
			fix: "run doctor from the repo root, or write one: tyto engagement init",
		})
	}
	secs = append(secs, core)

	// --- build toolchain ---
	// Only relevant when working from source, but that is how every operator
	// starts, and the PATH trap below is the single most common first-run wall.
	build := section{title: "Build toolchain (source checkouts only)"}
	switch {
	case env.goBin != "":
		detail := env.goBin
		if env.goVersion != "" {
			detail = env.goVersion + " (" + env.goBin + ")"
		}
		build.checks = append(build.checks, check{name: "go", detail: detail, status: statusOK})
	case env.goStashed != "":
		build.checks = append(build.checks, check{
			name: "go", detail: "installed at " + env.goStashed + " but NOT on PATH", status: statusWarn,
			fix: "export PATH=$PATH:" + filepath.Dir(env.goStashed) +
				"   # add to ~/.bashrc to make it stick",
		})
	default:
		build.checks = append(build.checks, check{
			name: "go", detail: "not found on PATH or in the usual install dirs", status: statusInfo,
			fix: "only needed to build from source: https://go.dev/dl — then " +
				"export PATH=$PATH:/usr/local/go/bin",
		})
	}
	secs = append(secs, build)

	// --- persistence ---
	db := section{title: "Persistence"}
	if env.sqliteOK {
		db.checks = append(db.checks, check{
			name: "sqlite store", detail: "opens and migrates cleanly (default backend)", status: statusOK,
		})
	} else {
		db.checks = append(db.checks, check{
			name: "sqlite store", detail: "cannot open: " + env.sqliteErr, status: statusWarn,
			fix: "runs still work in memory; check the data dir is writable: " + env.homeTytoPath,
		})
	}
	if env.pgDSNSet {
		db.checks = append(db.checks, check{
			name: "postgres", detail: pgstore.DSNEnv + " is set (optional shared backend)", status: statusOK,
		})
	} else {
		db.checks = append(db.checks, check{
			name: "postgres", detail: "not configured — SQLite is the default and needs nothing", status: statusInfo,
			fix: "optional, for a shared store: export " + pgstore.DSNEnv + "=postgres://...",
		})
	}
	secs = append(secs, db)

	// --- planner ---
	planner := section{title: "AI planner (local)"}
	switch {
	case env.ollamaBin == "":
		planner.checks = append(planner.checks, check{
			name: "ollama", detail: "not found on PATH", status: statusMissing,
			fix: "install from https://ollama.com — or skip it (see below)",
		})
	default:
		planner.checks = append(planner.checks, check{
			name: "ollama", detail: env.ollamaBin, status: statusOK,
		})
	}

	ramLine := "RAM detection unavailable on this platform"
	if env.ramOK {
		ramLine = fmt.Sprintf("%.1f GB detected", float64(env.ramBytes)/(1<<30))
	}
	planner.checks = append(planner.checks, check{name: "host RAM", detail: ramLine, status: statusInfo})

	switch {
	case !env.ollamaUp:
		planner.checks = append(planner.checks, check{
			name: "ollama daemon", detail: "not reachable at " + env.ollamaURL, status: statusMissing,
			fix: "start it with: ollama serve",
		})
		planner.checks = append(planner.checks, check{
			name: "recommended model", detail: env.recommended.String(), status: statusInfo,
			fix: "once ollama is running: ollama pull " + env.recommended.Model,
		})
	case modelPulled(env.pulledModels, env.recommended.Model):
		planner.checks = append(planner.checks, check{
			name: "ollama daemon", detail: "reachable at " + env.ollamaURL, status: statusOK,
		})
		planner.checks = append(planner.checks, check{
			name: "recommended model", detail: env.recommended.Model + " pulled", status: statusOK,
		})
	default:
		planner.checks = append(planner.checks, check{
			name: "ollama daemon", detail: "reachable at " + env.ollamaURL, status: statusOK,
		})
		st := statusMissing
		detail := env.recommended.String() + " — not pulled"
		if len(env.pulledModels) > 0 {
			// Some other model is present; the planner can still run, just not the
			// size doctor would pick for this box.
			st = statusWarn
			detail = env.recommended.String() + " not pulled; " + fmt.Sprintf("%d other model(s) available", len(env.pulledModels))
		}
		planner.checks = append(planner.checks, check{
			name: "recommended model", detail: detail, status: st,
			fix: "ollama pull " + env.recommended.Model,
		})
	}
	secs = append(secs, planner)

	// --- offline enrichment ---
	data := section{title: "Offline data (optional — enriches findings)"}
	if env.cveIndex {
		data.checks = append(data.checks, check{name: "CVE index", detail: "built — cvematch is instant", status: statusOK})
	} else if env.nvdDir {
		data.checks = append(data.checks, check{
			name: "CVE index", detail: "NVD feeds present but not indexed", status: statusWarn,
			fix: "tyto feeds index",
		})
	} else {
		data.checks = append(data.checks, check{
			name: "CVE index", detail: "no local NVD feeds (cvematch falls back to version heuristics)", status: statusInfo,
			fix: "place NVD JSON feeds in " + filepath.Join(env.homeTytoPath, "feeds", "nvd") + ", then: tyto feeds index",
		})
	}
	secs = append(secs, data)

	// --- optional arsenal ---
	ars := section{title: "Optional external arsenal (shelled out, never bundled)"}
	for _, a := range arsenalCatalog {
		if p := env.arsenal[a.key]; p != "" {
			ars.checks = append(ars.checks, check{name: a.key, detail: p, status: statusOK})
		} else {
			ars.checks = append(ars.checks, check{name: a.key, detail: a.item.unlocks, status: statusInfo})
		}
	}
	// The Kali/WSL backend is how a Windows host reaches the shell-out arsenal at
	// all, so report it either way rather than only on success.
	if env.wsl {
		ars.checks = append(ars.checks, check{
			name: "wsl (kali backend)", detail: "WSL distro available", status: statusOK,
		})
	} else if runtime.GOOS == "windows" {
		ars.checks = append(ars.checks, check{
			name: "wsl (kali backend)", detail: "no WSL distro registered — the external arsenal is unreachable",
			status: statusWarn,
			fix:    "wsl --install -d kali-linux   (then: sudo apt install -y nmap nuclei sqlmap)",
		})
	} else {
		ars.checks = append(ars.checks, check{
			name: "kali backend", detail: "not needed on " + runtime.GOOS + " — external tools run natively",
			status: statusInfo,
		})
	}
	secs = append(secs, ars)

	return secs
}

// renderDoctor prints the report. engagementPath is the loopback engagement the
// next-step commands should name; empty means none was found in this tree.
func renderDoctor(w io.Writer, secs []section, engagementPath string) {
	fmt.Fprintln(w, "tyto doctor — environment check")
	fmt.Fprintln(w, strings.Repeat("=", 48))

	var localAIReady, ollamaUp bool
	for _, s := range secs {
		fmt.Fprintf(w, "\n%s\n", s.title)
		for _, c := range s.checks {
			fmt.Fprintf(w, "  %s %-22s %s\n", c.status.glyph(), c.name, c.detail)
			if c.fix != "" && c.status != statusOK {
				fmt.Fprintf(w, "      ↳ %s\n", c.fix)
			}
			if s.title == "AI planner (local)" {
				if c.name == "ollama daemon" && c.status == statusOK {
					ollamaUp = true
				}
				if c.name == "recommended model" && c.status == statusOK {
					localAIReady = true
				}
			}
		}
	}

	fmt.Fprintf(w, "\n%s\n", strings.Repeat("-", 48))
	fmt.Fprintln(w, "What you can do right now:")
	fmt.Fprintln(w, "  – Dry-run (no model, no actions, nothing to install):")
	fmt.Fprintln(w, "      tyto run --engagement configs/engagement.example.yaml --dry-run")
	if engagementPath == "" {
		fmt.Fprintln(w, "  – For the scripted lab run, cd to a tyto source checkout so a loopback")
		fmt.Fprintln(w, "    engagement is on disk (see the \"demo engagement\" check above).")
		fmt.Fprintln(w, "\nEverything optional above is exactly that \u2014 the core ship line runs without it.")
		return
	}
	fmt.Fprintln(w, "  – First green lab run – your own machine, no model, no remote target:")
	fmt.Fprintln(w, "      python3 -m http.server 8080 &   # give the web checks something to hit")
	fmt.Fprintf(w, "      tyto run --engagement %s --planner scripted \\\n", engagementPath)
	fmt.Fprintln(w, "          --report-format md --report-out report.md")
	fmt.Fprintln(w, "    A findings table in report.md means the pipeline works end to end.")
	if localAIReady && ollamaUp {
		fmt.Fprintln(w, "  – Autonomous local-AI engagement (planner ready):")
		fmt.Fprintf(w, "      tyto run --engagement %s\n", engagementPath)
	} else {
		fmt.Fprintln(w, "  – No Ollama? Drive tyto with a frontier model over MCP instead:")
		fmt.Fprintf(w, "      tyto mcp --engagement %s\n", engagementPath)
	}
	fmt.Fprintln(w, "\nEverything optional above is exactly that \u2014 the core ship line runs without it.")
}

// arsenalKeys is exported for tests to assert the catalog stays in sync.
func arsenalKeys() []string {
	keys := make([]string, 0, len(arsenalCatalog))
	for _, a := range arsenalCatalog {
		keys = append(keys, a.key)
	}
	sort.Strings(keys)
	return keys
}
