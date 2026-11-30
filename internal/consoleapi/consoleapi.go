// Package consoleapi is the versioned, read-only HTTP API the operator console
// is built on (item J3).
//
// Contract, in order of importance:
//
//  1. ONE SOURCE OF TRUTH. Every byte this package serves comes from
//     internal/readmodel — the same projection the MCP read tools answer from.
//     This package imports no domain package: not internal/state, not
//     internal/engagement, not internal/evidence, not internal/guard. A handler
//     that needed one of those would be computing something, and computing
//     something here is how two views of a run start to disagree.
//     api_contract_test.go enforces the import allowlist.
//
//  2. NO BUSINESS LOGIC IN A HANDLER. A handler does exactly three things: read
//     path/query params, call one Source method, encode the result. Filtering,
//     ordering, redaction and derived fields are the read model's job.
//
//  3. READ-ONLY, BY DESIGN. Every route is GET. There is deliberately no
//     endpoint that approves a gated action, edits a finding, or starts a run.
//     Clearing an approval stays in the guard/approval path (items A6, D1, J5);
//     exposing it here would put a second, weaker door on the same gate.
//     TestNoMutatingRoutes asserts the method set.
//
// Versioning: every route is under /api/v1 and every payload carries
// "api_version". The legacy, unversioned /api/* handlers in `tyto serve` are not
// touched by this package; the console reads v1 only.
package consoleapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/dukotah/tyto/internal/readmodel"
)

// Source is the read-side the API serves. *readmodel.Source implements it; a
// test may substitute a fake. It has no write method and must not grow one.
type Source interface {
	Run() (readmodel.Run, error)
	Assets(kind string) []readmodel.Asset
	Asset(key string) (readmodel.Asset, error)
	Findings(q readmodel.FindingQuery) []readmodel.Finding
	Finding(id string) (readmodel.Finding, error)
	FindingEvidence(findingID string) ([]readmodel.Evidence, error)
	Evidence(id string) (readmodel.Evidence, error)
	Approvals() []readmodel.Approval
	Approval(id string) (readmodel.Approval, error)
}

// Prefix is the mount point of the versioned API.
const Prefix = "/api/" + readmodel.Version

// Route documents one endpoint. The table is the single list of routes: the
// mux, the /api/v1 index payload and the docs/API-V1.md parity test all read it.
type Route struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Kind   string `json:"kind"`
	Desc   string `json:"description"`
	// View names the console view this endpoint backs, so "every console view
	// maps to a documented endpoint" is a checkable claim rather than a hope.
	View string `json:"view"`
}

// Routes is the complete v1 surface.
func Routes() []Route {
	return []Route{
		{"GET", Prefix + "/", "index", "This index: API version and every route.", "boot"},
		{"GET", Prefix + "/run", "run", "Run header: engagement, authorization, scope, rules of engagement, counts.", "run header / live run (J4)"},
		{"GET", Prefix + "/assets", "asset_list", "Asset graph nodes. Optional ?kind= filter.", "asset graph + coverage (J6)"},
		{"GET", Prefix + "/assets/{id}", "asset", "One asset node (by the URL-safe `id` from the list) with its outbound edges and coverage anchors.", "asset detail (J6)"},
		{"GET", Prefix + "/findings", "finding_list", "Findings, severity-descending. Optional ?severity=, ?validated=, ?target= filters.", "findings workspace (J7)"},
		{"GET", Prefix + "/findings/{id}", "finding", "One finding with its evidence IDs.", "finding detail (J7)"},
		{"GET", Prefix + "/findings/{id}/evidence", "evidence_list", "Captured request/response pairs for one finding.", "evidence inline (J7)"},
		{"GET", Prefix + "/approvals", "approval_list", "Gated actions waiting on a human. Read-only: clearing one is the approval gate's job.", "approval inbox (J5)"},
		{"GET", Prefix + "/approvals/{id}", "approval", "One pending approval request.", "approval detail (J5)"},
		{"GET", Prefix + "/evidence/{id}", "evidence", "One captured request/response pair by evidence ID.", "evidence viewer (J7)"},
	}
}

// envelope wraps every response so a client can check the contract version
// before it trusts the shape of Data.
type envelope struct {
	APIVersion string `json:"api_version"`
	Kind       string `json:"kind"`
	Count      *int   `json:"count,omitempty"`
	Data       any    `json:"data"`
}

type apiError struct {
	APIVersion string `json:"api_version"`
	Kind       string `json:"kind"`
	Error      string `json:"error"`
	Status     int    `json:"status"`
}

// New returns the versioned API handler. The returned handler owns the whole
// /api/v1 subtree, including its own 404 for an unknown v1 path, so mounting it
// on a larger mux cannot leak console paths into the API namespace.
func New(src Source) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET "+Prefix+"/{$}", func(w http.ResponseWriter, r *http.Request) {
		routes := Routes()
		writeList(w, "index", len(routes), routes)
	})

	mux.HandleFunc("GET "+Prefix+"/run", func(w http.ResponseWriter, r *http.Request) {
		run, err := src.Run()
		if err != nil {
			writeErr(w, err)
			return
		}
		write(w, "run", run)
	})

	mux.HandleFunc("GET "+Prefix+"/assets", func(w http.ResponseWriter, r *http.Request) {
		list := src.Assets(r.URL.Query().Get("kind"))
		writeList(w, "asset_list", len(list), list)
	})

	mux.HandleFunc("GET "+Prefix+"/assets/{id}", func(w http.ResponseWriter, r *http.Request) {
		a, err := src.Asset(r.PathValue("id"))
		if err != nil {
			writeErr(w, err)
			return
		}
		write(w, "asset", a)
	})

	mux.HandleFunc("GET "+Prefix+"/findings", func(w http.ResponseWriter, r *http.Request) {
		q, err := findingQuery(r)
		if err != nil {
			writeStatus(w, http.StatusBadRequest, err.Error())
			return
		}
		list := src.Findings(q)
		writeList(w, "finding_list", len(list), list)
	})

	mux.HandleFunc("GET "+Prefix+"/findings/{id}", func(w http.ResponseWriter, r *http.Request) {
		f, err := src.Finding(r.PathValue("id"))
		if err != nil {
			writeErr(w, err)
			return
		}
		write(w, "finding", f)
	})

	mux.HandleFunc("GET "+Prefix+"/findings/{id}/evidence", func(w http.ResponseWriter, r *http.Request) {
		list, err := src.FindingEvidence(r.PathValue("id"))
		if err != nil {
			writeErr(w, err)
			return
		}
		writeList(w, "evidence_list", len(list), list)
	})

	mux.HandleFunc("GET "+Prefix+"/approvals", func(w http.ResponseWriter, r *http.Request) {
		list := src.Approvals()
		writeList(w, "approval_list", len(list), list)
	})

	mux.HandleFunc("GET "+Prefix+"/approvals/{id}", func(w http.ResponseWriter, r *http.Request) {
		a, err := src.Approval(r.PathValue("id"))
		if err != nil {
			writeErr(w, err)
			return
		}
		write(w, "approval", a)
	})

	mux.HandleFunc("GET "+Prefix+"/evidence/{id}", func(w http.ResponseWriter, r *http.Request) {
		e, err := src.Evidence(r.PathValue("id"))
		if err != nil {
			writeErr(w, err)
			return
		}
		write(w, "evidence", e)
	})

	// Anything else under /api/v1/ is a JSON 404 (not an HTML one: a console
	// fetch() must never have to guess whether it hit the API or the page
	// server), except a known path reached with the wrong method, which is a 405
	// naming the methods that do work. The subtree pattern below is what a
	// non-GET request to a real route falls through to, so the method check has
	// to happen here rather than relying on ServeMux's own 405.
	mux.HandleFunc(Prefix+"/", func(w http.ResponseWriter, r *http.Request) {
		if allow, ok := allowedMethods(r.URL.Path); ok {
			w.Header().Set("Allow", strings.Join(allow, ", "))
			writeStatus(w, http.StatusMethodNotAllowed, r.Method+" not allowed on "+r.URL.Path+" (read-only API)")
			return
		}
		writeStatus(w, http.StatusNotFound, "no such endpoint: "+r.URL.Path)
	})

	return mux
}

// allowedMethods reports the methods a known v1 path accepts. It matches the
// route table's `{placeholder}` segments against any non-empty segment.
func allowedMethods(path string) ([]string, bool) {
	var allow []string
	for _, rt := range Routes() {
		if pathMatches(rt.Path, path) {
			allow = append(allow, rt.Method)
		}
	}
	return allow, len(allow) > 0
}

func pathMatches(pattern, path string) bool {
	pseg := strings.Split(strings.Trim(pattern, "/"), "/")
	aseg := strings.Split(strings.Trim(path, "/"), "/")
	if len(pseg) != len(aseg) {
		return false
	}
	for i := range pseg {
		if strings.HasPrefix(pseg[i], "{") && strings.HasSuffix(pseg[i], "}") {
			if aseg[i] == "" {
				return false
			}
			continue
		}
		if pseg[i] != aseg[i] {
			return false
		}
	}
	return true
}

// findingQuery parses the finding filters. Parsing is transport work; the
// filtering itself happens in the read model.
func findingQuery(r *http.Request) (readmodel.FindingQuery, error) {
	q := readmodel.FindingQuery{
		Severity: r.URL.Query().Get("severity"),
		Target:   r.URL.Query().Get("target"),
	}
	if raw := r.URL.Query().Get("validated"); raw != "" {
		v, err := strconv.ParseBool(raw)
		if err != nil {
			return readmodel.FindingQuery{}, errors.New("validated must be a boolean")
		}
		q.Validated = &v
	}
	return q, nil
}

func write(w http.ResponseWriter, kind string, data any) {
	writeJSON(w, http.StatusOK, envelope{APIVersion: readmodel.Version, Kind: kind, Data: data})
}

func writeList(w http.ResponseWriter, kind string, n int, data any) {
	writeJSON(w, http.StatusOK, envelope{APIVersion: readmodel.Version, Kind: kind, Count: &n, Data: data})
}

func writeErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, readmodel.ErrNotFound):
		writeStatus(w, http.StatusNotFound, err.Error())
	case errors.Is(err, readmodel.ErrNoRun):
		// 409: the server is fine, the engagement just isn't loaded yet. The
		// console renders an empty state instead of an error banner.
		writeStatus(w, http.StatusConflict, err.Error())
	default:
		writeStatus(w, http.StatusInternalServerError, err.Error())
	}
}

func writeStatus(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, apiError{APIVersion: readmodel.Version, Kind: "error", Error: msg, Status: status})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Tyto-Api-Version", readmodel.Version)
	// Console data is live run state; a cached copy is a wrong copy.
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(body)
}

// RouteTable renders Routes() as the markdown table in docs/API-V1.md. The docs
// parity test compares the file against this, so the docs cannot drift.
func RouteTable() string {
	routes := Routes()
	sort.SliceStable(routes, func(i, j int) bool { return routes[i].Path < routes[j].Path })
	var b strings.Builder
	b.WriteString("| Method | Path | Payload kind | Console view | Description |\n")
	b.WriteString("| --- | --- | --- | --- | --- |\n")
	for _, rt := range routes {
		b.WriteString("| `" + rt.Method + "` | `" + rt.Path + "` | `" + rt.Kind + "` | " + rt.View + " | " + rt.Desc + " |\n")
	}
	return b.String()
}
