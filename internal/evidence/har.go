package evidence

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// HAR 1.2 export. HAR (HTTP Archive) is the one interchange format every HTTP
// tool already reads — Burp, Chrome/Firefox DevTools, Charles, mitmproxy, k6 —
// so exporting it means a client or a triager can replay tyto's traffic in the
// tool they already use, without tyto owning that UI.
//
// Field names and required-ness follow the HAR 1.2 specification (the W3C
// web-performance draft). Anything the spec marks required is emitted even when
// empty (`[]`, `0`, `""`), because importers reject a missing required key —
// that is why the structs below have no `omitempty` on required fields.
//
// Redaction note: records are redacted at capture time (see roundtripper.go), so
// a HAR produced here carries `[REDACTED]` where a credential header was. That
// is a property of the archive, not of this exporter; do not "fix" it by
// reaching for the unredacted value, which the archive never had.

const (
	harVersion     = "1.2"
	harCreatorName = "tyto"
)

// HARLog is the root of a HAR document: {"log": {...}}.
type HARLog struct {
	Log HARLogBody `json:"log"`
}

// HARLogBody carries the creator and the entries.
type HARLogBody struct {
	Version string     `json:"version"`
	Creator HARCreator `json:"creator"`
	Pages   []HARPage  `json:"pages,omitempty"`
	Entries []HAREntry `json:"entries"`
	Comment string     `json:"comment,omitempty"`
}

// HARCreator names the producing application.
type HARCreator struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Comment string `json:"comment,omitempty"`
}

// HARPage groups entries. tyto emits one page per host so DevTools shows the
// archive grouped by target rather than as one undifferentiated list.
type HARPage struct {
	StartedDateTime string        `json:"startedDateTime"`
	ID              string        `json:"id"`
	Title           string        `json:"title"`
	PageTimings     HARPageTiming `json:"pageTimings"`
}

// HARPageTiming is required on a page; tyto has no browser lifecycle to report,
// so both marks are -1 ("not applicable") per the spec.
type HARPageTiming struct {
	OnContentLoad float64 `json:"onContentLoad"`
	OnLoad        float64 `json:"onLoad"`
}

// HAREntry is one request/response exchange.
type HAREntry struct {
	PageRef         string      `json:"pageref,omitempty"`
	StartedDateTime string      `json:"startedDateTime"`
	Time            float64     `json:"time"`
	Request         HARRequest  `json:"request"`
	Response        HARResponse `json:"response"`
	Cache           HARCache    `json:"cache"`
	Timings         HARTimings  `json:"timings"`
	ServerIPAddress string      `json:"serverIPAddress,omitempty"`
	Comment         string      `json:"comment,omitempty"`
}

// HARRequest is the request side of an entry.
type HARRequest struct {
	Method      string       `json:"method"`
	URL         string       `json:"url"`
	HTTPVersion string       `json:"httpVersion"`
	Cookies     []HARCookie  `json:"cookies"`
	Headers     []HARNameVal `json:"headers"`
	QueryString []HARNameVal `json:"queryString"`
	PostData    *HARPostData `json:"postData,omitempty"`
	HeadersSize int64        `json:"headersSize"`
	BodySize    int64        `json:"bodySize"`
}

// HARResponse is the response side of an entry.
type HARResponse struct {
	Status      int          `json:"status"`
	StatusText  string       `json:"statusText"`
	HTTPVersion string       `json:"httpVersion"`
	Cookies     []HARCookie  `json:"cookies"`
	Headers     []HARNameVal `json:"headers"`
	Content     HARContent   `json:"content"`
	RedirectURL string       `json:"redirectURL"`
	HeadersSize int64        `json:"headersSize"`
	BodySize    int64        `json:"bodySize"`
}

// HARContent is the response body.
type HARContent struct {
	Size        int64  `json:"size"`
	Compression int64  `json:"compression,omitempty"`
	MimeType    string `json:"mimeType"`
	Text        string `json:"text,omitempty"`
	Encoding    string `json:"encoding,omitempty"`
	Comment     string `json:"comment,omitempty"`
}

// HARPostData is the request body.
type HARPostData struct {
	MimeType string       `json:"mimeType"`
	Params   []HARNameVal `json:"params"`
	Text     string       `json:"text"`
	Comment  string       `json:"comment,omitempty"`
}

// HARNameVal is HAR's generic name/value pair (headers, query, params).
type HARNameVal struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// HARCookie is a parsed cookie. tyto redacts Cookie/Set-Cookie headers at
// capture time, so this list is always empty in practice; the key is still
// emitted because the spec requires it.
type HARCookie struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// HARCache is required and always empty — tyto issues no cached requests.
type HARCache struct{}

// HARTimings breaks the round trip down. tyto measures only the total, so send
// and receive are 0 and wait carries the whole duration; unmeasured phases are
// -1 as the spec requires, and send+wait+receive must equal entry.time.
type HARTimings struct {
	Blocked float64 `json:"blocked,omitempty"`
	DNS     float64 `json:"dns,omitempty"`
	Connect float64 `json:"connect,omitempty"`
	Send    float64 `json:"send"`
	Wait    float64 `json:"wait"`
	Receive float64 `json:"receive"`
	SSL     float64 `json:"ssl,omitempty"`
	Comment string  `json:"comment,omitempty"`
}

// BuildHAR converts records (in the order given) into a HAR 1.2 document.
// version is stamped as the creator version — pass the tyto build version.
func BuildHAR(recs []Record, version string, comment string) HARLog {
	if version == "" {
		version = "dev"
	}
	log := HARLogBody{
		Version: harVersion,
		Creator: HARCreator{Name: harCreatorName, Version: version},
		Entries: make([]HAREntry, 0, len(recs)),
		Comment: comment,
	}

	// One page per host, in first-seen order, so an importer groups by target.
	pageOf := map[string]string{}
	for _, rec := range recs {
		host := rec.Host
		if host == "" {
			host = hostOf(rec.URL)
		}
		if host == "" {
			host = "unknown"
		}
		if _, ok := pageOf[host]; !ok {
			id := fmt.Sprintf("page_%d", len(pageOf)+1)
			pageOf[host] = id
			log.Pages = append(log.Pages, HARPage{
				StartedDateTime: harTime(rec.CapturedAt),
				ID:              id,
				Title:           host,
				PageTimings:     HARPageTiming{OnContentLoad: -1, OnLoad: -1},
			})
		}
		log.Entries = append(log.Entries, harEntry(rec, pageOf[host]))
	}
	return HARLog{Log: log}
}

// ExportHAR marshals the whole archive as an indented HAR 1.2 document.
func ExportHAR(a Archive, version string) ([]byte, error) {
	return ExportHARQuery(a, Query{}, version)
}

// ExportHARQuery marshals the archive subset matching q as HAR 1.2. A zero
// Query is the whole archive, so this is the one export path.
func ExportHARQuery(a Archive, q Query, version string) ([]byte, error) {
	if a == nil {
		return nil, fmt.Errorf("evidence: nil archive")
	}
	recs := a.Query(q)
	comment := fmt.Sprintf("tyto HTTP archive — %d exchange(s)", len(recs))
	return json.MarshalIndent(BuildHAR(recs, version, comment), "", "  ")
}

// harEntry converts one Record.
func harEntry(rec Record, pageRef string) HAREntry {
	dur := float64(rec.DurationMS)
	reqBodySize := rec.RequestBodyBytes
	if reqBodySize == 0 && rec.RequestBody != "" {
		reqBodySize = int64(len(rec.RequestBody))
	}
	respBodySize := rec.ResponseBodyBytes
	if respBodySize == 0 && rec.ResponseBody != "" {
		respBodySize = int64(len(rec.ResponseBody))
	}

	proto := rec.Proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	statusText := rec.StatusText
	if statusText == "" {
		statusText = statusTextFor(rec.Status)
	}

	req := HARRequest{
		Method:      strings.ToUpper(rec.Method),
		URL:         rec.URL,
		HTTPVersion: proto,
		Cookies:     []HARCookie{},
		Headers:     harHeaders(rec.RequestHeaders),
		QueryString: harQuery(rec.URL),
		HeadersSize: -1, // raw header block was not retained; -1 = "unknown"
		BodySize:    reqBodySize,
	}
	if rec.RequestBody != "" {
		req.PostData = &HARPostData{
			MimeType: headerOr(rec.RequestHeaders, "Content-Type", "application/octet-stream"),
			Params:   []HARNameVal{},
			Text:     rec.RequestBody,
			Comment:  truncComment(rec.RequestTruncated, reqBodySize),
		}
	}

	resp := HARResponse{
		Status:      rec.Status,
		StatusText:  statusText,
		HTTPVersion: proto,
		Cookies:     []HARCookie{},
		Headers:     harHeaders(rec.ResponseHeaders),
		Content: HARContent{
			Size:     respBodySize,
			MimeType: headerOr(rec.ResponseHeaders, "Content-Type", "application/octet-stream"),
			Text:     rec.ResponseBody,
			Comment:  truncComment(rec.ResponseTruncated, respBodySize),
		},
		RedirectURL: headerOr(rec.ResponseHeaders, "Location", ""),
		HeadersSize: -1,
		BodySize:    respBodySize,
	}

	comment := rec.EvidenceID
	if rec.Tool != "" {
		comment += " tool=" + rec.Tool
	}
	if rec.ActionID != "" {
		comment += " action=" + rec.ActionID
	}
	if rec.ResponseHash != "" {
		comment += " sha256=" + rec.ResponseHash
	}

	return HAREntry{
		PageRef:         pageRef,
		StartedDateTime: harTime(rec.CapturedAt),
		Time:            dur,
		Request:         req,
		Response:        resp,
		Cache:           HARCache{},
		// send+wait+receive == time, which importers check.
		Timings: HARTimings{Send: 0, Wait: dur, Receive: 0},
		Comment: comment,
	}
}

// truncComment notes in-band that a body was capped, so nobody mistakes a
// truncated HAR body for the whole response.
func truncComment(truncated bool, full int64) string {
	if !truncated {
		return ""
	}
	return fmt.Sprintf("truncated by tyto at %d bytes; full body was %d bytes", maxBodyBytes, full)
}

// harHeaders flattens an http.Header into HAR's name/value list, name-sorted so
// the export is byte-stable across runs (map order is not).
func harHeaders(h http.Header) []HARNameVal {
	out := make([]HARNameVal, 0, len(h))
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range h[k] {
			out = append(out, HARNameVal{Name: k, Value: v})
		}
	}
	return out
}

// harQuery parses the URL's query into HAR's name/value list. An unparseable
// URL yields an empty list rather than an error: a malformed URL is still a real
// exchange worth archiving.
func harQuery(raw string) []HARNameVal {
	out := []HARNameVal{}
	u, err := url.Parse(raw)
	if err != nil {
		return out
	}
	q := u.Query()
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range q[k] {
			out = append(out, HARNameVal{Name: k, Value: v})
		}
	}
	return out
}

func headerOr(h http.Header, key, fallback string) string {
	if v := h.Get(key); v != "" {
		return v
	}
	return fallback
}

// harTime formats a timestamp as the ISO 8601 the spec requires, in UTC.
func harTime(t time.Time) string {
	if t.IsZero() {
		t = time.Unix(0, 0)
	}
	return t.UTC().Format("2006-01-02T15:04:05.000Z07:00")
}

// statusTextFor supplies a reason phrase when the transport did not record one.
func statusTextFor(code int) string {
	if code == 0 {
		return ""
	}
	return http.StatusText(code)
}

// ValidateHAR checks that b is a structurally valid HAR 1.2 document: the
// required keys are present at every level and the timing invariant holds. It
// exists so "exports valid HAR" is a machine-checked claim rather than an
// assertion in a commit message — the CLI runs it on export.
//
// It validates STRUCTURE, not semantics: it does not care whether the traffic
// makes sense, only that an importer will accept the file.
func ValidateHAR(b []byte) error {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(b, &root); err != nil {
		return fmt.Errorf("har: not JSON: %w", err)
	}
	rawLog, ok := root["log"]
	if !ok {
		return fmt.Errorf("har: missing required key \"log\"")
	}
	var lg map[string]json.RawMessage
	if err := json.Unmarshal(rawLog, &lg); err != nil {
		return fmt.Errorf("har: log is not an object: %w", err)
	}
	for _, k := range []string{"version", "creator", "entries"} {
		if _, ok := lg[k]; !ok {
			return fmt.Errorf("har: log missing required key %q", k)
		}
	}
	var version string
	if err := json.Unmarshal(lg["version"], &version); err != nil || version == "" {
		return fmt.Errorf("har: log.version must be a non-empty string")
	}
	var creator HARCreator
	if err := json.Unmarshal(lg["creator"], &creator); err != nil {
		return fmt.Errorf("har: log.creator malformed: %w", err)
	}
	if creator.Name == "" || creator.Version == "" {
		return fmt.Errorf("har: log.creator.name and .version are required")
	}

	var entries []map[string]json.RawMessage
	if err := json.Unmarshal(lg["entries"], &entries); err != nil {
		return fmt.Errorf("har: log.entries must be an array: %w", err)
	}
	for i, e := range entries {
		for _, k := range []string{"startedDateTime", "time", "request", "response", "cache", "timings"} {
			if _, ok := e[k]; !ok {
				return fmt.Errorf("har: entries[%d] missing required key %q", i, k)
			}
		}
		var started string
		if err := json.Unmarshal(e["startedDateTime"], &started); err != nil {
			return fmt.Errorf("har: entries[%d].startedDateTime not a string: %w", i, err)
		}
		if _, err := time.Parse("2006-01-02T15:04:05.000Z07:00", started); err != nil {
			return fmt.Errorf("har: entries[%d].startedDateTime %q is not ISO 8601: %w", i, started, err)
		}
		var req HARRequest
		if err := json.Unmarshal(e["request"], &req); err != nil {
			return fmt.Errorf("har: entries[%d].request malformed: %w", i, err)
		}
		if req.Method == "" || req.URL == "" || req.HTTPVersion == "" {
			return fmt.Errorf("har: entries[%d].request needs method, url and httpVersion", i)
		}
		if req.Headers == nil || req.QueryString == nil || req.Cookies == nil {
			return fmt.Errorf("har: entries[%d].request headers/queryString/cookies must be present (may be empty)", i)
		}
		var resp HARResponse
		if err := json.Unmarshal(e["response"], &resp); err != nil {
			return fmt.Errorf("har: entries[%d].response malformed: %w", i, err)
		}
		if resp.HTTPVersion == "" {
			return fmt.Errorf("har: entries[%d].response needs httpVersion", i)
		}
		if resp.Headers == nil || resp.Cookies == nil {
			return fmt.Errorf("har: entries[%d].response headers/cookies must be present (may be empty)", i)
		}
		var timings HARTimings
		if err := json.Unmarshal(e["timings"], &timings); err != nil {
			return fmt.Errorf("har: entries[%d].timings malformed: %w", i, err)
		}
		var total float64
		if err := json.Unmarshal(e["time"], &total); err != nil {
			return fmt.Errorf("har: entries[%d].time not a number: %w", i, err)
		}
		if sum := timings.Send + timings.Wait + timings.Receive; sum != total {
			return fmt.Errorf("har: entries[%d] timings send+wait+receive (%v) != time (%v)", i, sum, total)
		}
	}
	return nil
}
