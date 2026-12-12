package evidence

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dukotah/tyto/internal/audit"
)

// maxBodyBytes caps how much of each request/response body is captured, matching
// the 64 KiB read cap tyto's HTTP tools already use. Bodies longer than this are
// truncated and the record's *Truncated flag is set.
const maxBodyBytes = 64 << 10

// redactedValue replaces the value of a sensitive header.
const redactedValue = "[REDACTED]"

// sensitiveHeaders are headers whose values carry credentials or tokens and are
// redacted at capture time. Keys are in http.Header canonical form.
var sensitiveHeaders = map[string]bool{
	"Authorization":        true,
	"Proxy-Authorization":  true,
	"Cookie":               true,
	"Set-Cookie":           true,
	"X-Api-Key":            true,
	"Api-Key":              true,
	"X-Auth-Token":         true,
	"X-Amz-Security-Token": true,
}

// credentialNameParts catch what the table above cannot. The table is a list of
// headers somebody thought of in advance, and that is the wrong shape for this
// problem: once an operator can supply their own header (see the httpfetch
// adapter), the name is arbitrary by construction. A target that gates its
// internal tier behind X-Pivot-Token, X-Internal-Secret or X-Session-Id is
// ordinary, and none of those are in any fixed list.
//
// The failure this prevents is specific and serious. A credential recovered
// during an engagement would be captured here verbatim and then written out to
// a client-deliverable HAR by `--har-out`, in cleartext, purely because the
// header it travelled in did not happen to be called "Authorization". The
// archive is the thing tyto asks a client to trust; it does not get to leak a
// secret because of a naming coincidence.
//
// A header whose NAME contains any of these carries a secret until proven
// otherwise. The name itself is always kept — "the target required
// X-Pivot-Token" is an observation worth recording; its value is not.
// The list itself now lives in internal/audit, which is where "what must never
// reach the log" belongs, and both the HTTP archive and the audit record's
// parameter redaction read it. They used to hold separate lists, which is
// exactly how one of them came to disagree with the other about what a secret
// was. "session" stays in the header rule below rather than in the shared list:
// a header named Session carries one, while a PARAMETER named session is a
// session's NAME and redacting it would cost the audit log real meaning.
var credentialNameParts = append([]string{"session"}, audit.SecretNameParts...)

// isSensitiveHeader reports whether a header's value must be redacted at
// capture. It fails toward redaction: a header nobody listed and whose name
// hints at a secret is redacted, because an over-redacted archive costs a
// re-run and an under-redacted one costs a client their credential.
func isSensitiveHeader(name string) bool {
	c := http.CanonicalHeaderKey(strings.TrimSpace(name))
	if sensitiveHeaders[c] {
		return true
	}
	l := strings.ToLower(c)
	for _, p := range credentialNameParts {
		if strings.Contains(l, p) {
			return true
		}
	}
	return false
}

// RoundTripper wraps a base http.RoundTripper and records every request/response
// pair it carries into a Store, with bodies capped and secrets redacted. It lets
// tyto's HTTP tools capture the exact traffic behind a finding without any tool
// knowing the storage details: the engine injects a client whose Transport is a
// RoundTripper, and the tool just makes ordinary requests.
//
// Correlating captured traffic with the finding a tool produces is done out of
// band through a Capture carried on the request context (see WithCapture): each
// recorded evidence ID is appended to the Capture in scope, and the caller
// associates that set with the finding's ID afterward. The RoundTripper itself
// never sees a finding.
//
// Usage (engine side, later — not wired up here):
//
//	store := evidence.NewMemStore()
//	client := evidence.WrapClient(httpTool.Client(), store) // Transport now records
//
//	cap := &evidence.Capture{}
//	ctx := evidence.WithCapture(ctx, cap)
//	res, _ := tool.Execute(ctx, action) // tool's requests use client; traffic captured
//	for _, f := range res.Findings {
//	        store.Associate(f.ID, cap.IDs()...) // bind proof to the finding by ID
//	}
//
// A persistent Store can be substituted without touching tools or this type.
type RoundTripper struct {
	// Base is the underlying transport. If nil, http.DefaultTransport is used.
	Base http.RoundTripper
	// Store receives every captured Record. Required.
	Store Store
	// OnlyTagged restricts recording to requests whose context carries a
	// Capture. It is what makes installing this transport process-wide safe
	// (see install.go): untagged traffic — planner/LLM calls, feed fetches — is
	// carried through and never archived. A directly-constructed RoundTripper
	// leaves it false and records everything it carries, as before.
	OnlyTagged bool
}

// RoundTrip records the request, delegates to the base transport, records the
// response, and returns it unchanged. Recording never alters the request or
// response bodies seen by the caller. A transport error is returned as-is and
// nothing is recorded (there is no response pair to capture).
func (rt *RoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if rt.OnlyTagged && CaptureFrom(req.Context()) == nil {
		base := rt.Base
		if base == nil {
			base = http.DefaultTransport
		}
		return base.RoundTrip(req)
	}
	reqBody, reqTrunc, reqFull := drainBody(&req.Body, req.GetBody)

	base := rt.Base
	if base == nil {
		base = http.DefaultTransport
	}
	started := time.Now()
	resp, err := base.RoundTrip(req)
	elapsed := time.Since(started)
	if err != nil {
		return resp, err
	}

	respBody, respTrunc, respFull := captureResponseBody(resp)

	host := req.Host
	if host == "" && req.URL != nil {
		host = req.URL.Host
	}

	rec := Record{
		Method:            req.Method,
		URL:               req.URL.String(),
		Status:            resp.StatusCode,
		RequestHeaders:    redactHeaders(req.Header),
		RequestBody:       redactFormBody(req.Header.Get("Content-Type"), reqBody),
		RequestTruncated:  reqTrunc,
		ResponseHeaders:   redactHeaders(resp.Header),
		ResponseBody:      respBody,
		ResponseTruncated: respTrunc,
		CapturedAt:        started.UTC(),
		Host:              host,
		Proto:             resp.Proto,
		StatusText:        strings.TrimSpace(strings.TrimPrefix(resp.Status, strconv.Itoa(resp.StatusCode))),
		RequestBodyBytes:  reqFull,
		ResponseBodyBytes: respFull,
		DurationMS:        elapsed.Milliseconds(),
	}
	// Provenance comes off the request context, so no tool has to pass it: the
	// engine tags the context once per action and every request made under it is
	// attributed. Hashes are derived by the store (Put), which keeps hashing in
	// one place for records that arrive from a proxy or a test instead.
	if c := CaptureFrom(req.Context()); c != nil {
		rec.Tool = c.Tool
		rec.ActionID = c.ActionID
	}
	if rt.Store != nil {
		id := rt.Store.Put(rec)
		if c := CaptureFrom(req.Context()); c != nil {
			c.add(id)
		}
	}
	return resp, nil
}

// WrapClient returns a copy of c whose Transport records into store. The original
// client is not modified; its Timeout, CheckRedirect, Jar, and the existing
// Transport (used as the base) are preserved. A nil c yields a new client.
func WrapClient(c *http.Client, store Store) *http.Client {
	if c == nil {
		return &http.Client{Transport: &RoundTripper{Store: store}}
	}
	clone := *c
	clone.Transport = &RoundTripper{Base: c.Transport, Store: store}
	return &clone
}

// Capture collects the evidence IDs recorded during a scoped sequence of requests
// (typically one tool's Execute). It is safe for concurrent use. Put a Capture on
// a request context with WithCapture; the RoundTripper appends to it.
type Capture struct {
	// Tool and ActionID are the provenance stamped onto every record captured
	// under this Capture. They are set once when the Capture is created and
	// never mutated, so no lock guards them.
	Tool     string
	ActionID string

	mu  sync.Mutex
	ids []string
}

func (c *Capture) add(id string) {
	c.mu.Lock()
	c.ids = append(c.ids, id)
	c.mu.Unlock()
}

// IDs returns a copy of the evidence IDs captured so far, in capture order.
func (c *Capture) IDs() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.ids...)
}

type captureKey struct{}

// WithCapture returns a context that carries c, so requests made with it have
// their captured evidence IDs appended to c.
func WithCapture(ctx context.Context, c *Capture) context.Context {
	return context.WithValue(ctx, captureKey{}, c)
}

// CaptureFrom returns the Capture carried by ctx, or nil if none is set.
func CaptureFrom(ctx context.Context) *Capture {
	c, _ := ctx.Value(captureKey{}).(*Capture)
	return c
}

// drainBody reads up to maxBodyBytes from a request body, then restores the body
// so the caller can still send it. It uses getBody (set by net/http for most
// requests) to obtain a fresh copy when available; otherwise it buffers and
// replaces the body. A nil body captures as empty.
func drainBody(body *io.ReadCloser, getBody func() (io.ReadCloser, error)) (string, bool, int64) {
	if body == nil || *body == nil {
		return "", false, 0
	}
	if getBody != nil {
		rc, err := getBody()
		if err == nil && rc != nil {
			defer rc.Close()
			return readCapped(rc)
		}
	}
	buf, err := io.ReadAll(*body)
	(*body).Close()
	if err != nil {
		*body = io.NopCloser(bytes.NewReader(buf))
		return "", false, int64(len(buf))
	}
	*body = io.NopCloser(bytes.NewReader(buf))
	return cap64(buf)
}

// captureResponseBody reads up to maxBodyBytes of the response body and replaces
// resp.Body with a reader over the full bytes, so the caller reads it intact.
func captureResponseBody(resp *http.Response) (string, bool, int64) {
	if resp == nil || resp.Body == nil {
		return "", false, 0
	}
	buf, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(buf))
	if err != nil {
		return "", false, int64(len(buf))
	}
	return cap64(buf)
}

// readCapped reads an entire stream and returns it capped to maxBodyBytes,
// along with the FULL byte count read (so truncation is quantified, not just
// flagged).
func readCapped(r io.Reader) (string, bool, int64) {
	buf, _ := io.ReadAll(r)
	return cap64(buf)
}

// cap64 returns buf as a string, truncated to maxBodyBytes, with a flag
// reporting whether truncation occurred and the full pre-truncation size.
func cap64(buf []byte) (string, bool, int64) {
	full := int64(len(buf))
	if len(buf) > maxBodyBytes {
		return string(buf[:maxBodyBytes]), true, full
	}
	return string(buf), false, full
}

// redactFormBody redacts the credential FIELDS of a form-encoded request body
// before it is archived, by the same name rule the headers and the audit
// record's params use (audit.IsSecretName).
//
// WHY THE BODY AND NOT ONLY THE HEADERS. A login POST carries its password in
// the body, not in a header, so header redaction never touched it: every
// authentication attempt tyto made was archived with the password in cleartext
// and would be written out by `--har-out` to a client deliverable. The archive
// is the artefact tyto asks a client to trust. Item F3 makes this acute rather
// than theoretical — the credential-reuse engine posts RECOVERED credentials
// automatically, so an unredacted body would mean every secret the run captured
// ends up in the HAR.
//
// The FIELD NAMES and the shape of the body survive, which is the whole point
// of redacting by name: "this request submitted username=svc_report and a
// password" is the observation an operator needs, and the password is not.
// A body that is not form-encoded is left exactly as it was: guessing at the
// structure of an arbitrary payload would corrupt the evidence it is supposed
// to preserve, and that is a worse failure than over-reach here would fix.
func redactFormBody(contentType, body string) string {
	if body == "" {
		return body
	}
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	if ct != "application/x-www-form-urlencoded" {
		return body
	}
	parts := strings.Split(body, "&")
	changed := false
	for i, p := range parts {
		eq := strings.IndexByte(p, '=')
		if eq <= 0 || eq == len(p)-1 {
			continue
		}
		name, err := url.QueryUnescape(p[:eq])
		if err != nil {
			name = p[:eq]
		}
		if !audit.IsSecretName(name) {
			continue
		}
		parts[i] = p[:eq+1] + redactedValue
		changed = true
	}
	if !changed {
		return body
	}
	return strings.Join(parts, "&")
}

// redactHeaders returns a copy of h with sensitive header values replaced. The
// input header is never mutated.
func redactHeaders(h http.Header) http.Header {
	if len(h) == 0 {
		return nil
	}
	out := make(http.Header, len(h))
	for k, vs := range h {
		if isSensitiveHeader(k) {
			out[k] = []string{redactedValue}
			continue
		}
		out[k] = append([]string(nil), vs...)
	}
	return out
}
