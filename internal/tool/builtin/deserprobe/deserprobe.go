// Package deserprobe finds INSECURE DESERIALIZATION EXPOSURE: a client-controlled
// serialized object graph that the endpoint actually deserialises.
//
// THE TWO HALVES, AND WHY BOTH ARE NEEDED. Recognising a serialized blob in a
// cookie, a header, a parameter or a hidden form field is the easy half, and on
// its own it is not a finding: an application may hand a client a signed opaque
// blob and many do. The half that matters is establishing that the endpoint
// DESERIALISES what it is handed, because that is the difference between an
// opaque token and a remote attack surface. Nothing here reports the first half
// as if it were the second.
//
// HOW IT PROVES IT, WITHOUT A GADGET CHAIN. Two mechanisms, both benign and
// neither executing anything:
//
//  1. THE FIELD PROOF (strongest). Take the blob the application itself issued,
//     replace one harmless STRING VALUE inside the structure with a nonce,
//     re-emit it with the lengths fixed, and hand it back. If the nonce comes
//     out in the response while the blob itself does not, the endpoint decoded
//     the structure and read a field out of it. An endpoint that stores or
//     echoes a blob cannot do that, because it never looked inside. Only PHP's
//     format can be rewritten generically from the outside (it is
//     self-describing text with explicit lengths), so only it gets this proof —
//     see phpser.go.
//
//  2. THE DIFFERENTIAL (for the binary formats). Send three blobs: the original,
//     one that is unmistakably the SAME FORMAT and invalid (magic header intact,
//     body broken or a declared length overstated), and one of the same length
//     that is not the format at all. An endpoint that answers all three the same
//     way is not parsing. An endpoint that distinguishes valid from malformed is
//     parsing. An endpoint that distinguishes all THREE knows the format
//     specifically — it told malformed-Java apart from not-Java, which only a
//     deserialiser for that format can do.
//
// NO GADGET CHAINS, DELIBERATELY. Detecting and proving the exposure is the
// capability. Shipping ysoserial-style chains is not, it would put weaponised
// RCE payloads in an Apache-2.0 repository, and it would also prove nothing the
// probes above do not: a client needs to know their endpoint deserialises
// untrusted input, and a length lie demonstrates that as conclusively as a
// shell does. The only payloads this adapter sends are a truncated copy of the
// application's own blob, a length lie inside it, a nonce in one of its string
// fields, and a run of filler bytes.
//
// WHAT IT DOES NOT DO. It does not attempt execution, does not build or carry
// gadget chains, does not try to forge a signed blob (a signature-protected blob
// shows up here as "rejects everything", which is the correct reading), and it
// names no field, parameter, cookie, path or product anywhere: every location it
// probes was harvested from the target's own response, and every format it
// recognises is identified by that format's own documented magic header or
// grammar.
//
// FALSE-POSITIVE GUARDS, in the order they fire:
//   - a location whose two baseline responses differ is DROPPED, not reported: a
//     response carrying a timestamp or a fresh CSRF token makes every
//     differential look positive, and that is the one way this check could
//     manufacture a finding out of nothing.
//   - the submitted value and its decoded form are REDACTED from every body
//     before comparison, so an endpoint that echoes the blob does not look like
//     an endpoint that parsed it.
//   - an echoing endpoint is recorded as echoing and never claimed.
//   - a blob with no established parsing is reported only when the SERVER issued
//     it, as a round-tripped-state observation, and the wording says in the
//     title that deserialisation was not established.
//
// CategoryScan / RiskMedium. The probes are non-executing and do not change
// state for any other user of the target: the worst a malformed blob does is
// invalidate the probing client's own session or raise an error the application
// already handles. There is therefore no ApprovalGater here — unlike
// protopollute next door, which can change behaviour process-wide and is gated.
//
// The HTTP client is built with a nil Transport like every other adapter here,
// so internal/evidence archives every exchange behind every finding for free.
package deserprobe

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// Tool implements serialized-blob recognition plus a deserialisation proof.
type Tool struct {
	http   *http.Client
	cookie string
}

// New returns a deserprobe Tool.
func New() *Tool {
	return &Tool{http: &http.Client{
		Timeout: 10 * time.Second,
		// Do not follow redirects. A 302 to a login page is the endpoint
		// REFUSING the blob, and following it would compare login pages instead
		// and read "the endpoint parses this" off a redirect loop.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (t *Tool) Name() string              { return "deserprobe" }
func (t *Tool) Category() action.Category { return action.CategoryScan }
func (t *Tool) MaxRisk() action.RiskLevel { return action.RiskMedium }

const (
	maxBody       = 256 << 10
	maxLinks      = 10 // same-origin pages visited to harvest issued blobs
	maxCandidates = 12 // locations probed per run
	quoteWindow   = 400
)

func (t *Tool) Execute(ctx context.Context, a action.Action) (action.Result, error) {
	res := action.Result{ActionID: a.ID, Tool: t.Name(), StartedAt: time.Now().UTC()}
	t.cookie = a.Cookie

	base, err := url.Parse(normalizeURL(a.Target))
	if err != nil {
		res.Err = err.Error()
		res.FinishedAt = time.Now().UTC()
		return res, err
	}

	cands, visited, err := t.harvest(ctx, base, a.Params)
	if err != nil {
		res.Err = err.Error()
		res.Output = "request error: " + err.Error()
		res.FinishedAt = time.Now().UTC()
		return res, nil
	}
	if len(cands) == 0 {
		return res.NothingToTest("%s: %d page(s) read, no serialized object graph found in any "+
			"cookie, response header, query parameter or hidden form field; nothing to probe "+
			"for deserialisation", base.String(), visited), nil
	}

	// One blob can be observed in more than one place — a target that carries
	// the same state in a cookie AND a response header yields two candidates
	// over identical bytes. Each is probed separately, because accepting it in
	// two places is two exposures. But an UNESTABLISHED surface finding about a
	// blob that is already the subject of another finding is pure noise, so it
	// is dropped in a second pass keyed on the decoded bytes.
	type row struct {
		f           state.Finding
		blob        string
		established bool
	}
	var (
		proven   int
		rows     []row
		unstable []string
		echoed   []string
		signed   []string
	)
	for i, c := range cands {
		if ctx.Err() != nil {
			break
		}
		v := t.probe(ctx, c)
		switch {
		case v.unstable:
			unstable = append(unstable, c.where())
			continue
		case v.level == proofNone && v.echo:
			echoed = append(echoed, c.where())
			continue
		}
		f, ok := v.finding(a.ID, i+1, c, t.Name())
		if !ok {
			continue
		}
		if v.level.established() {
			proven++
		}
		if v.macSaid != "" {
			signed = append(signed, c.where())
		}
		sum := sha256.Sum256(c.decoded)
		rows = append(rows, row{f: f, blob: hex.EncodeToString(sum[:]),
			established: v.level.established()})
	}

	// Second pass: a surface finding is dropped when the SAME blob is already
	// reported somewhere else, established or not.
	claimed := map[string]bool{}
	for _, r := range rows {
		if r.established {
			claimed[r.blob] = true
		}
	}
	seenSurface := map[string]bool{}
	var duplicate []string
	for _, r := range rows {
		if !r.established {
			if claimed[r.blob] || seenSurface[r.blob] {
				duplicate = append(duplicate, r.f.Param)
				continue
			}
			seenSurface[r.blob] = true
		}
		res.Findings = append(res.Findings, r.f)
	}
	reported := len(res.Findings)

	res.Success = true
	parts := []string{fmt.Sprintf("%s: %d page(s) read, %d serialized blob location(s) found, "+
		"%d with deserialisation established", base.String(), visited, len(cands), proven)}
	if len(echoed) > 0 {
		parts = append(parts, "echoed without parsing (not claimed): "+strings.Join(echoed, ", "))
	}
	if len(signed) > 0 {
		parts = append(parts, "rejection attributed by the target to a signature/MAC check, "+
			"no parse claimed: "+strings.Join(signed, ", "))
	}
	if len(unstable) > 0 {
		parts = append(parts, "dropped as unstable (baseline not reproducible): "+strings.Join(unstable, ", "))
	}
	if len(duplicate) > 0 {
		parts = append(parts, "same blob already reported elsewhere, surface finding suppressed: "+
			strings.Join(duplicate, ", "))
	}
	if reported == 0 {
		return res.NothingToTest("%s", strings.Join(parts, "; ")), nil
	}
	res.Output = strings.Join(parts, "; ")
	res.FinishedAt = time.Now().UTC()
	return res, nil
}

// ---------------------------------------------------------------- candidates

type locKind int

const (
	locCookie locKind = iota
	locQuery
	locHeader
	locField
)

func (k locKind) String() string {
	switch k {
	case locCookie:
		return "cookie"
	case locQuery:
		return "query parameter"
	case locHeader:
		return "header"
	default:
		return "hidden form field"
	}
}

// candidate is one place a serialized blob was observed, with everything needed
// to hand a modified copy back to the same endpoint.
type candidate struct {
	kind         locKind
	name         string
	wire         string // the value exactly as it appeared
	decoded      []byte
	format       format
	enc          encoding
	at           *url.URL // the endpoint that issued it / where it is submitted
	post         bool     // submit the form by POST rather than in the query
	serverIssued bool     // the application handed this blob out
}

// loc is the report-facing location of the endpoint the blob is submitted to.
// url.URL.Path is the EMPTY STRING for a site root, which interpolated straight
// into a finding title and produced "... is parsed by  (cookie ...)" — a title
// with no location in it at all.
func (c candidate) loc() string {
	if p := c.at.EscapedPath(); p != "" {
		return p
	}
	return "/"
}

func (c candidate) where() string {
	return fmt.Sprintf("%s %q at %s", c.kind, c.name, c.at.String())
}

var (
	hiddenRe = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	attrRe   = regexp.MustCompile(`(?is)([a-z_:-]+)\s*=\s*"([^"]*)"|([a-z_:-]+)\s*=\s*'([^']*)'`)
	formRe   = regexp.MustCompile(`(?is)<form\b[^>]*>`)
	hrefRe   = regexp.MustCompile(`(?is)<a\b[^>]*\bhref\s*=\s*["']([^"']+)["']`)
)

// harvest reads the target and (bounded) the pages it links to, and returns
// every serialized blob it can find a submission route for.
//
// It reads blobs the SERVER issued (Set-Cookie, response headers, hidden form
// fields) and blobs the OPERATOR already has in the target URL's query. Nothing
// is guessed: there is no path list and no parameter list in this adapter.
func (t *Tool) harvest(ctx context.Context, base *url.URL, params map[string]string) ([]candidate, int, error) {
	var out []candidate
	seen := map[string]bool{}
	add := func(c candidate) {
		if len(out) >= maxCandidates {
			return
		}
		k := fmt.Sprintf("%d|%s|%s", c.kind, c.name, c.wire)
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, c)
	}

	// The target URL's own query parameters: the operator (or the crawler that
	// produced this endpoint) already has these values.
	for name, vals := range base.Query() {
		for _, v := range vals {
			if f, dec, enc, ok := classify(v); ok {
				add(candidate{kind: locQuery, name: name, wire: v, decoded: dec,
					format: f, enc: enc, at: base})
			}
		}
	}

	pages := []*url.URL{base}
	if extra := strings.TrimSpace(params["paths"]); extra != "" {
		for _, p := range strings.Split(extra, ",") {
			if p = strings.TrimSpace(p); p != "" {
				if u, err := base.Parse(p); err == nil {
					pages = append(pages, u)
				}
			}
		}
	}

	visited := 0
	var firstErr error
	for i := 0; i < len(pages) && visited < maxLinks+1 && len(out) < maxCandidates; i++ {
		u := pages[i]
		resp, body, err := t.send(ctx, request{method: http.MethodGet, u: u})
		if err != nil {
			if firstErr == nil && i == 0 {
				firstErr = err
			}
			continue
		}
		visited++

		// Cookies the application issued are client-controlled by definition.
		for _, ck := range resp.Cookies() {
			if f, dec, enc, ok := classify(ck.Value); ok {
				add(candidate{kind: locCookie, name: ck.Name, wire: ck.Value, decoded: dec,
					format: f, enc: enc, at: u, serverIssued: true})
			}
		}
		// A serialized blob in a RESPONSE header is state the application is
		// handing the client to carry. Submitting it back under the same header
		// name is a heuristic about the protocol, not about any product: the
		// application chose the name, so it is the only name worth trying.
		for name, vals := range resp.Header {
			if strings.EqualFold(name, "Set-Cookie") {
				continue
			}
			for _, v := range vals {
				if f, dec, enc, ok := classify(v); ok {
					add(candidate{kind: locHeader, name: name, wire: v, decoded: dec,
						format: f, enc: enc, at: u, serverIssued: true})
				}
			}
		}
		// Hidden form fields: the ViewState case, and anywhere else an
		// application round-trips state through the document.
		for _, c := range hiddenCandidates(body, u) {
			add(c)
		}

		// One bounded level of same-origin link following, so pointing this
		// adapter at a site root still reaches the page that issues the blob.
		if i == 0 && len(params["paths"]) == 0 {
			for _, m := range hrefRe.FindAllStringSubmatch(body, -1) {
				if len(pages) > maxLinks {
					break
				}
				l, err := u.Parse(m[1])
				if err != nil || l.Host != base.Host || l.Scheme != base.Scheme {
					continue
				}
				l.Fragment = ""
				dup := false
				for _, p := range pages {
					if p.String() == l.String() {
						dup = true
					}
				}
				if !dup {
					pages = append(pages, l)
				}
			}
		}
	}
	if visited == 0 && firstErr != nil {
		return nil, 0, firstErr
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].kind < out[j].kind })
	return out, visited, nil
}

// hiddenCandidates pulls serialized blobs out of hidden inputs, resolving the
// enclosing form's method and action so the field can be submitted the way the
// document says it is submitted.
func hiddenCandidates(body string, at *url.URL) []candidate {
	var out []candidate
	forms := formRe.FindAllStringIndex(body, -1)
	for _, in := range hiddenRe.FindAllStringIndex(body, -1) {
		attrs := parseAttrs(body[in[0]:in[1]])
		if !strings.EqualFold(attrs["type"], "hidden") || attrs["name"] == "" {
			continue
		}
		f, dec, enc, ok := classify(attrs["value"])
		if !ok {
			continue
		}
		post, action := false, at
		// The nearest preceding <form> tag owns this input.
		for _, fi := range forms {
			if fi[0] < in[0] {
				fa := parseAttrs(body[fi[0]:fi[1]])
				post = strings.EqualFold(fa["method"], "post")
				if a := fa["action"]; a != "" {
					if u, err := at.Parse(a); err == nil {
						action = u
					}
				} else {
					action = at
				}
			}
		}
		out = append(out, candidate{kind: locField, name: attrs["name"], wire: attrs["value"],
			decoded: dec, format: f, enc: enc, at: action, post: post, serverIssued: true})
	}
	return out
}

func parseAttrs(tag string) map[string]string {
	out := map[string]string{}
	for _, m := range attrRe.FindAllStringSubmatch(tag, -1) {
		if m[1] != "" {
			out[strings.ToLower(m[1])] = m[2]
		} else {
			out[strings.ToLower(m[3])] = m[4]
		}
	}
	return out
}

// ---------------------------------------------------------------------- probe

type proofLevel int

const (
	proofNone proofLevel = iota
	// proofFormatHeader: the endpoint tells the format apart from filler but not
	// valid from invalid — it inspects the header and no further. A two-byte
	// magic comparison is not a deserialiser, so this establishes NOTHING about
	// a parse and carries no vulnerability claim.
	proofFormatHeader
	// proofUniformReject: the endpoint rejects a malformed blob and equal-length
	// filler IDENTICALLY while accepting the original.
	//
	// This arm used to be read as "it is validating the structure, so it is
	// reading it". That is wrong, and it was the adapter's one false positive: a
	// correctly MAC-protected or encrypted token — ViewState with MAC enabled, a
	// Rails/Flask signed session, any base64(payload||hmac) cookie — produces
	// exactly this shape, because the signature fails on both substitutions and
	// the payload is never handed to a deserialiser at all. A deserialiser with
	// one generic error handler produces the same shape. The two are
	// indistinguishable from outside, so this establishes nothing on its own.
	proofUniformReject
	// proofErrorOracle: on top of proofUniformReject, the malformed-blob
	// response carries the FORMAT'S OWN deserialiser error (and the baseline
	// does not, and nothing in the exchange attributes the rejection to a
	// signature check). The runtime named itself, so the value reached it.
	proofErrorOracle
	// proofFormatAware: all three answers differ. The endpoint told
	// malformed-in-this-format apart from not-this-format, which requires a
	// deserialiser for the format — UNLESS the target's own error says the
	// rejection came from a signature check, which vetoes the reading.
	proofFormatAware
	// proofField: a nonce placed inside the structure came back out. The
	// endpoint decoded the graph and read a field.
	proofField
)

// established reports whether the level proves the endpoint deserialises the
// blob. proofFormatHeader and proofUniformReject do not: they are recorded as
// surface, never as a vulnerability.
func (l proofLevel) established() bool { return l >= proofErrorOracle }

// verdict is the outcome for one candidate location.
type verdict struct {
	level    proofLevel
	echo     bool
	unstable bool
	how      string // how the corrupt blob was made, for the report
	ev       []string
	nonce    string
	quote    string // response text around the nonce, for the field proof
	oracle   string // the deserialiser's own error, when it named itself
	macSaid  string // the target's own words attributing the rejection to a MAC
}

type sig struct {
	status int
	hash   string
	length int
}

func (s sig) String() string {
	return fmt.Sprintf("HTTP %d, %d bytes, body %s", s.status, s.length, s.hash)
}

func (s sig) eq(o sig) bool { return s.status == o.status && s.hash == o.hash }

func (t *Tool) probe(ctx context.Context, c candidate) verdict {
	var v verdict

	// Two identical baselines. If they disagree the response is not a function
	// of the blob, and every differential below would be noise.
	b1, body1, err1 := t.submit(ctx, c, c.wire)
	b2, _, err2 := t.submit(ctx, c, c.wire)
	if err1 != nil || err2 != nil {
		v.unstable = true
		return v
	}
	if !b1.eq(b2) {
		v.unstable = true
		return v
	}
	// Echo detection happens on the RAW body, before any redaction.
	v.echo = strings.Contains(body1, c.wire) || strings.Contains(body1, string(c.decoded))

	cb, how, ok := corrupt(c.format, c.decoded)
	if !ok {
		return v
	}
	v.how = how
	bc, bodyc, err := t.submit(ctx, c, c.enc.encode(cb))
	if err != nil {
		v.unstable = true
		return v
	}
	br, bodyr, err := t.submit(ctx, c, c.enc.encode(unformatted(len(c.decoded))))
	if err != nil {
		v.unstable = true
		return v
	}

	switch {
	case !b1.eq(bc) && !b1.eq(br) && !bc.eq(br):
		v.level = proofFormatAware
	case !b1.eq(bc) && bc.eq(br):
		v.level = proofUniformReject
	case b1.eq(bc) && !b1.eq(br):
		v.level = proofFormatHeader
	}
	v.ev = append(v.ev,
		"original blob      -> "+b1.String(),
		"same format, invalid ("+how+") -> "+bc.String(),
		fmt.Sprintf("not the format (%d bytes of filler) -> %s", len(c.decoded), br.String()))
	if snip := errorSnippet(bodyc); snip != "" {
		v.ev = append(v.ev, "malformed-blob response said: "+snip)
	}

	// THE SIGNATURE VETO. If either rejection says, in the target's own words,
	// that it rejected a signature or a MAC, then the rejection is evidence of a
	// verified token and not of a parse — whatever the differential looked like.
	// A marker-then-MAC pipeline (the ASP.NET ViewState order) answers a
	// malformed-but-marked blob and unmarked filler two DIFFERENT ways and so
	// lands in proofFormatAware while deserialising nothing at all.
	if said := macRejection(bodyc); said != "" {
		v.macSaid = said
	} else if said := macRejection(bodyr); said != "" {
		v.macSaid = said
	}
	if v.macSaid != "" && v.level < proofField {
		if v.level > proofUniformReject {
			v.level = proofUniformReject
		}
		v.ev = append(v.ev, "the target attributes the rejection to a signature check, "+
			"so no parse is claimed from it: "+v.macSaid)
	}

	// The error oracle. "Rejects both the same way" proves nothing by itself,
	// but a rejection that quotes the FORMAT'S OWN deserialiser error does: the
	// value reached that runtime. The baseline must not already carry the error,
	// or it is page boilerplate rather than a reaction to the blob.
	if v.level == proofUniformReject && v.macSaid == "" {
		if snip := deserOracle(bodyc); snip != "" && deserOracle(body1) == "" {
			v.level = proofErrorOracle
			v.oracle = snip
		}
	}

	// The field proof, where the format can be rewritten.
	if c.format.rewritable() {
		if nonce, quote, ok := t.fieldProof(ctx, c, body1, bodyc); ok {
			v.level = proofField
			v.nonce, v.quote = nonce, quote
			v.ev = append(v.ev, "nonce "+nonce+" placed in a string field inside the blob "+
				"came back in the response: "+quote)
		}
	}
	return v
}

// fieldProof rewrites one string value inside the structure to a nonce and
// checks the nonce comes back. The nonce must NOT appear in the baseline or the
// malformed-blob response, or it would not be the blob that carried it.
func (t *Tool) fieldProof(ctx context.Context, c candidate, baseBody, corruptBody string) (string, string, bool) {
	tree, err := phpDecode(string(c.decoded))
	if err != nil {
		return "", "", false
	}
	nonce := "tyto" + randHex(8)
	if !phpSubstLongestString(&tree, nonce) {
		return "", "", false
	}
	wire := c.enc.encode([]byte(phpEmit(tree)))
	_, body, err := t.submit(ctx, c, wire)
	if err != nil {
		return "", "", false
	}
	i := strings.Index(body, nonce)
	if i < 0 {
		return "", "", false
	}
	// An endpoint that echoes the whole submitted blob also "returns the nonce".
	// That is not a field read, so it does not count.
	if strings.Contains(body, wire) || strings.Contains(body, phpEmit(tree)) {
		return "", "", false
	}
	if strings.Contains(baseBody, nonce) || strings.Contains(corruptBody, nonce) {
		return "", "", false
	}
	return nonce, quoteAround(body, i, len(nonce)), true
}

// ------------------------------------------------------------------- findings

func (v verdict) finding(actionID string, n int, c candidate, tool string) (state.Finding, bool) {
	id := fmt.Sprintf("DESER-%s-%d", actionID, n)
	ev := strings.Join(v.ev, "\n")
	repro := fmt.Sprintf("resubmit %s %q to %s with the blob replaced by a same-format "+
		"invalid copy (%s) and by %d bytes of filler, and compare the three responses",
		c.kind, c.name, c.at.String(), v.how, len(c.decoded))

	switch v.level {
	case proofField, proofFormatAware:
		sev, why := state.SeverityHigh, ""
		if v.level == proofField {
			why = "a nonce written into a string field INSIDE the structure came back in the " +
				"response while the blob itself did not, so the endpoint decoded the object " +
				"graph and read a property out of it"
			repro = fmt.Sprintf("take the %s %q the application issues, replace its longest "+
				"string value with a nonce, fix the declared length, resubmit to %s, and look "+
				"for the nonce in the response", c.kind, c.name, c.at.String())
		} else {
			why = "the endpoint answered the original blob, a same-format invalid copy and a " +
				"non-format blob of equal length three different ways, so it distinguishes " +
				"malformed " + string(c.format) + " from data that is not " + string(c.format) +
				" at all — a discrimination only a deserialiser for that format can make"
		}
		return state.Finding{
			ID: id,
			Title: fmt.Sprintf("Insecure deserialization: %s deserialises client-controlled %s data in %s %q",
				c.loc(), c.format, c.kind, c.name),
			Severity: sev, Target: c.at.String(), Param: c.name,
			Description: fmt.Sprintf("the %s %q carries a %s object graph (%s-encoded, %d bytes decoded) "+
				"and the endpoint deserialises it: %s. No gadget chain was attempted and nothing was "+
				"executed — the proof is a benign structural edit. An attacker who controls this value "+
				"controls the input to the deserialiser, which for this format is the precondition for "+
				"object injection and, with a suitable class on the target's path, remote code execution.",
				c.kind, c.name, c.format, c.enc, len(c.decoded), why),
			Evidence: ev, Repro: repro,
			Impact: "client-controlled input reaches a " + string(c.format) + " deserialiser. Sign and " +
				"verify the blob, or replace it with a data-only format the application parses by " +
				"schema rather than by reconstructing objects.",
			Tool: tool, Validated: true,
			CVSS:    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			FoundAt: time.Now().UTC(),
		}, true

	case proofErrorOracle:
		return state.Finding{
			ID: id,
			Title: fmt.Sprintf("Insecure deserialization: %s feeds client-controlled %s data to its "+
				"deserialiser in %s %q (proven by the runtime's own error)",
				c.loc(), c.format, c.kind, c.name),
			Severity: state.SeverityMedium, Target: c.at.String(), Param: c.name,
			Description: fmt.Sprintf("the %s %q carries a %s object graph (%s-encoded, %d bytes decoded). "+
				"The original blob is accepted and both a same-format invalid copy and equal-length "+
				"filler are rejected the same way, which on its own would prove nothing — a verified "+
				"signature looks identical. What makes this a parse is that the rejection quotes the "+
				"format's OWN deserialiser error, which the baseline response does not carry and which "+
				"nothing in the exchange attributes to a signature check: %q. The value therefore "+
				"reached that runtime. The field-level proof is not available for this format, so WHICH "+
				"property is read is not established; that the value is deserialised is.",
				c.kind, c.name, c.format, c.enc, len(c.decoded), v.oracle),
			Evidence: ev, Repro: repro,
			Impact: "client-controlled input reaches a " + string(c.format) + " deserialiser, which for " +
				"this format is the precondition for object injection. Sign and verify the blob, or " +
				"replace it with a data-only format parsed by schema rather than by reconstructing " +
				"objects. The verbose parser error should also stop reaching the client.",
			Tool: tool, Validated: true,
			CVSS:    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L",
			FoundAt: time.Now().UTC(),
		}, true
	}

	// Nothing established. Only worth reporting when the APPLICATION issued the
	// blob: "your application round-trips a serialized object graph through the
	// client" is a fact about the target. A blob the operator supplied in the
	// URL and that the endpoint did not react to is a fact about the request,
	// and belongs in res.Output.
	if !c.serverIssued {
		return state.Finding{}, false
	}

	// What the probes saw, in words that claim no parse. Each of these is a
	// behaviour a SECURE target produces, so none of them may read as a defect.
	observed := "the original blob, a same-format invalid copy and a non-format blob of equal " +
		"length were answered identically, which is consistent with a signed or opaque token, " +
		"with the value being ignored, or with an error the application swallows"
	switch {
	case v.macSaid != "":
		observed = "the endpoint accepts the original and rejects both a same-format invalid copy " +
			"and equal-length filler, AND its own error attributes the rejection to a signature " +
			"or MAC check (" + v.macSaid + "). A verified token is the correct design here, and a " +
			"signature failure is not evidence that anything was deserialised"
	case v.level == proofUniformReject:
		observed = "the endpoint accepts the original and rejects both a same-format invalid copy " +
			"and equal-length filler THE SAME WAY. That is what a verified signature looks like " +
			"from outside, and also what a deserialiser with one generic error handler looks like; " +
			"the two cannot be told apart by this probe, so no parse is claimed"
	case v.level == proofFormatHeader:
		observed = "the endpoint distinguishes this format from filler of the same length but " +
			"accepts a malformed blob of the format, so something compares the format header. A " +
			"header comparison is not a deserialiser, and how far past the header the value is " +
			"read was not established"
	}
	return state.Finding{
		ID: id,
		Title: fmt.Sprintf("Serialized %s object graph round-tripped through the client in %s %q "+
			"at %s (parsing not established)", c.format, c.kind, c.name, c.loc()),
		Severity: state.SeverityLow, Target: c.at.String(), Param: c.name,
		Description: fmt.Sprintf("the application issues a %s object graph (%s-encoded, %d bytes decoded) "+
			"in the %s %q, which is client-controlled on the way back. The probes could NOT establish "+
			"that the endpoint reads it: %s. This is recorded as surface, not as a vulnerability.",
			c.format, c.enc, len(c.decoded), c.kind, c.name, observed),
		Evidence: ev, Repro: repro,
		Impact: "no impact is claimed. Confirm whether the blob is signed and verified before it is " +
			"read; if it is not, the exposure is the one this probe could not reach from outside.",
		Tool: tool, Validated: true, FoundAt: time.Now().UTC(),
	}, true
}

// ----------------------------------------------------------------- transport

type request struct {
	method string
	u      *url.URL
	header http.Header
	body   string
}

// submit hands value to the candidate's location and returns the response
// signature plus the body. The body used for the signature is REDACTED of the
// submitted value and its decoded form: without that, an endpoint that echoes
// the blob produces three different signatures for three different blobs and
// looks exactly like an endpoint that parsed them.
func (t *Tool) submit(ctx context.Context, c candidate, value string) (sig, string, error) {
	r := request{method: http.MethodGet, u: c.at, header: http.Header{}}
	switch c.kind {
	case locCookie:
		r.header.Set("Cookie", c.name+"="+value)
	case locHeader:
		r.header.Set(c.name, value)
	case locQuery:
		u := *c.at
		q := u.Query()
		q.Set(c.name, value)
		u.RawQuery = q.Encode()
		r.u = &u
	case locField:
		if c.post {
			r.method = http.MethodPost
			r.header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.body = url.Values{c.name: {value}}.Encode()
		} else {
			u := *c.at
			q := u.Query()
			q.Set(c.name, value)
			u.RawQuery = q.Encode()
			r.u = &u
		}
	}
	resp, body, err := t.send(ctx, r)
	if err != nil {
		return sig{}, "", err
	}
	clean := body
	if value != "" {
		clean = strings.ReplaceAll(clean, value, "")
	}
	if dec, ok := decodeB64(value); ok {
		clean = strings.ReplaceAll(clean, string(dec), "")
	}
	if un, err := url.QueryUnescape(value); err == nil && un != value {
		clean = strings.ReplaceAll(clean, un, "")
	}
	sum := sha256.Sum256([]byte(clean))
	return sig{status: resp.StatusCode, hash: hex.EncodeToString(sum[:])[:12], length: len(body)}, body, nil
}

func (t *Tool) send(ctx context.Context, r request) (*http.Response, string, error) {
	var rdr io.Reader
	if r.body != "" {
		rdr = strings.NewReader(r.body)
	}
	req, err := http.NewRequestWithContext(ctx, r.method, r.u.String(), rdr)
	if err != nil {
		return nil, "", err
	}
	for k, vs := range r.header {
		for _, v := range vs {
			req.Header.Set(k, v)
		}
	}
	req.Header.Set("User-Agent", "tyto-deserprobe")
	// An engagement-established session is replayed only when the probe is not
	// already carrying its own cookie for this candidate.
	if t.cookie != "" && req.Header.Get("Cookie") == "" {
		req.Header.Set("Cookie", t.cookie)
	}
	resp, err := t.http.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	return resp, string(body), nil
}

// ------------------------------------------------------------------- helpers

// errorSnippet quotes the part of a malformed-blob response that reads like a
// deserialiser complaining. It is evidence, not detection: the verdict is
// already decided by the status/body differential, and this only makes the
// finding legible to a human. Matching is on words every runtime's own error
// uses about its own format, never on a product name.
var errorWords = regexp.MustCompile(`(?i)(unserial|deserial|serializ|serialis|streamcorrupt|` +
	`invalid type code|unpickl|unmarshal|marshal data|objectstream|viewstate|` +
	`error at offset|offset \d+)`)

func errorSnippet(body string) string {
	m := errorWords.FindStringIndex(body)
	if m == nil {
		return ""
	}
	return quoteAround(body, m[0], m[1]-m[0])
}

// deserErrorWords, unlike errorWords, is DECISION-bearing: a hit on it is what
// lets "rejects malformed and non-format alike" be read as a parse. So every
// alternative here is a named deserialiser API, exception type or offset
// complaint — something only the format's own runtime emits while reading a
// stream. The loose stems errorWords carries for quoting ("serializ",
// "viewstate", a bare "offset N") are deliberately NOT here: a MAC failure page
// is full of them.
var deserErrorWords = regexp.MustCompile(`(?i)(unserialize\(|error at offset \d+|` +
	`streamcorruptedexception|invalid stream header|invalid type code|` +
	`objectinputstream|optionaldataexception|writeobject|readobject|` +
	`unpicklingerror|unpickling stack underflow|invalid load key|` +
	`marshal data too short|dump format error|undefined class/module|` +
	`serializationexception|binaryformatter|unable to find assembly|` +
	`end of stream encountered|objectstateformatter)`)

// macSaidWords are the target's own ways of saying "I rejected a signature".
// Matching any of them vetoes reading a rejection as a parse: a verified token
// is the SECURE design, and it is the commonest carrier of these magic bytes.
// Erring towards the veto costs a finding; erring the other way costs the
// operator's credibility.
var macSaidWords = regexp.MustCompile(`(?i)(mac (failed|validation|check)|` +
	`validation of viewstate mac|` +
	`(invalid|bad|missing|incorrect) (signature|mac|hmac|token signature)|` +
	`signature (mismatch|did not match|does not match|verification failed|invalid)|` +
	`badsignature|badtimesignature|hmac|itsdangerous|` +
	`message authentication|not signed|signature expired|tamper|` +
	`decryption failed|padding is invalid|cryptographic)`)

// deserOracle quotes the format's own deserialiser error, if the body carries
// one. It is the only thing that can turn a uniform rejection into a claim.
func deserOracle(body string) string {
	m := deserErrorWords.FindStringIndex(body)
	if m == nil {
		return ""
	}
	return quoteAround(body, m[0], m[1]-m[0])
}

// macRejection quotes the target saying it rejected a signature.
func macRejection(body string) string {
	m := macSaidWords.FindStringIndex(body)
	if m == nil {
		return ""
	}
	return quoteAround(body, m[0], m[1]-m[0])
}

func quoteAround(body string, at, n int) string {
	lo, hi := at-quoteWindow/2, at+n+quoteWindow/2
	if lo < 0 {
		lo = 0
	}
	if hi > len(body) {
		hi = len(body)
	}
	return strings.Join(strings.Fields(body[lo:hi]), " ")
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		// A nonce that is not unique weakens the proof rather than faking it:
		// the checks below still require the value to be absent from the
		// baseline and the malformed response.
		return "0123456789abcdef"[:n*2]
	}
	return hex.EncodeToString(b)
}

func normalizeURL(target string) string {
	if strings.Contains(target, "://") {
		return target
	}
	if strings.HasSuffix(target, ":443") || strings.HasSuffix(target, ":8443") {
		return "https://" + target
	}
	return "http://" + target
}
