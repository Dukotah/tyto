package nosqlinject

import (
	"context"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// WHERE THE FIELD NAMES COME FROM
// ===============================
// An operator-injection probe needs two things the adapter cannot invent: an
// endpoint and the names of the inputs it reads. Three sources, in order:
//
//  1. params. `endpoint` (or the target itself), `fields`/`field` (a
//     comma-separated list) and `mode`. A chain stage that already discovered a
//     login API supplies these and nothing is re-probed.
//  2. the target's own query string. ?q=widget already names its parameter and
//     already carries a plausible value, so query mode needs no discovery.
//  3. the HTML the target serves. Every <form> on the page is a declaration of
//     an endpoint plus its input names, written by the application itself. That
//     is ordinary HTML, not a signature of any particular app, and it is how a
//     human tester starts too.
//
// Nothing is guessed. If none of the three yields an endpoint with at least one
// field, the run is a NothingToTest, not a finding.

var (
	formRe    = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	inputRe   = regexp.MustCompile(`(?is)<(?:input|textarea|select)\b([^>]*?)/?>`)
	attrCache = map[string]*regexp.Regexp{}
)

// attr reads one HTML attribute out of a tag's attribute text, tolerating
// double quotes, single quotes and bare values.
func attr(tag, name string) string {
	re, ok := attrCache[name]
	if !ok {
		re = regexp.MustCompile(`(?is)\b` + regexp.QuoteMeta(name) + `\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
		attrCache[name] = re
	}
	m := re.FindStringSubmatch(tag)
	if m == nil {
		return ""
	}
	for _, g := range m[1:] {
		if g != "" {
			return g
		}
	}
	return ""
}

// nonValueInputs are the input types that carry no caller-supplied value, so
// injecting into them tests nothing.
var nonValueInputs = map[string]bool{
	"submit": true, "button": true, "reset": true, "image": true, "file": true,
}

// discover builds the list of sites to test. note explains the outcome either
// way, because "which endpoint did you actually probe" is the first question a
// reader of the output has.
func discover(ctx context.Context, cl *client, target string, params map[string]string) (sites []site, note string) {
	mode := strings.ToLower(strings.TrimSpace(params["mode"]))

	endpoint := strings.TrimSpace(params["endpoint"])
	if endpoint == "" {
		endpoint = target
	} else if !strings.Contains(endpoint, "://") {
		if u, err := url.Parse(target); err == nil {
			if ref, err := u.Parse(endpoint); err == nil {
				endpoint = ref.String()
			}
		}
	}

	// (1) operator-supplied fields.
	if fs := splitList(params["fields"], params["field"]); len(fs) > 0 {
		if mode == "" {
			mode = modeJSON // a named field list with no mode is a body, not a URL
		}
		return []site{newSite(mode, stripQuery(endpoint), fs, nil, "operator-supplied fields")},
			"fields supplied by the operator"
	}

	// (2) the target's own query string.
	if u, err := url.Parse(endpoint); err == nil {
		if q := u.Query(); len(q) > 0 {
			names, vals := make([]string, 0, len(q)), map[string]string{}
			for n, v := range q {
				names = append(names, n)
				if len(v) > 0 && v[0] != "" {
					vals[n] = v[0]
				}
			}
			m := mode
			if m == "" {
				m = modeQuery
			}
			return []site{newSite(m, stripQuery(endpoint), names, vals, "target query string")},
				"parameters taken from the target's own query string"
		}
	}

	// (3) the forms the target serves.
	r, err := cl.send(ctx, "GET", endpoint, "", "", "GET "+endpoint)
	if err != nil {
		return nil, "could not fetch " + endpoint + " to look for forms: " + err.Error()
	}
	sites = formSites(endpoint, r.body, mode)
	if len(sites) == 0 {
		return nil, endpoint + ": no parameters in the URL, no operator-supplied field list, " +
			"and no HTML form with named inputs in the response"
	}
	return sites, "forms parsed out of the HTML served by " + endpoint
}

// formSites turns every form in body into a site. A GET form is query mode; a
// POST form is tried as JSON, because an operator-injectable POST endpoint is
// almost always a JSON API and a JSON body is the only encoding that can carry
// a nested object directly. probeSite falls back to form encoding when the
// endpoint refuses JSON.
func formSites(base, body, mode string) []site {
	bu, err := url.Parse(base)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []site
	for _, m := range formRe.FindAllStringSubmatch(body, -1) {
		tag, inner := m[1], m[2]
		action := attr(tag, "action")
		au := bu
		if action != "" {
			if ref, err := bu.Parse(action); err == nil {
				au = ref
			}
		}
		var fields []string
		vals := map[string]string{}
		for _, im := range inputRe.FindAllStringSubmatch(inner, -1) {
			it := im[1]
			if nonValueInputs[strings.ToLower(attr(it, "type"))] {
				continue
			}
			n := attr(it, "name")
			if n == "" {
				continue
			}
			fields = append(fields, n)
			if v := attr(it, "value"); v != "" {
				vals[n] = v
			}
		}
		if len(fields) == 0 {
			continue
		}
		m := mode
		if m == "" {
			m = modeQuery
			if strings.EqualFold(attr(tag, "method"), "post") {
				m = modeJSON
			}
		}
		key := m + " " + stripQuery(au.String())
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, newSite(m, stripQuery(au.String()), fields, vals, "HTML form"))
	}
	// Deterministic order, and a cap: a page with thirty forms is not a licence
	// to fire thirty sites' worth of probes at it.
	sort.Slice(out, func(i, j int) bool {
		if out[i].endpoint != out[j].endpoint {
			return out[i].endpoint < out[j].endpoint
		}
		return out[i].mode < out[j].mode
	})
	if len(out) > maxSites {
		out = out[:maxSites]
	}
	return out
}

// newSite normalizes a site: fields deduplicated, sorted and capped, and every
// field given a baseline value that CANNOT match a stored record. A form's own
// default value is deliberately not reused as the baseline — a default that
// happens to match a record would make the baseline a success and invert every
// comparison.
func newSite(mode, endpoint string, fields []string, _ map[string]string, origin string) site {
	seen := map[string]bool{}
	var fs []string
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f == "" || seen[f] {
			continue
		}
		seen[f] = true
		fs = append(fs, f)
	}
	sort.Strings(fs)
	if len(fs) > maxFields {
		fs = fs[:maxFields]
	}
	base := make(map[string]string, len(fs))
	for _, f := range fs {
		base[f] = token()
	}
	if mode != modeJSON && mode != modeForm {
		mode = modeQuery
	}
	return site{mode: mode, endpoint: endpoint, fields: fs, baseline: base, origin: origin}
}

func stripQuery(u string) string {
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		return u[:i]
	}
	return u
}

func splitList(vals ...string) []string {
	var out []string
	for _, v := range vals {
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}
