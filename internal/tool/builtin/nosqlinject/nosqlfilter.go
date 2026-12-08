package nosqlinject

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/state"
)

// FilterTool probes FILTER-LEVEL operators: a $-prefixed key smuggled in beside
// (or, here, instead of) the application's own conditions, which in a $where is
// server-side JavaScript.
//
// WHY THIS IS A SEPARATE TOOL FROM nosqlinject, AND WHY IT IS GATED
// =================================================================
// The probe has to drop the application's own conditions. A filter-level
// operator is ANDed with the rest of the filter, so sending it beside a
// deliberately non-matching value guarantees a non-match and hides the class.
// Dropping them is what makes the question answerable — and it also means that
// on a real MongoDB the request is an unindexed server-side-JavaScript predicate
// evaluated over an entire collection. This tool's own Impact text calls that a
// denial-of-service primitive, and a thing that is a DoS primitive does not get
// to ride along inside a CategoryScan/RiskMedium adapter that fires unattended
// against up to six sites per run.
//
// So: CategoryExploit, RiskHigh, and tool.ApprovalGater with NeedsApproval
// returning true for every parameter set. The guard's risk ceiling and the
// engagement's category list both apply, and a human clears each invocation. The
// alternative — an opt-in parameter on the medium-risk scanner — was rejected
// because MaxRisk is a static declaration the Scope Guard snapshots: a tool that
// can reach this shape at all must declare it, and the risk classifier that
// could raise it per-param lives in a file this package does not own.
type FilterTool struct {
	http   *http.Client
	budget int
}

// NewFilter returns the filter-level probe.
func NewFilter() *FilterTool {
	return &FilterTool{http: &http.Client{
		Timeout:       8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, budget: filterBudget}
}

func (t *FilterTool) Name() string              { return "nosqlfilter" }
func (t *FilterTool) Category() action.Category { return action.CategoryExploit }
func (t *FilterTool) MaxRisk() action.RiskLevel { return action.RiskHigh }

// NeedsApproval is unconditional. There is no read-only shape of asking a
// client's database to evaluate a caller-written predicate over a whole
// collection, so there is no parameter set that should run unattended.
func (t *FilterTool) NeedsApproval(map[string]string) bool { return true }

const (
	// Per site: 2 baselines + 1 probe + 1 confirmation per operator = 8.
	filterBudget    = 120
	filterBudgetMax = 400
)

// filterOperators are the operators that live at the FILTER level rather than
// inside one field's predicate.
//
// Each carries its OWN pair of values: one that must make the predicate TRUE and
// one that must make it FALSE. Both legs matter.
//
//   - trueValue is also what the benign-key CONTROL sends, so the control and
//     the probe differ only in the KEY. The first version of this adapter used
//     one shared control value ("return true") for every operator while $expr
//     probed with `{"$eq":[1,1]}`, so the two legs differed in CONTENT — braces,
//     colons and brackets — and any validator that rejects braces produced a
//     High on an application that had rejected the payload.
//   - falseValue is the confirmation. A key that genuinely reaches the filter
//     behaves like a PREDICATE: the true value selects records and the false
//     value selects none, which reads like the baseline. A WAF that refuses the
//     $-prefixed key answers both identically, so it never confirms — which is
//     how a 403 stopped being evidence of server-side JavaScript execution.
var filterOperators = []struct {
	key        string
	trueValue  string
	falseValue string
	label      string
}{
	{"$where", "return true", "return false", "$where (server-side JavaScript)"},
	{"$expr", `{"$eq":[1,1]}`, `{"$eq":[1,2]}`, "$expr"},
}

func (t *FilterTool) Execute(ctx context.Context, a action.Action) (action.Result, error) {
	res := action.Result{ActionID: a.ID, Tool: t.Name(), StartedAt: time.Now().UTC()}

	budget := t.budget
	if v, err := strconv.Atoi(strings.TrimSpace(a.Params["max_requests"])); err == nil && v > 0 {
		budget = min(v, filterBudgetMax)
	}
	cl := &client{http: t.http, budget: budget}

	sites, note := discover(ctx, cl, normalizeURL(a.Target), a.Params)
	if len(sites) == 0 {
		return res.NothingToTest("%s", note), nil
	}

	var notes []string
	for i := range sites {
		if cl.exhausted() {
			notes = append(notes, "  request budget exhausted before "+sites[i].endpoint)
			break
		}
		fs, ns := t.probeFilterOperators(ctx, cl, sites[i], a.ID, len(res.Findings)+1)
		res.Findings = append(res.Findings, fs...)
		notes = append(notes, ns...)
	}

	res.Success = true
	res.Output = fmt.Sprintf("%s: %s; %d site(s) probed in %d request(s), %d filter-level issue(s)",
		a.Target, note, len(sites), cl.spent, len(res.Findings))
	if len(notes) > 0 {
		res.Output += "\n" + strings.Join(notes, "\n")
	}
	res.FinishedAt = time.Now().UTC()
	return res, nil
}

// probeFilterOperators runs the per-operator differential against one site.
//
// Per operator, four observations and all four have to agree:
//
//	base    {<benign key>: trueValue}   the operator's own value, non-operator key
//	base'   {<other key>:  trueValue}   the determinism check
//	probe   {<$key>:       trueValue}   must DIFFER from base, and must not be a
//	                                    status the baseline never returned
//	confirm {<$key>:       falseValue}  must read like the BASE and differ from
//	                                    the probe — the predicate's false side
func (t *FilterTool) probeFilterOperators(ctx context.Context, cl *client, s site, aID string, n int) ([]state.Finding, []string) {
	var fs []state.Finding
	var notes []string

	for _, fo := range filterOperators {
		if cl.exhausted() {
			notes = append(notes, "  request budget exhausted before "+s.endpoint+" "+fo.key)
			break
		}
		tok, tok2 := token(), token()
		ctlKey := "tytoctl" + tok
		sent := []string{tok, tok2}

		base, err := cl.do(ctx, s, probeSpec{isolate: true, extra: map[string]string{ctlKey: fo.trueValue}})
		if err != nil {
			notes = append(notes, "  "+s.endpoint+" ["+fo.key+"]: "+err.Error())
			break
		}
		base2, err := cl.do(ctx, s, probeSpec{isolate: true,
			extra: map[string]string{"tytoctl" + tok2: fo.trueValue}})
		if err != nil {
			notes = append(notes, "  "+s.endpoint+" ["+fo.key+"]: "+err.Error())
			break
		}
		if base.sig(sent) != base2.sig(sent) {
			notes = append(notes, "  "+s.endpoint+" ["+fo.key+"]: response not deterministic for "+
				"two different benign extra keys carrying the same value, so a differential cannot "+
				"be attributed to the key; skipped")
			continue
		}

		probe, err := cl.do(ctx, s, probeSpec{isolate: true, extra: map[string]string{fo.key: fo.trueValue}})
		if err != nil {
			notes = append(notes, "  "+s.endpoint+" ["+fo.key+"]: "+err.Error())
			break
		}
		if probe.sig(sent) == base.sig(sent) {
			continue // the dollar-prefixed key changed nothing
		}
		// DIRECTION. A status the baseline never returned is a REFUSAL of the
		// key, which is what a policy layer or a request validator does. It was
		// previously reported as a Critical "server-side JavaScript execution"
		// whose only evidence was a 403.
		if newRejection(base.code, probe.code) {
			notes = append(notes, fmt.Sprintf("  %s [%s]: the key was REFUSED with HTTP %d where "+
				"the benign-key baseline answered HTTP %d (%s). A layer that rejects $-prefixed "+
				"keys is a control, not a vulnerability; abandoned", s.endpoint, fo.key, probe.code,
				base.code, strings.TrimSpace(probe.excerpt())))
			continue
		}

		// CONFIRMATION: the false side of the same predicate. Without this, "the
		// response changed under a $-prefixed key" is all the evidence there is,
		// and that is equally true of a key being blocked, stripped or logged.
		confirm, err := cl.do(ctx, s, probeSpec{isolate: true,
			extra: map[string]string{fo.key: fo.falseValue}})
		if err != nil {
			notes = append(notes, "  "+s.endpoint+" ["+fo.key+"]: "+err.Error())
			break
		}
		if confirm.sig(sent) != base.sig(sent) || confirm.sig(sent) == probe.sig(sent) {
			notes = append(notes, fmt.Sprintf("  %s [%s]: the response changed under the key, but "+
				"the FALSE side of the same predicate (%s) did not read like the no-match baseline "+
				"(HTTP %d vs HTTP %d), so the key was not shown to be EVALUATED — it may be "+
				"blocked, stripped or merely accepted and ignored. No finding: a %s claim needs the "+
				"predicate to answer both ways", s.endpoint, fo.key, fo.falseValue, confirm.code,
				base.code, fo.key))
			continue
		}

		sev, cvss := state.SeverityHigh, opCVSS
		impact := "a caller injects a condition into the query filter itself, outside any field " +
			"the application exposes"
		if fo.key == "$where" {
			sev, cvss = state.SeverityCritical, bypassCVSS
			impact = "the argument of $where is evaluated as server-side JavaScript by the " +
				"database, so a caller who reaches it controls a predicate the database runs — " +
				"which is both an authorization bypass and, because the predicate runs " +
				"unindexed over the whole collection, a denial-of-service primitive"
		}
		fs = append(fs, state.Finding{
			ID:       fmt.Sprintf("NOSQLF-%s-%d", aID, n+len(fs)),
			Title:    "Filter-level NoSQL operator injection (" + fo.label + ") at " + s.endpoint,
			Severity: sev,
			Target:   s.endpoint,
			Param:    fo.key,
			Description: fmt.Sprintf(
				"%s merges caller-supplied keys straight into the query filter. The key %q carrying "+
					"%q changed the response, while the SAME value under a non-operator key (%s) "+
					"returned the baseline response and two different non-operator keys returned "+
					"identical responses — so the legs differ only in the KEY, not in content. The "+
					"probe was not refused (HTTP %d against the baseline's HTTP %d), and the FALSE "+
					"side of the same predicate (%q) read exactly like the no-match baseline, which "+
					"is what distinguishes a key that is EVALUATED from one that is blocked, "+
					"stripped or ignored. The application's own parameters were omitted on purpose: "+
					"a filter-level operator is ANDed with the rest of the filter, so a deliberately "+
					"non-matching value beside it would mask the class. What this does NOT show is "+
					"a sandbox escape or command execution — the demonstrated primitive is a "+
					"caller-written predicate the database evaluates.",
				s.endpoint, fo.key, fo.trueValue, ctlKey, probe.code, base.code, fo.falseValue),
			Evidence: fmt.Sprintf(
				"baseline (same value, benign non-operator key)\n  %s\n  %s\n\nprobe (%s, predicate TRUE)\n  %s\n  %s\n\nconfirmation (%s, predicate FALSE — reads as the no-match side)\n  %s\n  %s",
				base.desc, base.excerpt(), fo.key, probe.desc, probe.excerpt(),
				fo.key, confirm.desc, confirm.excerpt()),
			Repro:     probe.desc,
			Impact:    impact,
			Tool:      t.Name(),
			Validated: true,
			CVSS:      cvss,
			FoundAt:   time.Now().UTC(),
		})
	}
	return fs, notes
}
