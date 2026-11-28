package evidence

import (
	"net/url"
	"sort"
	"strings"
)

// DefaultPerFinding is how many captured exchanges are kept per finding.
const DefaultPerFinding = 3

// Claim describes one finding that wants proof: the key to bind evidence under,
// the URL the finding is about, and the finding's own text (title, description,
// evidence, repro) used to recognize which request produced it.
type Claim struct {
	Key    string
	Target string
	Text   string
}

// Bind picks, for each claim, the captured exchanges that best prove it, binds
// them, and discards everything else captured by the action.
//
// A tool often sends hundreds of requests and raises a handful of findings, so
// binding "everything the tool sent" to each finding would bury the proof. Each
// captured record is scored against the claim:
//
//	4  the request URL is exactly the finding's target
//	3  same host+path as the target, and the finding's text quotes the request's
//	   query (the payload that triggered it)
//	2  the finding's text names the request's path
//	1  same host+path as the target (e.g. the baseline request)
//
// Only records in the best-scoring tier are bound, up to perFinding. If nothing
// scores — the tool reported against a different URL form — and the action sent
// no more than perFinding requests in total, all of them are bound: with that
// few requests, they are the proof.
func Bind(s Store, captured []string, claims []Claim, perFinding int) {
	if s == nil || len(captured) == 0 {
		return
	}
	if perFinding <= 0 {
		perFinding = DefaultPerFinding
	}
	recs := make([]Record, 0, len(captured))
	for _, id := range captured {
		if rec, ok := s.Get(id); ok {
			recs = append(recs, rec)
		}
	}
	for _, c := range claims {
		type scored struct {
			id    string
			score int
			order int
		}
		var cands []scored
		for i, rec := range recs {
			if sc := score(rec, c); sc > 0 {
				cands = append(cands, scored{rec.EvidenceID, sc, i})
			}
		}
		if len(cands) == 0 && len(recs) <= perFinding {
			for i, rec := range recs {
				cands = append(cands, scored{rec.EvidenceID, 1, i})
			}
		}
		sort.SliceStable(cands, func(i, j int) bool {
			if cands[i].score != cands[j].score {
				return cands[i].score > cands[j].score
			}
			return cands[i].order < cands[j].order
		})
		// Keep only the best tier. When the exact request is known, a neighbouring
		// request that merely shares its path (a baseline, another probe) is noise
		// next to it, not additional proof.
		if len(cands) > 0 {
			best, n := cands[0].score, 0
			for n < len(cands) && cands[n].score == best {
				n++
			}
			cands = cands[:n]
		}
		if len(cands) > perFinding {
			cands = cands[:perFinding]
		}
		for _, cd := range cands {
			s.Associate(c.Key, cd.id)
		}
	}
	s.Discard(captured...)
}

func score(rec Record, c Claim) int {
	if rec.URL == c.Target {
		return 4
	}
	ru, err := url.Parse(rec.URL)
	if err != nil {
		return 0
	}
	samePlace := false
	if tu, err := url.Parse(c.Target); err == nil && tu.Host != "" {
		samePlace = strings.EqualFold(tu.Host, ru.Host) && trimSlash(tu.Path) == trimSlash(ru.Path)
	}
	text := strings.ToLower(c.Text)
	if samePlace && ru.RawQuery != "" && quotesQuery(text, ru) {
		return 3
	}
	if p := trimSlash(ru.Path); len(p) > 1 && namesPath(text, strings.ToLower(p)) {
		return 2
	}
	if samePlace {
		return 1
	}
	return 0
}

// quotesQuery reports whether the finding text contains one of the request's
// query values (a payload), in raw or decoded form. Short values are ignored:
// "1" or "id" would match almost any text.
func quotesQuery(text string, u *url.URL) bool {
	for _, vals := range u.Query() {
		for _, v := range vals {
			if len(v) >= 4 && strings.Contains(text, strings.ToLower(v)) {
				return true
			}
		}
	}
	return len(u.RawQuery) >= 6 && strings.Contains(text, strings.ToLower(u.RawQuery))
}

// namesPath reports whether text mentions path as a whole path, not as a
// fragment of a longer one: "/.git" must not match inside "/.git/config", nor
// "/config" inside it.
func namesPath(text, path string) bool {
	for from := 0; ; {
		i := strings.Index(text[from:], path)
		if i < 0 {
			return false
		}
		start, end := from+i, from+i+len(path)
		beforeOK := start == 0 || !isPathByte(text[start-1])
		afterOK := end == len(text) || !isPathByte(text[end])
		if beforeOK && afterOK {
			return true
		}
		from = start + 1
	}
}

func isPathByte(c byte) bool {
	return c == '/' || c == '.' || c == '-' || c == '_' || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

func trimSlash(p string) string { return strings.TrimRight(p, "/") }
