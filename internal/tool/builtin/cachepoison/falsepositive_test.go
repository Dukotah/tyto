package cachepoison

import (
	"net/http"
	"strings"
	"testing"

	"github.com/dukotah/tyto/internal/state"
)

// THE AUDIT'S NEGATIVE TARGET, rebuilt as a test.
//
// /pub/notice is an explicitly PUBLIC page: there is no login anywhere in this
// application, nothing on the page belongs to anybody, and the ONLY thing that
// differs between a request carrying the target's own session cookie and one
// that does not is a per-session CSRF token. The edge still caches by extension
// and the router still matches by prefix, so that cookie-differential token IS
// replayed to an anonymous caller — the mechanism is real and worth a sentence.
//
// What must never happen is the claim the audit reproduced against exactly this
// shape: a HIGH finding titled "authenticated response served to an anonymous
// client" whose Impact says the caller receives "whatever authenticated user
// most recently warmed it: session-bearing HTML, personal data". Nobody is
// authenticated here, because nothing in this application can authenticate, and
// the credential the adapter used is one IT asked the target for. Real targets
// are full of this shape — a CSRF nonce, a theme or locale echo, an A/B bucket,
// a session-scoped request id — and none of them is a cross-user disclosure of
// personal data.
const noticeCSRF = "csrf_a91f0c2b77"

const noticeBody = `<!doctype html><html><head><title>Service notice</title></head><body>
<h1>Scheduled maintenance</h1>
<p>Our ordering system will be unavailable on the first Sunday of next month
between 02:00 and 05:00 while we replace a switch in the main rack. No action is
needed from you and nothing you have saved will be affected. Collections and
deliveries run to the normal timetable throughout the window.</p>
<p>This notice is public. There is no customer login on this site and this page
is the same page for every visitor.</p>
<form method="post" action="/pub/subscribe"><input name="email">
`

// notices is an application with NO authentication of any kind. It hands out a
// session on first contact (every framework does) and puts a per-session CSRF
// token into the one form on its public notice page.
func notices(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/":
		http.SetCookie(w, &http.Cookie{Name: "sess", Value: "qp81-nf20", Path: "/"})
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<h1>Notices</h1><a href="/pub/notice">service notice</a>`))
	case strings.HasPrefix(r.URL.Path, "/pub/notice"):
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Cache-Control", "private, no-store")
		body := noticeBody
		if c, err := r.Cookie("sess"); err == nil && c.Value != "" {
			// the only cookie-differential content on the page
			body += `<input type="hidden" name="_csrf" value="` + noticeCSRF + `">`
		}
		_, _ = w.Write([]byte(body + "</form></body></html>"))
	default:
		http.NotFound(w, r)
	}
}

func TestPublicPageWithASelfIssuedSessionIsNotCalledAuthenticated(t *testing.T) {
	res := run(t, &front{app: notices, keyQuery: true, storeByPath: extRule}, nil)

	for _, f := range res.Findings {
		if f.Severity == state.SeverityHigh {
			t.Errorf("a per-session token on a page with no login is not a HIGH: %q\n%s",
				f.Title, f.Description)
		}
		text := strings.ToLower(f.Title + "\n" + f.Description + "\n" + f.Impact + "\n" + f.Evidence)
		for _, lie := range []string{"authenticated", "personal data", "another user", "victim"} {
			if strings.Contains(text, lie) {
				t.Errorf("no credential was supplied by the operator and nothing here can log in, "+
					"so the finding must not say %q. Finding %q:\n%s\n%s",
					lie, f.Title, f.Description, f.Impact)
			}
		}
		if !strings.Contains(strings.ToLower(f.Description), "no logged-in session") {
			t.Errorf("a finding built on a credential the adapter asked the target for must say so "+
				"in its description. Finding %q:\n%s", f.Title, f.Description)
		}
	}
	// ...and the mechanism must still be reported, honestly, so that this is not
	// a fix by deletion.
	if len(res.Findings) != 1 {
		t.Fatalf("want exactly 1 honest finding about a per-session response in a public cache, got %d:%s",
			len(res.Findings), titles(res))
	}
	if !strings.Contains(res.Findings[0].Evidence, noticeCSRF) {
		t.Errorf("the finding must quote the token it actually saw replayed:\n%s", res.Findings[0].Evidence)
	}
}
