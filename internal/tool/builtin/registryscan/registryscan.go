// Package registryscan proves exposure of a Docker Registry HTTP API v2
// endpoint and mines what that exposure gives away. It walks the standard
// read-only route — /v2/ for the API, /v2/_catalog for the repositories,
// /v2/<repo>/tags/list for the tags, the manifest for the layer digests, and
// finally the layer blobs themselves — and regex-scans the layer and manifest
// bodies for build-time credentials with secretscan's pattern table.
//
// Why a registry is worth a whole adapter: an image layer is the one place a
// secret survives after the developer "removed" it. A Dockerfile that does
// `ENV DB_PASSWORD=...` or `COPY .env .` writes that value into an immutable
// layer, and a later `RUN rm` layer does not delete it. Anyone who can pull the
// image can read it back out, which is why an anonymous /v2/ is not a cosmetic
// finding.
//
// Read-only by construction. Every request this package can build is a GET:
// there is no push path, no PUT/PATCH/DELETE, no /v2/<repo>/blobs/uploads/
// code, and no credential guessing. A registry that answers 401 with a
// Www-Authenticate challenge is reported as correctly configured in
// Result.Output and nothing is emitted, because "I was refused" is a statement
// about the probe, not about the target.
//
// On secret evidence: secretscan's own findings carry a redacted snippet,
// because the operator can re-fetch a web page in one request. Here the claim
// is narrower and harder — THIS variable leaked in THIS layer of THIS tag — and
// the client cannot act on it without the variable and the digest, so the
// matched line is quoted (bounded) alongside the repo, tag and digest, the way
// trivy and trufflehog report the same class. Nothing is ever used against a
// third party to see whether it still works.
package registryscan

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/dukotah/tyto/internal/action"
	"github.com/dukotah/tyto/internal/evidence"
	"github.com/dukotah/tyto/internal/state"
	"github.com/dukotah/tyto/internal/tool/builtin/secretscan"
)

const (
	// maxBlob caps a single layer read. Layers are routinely hundreds of
	// megabytes; the leaked-credential class lives in the image config and the
	// small text layers, so 256KiB is the honest budget and the finding says
	// so.
	maxBlob = 256 << 10
	// maxJSON caps a manifest / catalog / tag-list read.
	maxJSON = 256 << 10
	// Fan-out bounds. A registry with ten thousand repositories must not turn
	// one action into ten thousand requests.
	maxRepos      = 10
	maxTagsPerRpo = 3
	maxBlobs      = 8
	// evidenceCap bounds quoted response text in a Finding.
	evidenceCap = 1200
	// lineCap bounds a quoted matching line.
	lineCap = 240
	// maxSecretFindings bounds the secret findings one action emits.
	maxSecretFindings = 12
)

// zeroDigest is a well-formed but impossible digest: the sha256 of nothing is
// not 64 zeros, so no real blob can ever have this name. A correctly behaving
// registry answers 404 with a BLOB_UNKNOWN error. An endpoint that answers 200
// is serving blob content for an ARBITRARY digest, which is both a finding in
// its own right and the only way to reach layer content on a registry that
// does not expose manifests.
const zeroDigest = "sha256:" + "0000000000000000000000000000000000000000000000000000000000000000"

// manifestAccept is the Accept header a `docker pull` sends; without it many
// registries return the schema1 form or a 404.
const manifestAccept = "application/vnd.oci.image.manifest.v1+json, " +
	"application/vnd.docker.distribution.manifest.v2+json, " +
	"application/vnd.docker.distribution.manifest.list.v2+json, " +
	"application/vnd.oci.image.index.v1+json, " +
	"application/vnd.docker.distribution.manifest.v1+prettyjws"

// Tool implements the registry walk.
type Tool struct{ http *http.Client }

// New returns a registryscan Tool. TLS verification is skipped because private
// registries are commonly fronted by an internal CA; transport trust is
// tlscheck's subject.
func New() *Tool {
	return &Tool{http: &http.Client{
		Timeout: 12 * time.Second,
		// The configured transport is wrapped so the process-wide evidence
		// recorder still archives every exchange and binds it to this tool's
		// findings; a client with a bare custom Transport bypasses the
		// recorder and its findings are reported unproven.
		Transport: &evidence.Recorded{Base: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // see New's doc comment
		}},
	}}
}

func (t *Tool) Name() string              { return "registryscan" }
func (t *Tool) Category() action.Category { return action.CategoryScan }
func (t *Tool) MaxRisk() action.RiskLevel { return action.RiskLow }

type catalogDoc struct {
	Repositories []string `json:"repositories"`
}

type tagsDoc struct {
	Name string   `json:"name"`
	Tags []string `json:"tags"`
}

// manifestDoc covers the OCI/schema2 shape and the schema1 shape at once, so a
// single decode handles whatever the registry chose to serve.
type manifestDoc struct {
	SchemaVersion int `json:"schemaVersion"`
	Config        struct {
		Digest string `json:"digest"`
	} `json:"config"`
	Layers []struct {
		Digest string `json:"digest"`
	} `json:"layers"`
	FSLayers []struct {
		BlobSum string `json:"blobSum"`
	} `json:"fsLayers"`
	History []struct {
		V1Compatibility string `json:"v1Compatibility"`
	} `json:"history"`
}

// digests returns the config and layer digests named by the manifest, in the
// order worth reading: the config blob first, because the image's ENV lives
// there.
func (m manifestDoc) digests() []string {
	var out []string
	seen := map[string]bool{}
	add := func(d string) {
		if d == "" || seen[d] {
			return
		}
		seen[d] = true
		out = append(out, d)
	}
	add(m.Config.Digest)
	for _, l := range m.Layers {
		add(l.Digest)
	}
	for _, l := range m.FSLayers {
		add(l.BlobSum)
	}
	return out
}

// Execute walks the registry and reports what it directly observed.
func (t *Tool) Execute(ctx context.Context, a action.Action) (action.Result, error) {
	res := action.Result{ActionID: a.ID, Tool: t.Name(), StartedAt: time.Now().UTC()}
	base := normalizeURL(a.Target)
	var log []string
	var findings []state.Finding

	// 1. Is there a registry here at all, and does it demand a token?
	v2Body, v2Status, v2Chal, err := t.get(ctx, base+"/v2/", "")
	if err != nil {
		res.Success = true
		res.Output = fmt.Sprintf("%s/v2/: unreachable (%v); no registry API here", base, err)
		res.FinishedAt = time.Now().UTC()
		return res, nil
	}
	switch {
	case v2Status == http.StatusUnauthorized || v2Chal != "":
		log = append(log, fmt.Sprintf("%s/v2/: HTTP %d with Www-Authenticate %q — the registry requires a token, as it should", base, v2Status, v2Chal))
		res.Success = true
		res.Output = strings.Join(log, "\n") + "\n0 finding(s)"
		res.FinishedAt = time.Now().UTC()
		return res, nil
	case v2Status != http.StatusOK:
		log = append(log, fmt.Sprintf("%s/v2/: HTTP %d — no Docker Registry v2 API at this path", base, v2Status))
		res.Success = true
		res.Output = strings.Join(log, "\n") + "\n0 finding(s)"
		res.FinishedAt = time.Now().UTC()
		return res, nil
	}
	log = append(log, fmt.Sprintf("%s/v2/: HTTP 200 with NO authentication challenge", base))

	// 2. The catalog. /v2/ answering 200 anonymously is the exposure; the
	// catalog is the proof of what that exposure discloses, so the finding is
	// only emitted once we know what we can actually read.
	catBody, catStatus, _, _ := t.get(ctx, base+"/v2/_catalog", "")
	var cat catalogDoc
	if catStatus == http.StatusOK {
		_ = json.Unmarshal([]byte(catBody), &cat)
	}
	log = append(log, fmt.Sprintf("%s/v2/_catalog: HTTP %d, %d repositor(ies)", base, catStatus, len(cat.Repositories)))

	if catStatus == http.StatusOK && len(cat.Repositories) > 0 {
		findings = append(findings, state.Finding{
			ID:       fmt.Sprintf("REG-OPEN-%s", a.ID),
			Title:    "Container registry serves its repository catalog without authentication",
			Severity: state.SeverityHigh,
			Target:   base + "/v2/_catalog",
			Description: fmt.Sprintf("A GET to %s/v2/ returned HTTP 200 with no Www-Authenticate challenge, and %s/v2/_catalog then returned the full repository list (%d: %s). "+
				"The registry is therefore readable by any unauthenticated caller who can reach the port, which means every tag and every image layer it holds can be pulled and unpacked offline.",
				base, base, len(cat.Repositories), strings.Join(clip(cat.Repositories, maxRepos), ", ")),
			Evidence:  "GET /v2/ → 200 " + truncate(strings.TrimSpace(v2Body), 200) + "\nGET /v2/_catalog → 200\n" + truncate(catBody, evidenceCap),
			Repro:     fmt.Sprintf("curl -sk %s/v2/_catalog   # no credentials", base),
			Impact:    "An attacker pulls the private images, unpacks the layers offline and reads whatever the build baked in: .env files, cloud credentials, signing keys, source code and internal hostnames. It also reveals the exact image versions running in production, turning generic CVE research into a targeted exploit list.",
			Tool:      t.Name(),
			Validated: true,
		})
	} else if catStatus == http.StatusOK {
		log = append(log, "the catalog is readable but empty; nothing to mine")
	}

	// 3. Walk repositories → tags → manifests → blobs, mining as we go.
	blobBudget := maxBlobs
	secretsFound := 0
	for _, repo := range clip(cat.Repositories, maxRepos) {
		if blobBudget <= 0 || secretsFound >= maxSecretFindings {
			break
		}
		tagBody, tagStatus, _, _ := t.get(ctx, base+"/v2/"+repo+"/tags/list", "")
		var tags tagsDoc
		if tagStatus == http.StatusOK {
			_ = json.Unmarshal([]byte(tagBody), &tags)
		}
		log = append(log, fmt.Sprintf("%s/v2/%s/tags/list: HTTP %d, tags %v", base, repo, tagStatus, tags.Tags))

		for _, tag := range clip(tags.Tags, maxTagsPerRpo) {
			if blobBudget <= 0 || secretsFound >= maxSecretFindings {
				break
			}
			manBody, manStatus, _, _ := t.get(ctx, base+"/v2/"+repo+"/manifests/"+tag, manifestAccept)
			var man manifestDoc
			if manStatus == http.StatusOK {
				_ = json.Unmarshal([]byte(manBody), &man)
			}
			digests := man.digests()
			log = append(log, fmt.Sprintf("%s/v2/%s/manifests/%s: HTTP %d, %d digest(s)", base, repo, tag, manStatus, len(digests)))

			// A schema1 manifest embeds the image history, ENV lines included,
			// so it is mined directly rather than only followed.
			if manStatus == http.StatusOK && len(man.History) > 0 {
				findings = append(findings, t.mine(a.ID, base, repo, tag, "manifest history", manBody, &secretsFound)...)
			}

			if len(digests) == 0 {
				// No manifest to follow. Probe the blob endpoint with an
				// impossible digest: a correct registry 404s, and anything else
				// is serving content for a digest it was never asked about.
				digests = []string{zeroDigest}
			}
			for _, d := range digests {
				if blobBudget <= 0 || secretsFound >= maxSecretFindings {
					break
				}
				blobBudget--
				blob, status, _, err := t.get(ctx, base+"/v2/"+repo+"/blobs/"+d, "")
				if err != nil || status != http.StatusOK {
					log = append(log, fmt.Sprintf("%s/v2/%s/blobs/%s: HTTP %d", base, repo, shortDigest(d), status))
					continue
				}
				log = append(log, fmt.Sprintf("%s/v2/%s/blobs/%s: HTTP 200, %d bytes read (cap %d)", base, repo, shortDigest(d), len(blob), maxBlob))
				if d == zeroDigest {
					findings = append(findings, state.Finding{
						ID:       fmt.Sprintf("REG-ANYBLOB-%s", a.ID),
						Title:    "Container registry returns blob content for an arbitrary digest",
						Severity: state.SeverityMedium,
						Target:   base + "/v2/" + repo + "/blobs/",
						Description: fmt.Sprintf("A GET for %s/v2/%s/blobs/%s returned HTTP 200 and %d bytes of content. That digest is 64 zero bytes, which no real blob can have: "+
							"a conforming registry answers 404 BLOB_UNKNOWN. This endpoint therefore serves layer content without matching the requested digest, so an unauthenticated caller can read image layers without first obtaining a manifest.",
							base, repo, shortDigest(d), len(blob)),
						Evidence:  fmt.Sprintf("GET /v2/%s/blobs/%s → 200\n%s", repo, zeroDigest, truncate(blob, evidenceCap)),
						Repro:     fmt.Sprintf("curl -sk %s/v2/%s/blobs/%s", base, repo, zeroDigest),
						Impact:    "Layer content, and any credential baked into it, is readable without knowing a single digest — the attacker does not even need the manifest. It also indicates the endpoint is not a conforming registry, so other digest-addressed guarantees it appears to offer cannot be relied on.",
						Tool:      t.Name(),
						Validated: true,
					})
				}
				findings = append(findings, t.mine(a.ID, base, repo, tag, "layer "+shortDigest(d), blob, &secretsFound)...)
			}
		}
	}

	res.Success = true
	res.Findings = findings
	res.Output = strings.Join(log, "\n") + fmt.Sprintf("\n%d finding(s)", len(findings))
	res.FinishedAt = time.Now().UTC()
	return res, nil
}

// mine runs secretscan's pattern table over one blob or manifest body and turns
// each hit into a finding that names where it came from. count is the shared
// per-action budget.
func (t *Tool) mine(actionID, base, repo, tag, where, body string, count *int) []state.Finding {
	var out []state.Finding
	for _, h := range secretscan.MineText(body) {
		if *count >= maxSecretFindings {
			break
		}
		*count++
		line := quoteLine(body, h.Match)
		out = append(out, state.Finding{
			ID:    fmt.Sprintf("REG-LAYERSECRET-%s-%d", actionID, *count),
			Title: fmt.Sprintf("Build-time secret baked into a container image layer (%s)", h.Pattern),
			// secretscan's own ranking already demotes a generic keyword match
			// that no validator or entropy test backed. A confirmed one is
			// raised to high here and only here, because a layer is immutable:
			// unlike a secret served from a page, it cannot be un-published.
			Severity: layerSeverity(h),
			Target:   fmt.Sprintf("%s/v2/%s/blobs/", base, repo),
			Description: fmt.Sprintf("%s was found inside %s of the image %s:%s, pulled anonymously from the registry at %s. "+
				"Image layers are immutable: a value written by an ENV or COPY instruction stays readable to anyone who can pull the image, even if a later layer deletes the file. Confirmation: %s.",
				h.Title, where, repo, tag, base, h.Confirmation),
			Evidence: fmt.Sprintf("repository: %s\ntag: %s\nsource: %s\ndetector: %s\nredacted: %s\nmatched line (as served, truncated):\n%s",
				repo, tag, where, h.Pattern, h.Redacted, line),
			Repro: fmt.Sprintf("curl -sk %s/v2/%s/manifests/%s && curl -sk %s/v2/%s/blobs/<digest> | grep -i -m1 %q",
				base, repo, tag, base, repo, firstWord(h.Match)),
			Impact:    "The credential is recoverable by anyone who can pull the image, and because it was committed to a layer it must be treated as disclosed from the moment it was pushed. Rotation is the only remedy; rebuilding the image without it does not retract the layer that already shipped.",
			Param:     firstWord(h.Match),
			Tool:      t.Name(),
			Validated: true,
		})
	}
	return out
}

// layerSeverity raises a confirmed hit to high — an image layer cannot be
// retracted, so a confirmed credential in one is disclosed permanently — and
// otherwise keeps secretscan's own confirmation-ranked severity.
func layerSeverity(h secretscan.Hit) state.Severity {
	if h.Confirmed {
		return state.SeverityHigh
	}
	return h.Severity
}

// quoteLine returns the single line of body containing match, bounded.
func quoteLine(body, match string) string {
	i := strings.Index(body, match)
	if i < 0 {
		return truncate(match, lineCap)
	}
	start := strings.LastIndexByte(body[:i], '\n') + 1
	end := strings.IndexByte(body[i:], '\n')
	if end < 0 {
		end = len(body)
	} else {
		end += i
	}
	return truncate(strings.TrimSpace(body[start:end]), lineCap)
}

// firstWord is the variable/key side of a match — "NORTHWIND_DB_PASSWORD" out
// of "PASSWORD=hunter2" — used as the finding's Param so two leaked variables
// in one layer are two findings.
func firstWord(match string) string {
	for i, r := range match {
		if r == '=' || r == ':' {
			return strings.TrimSpace(match[:i])
		}
	}
	if len(match) > 40 {
		return match[:40]
	}
	return match
}

func shortDigest(d string) string {
	if len(d) > 19 {
		return d[:19] + "…"
	}
	return d
}

func clip[T any](s []T, n int) []T {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…[truncated]"
}

// get issues a bounded GET and returns the body, status and any
// Www-Authenticate challenge. It is the only request builder here and hardcodes
// http.MethodGet, so there is no code path that could push to a registry.
func (t *Tool) get(ctx context.Context, url, accept string) (string, int, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", 0, "", err
	}
	req.Header.Set("User-Agent", "tyto-registryscan")
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := t.http.Do(req)
	if err != nil {
		return "", 0, "", err
	}
	defer resp.Body.Close()
	limit := int64(maxJSON)
	if strings.Contains(url, "/blobs/") {
		limit = maxBlob
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return "", resp.StatusCode, resp.Header.Get("Www-Authenticate"), err
	}
	return string(b), resp.StatusCode, resp.Header.Get("Www-Authenticate"), nil
}

// normalizeURL turns a bare host[:port] into a URL, defaulting to https for the
// ports a registry is usually published on.
func normalizeURL(target string) string {
	t := strings.TrimSuffix(strings.TrimSpace(target), "/")
	t = strings.TrimSuffix(t, "/v2")
	if strings.Contains(t, "://") {
		return t
	}
	for _, p := range []string{":443", ":5443", ":8443"} {
		if strings.HasSuffix(t, p) {
			return "https://" + t
		}
	}
	return "http://" + t
}
