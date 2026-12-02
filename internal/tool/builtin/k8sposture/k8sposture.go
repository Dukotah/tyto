// Package k8sposture fingerprints a Kubernetes API server and proves two
// things about it with GET requests only: whether it answers a read an
// ANONYMOUS caller should never get (the pod inventory), and, when it does,
// whether any workload it returns is configured in a way that makes a
// container escape trivial — privileged:true, hostPID/hostIPC/hostNetwork, a
// hostPath mount of the node filesystem, a dangerous added capability, or a
// mounted service-account token.
//
// Read-only by construction, not by permission. Every request this package can
// issue is a GET: there is no code path here that builds a POST, PATCH, PUT or
// DELETE against a cluster, no kubectl shell-out, and no exec/attach/portforward
// subresource, so no amount of planner instruction can turn it into a write.
// The Scope Guard has already authorized the target before Execute runs; this
// adapter declares scan/low and leaves gating entirely to the guard.
//
// Every finding is directly observed in a response this tool received, so each
// is Validated. When the cluster behaves correctly — anonymous reads refused —
// that is NOT a finding: it goes in Result.Output, because a finding is a
// statement about the target's exposure, not about how the probe went.
package k8sposture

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
)

const (
	// maxBody caps every response we read. An apiserver pod listing on a large
	// cluster is unbounded; we only need enough to prove the exposure.
	maxBody = 256 << 10
	// evidenceCap bounds what lands in a Finding so one object cannot push a
	// megabyte of untrusted JSON into the report.
	evidenceCap = 2000
	// maxPodFindings bounds how many misconfigured workloads we report
	// individually; a cluster where every pod is privileged needs one page, not
	// five hundred findings.
	maxPodFindings = 10
)

// anonReadPaths are the unauthenticated GETs a correctly configured apiserver
// refuses. Order matters only for the output log.
var anonReadPaths = []string{
	"/api/v1/pods",
	"/api/v1/namespaces/default/pods",
}

// Tool probes a kube-apiserver for anonymous read access and unsafe pod specs.
type Tool struct{ http *http.Client }

// New returns a k8sposture Tool. TLS verification is skipped because a
// kube-apiserver serves a cluster-CA certificate that no public root signs;
// transport trust is tlscheck's subject, not this adapter's, and skipping it
// here only decides whether we get to READ the endpoint.
func New() *Tool {
	return &Tool{http: &http.Client{
		Timeout: 10 * time.Second,
		// The configured transport is wrapped so the process-wide evidence
		// recorder still archives every exchange and binds it to this tool's
		// findings; a client with a bare custom Transport bypasses the
		// recorder and its findings are reported unproven.
		Transport: &evidence.Recorded{Base: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // see New's doc comment
		}},
	}}
}

func (t *Tool) Name() string              { return "k8sposture" }
func (t *Tool) Category() action.Category { return action.CategoryScan }
func (t *Tool) MaxRisk() action.RiskLevel { return action.RiskLow }

// versionDoc is the subset of /version that identifies a kube-apiserver.
type versionDoc struct {
	Major      string `json:"major"`
	Minor      string `json:"minor"`
	GitVersion string `json:"gitVersion"`
	Platform   string `json:"platform"`
}

func (v versionDoc) looksLikeKube() bool {
	if strings.HasPrefix(v.GitVersion, "v1.") || strings.HasPrefix(v.GitVersion, "v2.") {
		return true
	}
	return v.Major != "" && v.Minor != ""
}

func (v versionDoc) describe() string {
	if v.GitVersion != "" {
		return v.GitVersion
	}
	return "v" + v.Major + "." + v.Minor
}

// podList is the envelope; items stay raw so each pod's own bytes can be quoted
// as evidence exactly as the server sent them.
type podList struct {
	Kind  string            `json:"kind"`
	Items []json.RawMessage `json:"items"`
}

type securityContext struct {
	Privileged               *bool `json:"privileged"`
	AllowPrivilegeEscalation *bool `json:"allowPrivilegeEscalation"`
	RunAsUser                *int  `json:"runAsUser"`
	Capabilities             struct {
		Add []string `json:"add"`
	} `json:"capabilities"`
}

type pod struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Spec struct {
		HostPID                      bool   `json:"hostPID"`
		HostIPC                      bool   `json:"hostIPC"`
		HostNetwork                  bool   `json:"hostNetwork"`
		ServiceAccountName           string `json:"serviceAccountName"`
		AutomountServiceAccountToken *bool  `json:"automountServiceAccountToken"`
		SecurityContext              securityContext
		Containers                   []struct {
			Name            string          `json:"name"`
			Image           string          `json:"image"`
			SecurityContext securityContext `json:"securityContext"`
			VolumeMounts    []struct {
				Name      string `json:"name"`
				MountPath string `json:"mountPath"`
			} `json:"volumeMounts"`
		} `json:"containers"`
		Volumes []struct {
			Name     string `json:"name"`
			HostPath *struct {
				Path string `json:"path"`
			} `json:"hostPath"`
			Secret *struct {
				SecretName string `json:"secretName"`
			} `json:"secret"`
			Projected *struct {
				Sources []struct {
					ServiceAccountToken *struct {
						Path string `json:"path"`
					} `json:"serviceAccountToken"`
				} `json:"sources"`
			} `json:"projected"`
		} `json:"volumes"`
	} `json:"spec"`
}

// dangerousCaps are added capabilities that hand a container the node.
var dangerousCaps = map[string]string{
	"SYS_ADMIN":       "mount, and therefore the node filesystem",
	"SYS_PTRACE":      "attach to processes outside the container when combined with hostPID",
	"SYS_MODULE":      "load kernel modules",
	"NET_ADMIN":       "reconfigure host networking",
	"DAC_READ_SEARCH": "bypass file read permission checks",
	"ALL":             "everything root can do on the node",
}

// Execute fingerprints the apiserver, attempts the anonymous reads a correct
// cluster refuses, and analyses whatever pod specs it is given.
func (t *Tool) Execute(ctx context.Context, a action.Action) (action.Result, error) {
	res := action.Result{ActionID: a.ID, Tool: t.Name(), StartedAt: time.Now().UTC()}
	base := normalizeURL(a.Target)
	var log []string
	var findings []state.Finding

	// 1. Fingerprint. /version is unauthenticated on most clusters by design,
	// so reaching it is not itself a finding — it only tells us what we are
	// talking to, and what to say in the report.
	ver, verStatus, err := t.version(ctx, base)
	switch {
	case err != nil:
		log = append(log, fmt.Sprintf("%s/version: unreachable (%v)", base, err))
	case ver.looksLikeKube():
		log = append(log, fmt.Sprintf("%s/version: kube-apiserver %s", base, ver.describe()))
	default:
		log = append(log, fmt.Sprintf("%s/version: HTTP %d, not a kube-apiserver version document", base, verStatus))
	}

	// 2. The anonymous read. We send no credentials at all, so a 200 carrying a
	// PodList is proof that system:anonymous is bound to a role that can read
	// workloads cluster-wide.
	var pods *podList
	var podsRaw string
	var podsURL string
	for _, p := range anonReadPaths {
		body, status, err := t.get(ctx, base+p, "")
		if err != nil {
			log = append(log, fmt.Sprintf("%s: unreachable (%v)", base+p, err))
			continue
		}
		var pl podList
		if status == http.StatusOK && json.Unmarshal([]byte(body), &pl) == nil && pl.Kind == "PodList" {
			log = append(log, fmt.Sprintf("%s: HTTP 200 PodList, %d item(s), NO credentials sent", base+p, len(pl.Items)))
			pods, podsRaw, podsURL = &pl, body, base+p
			break
		}
		log = append(log, fmt.Sprintf("%s: HTTP %d, anonymous read refused or not a PodList", base+p, status))
	}

	if pods != nil {
		findings = append(findings, state.Finding{
			ID:       fmt.Sprintf("K8S-ANON-%s", a.ID),
			Title:    "Kubernetes API serves the pod inventory to an anonymous caller",
			Severity: state.SeverityCritical,
			Target:   podsURL,
			Description: fmt.Sprintf("A GET to %s with NO Authorization header, no client certificate and no service-account token returned HTTP 200 and a PodList of %d workload(s). "+
				"The apiserver has therefore bound system:anonymous (or system:unauthenticated) to a role that can read pods, which on a default cluster is refused with 401/403. "+
				"Anyone who can reach this port can inventory every workload, its image, its mounts and its environment references.", podsURL, len(pods.Items)),
			Evidence:  "response body (truncated):\n" + truncate(podsRaw, evidenceCap),
			Repro:     fmt.Sprintf("curl -sk %s   # no credentials of any kind", podsURL),
			Impact:    "An unauthenticated attacker reads the cluster's workload inventory, which is the reconnaissance step for every subsequent cluster attack: it names the images to pull from the registry, the secrets each pod references, and which pods are worth escaping from. Where the same anonymous binding also covers secrets or configmaps, it is immediate credential disclosure.",
			Tool:      t.Name(),
			Validated: true,
		})
		findings = append(findings, t.analysePods(a.ID, podsURL, *pods)...)
	}

	res.Success = true
	res.Findings = findings
	res.Output = strings.Join(log, "\n") + fmt.Sprintf("\n%d finding(s)", len(findings))
	res.FinishedAt = time.Now().UTC()
	return res, nil
}

// analysePods reports each workload whose spec makes a container escape cheap.
// Nothing here is inferred: every reason quoted was read out of the spec the
// apiserver returned.
func (t *Tool) analysePods(actionID, src string, pl podList) []state.Finding {
	var out []state.Finding
	for i, raw := range pl.Items {
		if len(out) >= maxPodFindings {
			break
		}
		var p pod
		if err := json.Unmarshal(raw, &p); err != nil {
			continue
		}
		reasons := podEscapeReasons(p)
		if len(reasons) == 0 {
			continue
		}
		name := p.Metadata.Name
		if name == "" {
			name = fmt.Sprintf("item[%d]", i)
		}
		ns := p.Metadata.Namespace
		if ns == "" {
			ns = "default"
		}
		out = append(out, state.Finding{
			ID:       fmt.Sprintf("K8S-PRIVPOD-%s-%d", actionID, len(out)),
			Title:    fmt.Sprintf("Privileged / host-exposed pod spec: %s/%s", ns, name),
			Severity: state.SeverityCritical,
			Target:   src,
			Description: fmt.Sprintf("The pod %s/%s is configured so that code running in it is effectively running on the node: %s. "+
				"Each of these was read directly out of the spec the apiserver returned.", ns, name, strings.Join(reasons, "; ")),
			Evidence:  fmt.Sprintf("pod spec as served by %s (truncated):\n%s", src, truncate(string(raw), evidenceCap)),
			Repro:     fmt.Sprintf("curl -sk %s | jq '.items[] | select(.metadata.name==\"%s\") | .spec'", src, name),
			Impact:    "Any code execution inside this container — a web shell, a dependency with a malicious postinstall, an SSRF that reaches the pod — becomes code execution on the Kubernetes node, and from the node on every other pod scheduled there. Combined with a readable service-account token it is usually a path to cluster-admin.",
			Param:     fmt.Sprintf("%s/%s", ns, name),
			Tool:      t.Name(),
			Validated: true,
		})
	}
	return out
}

// podEscapeReasons returns the escape-enabling settings actually present in the
// spec, each phrased as the observation it is. An empty slice means the spec
// showed nothing of the kind — which is the common case and must stay silent.
func podEscapeReasons(p pod) []string {
	var r []string
	for _, c := range p.Spec.Containers {
		if c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged {
			r = append(r, fmt.Sprintf("container %q (image %s) sets securityContext.privileged: true", c.Name, c.Image))
		}
		if c.SecurityContext.AllowPrivilegeEscalation != nil && *c.SecurityContext.AllowPrivilegeEscalation {
			r = append(r, fmt.Sprintf("container %q sets allowPrivilegeEscalation: true", c.Name))
		}
		for _, capName := range c.SecurityContext.Capabilities.Add {
			if why, ok := dangerousCaps[strings.TrimPrefix(strings.ToUpper(capName), "CAP_")]; ok {
				r = append(r, fmt.Sprintf("container %q adds capability %s (%s)", c.Name, capName, why))
			}
		}
		for _, m := range c.VolumeMounts {
			if isServiceAccountMount(m.MountPath) {
				r = append(r, fmt.Sprintf("container %q mounts a service-account token at %s", c.Name, m.MountPath))
			}
		}
	}
	if p.Spec.SecurityContext.Privileged != nil && *p.Spec.SecurityContext.Privileged {
		r = append(r, "the pod-level securityContext sets privileged: true")
	}
	if p.Spec.HostPID {
		r = append(r, "hostPID: true (the container sees and can signal every process on the node)")
	}
	if p.Spec.HostIPC {
		r = append(r, "hostIPC: true (shared IPC namespace with the node)")
	}
	if p.Spec.HostNetwork {
		r = append(r, "hostNetwork: true (the container is on the node's network namespace, reaching node-local services such as the kubelet)")
	}
	for _, v := range p.Spec.Volumes {
		if v.HostPath != nil && v.HostPath.Path != "" {
			r = append(r, fmt.Sprintf("volume %q is a hostPath mount of %s from the node filesystem", v.Name, v.HostPath.Path))
		}
		if v.Projected != nil {
			for _, s := range v.Projected.Sources {
				if s.ServiceAccountToken != nil {
					r = append(r, fmt.Sprintf("volume %q projects a service-account token", v.Name))
					break
				}
			}
		}
	}
	return r
}

func isServiceAccountMount(path string) bool {
	p := strings.ToLower(path)
	return strings.Contains(p, "serviceaccount") || strings.Contains(p, "service-account")
}

// version GETs /version and parses it. A failure is not an error for the run:
// plenty of apiservers sit behind something that rewrites it.
func (t *Tool) version(ctx context.Context, base string) (versionDoc, int, error) {
	body, status, err := t.get(ctx, base+"/version", "")
	if err != nil {
		return versionDoc{}, status, err
	}
	var v versionDoc
	_ = json.Unmarshal([]byte(body), &v)
	return v, status, nil
}

// get issues a bounded GET. It is the ONLY request builder in this package, and
// it hardcodes http.MethodGet: that is what makes "read-only" a property of the
// code rather than a promise in a comment.
func (t *Tool) get(ctx context.Context, url, accept string) (string, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("User-Agent", "tyto-k8sposture")
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := t.http.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return "", resp.StatusCode, err
	}
	return string(b), resp.StatusCode, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "\n…[truncated]"
}

// normalizeURL turns a bare host[:port] into a URL, defaulting to https for the
// ports a kube-apiserver or kubelet actually listens on.
func normalizeURL(target string) string {
	t := strings.TrimSuffix(strings.TrimSpace(target), "/")
	if strings.Contains(t, "://") {
		return t
	}
	for _, p := range []string{":443", ":6443", ":8443", ":10250", ":10259", ":10257"} {
		if strings.HasSuffix(t, p) {
			return "https://" + t
		}
	}
	return "http://" + t
}
