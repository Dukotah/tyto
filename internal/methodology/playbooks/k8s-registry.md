# Kubernetes and container-registry exposure

The orchestration layer is a separate attack surface from the app running on
it, and it is usually reachable from the same network position. Two questions
decide the whole class: **who may read the cluster**, and **who may pull the
images**. Both are answered with GETs.

## 1. Is there an apiserver, and will it talk to nobody?

Point `k8sposture` at the host. It fingerprints `/version` — unauthenticated by
design on most clusters, so reaching it proves nothing by itself — and then
attempts the reads a correct cluster refuses: the pod inventory, with no
Authorization header, no client certificate and no token.

* **401 / 403** is the right answer. That is not a finding; it goes in the tool
  output and you move on.
* **200 with a `PodList`** means `system:anonymous` is bound to a role that can
  read workloads. Report it, and keep the body: it is the inventory.

Common path to this: a `ClusterRoleBinding` of `system:unauthenticated` to
`view` (or to `cluster-admin`, which happens), or a dashboard/metrics proxy in
front of the apiserver that strips authentication.

## 2. What does the inventory say about escape?

Read the spec you were just handed. `k8sposture` reports a workload when the
spec itself shows the escape: `privileged: true`, `hostPID`, `hostIPC`,
`hostNetwork`, a `hostPath` mount of the node filesystem, an added
`SYS_ADMIN`/`SYS_MODULE`/`ALL` capability, or a mounted service-account token.

Chain it: code execution in a privileged pod **is** code execution on the node.
If an injection class is already proven in the app, this is the finding that
turns it from "a web bug" into "the cluster". Say that in the impact, and name
the pod.

## 3. Who may pull the images?

Every spec names an image, and the image name names a registry. Point
`registryscan` at it. `/v2/` answering 200 with no `Www-Authenticate` challenge
is the exposure; `/v2/_catalog` is the proof of what it discloses. From there:
tags, the manifest, then the layer blobs — bounded, because layers are large.

## 4. Mine the layers

An image layer is immutable. `ENV DB_PASSWORD=...` or `COPY .env .` writes the
value into a layer, and a later `RUN rm` does not remove it. `registryscan`
runs `secretscan`'s pattern table over the config blob, the layer blobs and a
schema1 manifest's embedded history.

Evidence for this class must name the **repository, the tag and the digest** —
"a secret in an image" is not actionable, "`NORTHWIND_DB_PASSWORD` in the
config blob of `billing/worker:1.4.2`" is. Remediation is always *rotate*:
rebuilding without the value does not retract the layer that already shipped.

Follow on with `trivyscan` for the CVE half of the same image, and `cvematch`
on the `/version` you fingerprinted in step 1.

## Boundaries

All four steps are reads. Nothing here creates, patches or deletes a cluster
object, runs `kubectl exec`, or guesses a registry credential — a pentest of
the orchestration layer proves exposure, it does not take the cluster.
