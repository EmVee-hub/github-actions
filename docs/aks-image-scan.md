# `actions/aks-image-scan` — AKS running images scan with Defender for Cloud

Finds **every container image running in an AKS cluster** and evaluates each
one with **Microsoft Defender for Cloud** findings. It uses the same CISA
BOD 26-04 + EPSS policy and ALLOW / BLOCK / REVIEW_REQUIRED result as the
other actions. It is the Azure counterpart of
[`actions/eks-image-scan`](eks-image-scan.md).

This is a **monitoring** action, meant for a schedule. The pre-deploy gate is
the Grype action in each service's CI/CD. Here BLOCK means "a running image
has a CVE the policy treats as urgent (3D/3DF)".

Function call graph and every resource it uses: [registry-scan-call-graph.md](registry-scan-call-graph.md).
Step-by-step walkthrough with real examples: [aks-image-scan-internals.md](aks-image-scan-internals.md).

## How images are found and judged

The image list comes from the cluster (`kubectl get pods --all-namespaces`),
so every running image is included, whatever registry it comes from. Defender
findings come from Azure Resource Graph: the same `SoftwareUpdate`
recommendations as [`actions/defender-cloud-scan`](defender-cloud-scan.md),
matched by image digest.

| Running image | Result |
|---|---|
| Defender has rows for the digest | Findings are evaluated; `Healthy` rows don't count |
| Defender has **no** rows for the digest | **REVIEW_REQUIRED** (`NO_DEFENDER_ROWS_FOR_DIGEST`) |
| Container without a registry digest | Listed separately, **REVIEW_REQUIRED** |

**Why no rows means REVIEW_REQUIRED:** Defender has no "this image was
scanned" signal (Inspector does). A clean image and an image Defender never
scanned look the same. Typical unscanned cases:
- images from registries Defender isn't connected to (Docker Hub, GHCR, …);
- AKS system images from `mcr.microsoft.com`;
- images pushed very recently.

Set `allow-empty-result: true` to treat "no rows" as clean, or exclude
namespaces such as `kube-system`. The overall result is the worst image.

## Usage

```yaml
on:
  schedule:
    - cron: '0 6 * * *'
  workflow_dispatch:

permissions:
  contents: read
  id-token: write   # OIDC for azure/login

jobs:
  running-images:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@<reviewed-sha>   # only needed for vex-path
      - uses: azure/login@<reviewed-sha>
        with:
          client-id: ${{ vars.AZURE_CLIENT_ID }}
          tenant-id: ${{ vars.AZURE_TENANT_ID }}
          subscription-id: ${{ vars.AZURE_SUBSCRIPTION_ID }}
      - uses: azure/use-kubelogin@<reviewed-sha>

      - name: AKS running images policy scan
        id: aks
        uses: EmVee-hub/github-actions/actions/aks-image-scan@<reviewed-sha>
        with:
          cluster: my-cluster
          resource-group: rg-my-cluster
          subscription-id: ${{ vars.AZURE_SUBSCRIPTION_ID }}
          defender-subscription-ids: ${{ vars.AZURE_REGISTRY_SUBSCRIPTION_ID }}  # if ACR is elsewhere
          vex-path: vex/openvex.json
          exposure: public
          mode: shadow

      - uses: actions/upload-artifact@<reviewed-sha>
        if: always()
        with:
          name: aks-running-images-report
          path: security-reports/aks/
```

For several clusters, use a job `matrix`.

## Access

- **Azure RBAC for the login identity:**
  - **Azure Kubernetes Service Cluster User Role** on the cluster, to download the kubeconfig.
  - **Reader** (or **Security Reader**) on every subscription in `defender-subscription-ids`, for Resource Graph.
- **Kubernetes:** permission to **list pods in every namespace**. On Azure
  RBAC clusters assign **Azure Kubernetes Service RBAC Reader** at cluster
  scope. On Kubernetes RBAC clusters, bind a `ClusterRole` that can `list`
  `pods`. Neither can read secrets.
- **Defender for Cloud:** Defender for Containers (or Defender CSPM) with
  vulnerability assessment on the subscriptions where findings appear.
- **Runner:** Azure CLI, `kubectl` and `kubelogin`. GitHub-hosted Ubuntu
  runners include the first two. Add `kubelogin` with `azure/use-kubelogin`
  or `az aks install-cli`. The action writes its kubeconfig to a temporary
  file and doesn't touch the caller's `~/.kube/config`.

| Input | Default | Meaning |
|---|---|---|
| `cluster` | required | AKS cluster name. |
| `resource-group` | required | Resource group of the cluster. |
| `subscription-id` | required | Subscription of the cluster. |
| `defender-subscription-ids` | cluster's | Comma-separated subscriptions to read Defender findings from (e.g. where ACR lives). |
| `exclude-namespaces` | — | Comma-separated namespaces to skip, e.g. `kube-system`. |
| `allow-empty-result` | `false` | `true` treats an image with no Defender rows as clean. |
| `vex-path` | — | Optional OpenVEX file. A statement applies to an image only when a product names that image's digest. One file can cover several images. |
| `exposure` | `unknown` | `public` / `internal` / `unknown`, for every image. Unknown is scored as public. |
| `mode` | `shadow` | `enforce` fails the step (exit 3) unless every image is ALLOW. |
| `input-file` / `intel-file` | — | Offline replay: a bundle of pods + Defender rows, and an intelligence snapshot (testing). |
| `report-directory` | `security-reports/aks` | Where the reports are written. |

Outputs: `admission` (worst image), `image-count` (distinct running images),
`report-json`, `report-markdown`. The directory also holds
`aks-image-findings.json` (images, where they run, Defender rows, findings)
and `intelligence.json` (the KEV/EPSS/SSVC snapshot used).

## How it works

1. **Running images.** `az aks get-credentials` (temporary file), then
   `kubelogin convert-kubeconfig -l azurecli`, then
   `kubectl get pods --all-namespaces -o json`. Running containers are grouped
   by image digest with the `namespace/pod/container` list
   (`runtime_workloads.running_images`). `containerd://` IDs are refused,
   because they can be config digests.
2. **Defender rows.** One Resource Graph query per 20 running digests, in
   each subscription of `defender-subscription-ids`. Each digest is checked
   against a strict `sha256:<64 hex>` pattern before it goes into the KQL.
3. **One document per image.** `defender_image_findings.normalize` (the same
   code as the Defender action) checks the digest again in each row. It
   expands `CvesDetails` into one finding per CVE and marks `Healthy` rows
   inactive.
4. **Evaluate each image** with `scripts/registry_assess.py`. KEV/EPSS/SSVC
   are fetched once for all images. 3D/3DF → BLOCK; incomplete evidence or no
   Defender rows → REVIEW_REQUIRED; otherwise ALLOW. Defender severity is
   shown but never scored.

## Limits

- A point-in-time view, for one AKS cluster per run.
- Microsoft doesn't document where container rows carry the image digest, so
  the digest is matched anywhere in the assessment properties (as in the
  Defender action). Confirm with one sanitized `aks-image-findings.json` on
  the first live run.
- Whether Defender reports one row per image for running containers, or per
  registry image, is not verified. Matching by digest works for both.
- `exposure` is one value for all images.
- Don't upload cluster or tenant data to this public repository.
