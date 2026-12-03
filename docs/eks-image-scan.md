# `actions/eks-image-scan` — EKS running images scan

Finds **every container image running in an EKS cluster** and evaluates each
one with Amazon Inspector findings. It uses the same CISA BOD 26-04 + EPSS
policy and ALLOW / BLOCK / REVIEW_REQUIRED result as
`actions/grype-policy-scan` and `actions/defender-cloud-scan`.

This is a **monitoring** action, meant for a schedule. The pre-deploy gate is
the Grype action in each service's CI/CD. Here BLOCK means "a running image
has a CVE the policy treats as urgent (3D/3DF)".

Function call graph and every resource it uses: [registry-scan-call-graph.md](registry-scan-call-graph.md).
Step-by-step walkthrough with real examples: [eks-image-scan-internals.md](eks-image-scan-internals.md).
Azure counterpart with Defender for Cloud: [aks-image-scan.md](aks-image-scan.md).

## Why the image list comes from the cluster

Inspector `list-findings` only returns images that **have findings**. A
running image with no findings, one Inspector never scanned, or one from
Docker Hub / GHCR would be missing. So the action asks the cluster
(`kubectl get pods --all-namespaces`) which image digests are running, then
asks Inspector about each one:

| Running image | Result |
|---|---|
| ECR, Inspector scan `ACTIVE` | Findings are evaluated; no findings → **ALLOW** |
| ECR, scan `INACTIVE` (e.g. `SCAN_ELIGIBILITY_EXPIRED`, unsupported OS) | **REVIEW_REQUIRED**, with Inspector's reason |
| ECR, not in Inspector coverage (scanning off, another account, not scanned yet) | **REVIEW_REQUIRED** |
| Not in ECR (Docker Hub, GHCR, `registry.k8s.io`, …) | **REVIEW_REQUIRED** (`NOT_IN_ECR`): Inspector can't scan it |
| Container without a registry digest (e.g. only a `containerd://` config ID) | Listed separately, **REVIEW_REQUIRED** |

The overall result is the worst image. EKS add-ons such as `aws-node` and
`coredns` come from AWS-owned ECR accounts that your Inspector doesn't scan,
so they show as REVIEW_REQUIRED. Use `exclude-namespaces: kube-system` if
you accept that risk.

## Usage

```yaml
on:
  schedule:
    - cron: '0 6 * * *'
  workflow_dispatch:

permissions:
  contents: read
  id-token: write   # OIDC for configure-aws-credentials

jobs:
  running-images:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@<reviewed-sha>   # only needed for vex-path
      - uses: aws-actions/configure-aws-credentials@<reviewed-sha>
        with:
          role-to-assume: ${{ vars.AWS_SCAN_ROLE_ARN }}
          aws-region: eu-west-1

      - name: EKS running images policy scan
        id: eks
        uses: EmVee-hub/github-actions/actions/eks-image-scan@<reviewed-sha>
        with:
          cluster: my-cluster
          region: eu-west-1
          vex-path: vex/openvex.json
          exposure: public
          mode: shadow

      - uses: actions/upload-artifact@<reviewed-sha>
        if: always()
        with:
          name: eks-running-images-report
          path: security-reports/eks/
```

For several clusters, use a job `matrix` over `cluster` / `region`.

## Access

- **AWS IAM:** [`iam/eks-image-scan/read-policy.json`](../iam/eks-image-scan/read-policy.json):
  `eks:DescribeCluster` (to build a kubeconfig), `inspector2:ListFindings`
  and `inspector2:ListCoverage`. Read-only.
- **Kubernetes:** the same role needs permission to **list pods in every
  namespace**. With EKS access entries, associate `AmazonEKSViewPolicy` at
  cluster scope. It can't read secrets.
- **Runner:** AWS CLI and `kubectl`. GitHub-hosted Ubuntu runners include
  both. The action writes its kubeconfig to a temporary file and doesn't
  touch the caller's `~/.kube/config`.
- **Inspector:** must run in the account that owns the ECR repositories (or
  be its delegated administrator). Images in other accounts show as
  `NOT_IN_INSPECTOR_COVERAGE`.

| Input | Default | Meaning |
|---|---|---|
| `cluster` | required | EKS cluster name. |
| `region` | required | Region of the cluster. Inspector is queried in each ECR image's own region. |
| `exclude-namespaces` | — | Comma-separated namespaces to skip, e.g. `kube-system`. |
| `vex-path` | — | Optional OpenVEX file. A statement applies to an image only when a product names that image's digest (e.g. `pkg:oci/app@sha256%3A...`). One file can cover several images. |
| `exposure` | `unknown` | `public` / `internal` / `unknown`, for every image. Unknown is scored as public. |
| `mode` | `shadow` | `enforce` fails the step (exit 3) unless every image is ALLOW. |
| `input-file` / `intel-file` | — | Offline replay: a bundle of pods + Inspector data, and an intelligence snapshot (testing). |
| `report-directory` | `security-reports/eks` | Where the reports are written. |

Outputs: `admission` (worst image), `image-count` (distinct running images),
`report-json`, `report-markdown`. The directory also holds
`eks-image-findings.json` (images, where they run, scan state, findings) and
`intelligence.json` (the KEV/EPSS/SSVC snapshot used).

## How it works

1. **Running images.** `aws eks update-kubeconfig` (temporary file), then
   `kubectl get pods --all-namespaces -o json`. Containers that are running
   (in Running or Pending pods, including init and ephemeral containers) are
   grouped by image digest, with the list of `namespace/pod/container` using
   each one. This reuses `runtime_workloads.parse_pods`, which refuses
   `containerd://` IDs because they can be config digests, not registry
   digests.
2. **Inspector, per ECR region.**
   - `list-findings`: `ecrImageHash` = the running digests (10 per call), package vulnerabilities, not `CLOSED`. **No severity filter**: a KEV CVE rated HIGH must still be reported.
   - `list-coverage`: `ecrRepositoryName` = the running repositories, to get each digest's scan status.
3. **One document per image**, with the scan state from the table above.
   Inspector `SUPPRESSED` findings **still count**: a provider suppression
   rule is not project VEX.
4. **Evaluate each image** with `scripts/registry_assess.py`, the same code as
   the Defender action. KEV/EPSS/SSVC are fetched once for all images.
   - **Scoring:** BOD 26-04, then the EPSS quartile amplifier.
   - **Per image:** 3D/3DF → BLOCK; incomplete evidence (unscanned, a GHSA with no related CVE) → REVIEW_REQUIRED; otherwise ALLOW.
   - Inspector severity is shown but never scored.

## Limits

- A point-in-time view: pods started after the `kubectl` call aren't included.
- ECS and other compute are not covered, only the named EKS cluster.
- `exposure` is one value for all images. Pod labels for exposure
  (`security.example.com/exposure`, used by the runtime PoC) are not read yet.
- Images outside ECR aren't scanned. A follow-up could scan them with Grype
  in the same job.
- The `list-coverage` resource ID format (digest at the end of the ECR image
  ARN) and status names should be confirmed on the first live run. Compare one
  sanitized `eks-image-findings.json` with
  `tests/fixtures/registry/eks-running-bundle.json`. Don't upload cluster or
  account data to this public repository.
