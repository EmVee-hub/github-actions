# `actions/running-image-scan` — scan every running image with Grype

Lists **every container image running in an AKS or EKS cluster**, scans each
one with **Grype** and **your OpenVEX file**, and scores it with the same
CISA BOD 26-04 + EPSS policy as [`grype-policy-scan`](../README.md#action-actionsgrype-policy-scan).
One scanner and one VEX file, before deployment and while running.

It's a **monitoring** action, meant for a schedule. The pre-deploy gate is
still `grype-policy-scan` in each service's CI/CD. This one finds CVEs
published after deployment, and images that never went through the gate.

## How it works

```mermaid
flowchart LR
  A["az aks get-credentials + kubelogin<br/>or aws eks update-kubeconfig"] --> B["kubectl get pods -A"]
  B --> C["images.json<br/>unique image digests<br/>+ where each runs"]
  C --> D["docker login<br/>to each ACR / ECR"]
  D --> E["for each image:<br/>grype registry:image@sha256 --vex"]
  E --> F["CISA SSVC per CVE<br/>from Grype's DB"]
  F --> G["evaluate.py per image<br/>(same as CI)"]
  G --> H["worst image wins<br/>ALLOW / BLOCK / REVIEW_REQUIRED"]
```

1. **List images** (`scripts/running_images.py list`): `kubectl get pods
   --all-namespaces`, with a temporary kubeconfig. Only running containers
   count. Images are grouped by **digest**, so ten replicas are one scan.
   A short name like `nginx:1.27` is scanned under the full name the
   runtime reports (`docker.io/library/nginx@sha256:…`).
2. **Log in** to every ACR (`az acr login`) and ECR (`aws ecr
   get-login-password | docker login`) that has a running image. Other
   registries are pulled anonymously.
3. **Scan** each image with `grype registry:<image>@sha256:…`. The digest
   makes it the exact image that runs, and `--vex` applies your VEX file.
4. **Score** each image with `scripts/evaluate.py`, the same evaluator and
   policy as the CI action. CISA's SSVC values come from Grype's own
   vulnerability DB (`scripts/grype_ssvc.py`), read once for all images:
   no extra network calls. See [CISA SSVC](../README.md#cisa-ssvc).
5. **Combine** (`running_images.py summarize`): any BLOCK → **BLOCK**.
   Otherwise any REVIEW_REQUIRED → **REVIEW_REQUIRED**. That includes an
   image Grype couldn't pull, a container without a digest, and an empty
   cluster. Otherwise **ALLOW**.

## Usage — AKS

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
      - uses: actions/checkout@<reviewed-sha>   # for the VEX file
      - uses: azure/login@<reviewed-sha>
        with:
          client-id: ${{ vars.AZURE_CLIENT_ID }}
          tenant-id: ${{ vars.AZURE_TENANT_ID }}
          subscription-id: ${{ vars.AZURE_SUBSCRIPTION_ID }}
      - uses: azure/use-kubelogin@<reviewed-sha>
        with:
          kubelogin-version: v0.2.22

      - name: Scan running images
        id: running
        uses: EmVee-hub/github-actions/actions/running-image-scan@<reviewed-sha>
        with:
          platform: aks
          cluster: my-cluster
          resource-group: rg-my-cluster
          subscription-id: ${{ vars.AZURE_SUBSCRIPTION_ID }}
          vex-path: vex/openvex.json
          mode: shadow

      - uses: actions/upload-artifact@<reviewed-sha>
        if: always()
        with:
          name: running-images-report
          path: security-reports/running-images/
```

## Usage — EKS

Same as AKS, with these login and scan steps:

```yaml
      - uses: aws-actions/configure-aws-credentials@<reviewed-sha>
        with:
          role-to-assume: ${{ vars.AWS_SCAN_ROLE_ARN }}
          aws-region: eu-west-1

      - name: Scan running images
        id: running
        uses: EmVee-hub/github-actions/actions/running-image-scan@<reviewed-sha>
        with:
          platform: eks
          cluster: my-cluster
          region: eu-west-1
          vex-path: vex/openvex.json
          mode: shadow
```

For private registries other than ACR / ECR, run `docker login` before
this step. Grype uses the runner's docker credentials.

## Access

Read-only: log in, **list pods**, pull images. Nothing else: no secrets, ConfigMaps, exec or writes.
The job runs on a GitHub runner, so no Kubernetes ServiceAccount is needed;
RBAC is granted to the cloud identity the job logs in as.

| | AKS | EKS |
|---|---|---|
| Cluster login | **Azure Kubernetes Service Cluster User Role** on the cluster | `eks:DescribeCluster` |
| List pods in every namespace | Azure RBAC clusters: a custom role with the single data action `Microsoft.ContainerService/managedClusters/pods/read`. Kubernetes RBAC clusters: the `ClusterRole` below | An EKS access entry in a Kubernetes group (no access policy), and the `ClusterRole` below bound to that group |
| Pull images | **AcrPull** on each ACR | `ecr:GetAuthorizationToken`, `ecr:BatchGetImage`, `ecr:GetDownloadUrlForLayer` |
| Runner tools | `az`, `kubectl`, `kubelogin` (`azure/use-kubelogin`), `docker` | `aws`, `kubectl`, `docker` |

The AWS policy is in [`iam/running-image-scan/eks-read-policy.json`](../iam/running-image-scan/eks-read-policy.json).
The whole Kubernetes grant is one rule:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: running-image-scan-pod-reader
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["list"]
```

A pod list includes pod specs, with any environment values written inline.
The action keeps only image names and `namespace/pod/container`, but the
identity can read them, so use it only for this job.
GitHub-hosted Ubuntu runners include `az`, `aws`, `kubectl` and `docker`.

## Managing results with VEX

There is one OpenVEX file for everything that runs. The same format works in
`grype-policy-scan`, so one reviewed statement can cover CI and the cluster.
Grype applies it during the scan, and the report lists what was suppressed
and why.

```json
{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://example.com/vex/running-images",
  "author": "Platform security",
  "version": 1,
  "statements": [
    {
      "vulnerability": {"name": "CVE-2026-1003"},
      "products": [
        {
          "@id": "pkg:oci/test-image@sha256%3A0000000000000000000000000000000000000000000000000000000000000001",
          "subcomponents": [{"@id": "pkg:deb/debian/zlib1g@1.2.13"}]
        }
      ],
      "status": "not_affected",
      "justification": "vulnerable_code_not_in_execute_path",
      "impact_statement": "The compression API is never called"
    }
  ]
}
```

- **Image** (`pkg:oci/<name>@sha256%3A<hex>`): the statement applies only to
  that exact image. A rebuild has a new digest, so the decision must be
  reviewed again.
- **Subcomponents** (optional): limit it to one package in that image.
- Only `not_affected` and `fixed` suppress. Grype's own ignore rules are
  disabled by the action's `grype.yaml`, so VEX is the only way to suppress.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `platform` | required | `aks` or `eks`. |
| `cluster` | required | Cluster name. |
| `resource-group`, `subscription-id` | — | AKS: the cluster's resource group and subscription. |
| `region` | — | EKS: the cluster's region. |
| `exclude-namespaces` | — | Comma-separated namespaces to skip. |
| `vex-path` | required | The OpenVEX file. `statements: []` suppresses nothing. |
| `mode` | `shadow` | `enforce` fails the step (exit 3) unless the result is ALLOW. |
| `grype-binary` / `grype-version` | empty / `0.122.1` | Same as `grype-policy-scan`: the action installs Grype `grype-version` unless you pass your own `grype-binary`, which must report that version. |
| `report-directory` | `security-reports/running-images` | Where the reports go. |
| `pods-file` / `vulnrichment-file` | — | Testing only: replay saved pods / CISA SSVC results without cluster access or a Grype database. |

Outputs: `admission`, `image-count`, `report-json`, `report-markdown`.

## Reports

| File | Contents |
|---|---|
| `summary.md` | One row per image, worst first: result, number of containers, BLOCK / REVIEW / ALLOW / VEX-suppressed counts. Also the job summary. |
| `report.md` | The summary, then each image's full Grype policy report and where it runs. |
| `decision.json` | `running-image-assessment/1.0`: overall result, reasons, per-image results. |
| `images.json` | The running images and their containers (`namespace/pod/container`). |
| `images/<n>/` | Per image: `grype.json`, `grype.log`, `decision.json`, `report.md`. |

## Exit codes and failures

| Situation | Result |
|---|---|
| Invalid input, missing tool, wrong Grype version | exit **2** |
| Cluster login or `kubectl` fails | exit **1**. The message names the step only (e.g. `az failed: get AKS credentials (exit 1)`), never the CLI's error text, which can contain tenant, account or cluster details. |
| Grype database update fails | exit **1** |
| Grype database has no SSVC table | exit **2** |
| A registry login fails | warning; that registry's images can't be scanned |
| Grype can't pull or scan one image | that image is **REVIEW_REQUIRED** (`scan failed`); see its `grype.log` |
| `enforce` and the result isn't ALLOW | exit **3**, after all reports are written |

## Limits

- Every running image is pulled once per run. Large clusters take longer and
  use registry bandwidth. Docker Hub limits anonymous pulls.
- Exposure comes from the label `security.emvee.io/exposure` on each image
  (Dockerfile `LABEL`) and on the pods running it (`metadata.labels`); the
  worst case wins: any `public` makes it public, and a pod without the label
  falls back to the image's label, else counts as public. See "Declaring
  exposure" in the README. The summary shows each image's exposure and its
  source.
- Multi-arch images are scanned as `linux/amd64` (the runner's platform).
  On arm64 nodes (Graviton) that's a sibling build of the same release: the
  package versions are almost always the same, but not guaranteed.
- Grype finds OS and language packages. Like any image scanner, it can't see
  software copied in without package metadata.

## Test it offline

```bash
python3 -m unittest tests.test_running_images -v
```

CI also runs the action itself with a fake Grype
(`tests/fixtures/running-images/fake-grype.sh`) and saved pod lists: AKS → BLOCK,
EKS → BLOCK, a clean cluster in enforce → ALLOW, enforce with BLOCK → exit 3.
