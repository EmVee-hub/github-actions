# How `aks-image-scan` works — module walkthrough

For maintainers. It explains, step by step, how the AKS running images scan
turns a list of pods into an ALLOW / BLOCK / REVIEW_REQUIRED decision using
**Defender for Cloud** findings, with the synthetic test data so every example
is real output.

- How to use the action: [aks-image-scan.md](aks-image-scan.md)
- Every function call and resource: [registry-scan-call-graph.md](registry-scan-call-graph.md) (section 4)
- The AWS counterpart: [eks-image-scan-internals.md](eks-image-scan-internals.md). Steps 1 and 5 are the same code.

## The modules

| File | Job |
|---|---|
| `actions/aks-image-scan/action.yml` | Declares the inputs and passes them to `run.sh` as `INPUT_*` variables. |
| `actions/aks-image-scan/run.sh` | Validates inputs (exit 2), checks `az` / `kubectl` / `kubelogin`, builds the arguments, runs the two Python steps, writes job outputs, and exits 3 in `enforce` mode when the result isn't ALLOW. |
| `scripts/aks_image_findings.py` | **Collector.** Lists running images in the cluster and reads their Defender rows. Writes `aks-image-findings.json`. |
| `scripts/runtime_workloads.py` | Turns `kubectl get pods` output into running containers and image digests. Shared with EKS and the runtime PoC. |
| `scripts/read_azure.py` | Runs Resource Graph queries through `az rest`, with paging and response checks. Shared with the Defender action. |
| `scripts/defender_image_findings.py` | `normalize`: turns Defender rows into findings. Shared with the Defender action. |
| `scripts/registry_assess.py` | **Evaluator.** Scores every image with the policy and picks the worst result. Shared with the Defender and EKS actions. |
| `scripts/evaluate.py`, `fetch_runtime_intel.py`, `fetch_vulnrichment.py`, `validate_vex.py` | Policy table lookups, KEV / EPSS / SSVC download, VEX validation. Shared with the Grype action. |
| `policy/bod-26-04.json`, `policy/epss-amplifier.json` | The decision tables. |

## End to end

```mermaid
sequenceDiagram
  autonumber
  participant WF as Caller workflow
  participant SH as run.sh
  participant COL as aks_image_findings.py
  participant K8S as AKS (az aks / kubelogin / kubectl)
  participant ARG as Azure Resource Graph<br/>(Defender for Cloud)
  participant EVA as registry_assess.py
  participant INT as CISA KEV, FIRST EPSS,<br/>CVE Services

  WF->>SH: inputs (cluster, resource-group, subscription-id, ...)
  SH->>SH: validate_inputs (bad input → exit 2)
  SH->>COL: --cluster --resource-group --subscription [...]
  COL->>K8S: az aks get-credentials (temporary file)
  COL->>K8S: kubelogin convert-kubeconfig -l azurecli
  COL->>K8S: kubectl get pods --all-namespaces -o json
  K8S-->>COL: pods
  COL->>COL: running_images: group containers by digest
  loop every 20 running digests, each Defender subscription
    COL->>ARG: az rest POST (KQL over securityresources)
  end
  COL->>COL: image_document per image (normalize + NO_RESULTS rule)
  COL-->>SH: aks-image-findings.json (registry-findings-set/1.0)
  SH->>EVA: --findings aks-image-findings.json
  EVA->>INT: one snapshot for every CVE of every image
  EVA->>EVA: evaluate_set → evaluate each image → worst wins
  EVA-->>SH: prints ALLOW / BLOCK / REVIEW_REQUIRED
  SH->>WF: GITHUB_OUTPUT, job summary, exit 0 or 3
```

## Step 1 — Which images are running?

`read_cluster_pods` builds a throw-away kubeconfig in a temporary folder:

1. `az aks get-credentials --file <temp>`: needs the **AKS Cluster User Role**;
2. `kubelogin convert-kubeconfig --login azurecli`: lets `kubectl` use the
   runner's `az login` on Entra ID clusters;
3. `kubectl get pods --all-namespaces -o json`: needs list-pods permission
   in every namespace.

`runtime_workloads.running_images` then applies **the same rules as EKS**:
- only containers that are actually running (app, init and ephemeral);
- only registry manifest digests (`containerd://` IDs are refused);
- only image references that name a registry host.

Everything else goes to `unresolved_containers`, and `exclude-namespaces` is
applied. Containers are grouped by digest. Unlike EKS, every registry is
treated the same: Defender can report on images from ACR and from connected
external registries.

**Example.** Two replicas with this container status:

```json
{"name": "app",
 "image": "example.azurecr.io/test-image:latest",
 "imageID": "example.azurecr.io/test-image@sha256:000…001",
 "state": {"running": {"startedAt": "2026-12-03T06:00:00Z"}}}
```

become one running image:

```json
{"image": "example.azurecr.io/test-image@sha256:000…001",
 "image_digest": "sha256:000…001",
 "registry": "example.azurecr.io", "repository": "test-image",
 "workloads": ["shop/test-image-7d9f-a/app", "shop/test-image-7d9f-b/app"]}
```

## Step 2 — Read Defender rows for the running digests

`defender_rows` sends one Resource Graph query per **20 running digests** to
each subscription in `defender-subscription-ids` (default: the cluster's own).
`build_query` first checks every digest against `sha256:<64 lowercase hex>`,
so nothing but a digest can reach the KQL:

```kusto
securityresources
| where type =~ 'microsoft.security/assessments'
| where tostring(properties.metadata.recommendationCategory) =~ 'SoftwareUpdate'
| extend propertiesText = tostring(properties)
| where propertiesText contains 'sha256:000…001' or propertiesText contains 'sha256:000…002' or …
| project id, name, subscriptionId, resourceGroup, properties
| order by id asc
```

These are the individual `SoftwareUpdate` recommendations that replaced the
grouped container sub-assessments in 2026. The same query shape is used by
[`defender-cloud-scan`](defender-cloud-scan.md). Microsoft doesn't document
where a container row holds the image digest, so the digest is matched
anywhere in the properties. A sha256 content digest is unique, so that's
safe.

`read_azure.collect` follows `$skipToken` paging. It rejects:
- truncated pages;
- repeated tokens;
- rows from another subscription;
- the same row twice.

## Step 3 — Does Defender know this image?

Defender has **no "this image was scanned" signal**: a clean image and an
image it never scanned both have zero rows. So `image_document` decides:

```mermaid
flowchart TD
  A["Running image"] --> B{"Any Defender row whose<br/>properties contain this digest?"}
  B -->|yes| OK["COMPLETE<br/>DEFENDER_ROWS_FOUND"]
  B -->|no| C{"allow-empty-result = true?"}
  C -->|yes| OK2["COMPLETE<br/>NO_ROWS_ACCEPTED_BY_INPUT<br/>(treated as clean)"]
  C -->|no| NR["NO_RESULTS<br/>NO_DEFENDER_ROWS_FOR_DIGEST"]
  NR --> R["image is REVIEW_REQUIRED<br/>(never ALLOW)"]
  OK --> E["findings decide the image"]
  OK2 --> E
```

Typical NO_RESULTS images:
- images from registries Defender isn't connected to (e.g. Docker Hub);
- AKS system images from `mcr.microsoft.com`;
- images pushed very recently.

## Step 4 — Defender row → registry finding

`defender_image_findings.normalize` (shared with the Defender action) does
the following:
- checks **again** that the row's properties contain the digest; the query
  filter alone isn't trusted;
- expands `additionalData.CvesDetails` into **one finding per CVE**. The field
  may be an array or a JSON string;
- marks `Healthy` and `NotApplicable` rows **inactive**. They're listed but
  don't count.

| Defender field | Registry finding field |
|---|---|
| `additionalData.CvesDetails[].CveId` | `vulnerability_id` |
| any `CVSS:` vector inside the CVE entry | `cvss_vectors` (fallback for technical impact) |
| `additionalData.PackageName` (or `SoftwareName`) | `package` |
| `additionalData.DetectedSoftwareVersions` / `FixedVersion` | `package_version` / `fixed_version` |
| `CvesDetails[].Severity`, else `metadata.severity` | `severity` (shown only, never scored) |
| `status.code` | `provider_status`; `active` is false for `Healthy` / `NotApplicable` |

A Defender row covers one package and can list several CVEs:

```json
{"id": "/subscriptions/1111…/providers/Microsoft.Security/assessments/synthetic-openssl",
 "properties": {
   "metadata": {"recommendationCategory": "SoftwareUpdate", "severity": "Critical"},
   "status": {"code": "Unhealthy"},
   "resourceDetails": {"ResourceType": "container-image",
     "id": "…/registries/example/repositories/test-image/images/sha256:000…001"},
   "additionalData": {"PackageName": "openssl", "DetectedSoftwareVersions": ["3.0.11-1"],
     "FixedVersion": "3.0.15-1",
     "CvesDetails": [{"CveId": "CVE-2026-1001", "Severity": "Critical"},
                     {"CveId": "CVE-2026-1002", "Severity": "Medium", "Cvss": {"Vector": "CVSS:3.1/…"}}]}}}
```

Real output for CVE-2026-1001:

```json
{"vulnerability_id": "CVE-2026-1001", "related_ids": [], "cvss_vectors": [],
 "package": "openssl", "package_version": "3.0.11-1", "fixed_version": "3.0.15-1",
 "severity": "Critical", "provider_status": "Unhealthy", "active": true}
```

The collector's output, `aks-image-findings.json`, is a
`registry-findings-set/1.0` document:

| Key | Contents |
|---|---|
| `scope` | `every running container image in AKS cluster test-cluster` |
| `defender_subscriptions` | subscriptions queried (empty offline) |
| `scan` | `COMPLETE / AKS_PODS_LISTED`: the pod listing itself succeeded |
| `stats` | `{"images": 5, "images_without_defender_rows": 3, "unresolved_containers": 1, "findings": 6}` |
| `unresolved_containers` | containers without a usable digest |
| `images[]` | one `registry-findings/1.0` document per image: `image`, `image_digest`, `workloads`, `scan`, `stats` (row counts from `normalize`), `findings` |

## Step 5 — Score every image

This is the same code as EKS: `registry_assess.evaluate_set` downloads one
intelligence snapshot for all images, then runs `evaluate` on each. See the
[decision flowchart in the EKS walkthrough](eks-image-scan-internals.md#step-5--score-every-image).
In short:
- each active finding goes through select_cve → KEV → SSVC Automatable / TI
  → BOD 26-04 table → EPSS amplifier (KEV and 3D/3DF pass through unchanged)
  → OpenVEX for this digest;
- final 3D/3DF → BLOCK;
- no CVE, a failed lookup, or conflicting VEX → REVIEW_REQUIRED;
- image result: any BLOCK → BLOCK; else any REVIEW_REQUIRED or scan state not
  COMPLETE → REVIEW_REQUIRED; else ALLOW;
- overall result: the worst image; any unresolved container → at least
  REVIEW_REQUIRED.

**Worked example**, real values for CVE-2026-1001 in `test-image` with `exposure: public`:

| Input | Value | Source |
|---|---|---|
| KEV | `Y` | CISA KEV catalog snapshot |
| Publicly exposed | `Y` | `exposure: public` |
| Automatable / TI | `Y` / `T` | CISA-ADP SSVC (the Defender row had no CVSS vector; SSVC is used anyway) |
| Base outcome | `3DF` | `policy/bod-26-04.json` |
| EPSS percentile | `0.99` → `Q4` | FIRST EPSS |
| Final outcome | `3DF`, rule `KEV_GUARD` | `policy/epss-amplifier.json` |
| **Finding** | **BLOCK** | |

Results for the 5 test images:

| Image | Result | Why |
|---|---|---|
| `example.azurecr.io/test-image` | **BLOCK** | CVE-2026-1001 above. CVE-2026-1003 is VEX-suppressed (the VEX names this digest), the `Healthy` curl row is inactive, and the duplicate openssl row is folded. |
| `example.azurecr.io/test-worker` | **ALLOW** | CVE-2026-2001 is on the KEV list, but SSVC says not automatable and partial impact, so 14D. KEV doesn't block by itself. |
| `example.azurecr.io/test-api` | REVIEW_REQUIRED | no Defender rows |
| `docker.io/library/test-sidecar` | REVIEW_REQUIRED | no Defender rows (registry not connected) |
| `mcr.microsoft.com/…/azure-cns` | REVIEW_REQUIRED | no Defender rows (AKS system image) |

The overall result is **BLOCK**. The container `tools/test-debug-1/shell`
(only a `containerd://` ID) is listed as unresolved.

## Step 6 — Outputs

| Output | Written by |
|---|---|
| `aks-image-findings.json` | collector (step 4) |
| `intelligence.json` | the KEV / EPSS / SSVC snapshot used |
| `decision.json` | `registry-assessment-set/1.0`: every image, every finding with its inputs, sources and rule |
| `report.md` | summary table (image, result, Defender status, containers, counts), then per image: where it runs, findings, VEX-suppressed. Also appended to the job summary. |
| `GITHUB_OUTPUT` | `admission`, `image_count`, `report_json`, `report_markdown` |

## When something goes wrong

| Situation | Behaviour |
|---|---|
| Invalid input (cluster, resource group, subscription UUIDs, namespace list, mode, exposure, allow-empty-result) | exit **2** before any call |
| `az`, `kubectl` or `kubelogin` missing on the runner | exit **2**, naming the tool |
| `get-credentials`, `kubelogin` or `kubectl` fails | exit **1**, even in shadow mode. The message names the step only (e.g. `get AKS credentials (exit 1)`), never stderr, which can hold tenant, subscription or cluster details. |
| Resource Graph call fails | exit **1**, with a generic message (`read_azure.request`) |
| Truncated page, repeated token, foreign-subscription or duplicate row | exit **1** |
| KEV catalog can't be downloaded | exit **1** |
| EPSS / CVE Services lookup fails for a CVE | that finding is REVIEW_REQUIRED |
| `enforce` mode and result isn't ALLOW | exit **3** after writing all reports |

## Run it locally (offline)

From the repository root, with the synthetic test data. No Azure or cluster access is needed:

```bash
mkdir -p out
python3 scripts/aks_image_findings.py --cluster test-cluster --resource-group rg-test \
  --subscription 11111111-1111-1111-1111-111111111111 \
  --input tests/fixtures/registry/aks-running-bundle.json --output out/aks-image-findings.json
python3 scripts/registry_assess.py --findings out/aks-image-findings.json \
  --intel tests/fixtures/registry/intel.json --vex tests/fixtures/registry/test-image.openvex.json \
  --exposure public --output out/decision.json --markdown out/report.md
python3 -m unittest tests.test_aks_image_findings -v
```

The offline bundle has this shape:
`{"pods": <kubectl get pods -A -o json>, "defender": {"data": [<Resource Graph rows>]}}`.
Add `--allow-empty` to see the no-rows images become ALLOW.

## Where to change things

| To change… | Edit |
|---|---|
| Which containers count as running | `runtime_workloads.parse_pods` (shared with EKS and the runtime PoC) |
| The Defender query or batch size | `aks_image_findings.QUERY`, `DIGESTS_PER_QUERY`, `build_query` |
| How a Defender row is mapped | `defender_image_findings.normalize` (shared with `defender-cloud-scan`) |
| What "no rows" means | `aks_image_findings.image_document` |
| The decision rules | `policy/*.json`, `registry_assess.decide` / `evaluate` (shared with Defender and EKS) |
| The report layout | `registry_assess.markdown_set_report`, `findings_table`, `vex_table` |
