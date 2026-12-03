# How `eks-image-scan` works — module walkthrough

For maintainers. It explains, step by step, how the EKS running images scan
turns a list of pods into an ALLOW / BLOCK / REVIEW_REQUIRED decision, using
the synthetic test data so every example is real output.

- How to use the action: [eks-image-scan.md](eks-image-scan.md)
- Every function call and resource: [registry-scan-call-graph.md](registry-scan-call-graph.md) (section 3)
- The Azure counterpart: [aks-image-scan-internals.md](aks-image-scan-internals.md)

## The modules

| File | Job |
|---|---|
| `actions/eks-image-scan/action.yml` | Declares the inputs and passes them to `run.sh` as `INPUT_*` variables. |
| `actions/eks-image-scan/run.sh` | Validates inputs (exit 2), builds the arguments, runs the two Python steps, writes job outputs, and exits 3 in `enforce` mode when the result isn't ALLOW. |
| `scripts/eks_image_findings.py` | **Collector.** Lists running images in the cluster and asks Inspector about each one. Writes `eks-image-findings.json`. |
| `scripts/runtime_workloads.py` | Turns `kubectl get pods` output into running containers and image digests. Shared with the AKS action and the runtime PoC. |
| `scripts/registry_assess.py` | **Evaluator.** Scores every image with the policy and picks the worst result. Shared with the Defender and AKS actions. |
| `scripts/evaluate.py`, `fetch_runtime_intel.py`, `fetch_vulnrichment.py`, `validate_vex.py` | Policy table lookups, KEV / EPSS / SSVC download, VEX validation. Shared with the Grype action. |
| `policy/bod-26-04.json`, `policy/epss-amplifier.json` | The decision tables. |

## End to end

```mermaid
sequenceDiagram
  autonumber
  participant WF as Caller workflow
  participant SH as run.sh
  participant COL as eks_image_findings.py
  participant K8S as EKS (aws eks / kubectl)
  participant INS as Amazon Inspector
  participant EVA as registry_assess.py
  participant INT as CISA KEV, FIRST EPSS,<br/>CVE Services

  WF->>SH: inputs (cluster, region, mode, ...)
  SH->>SH: validate_inputs (bad input → exit 2)
  SH->>COL: --cluster --region [--exclude-namespaces]
  COL->>K8S: aws eks update-kubeconfig (temporary file)
  COL->>K8S: kubectl get pods --all-namespaces -o json
  K8S-->>COL: pods
  COL->>COL: running_ecr_images: group containers by digest
  loop each ECR region with running images
    COL->>INS: list-findings (ecrImageHash = running digests, 10 per call)
    COL->>INS: list-coverage (ecrRepositoryName = running repositories)
  end
  COL->>COL: scan_state + image_document per image
  COL-->>SH: eks-image-findings.json (registry-findings-set/1.0)
  SH->>EVA: --findings eks-image-findings.json
  EVA->>INT: one snapshot for every CVE of every image
  EVA->>EVA: evaluate_set → evaluate each image → worst wins
  EVA-->>SH: prints ALLOW / BLOCK / REVIEW_REQUIRED
  SH->>WF: GITHUB_OUTPUT, job summary, exit 0 or 3
```

## Step 1 — Which images are running?

`read_cluster_pods` writes a kubeconfig to a temporary folder with
`aws eks update-kubeconfig`, then runs `kubectl get pods --all-namespaces -o json`.
The caller's `~/.kube/config` is never touched.

`runtime_workloads.running_images` (built on `parse_pods`) keeps a container only when:

1. its pod phase is `Running` or `Pending` (a Pending pod can have a running init container);
2. the container's own state is `running` (app, init and ephemeral containers all count);
3. it has a **registry manifest digest**: taken from `imageID` when that holds
   `@sha256:`, or from the `image` reference. A `containerd://sha256:…` ID is
   **refused**, because it can be a config digest that no registry knows;
4. its image names a registry host. Bare names like `nginx:1.25` aren't
   assumed to be Docker Hub.

Containers that fail 3 or 4 go to `unresolved_containers` (reason
`IMAGE_MANIFEST_DIGEST_OR_REGISTRY_UNKNOWN`). Namespaces in
`exclude-namespaces` are dropped. The rest are grouped by digest, so two
replicas of one image become **one image with two workloads**.
`running_ecr_images` then marks which images are in ECR, and in which account
and region, from the registry host.

**Example.** This container status from `kubectl`:

```json
{"name": "app",
 "image": "123456789012.dkr.ecr.eu-west-1.amazonaws.com/test-image:latest",
 "imageID": "docker-pullable://123456789012.dkr.ecr.eu-west-1.amazonaws.com/test-image@sha256:000…001",
 "state": {"running": {"startedAt": "2026-12-03T06:00:00Z"}}}
```

and a second replica become one running image:

```json
{"image": "123456789012.dkr.ecr.eu-west-1.amazonaws.com/test-image@sha256:000…001",
 "image_digest": "sha256:000…001",
 "registry": "123456789012.dkr.ecr.eu-west-1.amazonaws.com",
 "repository": "test-image",
 "ecr_account": "123456789012", "ecr_region": "eu-west-1",
 "workloads": ["shop/test-image-7d9f-a/app", "shop/test-image-7d9f-b/app"]}
```

## Step 2 — Ask Inspector about each ECR image

For each ECR region that has running images, the collector makes two kinds of
calls. Inspector accepts at most 10 values per filter field, so `chunks`
splits the lists into groups of 10.

**Findings** (`findings_for_digests`): only for the running digests, never
the whole account.

```json
{"resourceType":  [{"comparison": "EQUALS",     "value": "AWS_ECR_CONTAINER_IMAGE"}],
 "findingType":   [{"comparison": "EQUALS",     "value": "PACKAGE_VULNERABILITY"}],
 "findingStatus": [{"comparison": "NOT_EQUALS", "value": "CLOSED"}],
 "ecrImageHash":  [{"comparison": "EQUALS", "value": "sha256:000…001"}, "… up to 10"]}
```

There is **no severity filter**. The policy decides, and a KEV CVE rated
MEDIUM must still be seen.

**Coverage** (`coverage_for_repositories`): was each image actually scanned?

```json
{"resourceType":      [{"comparison": "EQUALS", "value": "AWS_ECR_CONTAINER_IMAGE"}],
 "ecrRepositoryName": [{"comparison": "EQUALS", "value": "test-image"}, "… up to 10"]}
```

`all_pages` follows every `nextToken` (`--max-results 100 --no-paginate`). It
fails on a repeated token or a response without the expected array.
`coverage_by_digest` reads the digest from the end of each coverage
`resourceId`:

```json
{"resourceId": "arn:aws:ecr:eu-west-1:123456789012:repository/test-image/sha256:000…001",
 "scanStatus": {"statusCode": "ACTIVE", "reason": "SUCCESSFUL"}}
```

## Step 3 — Was the image fully scanned?

`scan_state` decides, per image, whether its findings can be trusted as complete:

```mermaid
flowchart TD
  A["Running image"] --> B{"Registry is ECR?"}
  B -->|no| N1["INCOMPLETE<br/>NOT_IN_ECR"]
  B -->|yes| C{"Digest in Inspector coverage?"}
  C -->|no| N2["INCOMPLETE<br/>NOT_IN_INSPECTOR_COVERAGE"]
  C -->|yes| D{"scanStatus.statusCode = ACTIVE?"}
  D -->|no| N3["INCOMPLETE<br/>INSPECTOR_&lt;code&gt; + reason"]
  D -->|yes| OK["COMPLETE<br/>INSPECTOR_ACTIVE"]
  N1 & N2 & N3 --> R["image is REVIEW_REQUIRED<br/>(never ALLOW)"]
  OK --> E["findings decide the image"]
```

An INCOMPLETE image can still be BLOCK if it has an urgent finding. It just
can never be ALLOW.

## Step 4 — Inspector finding → registry finding

`image_document` keeps only the findings whose resource names this image's
digest (`finding_digests`). A finding for an image that isn't running is
ignored. `normalize` writes **one row per vulnerable package**:

| Inspector field | Registry finding field |
|---|---|
| `packageVulnerabilityDetails.vulnerabilityId` | `vulnerability_id` |
| `…relatedVulnerabilities` | `related_ids` (a GHSA can be mapped to a CVE through these) |
| `…cvss[].scoringVector` | `cvss_vectors` (fallback for technical impact) |
| `vulnerablePackages[].name / version-release / fixedInVersion` | `package`, `package_version`, `fixed_version` |
| `severity` | `severity` (shown only, never scored) |
| `status` | `provider_status`; `active` is false only for `CLOSED`. **`SUPPRESSED` stays active**: an Inspector rule isn't project VEX. |

Real output for `test-image`:

```json
{"vulnerability_id": "CVE-2026-1001", "related_ids": [],
 "cvss_vectors": ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"],
 "package": "openssl", "package_version": "3.0.11-1.amzn2023", "fixed_version": "3.0.15",
 "severity": "CRITICAL", "provider_status": "ACTIVE", "active": true}
```

The collector's output, `eks-image-findings.json`, is a
`registry-findings-set/1.0` document:

| Key | Contents |
|---|---|
| `scope` | `every running container image in EKS cluster test-cluster (eu-west-1)` |
| `scan` | `COMPLETE / EKS_PODS_LISTED`: the pod listing itself succeeded |
| `stats` | `{"images": 7, "images_not_fully_scanned": 4, "unresolved_containers": 1, "findings": 5}` |
| `unresolved_containers` | containers without a usable digest |
| `images[]` | one `registry-findings/1.0` document per image: `image`, `image_digest`, `workloads`, `scan`, `findings` |

## Step 5 — Score every image

`registry_assess.evaluate_set` downloads one intelligence snapshot for the
CVEs of all images (`fetch_intel`), then runs `evaluate` on each image:

1. Split findings into active and inactive. Fold duplicates (same CVE,
   package and version).
2. `decide` each active finding:

```mermaid
flowchart TD
  F["Active finding"] --> S{"select_cve: CVE in id<br/>or related_ids?"}
  S -->|no| RV1["REVIEW_REQUIRED<br/>NO_CVE_MAPPING"]
  S -->|yes| I{"EPSS and SSVC<br/>lookups OK?"}
  I -->|no| RV2["REVIEW_REQUIRED<br/>INTELLIGENCE_…"]
  I -->|yes| K["KEV = in the complete CISA catalog?"]
  K --> T["Automatable + Technical Impact<br/>from CISA-ADP SSVC; if missing:<br/>Automatable=Y, TI from CVSS vector"]
  T --> B["BOD 26-04 table:<br/>(KEV, Public, Automatable, TI) → base"]
  B --> G{"KEV = Y or base is 3D/3DF?"}
  G -->|yes| P["final = base (guard)"]
  G -->|no| A["EPSS quartile amplifier<br/>(never creates 3DF)"]
  P & A --> V{"OpenVEX not_affected / fixed<br/>for this digest?"}
  V -->|yes| SUP["VEX-suppressed<br/>(listed, doesn't count)"]
  V -->|no| D{"final is 3D or 3DF?"}
  D -->|yes| BL["BLOCK"]
  D -->|no| AL["ALLOW"]
```

   Conflicting VEX statements for one finding → REVIEW_REQUIRED. Inactive
   (`CLOSED`) findings are only counted.
3. Image result: any BLOCK → **BLOCK**; else any REVIEW_REQUIRED or scan
   state not COMPLETE → **REVIEW_REQUIRED**; else **ALLOW**.
4. Overall result (`evaluate_set`): the worst image. Any unresolved
   container also makes it at least REVIEW_REQUIRED.

**Worked example**, real values for CVE-2026-1001 in `test-image` with `exposure: public`:

| Input | Value | Source |
|---|---|---|
| KEV | `Y` | CISA KEV catalog snapshot |
| Publicly exposed | `Y` | `exposure: public` |
| Automatable / TI | `Y` / `T` | CISA-ADP SSVC |
| Base outcome | `3DF` | `policy/bod-26-04.json` |
| EPSS percentile | `0.99` → `Q4` | FIRST EPSS |
| Final outcome | `3DF`, rule `KEV_GUARD` (KEV passes through unchanged) | `policy/epss-amplifier.json` |
| VEX | `ACTIVE` (no statement for this CVE) | `vex-path` |
| **Finding** | **BLOCK** | |

`test-image` has 1 BLOCK and 2 ALLOW findings. CVE-2026-1003 is
VEX-suppressed, because the VEX names this digest. The same CVE in
`test-worker` is not suppressed, because VEX only applies to the digest it
names. So `test-image` is **BLOCK**. Across the 7 test images the result is
2 BLOCK, 4 REVIEW_REQUIRED (not fully scanned) and 1 ALLOW, so the overall
result is **BLOCK**.

## Step 6 — Outputs

| Output | Written by |
|---|---|
| `eks-image-findings.json` | collector (step 4) |
| `intelligence.json` | the KEV / EPSS / SSVC snapshot used |
| `decision.json` | `registry-assessment-set/1.0`: every image, every finding with its inputs, sources and rule |
| `report.md` | summary table (image, result, scan state, containers, counts), then per image: where it runs, findings, VEX-suppressed. Also appended to the job summary. |
| `GITHUB_OUTPUT` | `admission`, `image_count`, `report_json`, `report_markdown` |

## When something goes wrong

| Situation | Behaviour |
|---|---|
| Invalid input (cluster name, region, namespace list, mode, exposure) | exit **2** before any call |
| `aws` / `kubectl` missing on the runner | exit **2** |
| `update-kubeconfig`, `kubectl` or an Inspector call fails | exit **1**, even in shadow mode. Only the AWS error code is logged (e.g. `AccessDeniedException`), never stderr, which can hold ARNs or cluster names. |
| Repeated pagination token or malformed response | exit **1** |
| KEV catalog can't be downloaded | exit **1**: without the complete catalog, KEV=N can't be stated |
| EPSS / CVE Services lookup fails for a CVE | that finding is REVIEW_REQUIRED |
| `enforce` mode and result isn't ALLOW | exit **3** after writing all reports |

## Run it locally (offline)

From the repository root, with the synthetic test data. No AWS or cluster access is needed:

```bash
mkdir -p out
python3 scripts/eks_image_findings.py --cluster test-cluster --region eu-west-1 \
  --input tests/fixtures/registry/eks-running-bundle.json --output out/eks-image-findings.json
python3 scripts/registry_assess.py --findings out/eks-image-findings.json \
  --intel tests/fixtures/registry/intel.json --vex tests/fixtures/registry/test-image.openvex.json \
  --exposure public --output out/decision.json --markdown out/report.md
python3 -m unittest tests.test_eks_image_findings -v
```

The offline bundle has this shape:
`{"pods": <kubectl get pods -A -o json>, "inspector": {"<region>": {"findings": [...], "coverage": [...]}}}`.
`offline_call` serves it in place of the AWS CLI.

## Where to change things

| To change… | Edit |
|---|---|
| Which containers count as running | `runtime_workloads.parse_pods` (shared with AKS and the runtime PoC) |
| The Inspector filters | `findings_for_digests`, `coverage_for_repositories` |
| What "fully scanned" means | `scan_state` |
| How a finding is mapped | `normalize` |
| The decision rules | `policy/*.json`, `registry_assess.decide` / `evaluate` (shared with Defender and AKS) |
| The report layout | `registry_assess.markdown_set_report`, `findings_table`, `vex_table` |
