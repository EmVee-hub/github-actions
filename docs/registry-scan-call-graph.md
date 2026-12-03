# Registry scan actions — call graph and resources

How `actions/defender-cloud-scan`, `actions/eks-image-scan` and `actions/aks-image-scan` work internally:
which functions call which, and which external services, credentials and
files each step uses. Function names are the real names in `scripts/`. Boxes
with rounded ends are external resources.

Step-by-step walkthroughs with real example data:
[eks-image-scan-internals.md](eks-image-scan-internals.md) and
[aks-image-scan-internals.md](aks-image-scan-internals.md).

## 1. Pipeline overview

```mermaid
flowchart LR
  WF["Caller workflow<br/>(build, push, cloud login)"] --> ACT["action.yml<br/>(composite)"]
  ACT --> SH["run.sh<br/>validate inputs"]
  SH --> COL["Collector<br/>defender_image_findings.py,<br/>eks_image_findings.py<br/>or aks_image_findings.py"]
  COL --> RF[/"*-findings.json<br/>registry-findings/1.0 (one image)<br/>or registry-findings-set/1.0 (EKS, AKS)"/]
  RF --> RA["registry_assess.py<br/>enrich, score, gate"]
  RA --> DEC[/"decision.json<br/>report.md<br/>intelligence.json"/]
  DEC --> OUT["GITHUB_OUTPUT: admission<br/>GITHUB_STEP_SUMMARY"]
  OUT --> EXIT{"mode = enforce<br/>and not ALLOW?"}
  EXIT -->|yes| FAIL["exit 3"]
  EXIT -->|no| OK["exit 0"]
```

Every collector writes the same provider-neutral `registry-findings/1.0`
document per image, so there is a single evaluator for every registry action.
Defender checks one image (a pre-deploy gate). EKS and AKS check every image
running in a cluster (scheduled monitoring), so they wrap one document per
image in a `registry-findings-set/1.0` document.

## 2. Defender for Cloud collector

```mermaid
flowchart TD
  RS["actions/defender-cloud-scan/run.sh"] --> DM["defender_image_findings.main"]
  RS --> RM["registry_assess.main<br/>(see section 5)"]
  DM --> PS["parse_subscriptions"]
  PS --> SUBS["read_azure.subscriptions"]
  DM --> RUN["run"]
  RUN --> ID["registry_assess.image_digest"]
  RUN --> BQ["build_query"]
  BQ --> ID
  RUN -->|"input-file set"| LO["load_offline"]
  RUN -->|"live: once per subscription,<br/>repeated until rows or wait-minutes"| COLL["read_azure.collect"]
  COLL --> REQ["read_azure.request"]
  REQ --> ARG[("az rest POST<br/>Azure Resource Graph")]
  RUN --> NORM["normalize"]
  NORM --> TXT["text"]
  NORM --> CV["cvss_vectors"]
```

- `build_query` validates the digest format, then puts it into the KQL
  (`securityresources`, `microsoft.security/assessments`, category
  `SoftwareUpdate`, `tostring(properties) contains '<digest>'`).
- `read_azure.collect` handles paging (`$skipToken`). It rejects truncated,
  repeated or out-of-scope pages.
- `normalize` checks the digest again in each row's properties. It expands
  `CvesDetails` (array or JSON string) into one finding per CVE, and marks
  `Healthy` / `NotApplicable` rows as inactive.

## 3. EKS running images collector

```mermaid
flowchart TD
  RS2["actions/eks-image-scan/run.sh"] --> EM["eks_image_findings.main"]
  RS2 --> RM2["registry_assess.main<br/>(see section 5)"]
  EM --> RUN2["run"]
  RUN2 -->|"live"| RCP["read_cluster_pods"]
  RCP --> RC["run_command"]
  RC --> EKS[("aws eks update-kubeconfig<br/>kubectl get pods -A")]
  RUN2 -->|"input-file set"| LO2["load_offline"]
  LO2 --> OC["offline_call"]
  RUN2 --> RI["running_ecr_images"]
  RI --> RWI["runtime_workloads.running_images"]
  RWI --> PP["runtime_workloads.parse_pods"]
  RUN2 -->|"per ECR region"| FFD["findings_for_digests"]
  RUN2 -->|"per ECR region"| CFR["coverage_for_repositories"]
  FFD --> AP["all_pages"]
  CFR --> AP
  FFD --> CH["chunks"]
  CFR --> CH
  AP --> INSP["inspector"]
  INSP --> RC
  RC --> INS[("aws inspector2<br/>list-findings<br/>list-coverage")]
  RUN2 --> CBD["coverage_by_digest"]
  RUN2 --> IDOC["image_document"]
  IDOC --> FD["finding_digests"]
  IDOC --> NM["normalize"]
  IDOC --> SS["scan_state"]
```

- `read_cluster_pods` writes a temporary kubeconfig and lists pods in every
  namespace.
- `running_ecr_images` calls `runtime_workloads.running_images`, which uses
  `parse_pods` (running containers only, registry digests only), groups
  containers by digest, and keeps the containers without a digest as
  `unresolved_containers`. It then marks which images are in ECR.
- `findings_for_digests` asks `list-findings` for the running digests
  (`ecrImageHash`, 10 per call, not `CLOSED`, no severity filter).
  `coverage_for_repositories` asks `list-coverage` for the running
  repositories. Both run in each ECR image's own region.
- `scan_state` sets COMPLETE only for an ECR image whose coverage is
  `ACTIVE`. `NOT_IN_ECR`, `NOT_IN_INSPECTOR_COVERAGE` and inactive scans are
  INCOMPLETE → REVIEW_REQUIRED.
- `run_command` logs only the AWS error code, never stderr (which can hold
  account IDs, ARNs and cluster names).

## 4. AKS running images collector (Defender for Cloud)

```mermaid
flowchart TD
  RS3["actions/aks-image-scan/run.sh"] --> AM["aks_image_findings.main"]
  RS3 --> RM3["registry_assess.main<br/>(see section 5)"]
  AM --> PSUB["parse_subscriptions"]
  AM --> RUN3["run"]
  RUN3 -->|"live"| RCP3["read_cluster_pods"]
  RCP3 --> RC3["run_command"]
  RC3 --> AKS[("az aks get-credentials<br/>kubelogin convert-kubeconfig<br/>kubectl get pods -A")]
  RUN3 -->|"input-file set"| LO3["load_offline"]
  RUN3 --> RWI3["runtime_workloads.running_images"]
  RWI3 --> PP3["runtime_workloads.parse_pods"]
  RUN3 -->|"live"| DR["defender_rows"]
  DR --> BQ3["build_query<br/>(20 digests per query)"]
  DR --> COLL3["read_azure.collect"]
  COLL3 --> REQ3["read_azure.request"]
  REQ3 --> ARG3[("az rest POST<br/>Azure Resource Graph")]
  RUN3 --> IDOC3["image_document"]
  IDOC3 --> NORM3["defender_image_findings.normalize"]
```

- `read_cluster_pods` writes a temporary kubeconfig, converts it to use the
  runner's `az login` (`kubelogin`), and lists pods in every namespace.
  `run_command` names the failed step only, never stderr.
- `defender_rows` runs one Resource Graph query per 20 running digests in
  each Defender subscription. `build_query` accepts only strict
  `sha256:<64 hex>` digests, so nothing else can reach the KQL.
- `image_document` reuses the Defender action's `normalize`, which checks
  the digest again per row. No rows → `NO_RESULTS` → REVIEW_REQUIRED, unless
  `allow-empty-result` is true.

## 5. Shared evaluator — `registry_assess.py`

```mermaid
flowchart TD
  RM["registry_assess.main"] --> VD["validate_document"]
  RM -->|"EKS / AKS set"| VFS["validate_finding_set"]
  VFS --> VD
  RM -->|"vex-path set"| VV["validate_vex.validate"]
  RM -->|"intel-file not set"| FI["fetch_intel"]
  FI --> FS["fetch_runtime_intel.fetch_snapshot"]
  FS --> GJ["fetch_runtime_intel.get_json"]
  GJ --> KEV[("CISA KEV feed")]
  GJ --> EPSS[("FIRST EPSS API")]
  FS --> PK["parse_kev"]
  FS --> PE["parse_epss"]
  FS --> FO["fetch_vulnrichment.fetch_one"]
  FO --> CVES[("CVE Services<br/>CISA-ADP SSVC")]
  FO --> PC["fetch_vulnrichment.parse_cisa_ssvc"]
  RM -->|"one image"| EV["evaluate"]
  RM -->|"EKS / AKS set"| ES["evaluate_set"]
  ES -->|"once per image"| EV
  EV --> VD
  EV --> VI["validate_intel"]
  EV --> ID3["image_digest"]
  EV --> LP["evaluate.load_policy"]
  LP --> POL[("policy/bod-26-04.json<br/>policy/epss-amplifier.json")]
  EV --> DD["dedupe"]
  DD --> SC["select_cve"]
  EV --> DE["decide"]
  DE --> SC
  DE --> TI["evaluate.technical_impact"]
  DE --> AA["evaluate.apply_amp"]
  AA --> EB["evaluate.epss_bin"]
  EV --> VS["vex_status"]
  VS --> PID["product_ids"]
  VS --> CM["component_matches"]
  CM --> PID
  CM --> PNV["purl_name_version"]
  RM -->|"one image"| MR["markdown_report"]
  RM -->|"EKS / AKS set"| MSR["markdown_set_report"]
  MR --> FT["findings_table"]
  MR --> VT["vex_table"]
  MSR --> FT
  MSR --> VT
```

Order inside `evaluate`:
1. Validate the findings document and the intelligence snapshot.
2. Check the image digest matches.
3. Load the policy files.
4. Split findings into active and inactive.
5. Fold duplicates.
6. Run `decide` on each finding (KEV → PE / Automatable / TI → BOD table →
   EPSS amplifier).
7. Run `vex_status` on each finding.
8. Set the admission: any BLOCK → BLOCK; any REVIEW_REQUIRED, or a scan state
   other than `COMPLETE` → REVIEW_REQUIRED; otherwise ALLOW.

`evaluate_set` (EKS, AKS) runs `evaluate` for each image with one shared
intelligence snapshot (`fetch_intel` collects the CVEs of all images), then
takes the worst image as the overall admission. Any container without an
image digest also → REVIEW_REQUIRED.

`evaluate.py`, `validate_vex.py`, `fetch_runtime_intel.py` and
`fetch_vulnrichment.py` already existed and are reused unchanged. The Grype
action uses the same policy functions.

## 6. Resources

### External services

| Resource | Used by | Access | Credentials / permissions | If it fails |
|---|---|---|---|---|
| Azure Resource Graph, `POST https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2024-04-01` (through `az rest`) | `read_azure.request` (Defender, AKS) | Read: KQL over `securityresources` | `azure/login` (OIDC); **Reader** or **Security Reader** on each subscription; Defender for Containers or Defender CSPM with registry access | Action fails (exit 1), even in shadow mode |
| AKS `listClusterUserCredential` (through `az aks get-credentials`) | `aks_image_findings.read_cluster_pods` | Read: kubeconfig for the cluster | `azure/login`; **Azure Kubernetes Service Cluster User Role** on the cluster | Action fails (exit 1), even in shadow mode |
| Kubernetes API `GET /api/v1/pods` on AKS (through `kubectl`, `kubelogin`) | `aks_image_findings.read_cluster_pods` | Read: pods in every namespace | **Azure Kubernetes Service RBAC Reader** at cluster scope, or RBAC `list pods` | Action fails (exit 1), even in shadow mode |
| Amazon EKS `DescribeCluster` (through `aws eks update-kubeconfig`) | `eks_image_findings.read_cluster_pods` | Read: cluster endpoint for a temporary kubeconfig | `aws-actions/configure-aws-credentials`; `eks:DescribeCluster` on the cluster | Action fails (exit 1), even in shadow mode |
| Kubernetes API `GET /api/v1/pods` (through `kubectl get pods -A`) | `eks_image_findings.read_cluster_pods` | Read: pods in every namespace | EKS access entry with `AmazonEKSViewPolicy` at cluster scope (or RBAC `list pods`) | Action fails (exit 1), even in shadow mode |
| Amazon Inspector `ListFindings` (through `aws inspector2`) | `eks_image_findings.findings_for_digests` | Read: findings for the running digests | `inspector2:ListFindings` | Action fails (exit 1), even in shadow mode |
| Amazon Inspector `ListCoverage` (through `aws inspector2`) | `eks_image_findings.coverage_for_repositories` | Read: scan status per image | `inspector2:ListCoverage` | Action fails (exit 1); a digest missing from coverage → REVIEW_REQUIRED |
| CISA KEV catalog, `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | `fetch_runtime_intel.fetch_snapshot` | Public GET, whole catalog | None | **Fatal**: without a complete catalog, KEV=N can't be shown, so the action fails |
| FIRST EPSS, `https://api.first.org/data/v1/epss` (20 CVEs per request) | `fetch_runtime_intel.fetch_snapshot` | Public GET | None | Those CVEs get `FETCH_ERROR` → REVIEW_REQUIRED |
| CVE Services, `https://cveawg.mitre.org/api/cve/<CVE>` (CISA-ADP SSVC) | `fetch_vulnrichment.fetch_one` | Public GET, one per CVE, retried | None | `FETCH_ERROR` / `INVALID_SSVC` → REVIEW_REQUIRED; 404 or no SSVC → documented defaults |

With `input-file` and `intel-file` set, the actions make **no network calls**.
The CI jobs run them this way.

### Runner tools

| Tool | Needed for |
|---|---|
| `bash`, `python3` ≥ 3.10 (standard library only) | Always |
| Azure CLI `az` | Defender and AKS live mode |
| `kubectl`, `kubelogin` | AKS live mode (`kubelogin` is not preinstalled: `azure/use-kubelogin`) |
| AWS CLI `aws`, `kubectl` | EKS live mode |

GitHub-hosted Ubuntu runners include all of these.

### Repository files

| File | Read by |
|---|---|
| `policy/bod-26-04.json`, `policy/epss-amplifier.json` | `evaluate.load_policy` |
| Caller's OpenVEX (`vex-path`) | `validate_vex.validate`, then `vex_status` |
| `scripts/read_azure.py` | Defender and AKS collectors (`collect`, `subscriptions`) |
| `scripts/runtime_workloads.py` | EKS and AKS collectors (`running_images`, `parse_pods`) |
| `scripts/defender_image_findings.py` | AKS collector (`normalize`) |
| `scripts/evaluate.py`, `scripts/validate_vex.py`, `scripts/fetch_runtime_intel.py`, `scripts/fetch_vulnrichment.py` | `registry_assess.py` |

### Files written (in `report-directory`)

| File | Written by | Contents |
|---|---|---|
| `defender-findings.json` / `eks-image-findings.json` / `aks-image-findings.json` | Collector | Normalized findings, scan state, stats; KQL used (Defender); per image: where it runs, scan state, findings (EKS, AKS) |
| `intelligence.json` | `registry_assess.main` | KEV / EPSS / SSVC snapshot used for this decision |
| `decision.json` | `registry_assess.evaluate` / `evaluate_set` | Every finding with its inputs, sources, outcomes and admission (per image for EKS and AKS) |
| `report.md` | `registry_assess.markdown_report` / `markdown_set_report` | Human summary, also appended to the job summary |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Finished; in `shadow` mode, any admission |
| 1 | Collector or evaluator error (cloud API, KEV feed, invalid VEX or input) |
| 2 | Invalid action input (mode, exposure, image not pinned by digest, cluster, region, subscription, …) |
| 3 | `enforce` mode and admission is BLOCK or REVIEW_REQUIRED |
