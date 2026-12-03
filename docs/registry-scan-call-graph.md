# Registry scan actions — call graph and resources

How `actions/defender-cloud-scan` and `actions/ecr-scan` work internally:
which functions call which, and which external services, credentials and
files each step uses. Function names are the real names in `scripts/`. Boxes
with rounded ends are external resources.

## 1. Pipeline overview

```mermaid
flowchart LR
  WF["Caller workflow<br/>(build, push, cloud login)"] --> ACT["action.yml<br/>(composite)"]
  ACT --> SH["run.sh<br/>validate inputs"]
  SH --> COL["Collector<br/>defender_image_findings.py<br/>or ecr_running_findings.py"]
  COL --> RF[/"*-findings.json<br/>registry-findings/1.0 (one image)<br/>or registry-findings-set/1.0 (ECR)"/]
  RF --> RA["registry_assess.py<br/>enrich, score, gate"]
  RA --> DEC[/"decision.json<br/>report.md<br/>intelligence.json"/]
  DEC --> OUT["GITHUB_OUTPUT: admission<br/>GITHUB_STEP_SUMMARY"]
  OUT --> EXIT{"mode = enforce<br/>and not ALLOW?"}
  EXIT -->|yes| FAIL["exit 3"]
  EXIT -->|no| OK["exit 0"]
```

Every collector writes the same provider-neutral `registry-findings/1.0`
document per image, so there is a single evaluator for every registry action.
Defender checks one image (a pre-deploy gate). ECR checks every running image
(scheduled monitoring), so it wraps one document per image in a
`registry-findings-set/1.0` document.

## 2. Defender for Cloud collector

```mermaid
flowchart TD
  RS["actions/defender-cloud-scan/run.sh"] --> DM["defender_image_findings.main"]
  RS --> RM["registry_assess.main<br/>(see section 4)"]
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

## 3. Amazon ECR running images collector

```mermaid
flowchart TD
  RS2["actions/ecr-scan/run.sh"] --> EM["ecr_running_findings.main"]
  RS2 --> RM2["registry_assess.main<br/>(see section 4)"]
  EM --> RUN2["run"]
  RUN2 --> FC["filter_criteria"]
  RUN2 -->|"live"| ST["ecr_scanning_status"]
  RUN2 -->|"live"| LP2["list_finding_pages"]
  ST --> AWS["aws"]
  LP2 --> AWS
  AWS --> INS[("aws inspector2 CLI<br/>batch-get-account-status<br/>list-findings")]
  RUN2 -->|"input-file set"| LO2["load_offline"]
  RUN2 --> GBI["group_by_image"]
  GBI --> IR["image_reference"]
  GBI --> NM["normalize"]
```

- `filter_criteria` builds the query: ECR container images,
  package vulnerabilities, not `CLOSED`, `ecrImageInUseCount >= 1`, and
  optionally one repository. There is no severity filter.
- `ecr_scanning_status` reads `batch-get-account-status`. Anything but
  `ENABLED` makes the scan state INCOMPLETE → REVIEW_REQUIRED.
- `list_finding_pages` follows every `nextToken` and rejects a repeated token.
- `aws` logs only the AWS error code, never the error details.
- `group_by_image` makes one `registry-findings/1.0` document per image
  digest; `normalize` makes one finding per vulnerable package. `CLOSED`
  findings are inactive; `SUPPRESSED` findings stay active.

## 4. Shared evaluator — `registry_assess.py`

```mermaid
flowchart TD
  RM["registry_assess.main"] --> VD["validate_document"]
  RM -->|"ECR set"| VFS["validate_finding_set"]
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
  RM -->|"ECR set"| ES["evaluate_set"]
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
  RM -->|"ECR set"| MSR["markdown_set_report"]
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

`evaluate_set` (ECR) runs `evaluate` for each image with one shared
intelligence snapshot (`fetch_intel` collects the CVEs of all images), then
takes the worst image as the overall admission. An INCOMPLETE set scan state
(Inspector ECR scanning not enabled) → REVIEW_REQUIRED.

`evaluate.py`, `validate_vex.py`, `fetch_runtime_intel.py` and
`fetch_vulnrichment.py` already existed and are reused unchanged. The Grype
action uses the same policy functions.

## 5. Resources

### External services

| Resource | Used by | Access | Credentials / permissions | If it fails |
|---|---|---|---|---|
| Azure Resource Graph, `POST https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2024-04-01` (through `az rest`) | `read_azure.request` (Defender) | Read: KQL over `securityresources` | `azure/login` (OIDC); **Reader** or **Security Reader** on each subscription; Defender for Containers or Defender CSPM with registry access | Action fails (exit 1), even in shadow mode |
| Amazon Inspector `BatchGetAccountStatus` (through `aws inspector2`) | `ecr_running_findings.ecr_scanning_status` | Read: is ECR scanning enabled | `aws-actions/configure-aws-credentials`; `inspector2:BatchGetAccountStatus` | Action fails (exit 1); not `ENABLED` → REVIEW_REQUIRED |
| Amazon Inspector `ListFindings` (through `aws inspector2`) | `ecr_running_findings.list_finding_pages` | Read: findings for running ECR images | `inspector2:ListFindings` | Action fails (exit 1), even in shadow mode |
| CISA KEV catalog, `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | `fetch_runtime_intel.fetch_snapshot` | Public GET, whole catalog | None | **Fatal**: without a complete catalog, KEV=N can't be shown, so the action fails |
| FIRST EPSS, `https://api.first.org/data/v1/epss` (20 CVEs per request) | `fetch_runtime_intel.fetch_snapshot` | Public GET | None | Those CVEs get `FETCH_ERROR` → REVIEW_REQUIRED |
| CVE Services, `https://cveawg.mitre.org/api/cve/<CVE>` (CISA-ADP SSVC) | `fetch_vulnrichment.fetch_one` | Public GET, one per CVE, retried | None | `FETCH_ERROR` / `INVALID_SSVC` → REVIEW_REQUIRED; 404 or no SSVC → documented defaults |

With `input-file` and `intel-file` set, the actions make **no network calls**.
The CI jobs run them this way.

### Runner tools

| Tool | Needed for |
|---|---|
| `bash`, `python3` ≥ 3.10 (standard library only) | Always |
| Azure CLI `az` | Defender live mode |
| AWS CLI `aws` | ECR live mode |

GitHub-hosted Ubuntu runners include all of these.

### Repository files

| File | Read by |
|---|---|
| `policy/bod-26-04.json`, `policy/epss-amplifier.json` | `evaluate.load_policy` |
| Caller's OpenVEX (`vex-path`) | `validate_vex.validate`, then `vex_status` |
| `scripts/read_azure.py` | Defender collector (`collect`, `subscriptions`) |
| `scripts/evaluate.py`, `scripts/validate_vex.py`, `scripts/fetch_runtime_intel.py`, `scripts/fetch_vulnrichment.py` | `registry_assess.py` |

### Files written (in `report-directory`)

| File | Written by | Contents |
|---|---|---|
| `defender-findings.json` / `ecr-running-findings.json` | Collector | Normalized findings, scan state, stats; KQL used (Defender), filter criteria and findings per image (ECR) |
| `intelligence.json` | `registry_assess.main` | KEV / EPSS / SSVC snapshot used for this decision |
| `decision.json` | `registry_assess.evaluate` / `evaluate_set` | Every finding with its inputs, sources, outcomes and admission (per image for ECR) |
| `report.md` | `registry_assess.markdown_report` / `markdown_set_report` | Human summary, also appended to the job summary |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Finished; in `shadow` mode, any admission |
| 1 | Collector or evaluator error (cloud API, KEV feed, invalid VEX or input) |
| 2 | Invalid action input (mode, exposure, image not pinned by digest, region, …) |
| 3 | `enforce` mode and admission is BLOCK or REVIEW_REQUIRED |
