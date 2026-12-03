# `actions/ecr-scan` — Amazon ECR image scan CI gate

Evaluates **Amazon ECR image scan findings for one digest-pinned image**. It
works with both basic scanning and enhanced scanning (Amazon Inspector). It
uses the same CISA BOD 26-04 + EPSS policy and the same ALLOW / BLOCK /
REVIEW_REQUIRED gate as `actions/grype-policy-scan` and
`actions/defender-cloud-scan`. It is a separate action: it does not run Grype.

Function call graph and every resource it uses: [registry-scan-call-graph.md](registry-scan-call-graph.md).

## Usage

```yaml
permissions:
  contents: read
  id-token: write   # OIDC for configure-aws-credentials

steps:
  # ... build and push to ECR, capture the pushed digest ...
  - uses: aws-actions/configure-aws-credentials@<reviewed-sha>
    with:
      role-to-assume: ${{ vars.AWS_SCAN_ROLE_ARN }}
      aws-region: eu-west-1

  - name: ECR scan policy gate
    id: ecr
    uses: EmVee-hub/github-actions/actions/ecr-scan@<reviewed-sha>
    with:
      image: 123456789012.dkr.ecr.eu-west-1.amazonaws.com/payments-api@${{ steps.push.outputs.digest }}
      vex-path: vex/openvex.json
      exposure: public
      mode: shadow

  - uses: actions/upload-artifact@<reviewed-sha>
    if: always()
    with:
      name: ecr-security-report
      path: security-reports/ecr/
```

**IAM:** see [`iam/ecr-scan/read-policy.json`](../iam/ecr-scan/read-policy.json).
It allows `ecr:DescribeImageScanFindings` on the repository, plus
`ecr:StartImageScan` only if you use `start-scan`. With enhanced scanning the
findings come from Amazon Inspector, so the role also gets
`inspector2:ListFindings`. Check that in your account on the first run. The
runner needs the AWS CLI, which GitHub-hosted Ubuntu runners include.

| Input | Default | Meaning |
|---|---|---|
| `image` | required | `<account>.dkr.ecr.<region>.amazonaws.com/<repository>@sha256:<64 hex>`. The registry ID, region and repository are read from it. Tags are rejected. |
| `region` | from image | Override the region. |
| `vex-path` | — | Optional OpenVEX file. A statement applies when a product names this digest (e.g. `pkg:oci/app@sha256%3A...`). Optional package `subcomponents` are matched by purl name and version. |
| `exposure` | `unknown` | `public` / `internal` / `unknown`. Unknown is scored as public. |
| `mode` | `shadow` | `enforce` fails the step unless the result is ALLOW (exit 3). |
| `wait-minutes` | `10` | Polls every 15 s while the scan is `IN_PROGRESS`, `PENDING` or not found yet. |
| `start-scan` | `false` | Calls `start-image-scan` first. For basic-scanning repositories without scan-on-push. |
| `input-file` / `intel-file` | — | Offline replay of a `describe-image-scan-findings` response / intelligence snapshot (testing). |
| `report-directory` | `security-reports/ecr` | Where the reports are written. |

Outputs: `admission`, `report-json`, `report-markdown`. The directory also holds
`ecr-findings.json` (normalized findings and the scan status) and
`intelligence.json` (the KEV/EPSS/SSVC snapshot used).

## How it works

1. **Read the scan.** `describe-image-scan-findings` is called for the
   digest, and every page is followed. Basic `findings` and enhanced
   `enhancedFindings` are both read. A response for a different digest is
   rejected.
2. **Scan status.** It decides whether an empty result counts:

   | ECR status | Result |
   |---|---|
   | `COMPLETE` (basic), `ACTIVE` (enhanced) | Findings are evaluated; zero findings → ALLOW |
   | `IN_PROGRESS`, `PENDING`, scan not found yet | Wait up to `wait-minutes`, then REVIEW_REQUIRED |
   | `FAILED`, `UNSUPPORTED_IMAGE`, `SCAN_ELIGIBILITY_EXPIRED`, `FINDINGS_UNAVAILABLE`, others | REVIEW_REQUIRED |

3. **Findings.** Each finding, and each vulnerable package of an enhanced
   finding, is one row. Inspector `CLOSED` findings are reported but don't
   gate. Inspector `SUPPRESSED` findings **still gate**: a provider
   suppression rule is not project VEX. For a GHSA or other non-CVE advisory,
   the action looks for a CVE in its related vulnerabilities. If there is
   none, the result is REVIEW_REQUIRED.
4. **Enrichment, scoring and gate.** These are shared with the Defender
   action (`scripts/registry_assess.py`):
   - **Enrichment:** the complete CISA KEV catalog, FIRST EPSS percentile and CISA-ADP SSVC.
   - **Scoring:** BOD 26-04, then the EPSS quartile amplifier. TI falls back to the CVSS v3 vector from ECR.
   - **Gate:** 3D/3DF → BLOCK; incomplete evidence → REVIEW_REQUIRED; otherwise ALLOW.
   - ECR severity is shown but never scored.

## Not verified / open

- Basic scanning reports some findings under distribution advisory IDs
  (e.g. `ALAS2-…`) without a CVE. These need review under the existing
  KEV-UNKNOWN rule. A large number of them makes `enforce` impractical until
  advisory-to-CVE mapping is added.
- The `inspector2:ListFindings` requirement for enhanced findings, and the
  exact status names, should be confirmed on the first live run. Compare one
  sanitized `ecr-findings.json` with `tests/fixtures/registry/ecr-*.json`.
  Don't upload account findings to this public repository.
