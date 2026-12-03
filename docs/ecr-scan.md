# `actions/ecr-scan` — Amazon ECR running images scan

Evaluates **Amazon Inspector findings for every ECR image that is running
now**. It uses the same CISA BOD 26-04 + EPSS policy and ALLOW / BLOCK /
REVIEW_REQUIRED result as `actions/grype-policy-scan` and
`actions/defender-cloud-scan`, applied to each image separately.

This is a **monitoring** action, meant for a schedule. The pre-deploy gate is
the Grype action in each service's CI/CD. Here BLOCK means "a running image
has a CVE the policy treats as urgent (3D/3DF)".

Function call graph and every resource it uses: [registry-scan-call-graph.md](registry-scan-call-graph.md).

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

      - name: ECR running images policy scan
        id: ecr
        uses: EmVee-hub/github-actions/actions/ecr-scan@<reviewed-sha>
        with:
          region: eu-west-1
          vex-path: vex/openvex.json
          exposure: public
          mode: shadow

      - uses: actions/upload-artifact@<reviewed-sha>
        if: always()
        with:
          name: ecr-running-images-report
          path: security-reports/ecr/
```

It is the same query as:

```bash
aws inspector2 list-findings --filter-criteria '{
  "resourceType":       [{"comparison": "EQUALS",     "value": "AWS_ECR_CONTAINER_IMAGE"}],
  "findingType":        [{"comparison": "EQUALS",     "value": "PACKAGE_VULNERABILITY"}],
  "findingStatus":      [{"comparison": "NOT_EQUALS", "value": "CLOSED"}],
  "ecrImageInUseCount": [{"lowerInclusive": 1}]
}'
```

There is **no severity filter**: the policy decides, and a CVE on the KEV
list rated HIGH or MEDIUM must still be reported.

**IAM:** [`iam/ecr-scan/read-policy.json`](../iam/ecr-scan/read-policy.json):
`inspector2:ListFindings` and `inspector2:BatchGetAccountStatus`, read-only.
The runner needs the AWS CLI, which GitHub-hosted Ubuntu runners include.

| Input | Default | Meaning |
|---|---|---|
| `region` | required | AWS region to read, e.g. `eu-west-1`. |
| `repository` | — | Only this ECR repository. |
| `vex-path` | — | Optional OpenVEX file. A statement applies to an image only when a product names that image's digest (e.g. `pkg:oci/app@sha256%3A...`). One file can cover several images. |
| `exposure` | `unknown` | `public` / `internal` / `unknown`, for every image. Unknown is scored as public. |
| `mode` | `shadow` | `enforce` fails the step (exit 3) unless every image is ALLOW. |
| `input-file` / `intel-file` | — | Offline replay of a `list-findings` response / intelligence snapshot (testing). |
| `report-directory` | `security-reports/ecr` | Where the reports are written. |

Outputs: `admission` (worst image), `image-count` (running images with
findings), `report-json`, `report-markdown`. The directory also holds
`ecr-running-findings.json` (findings grouped per image) and
`intelligence.json` (the KEV/EPSS/SSVC snapshot used).

## How it works

1. **Is Inspector ECR scanning on?** `batch-get-account-status` must say
   `ENABLED`. Otherwise the scan state is INCOMPLETE and the result is
   REVIEW_REQUIRED, because zero findings would not mean clean.
2. **List findings** with the filter above, following every page.
3. **Group per image digest.** Each running image becomes one
   `registry-findings/1.0` document, named
   `<account>.dkr.ecr.<region>.amazonaws.com/<repository>@sha256:…`. Each
   vulnerable package is one row. Inspector `SUPPRESSED` findings **still
   count**: a provider suppression rule is not project VEX.
4. **Evaluate each image** with `scripts/registry_assess.py`, the same code as
   the Defender action. KEV/EPSS/SSVC are fetched once for all images.
   - **Scoring:** BOD 26-04, then the EPSS quartile amplifier. TI falls back to the CVSS v3 vector from Inspector.
   - **Per image:** 3D/3DF → BLOCK; incomplete evidence (e.g. a GHSA with no related CVE) → REVIEW_REQUIRED; otherwise ALLOW.
   - **Overall:** the worst image. Inspector severity is shown but never scored.

## Limits

- Only images **with findings** appear. A running image with no findings, or
  one Inspector hasn't scanned (unsupported OS, scan failed), isn't listed.
  Compare with `aws inspector2 list-coverage` if you need full coverage.
- "Running" is Inspector's `inUseCount` (ECS tasks and EKS pods it saw using
  the image). It is not proof of a specific workload. The runtime PoC
  ([aws-inspector.md](aws-inspector.md)) matches findings to running EKS pod
  digests instead, for when that proof is needed.
- `exposure` is one value for all images.
- Status names and the `inUseCount` filter should be confirmed on the first
  live run. Compare one sanitized `ecr-running-findings.json` with
  `tests/fixtures/registry/inspector-running-findings.json`. Don't upload
  account findings to this public repository.
