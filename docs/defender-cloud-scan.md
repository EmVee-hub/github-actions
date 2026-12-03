# `actions/defender-cloud-scan` — Defender for Cloud CI gate

Evaluates the Microsoft Defender for Cloud vulnerability findings for **one
digest-pinned image in Azure Container Registry**. It uses the same CISA
BOD 26-04 + EPSS policy and the same ALLOW / BLOCK / REVIEW_REQUIRED gate as
`actions/grype-policy-scan`. It is a separate action: it does not run or
merge with Grype.

Function call graph and every resource it uses: [registry-scan-call-graph.md](registry-scan-call-graph.md).
To check every image already **running in AKS** with the same Defender findings, see [aks-image-scan.md](aks-image-scan.md).

## Usage

```yaml
permissions:
  contents: read
  id-token: write   # OIDC for azure/login

steps:
  # ... build and push to ACR, capture the pushed digest ...
  - uses: azure/login@<reviewed-sha>
    with:
      client-id: ${{ vars.AZURE_CLIENT_ID }}
      tenant-id: ${{ vars.AZURE_TENANT_ID }}
      subscription-id: ${{ vars.AZURE_SUBSCRIPTION_ID }}

  - name: Defender for Cloud policy scan
    id: defender
    uses: EmVee-hub/github-actions/actions/defender-cloud-scan@<reviewed-sha>
    with:
      image: myacr.azurecr.io/payments-api@${{ steps.push.outputs.digest }}
      subscription-ids: ${{ vars.AZURE_SUBSCRIPTION_ID }}
      vex-path: vex/openvex.json
      exposure: public
      mode: shadow
      wait-minutes: 15

  - uses: actions/upload-artifact@<reviewed-sha>
    if: always()
    with:
      name: defender-security-report
      path: security-reports/defender/
```

The identity needs **Reader** (or Security Reader) on the subscriptions that
hold the ACR. The registry needs Defender for Containers or Defender CSPM with
registry access enabled. The runner needs the Azure CLI (`az`), which
GitHub-hosted Ubuntu runners include.

| Input | Default | Meaning |
|---|---|---|
| `image` | required | `<registry>/<repository>@sha256:<64 hex>`. Tags are rejected. |
| `subscription-ids` | — | Comma-separated or JSON array. Not needed with `input-file`. |
| `vex-path` | — | Optional OpenVEX file. A statement applies when a product names this digest (e.g. `pkg:oci/app@sha256%3A...`). |
| `exposure` | `unknown` | `public` / `internal` / `unknown`. Unknown is scored as public. |
| `mode` | `shadow` | `enforce` fails the step unless the result is ALLOW (exit 3). |
| `wait-minutes` | `10` | Polls Resource Graph (every 60 s) until rows for the digest appear. |
| `allow-empty-result` | `false` | See "Zero findings" below. |
| `input-file` / `intel-file` | — | Offline replay of a Resource Graph response / intelligence snapshot (testing). |
| `report-directory` | `security-reports/defender` | Where the reports are written. |

Outputs: `admission`, `report-json`, `report-markdown`. The directory also holds
`defender-findings.json` (normalized rows plus the exact KQL used) and
`intelligence.json` (the KEV/EPSS/SSVC snapshot used).

## How it works

1. **Resource Graph query.** The query covers individual `SoftwareUpdate`
   assessments whose properties contain the digest. Grouped container
   sub-assessments (`c0b7cfc6-…` registry, `c609cf0f-…` running) were
   deprecated on 2026-07-31 and are not read.
2. **Digest check.** Each row is checked again in Python and must contain the
   exact digest. Each CVE in `additionalData.CvesDetails` (array or JSON
   string) becomes one finding. `Unhealthy` and unknown statuses are active.
   `Healthy` and `NotApplicable` count as resolved, are reported but don't gate.
3. **Enrichment.** Each CVE is looked up in the complete **CISA KEV** catalog,
   **FIRST EPSS** percentile and **CISA-ADP SSVC** (Vulnrichment). If the KEV
   catalog can't be fetched, the action fails. A failed EPSS or SSVC lookup
   for a CVE gives REVIEW_REQUIRED.
4. **Scoring.** BOD 26-04 table, then the EPSS quartile amplifier, from
   `policy/`. Defender's severity is shown but never scored. Without CISA
   SSVC, TI uses the CVSS v3 vector if Defender supplies one. Otherwise it
   falls back to the conservative `T`.
5. **Gate.** Duplicate (CVE, package, version) rows are folded first, and
   matching OpenVEX statements are applied. Then any final 3D/3DF gives
   BLOCK. A row without a CVE, a failed lookup or an unfinished scan gives
   REVIEW_REQUIRED. Otherwise the result is ALLOW.

## Zero findings

Resource Graph has no "scan complete" signal for an image. Zero rows for a
digest could mean a clean image, or that Defender hasn't scanned it yet. The
action polls for `wait-minutes`, then reports `NO_RESULTS` and
**REVIEW_REQUIRED**. Set `allow-empty-result: true` only if you accept zero
rows as a clean result.

## Not verified / open

Microsoft hasn't published a full sample of the container rows in the
individual-recommendation model. These are assumptions until the first live
run with sanitized output:

- **Where the digest appears.** The action matches it anywhere in
  `properties`, so this works whichever field carries it.
- **Package name field.** The action tries `PackageName`, then
  `SoftwareName`. If neither exists, package identity is empty. Then VEX
  statements that list `subcomponents` can't match, and the finding stays
  active and visible.
- **The `Cvss` shape inside `CvesDetails`.** Any nested `CVSS:3.x/...`
  string is used.

Compare one real `defender-findings.json` with
`tests/fixtures/registry/defender-arg-response.json` and fix the field paths
there first. Don't upload tenant findings to this public repository.
