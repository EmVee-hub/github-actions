# github-actions — Grype / OpenVEX / BOD+EPSS CI starter

One scanner (Grype), one OpenVEX file and one policy (CISA BOD 26-04 + EPSS)
for container images, in two actions:

| Action | When | What it scans |
|---|---|---|
| [`grype-policy-scan`](#action-actionsgrype-policy-scan) | In each service's CI, before publishing | The image just built |
| [`running-image-scan`](#action-actionsrunning-image-scan) | Daily, from the GitOps repo | Every image running in an AKS or EKS cluster |

## Action: `actions/grype-policy-scan`

Prerequisites in the calling job:

- Linux runner with Python 3.10+ and Docker (or another Grype-supported image source). Grype **v0.122.1** is installed by [`anchore/scan-action`](https://github.com/anchore/scan-action), which this action runs (see `grype-version`).
- Source and `vex/openvex.json` checked out.
- The candidate image built locally in the same job.
- Network access to download Grype from GitHub and refresh Grype's vulnerability DB. Nothing else: CISA's SSVC values come from that DB.
- Access to the private action repository (if private).

Parameters:

| Input | Values | Default |
|---|---|---|
| `image` | Local image tag/reference | required |
| `vex-path` | OpenVEX JSON path in caller repo | required |
| `mode` | `shadow` / `enforce` | `shadow` |
| `grype-version` | Exact Grype version scan-action installs; the scan fails if the report shows another version | `0.122.1` |
| `report-directory` | Reports destination | `security-reports` |

Outputs: `admission` (`ALLOW`, `BLOCK`, `REVIEW_REQUIRED`), `report-json`, `report-markdown`.

Example caller step:

```yaml
- name: Scan and evaluate policy
  uses: EmVee-hub/github-actions/actions/grype-policy-scan@<release-tag-or-sha>
  with:
    image: my-app:ci-${{ github.sha }}
    vex-path: vex/openvex.json
```

### Declaring exposure: an image label

BOD 26-04 asks whether an image is **publicly exposed** (PE). There is no
workflow input for it, because one run may build several images. Each image
says it in its own Dockerfile:

```dockerfile
LABEL security.emvee.io/exposure="public"     # or "internal"
```

Grype copies image labels into its report (`source.target.labels`), so both
actions read it from there. `running-image-scan` also reads the same label on
the pods (`metadata.labels`) in your Kubernetes manifests.

- Worst case wins. If the image or any pod running it says `public`, it is
  public.
- A pod without the label falls back to the image's label. If the image has
  no label either, that pod counts as unknown, scored as **public**, even when
  other pods say `internal`.
- So an image is `internal` only when its own label says so, or every pod
  running it says so, and nothing says `public`.
- No label, or a value other than `public` / `internal` (case matters), means
  unknown, which is scored as **public**.
- `decision.json` and the report show the result and where it came from:
  `IMAGE_LABEL`, `POD_LABEL` or `NO_LABEL_DEFAULT_PUBLIC`.
- Nothing checks the label against real networking (see the limits below).

### What the action does

1. Validate basic OpenVEX document structure. **Not comprehensive JSON Schema validation.**
2. Run `anchore/scan-action` (pinned SHA): it installs Grype `grype-version`, refreshes the vulnerability DB (failing if unavailable) and scans the image with `by-cve`, the project `vex` and an explicit empty ignore `config`, writing JSON. Its own severity gate is off (`fail-build: false`); a `critical` hit only shows a warning.
3. Check the report was written by Grype `grype-version`; fail otherwise.
4. Ignore `ignoredMatches` for the gate, but retain them in reports.
5. Read CISA's SSVC values for distinct unsuppressed CVEs from Grype's own vulnerability DB (see [CISA SSVC](#cisa-ssvc)).
6. Compute BOD 26-04 outcomes using published SSVC Automatable and Technical Impact when present; otherwise use our defaults.
7. Apply the local, JSON-configured EPSS percentile-quartile amplifier **after** BOD, preserving KEV and base 3D/3DF decisions.
8. Produce Grype JSON, CISA SSVC JSON (`vulnrichment.json`), decision JSON and a Markdown summary.
9. In `shadow` mode, report blocking policy decisions without failing. In `enforce`, fail unless decision is `ALLOW`.

### Policy and safety limits

**The CISA BOD 26-04 decision table is the authoritative base decision model.**
CI and AKS/EKS runtime use the same 16 BOD outcomes based on KEV, publicly
exposed, Automatable and Technical Impact. The local EPSS *percentile* quartile
amplifier in `policy/epss-amplifier.json` applies **after** BOD; it may adjust
FSU/60D/14D for non-KEV findings. KEV=Y preserves the base outcome, base
3D/3DF cannot be downgraded, and EPSS cannot create 3DF.

**CI gate:** after VEX filtering and evaluation, final `3D` or `3DF` means
BLOCK, `FSU`/`60D`/`14D` means ALLOW and incomplete evidence means
REVIEW_REQUIRED. In `enforce`, BLOCK and REVIEW_REQUIRED fail the scan;
`shadow` reports decisions without blocking. This is our local CI gate,
not a gate defined by CISA itself. Runtime assessments report final priority
and VEX applicability but do not enforce deployments. This restores the
original BOD-led behavior and removes the experimental 5%/10% probability policy.

- The BOD table is CERT/CC's official `cisa:DT_BOD2604:1.0.0` decision table, copied unchanged from the [SSVC project](https://github.com/CERTCC/SSVC/blob/bf3213bc0bd2bf3cf1329c9b48f72d7163a682b1/data/json/decision_tables/cisa/cisa_bod_26_04_1_0_0.json) into `policy/cisa_bod_26_04_1_0_0.json`. A test checks its sha256, so it can't drift from the upstream file.
- `Automatable` uses the published CISA-ADP SSVC value when available; otherwise defaults to `Y`.
- Technical Impact: prefer CISA-ADP SSVC; otherwise use the **local heuristic** `T` when CVSS v3 has both `C:H` and `I:H`, `P` for other known C/I, or conservative `T` if unavailable.
- `KEV=Y` if Grype has nonempty `knownExploited`. If the ID maps to a CVE but no KEV annotation is present, `KEV=N` is **provisional** based on Grype's database, not independently validated against the live CISA catalog. If there is no CVE mapping, `KEV=UNKNOWN` and the action reports `REVIEW_REQUIRED`.
- Missing EPSS uses the documented neutral Q2 quartile; it does **not** automatically replace a BOD deadline with FSU.
- This uses policy evaluation only; it does **not** validate that an exposure label (`security.emvee.io/exposure`) matches actual networking, e.g. an `internal` image behind a public Ingress.
- OpenVEX statements must be reviewed before being accepted; the sanity check doesn't validate signatures, scope or whether technical justifications are true.
- An unknown CISA SSVC value in Grype's DB produces `REVIEW_REQUIRED`, and a missing DB or SSVC table fails the scan, not a silent fallback. No CISA assessment uses the documented defaults. VEX attestation verification, exposure inventory and production digest promotion remain gaps before enforcement.
- A `3DF` finding requires incident/forensic follow-up. A blocked CI candidate alone is not proof of existing compromise.

## Action: `actions/running-image-scan`

Scheduled check of **every image running in an AKS or EKS cluster**, with
the same scanner, VEX file and policy as the CI gate. It lists running image
digests with `kubectl`, logs in to ACR / ECR, runs Grype on each image with
your OpenVEX file, and reports the worst result. See
[docs/running-image-scan.md](docs/running-image-scan.md).

```yaml
- uses: EmVee-hub/github-actions/actions/running-image-scan@<reviewed-sha>
  with:
    platform: aks            # or eks (with region)
    cluster: my-cluster
    resource-group: rg-my-cluster
    subscription-id: ${{ vars.AZURE_SUBSCRIPTION_ID }}
    vex-path: vex/openvex.json
    mode: shadow
```

## CISA SSVC

BOD 26-04 needs CISA's SSVC **Automatable** and **Technical Impact** for each CVE. Grype (0.120.0 and later) already stores them: its vulnerability DB has a table `ssvc_handles`, built from NVD's copy of CISA's ADP assessment and refreshed whenever Anchore rebuilds the DB (daily). The actions read it with [`scripts/grype_ssvc.py`](scripts/grype_ssvc.py) (Python's built-in `sqlite3`, read-only), so there are no extra network calls. Only rows from CISA-ADP (organisation `134c704f-9b21-4f2e-91b3-4a467353bcc0`, role `CISA Coordinator`) count; with several, the newest wins. Values and timestamps are recorded in `security-reports/vulnrichment.json`.

| SSVC in Grype's DB | Action |
|---|---|
| CISA row found | Use CISA Automatable and Technical Impact |
| No CISA row | Use the documented local defaults |
| CISA row with an unknown value | `REVIEW_REQUIRED` |
| DB or `ssvc_handles` table missing | The scan fails (fail closed) |
| No CVE mapping | `REVIEW_REQUIRED` under existing KEV-UNKNOWN policy |

Grype doesn't put SSVC in its scan JSON yet ([anchore/grype#3725](https://github.com/anchore/grype/pull/3725)), so this reads an internal table. It's stable because `grype-version` is pinned; check `scripts/grype_ssvc.py` when bumping it. Checked on 2026-12-06 with Grype 0.122.1: for a `debian:12` scan, all 108 CVEs matched the live CVE Services values.

Do not equate SSVC `Exploitation: none` with `KEV=N`. SSVC is **not** an independent KEV catalog verification.

## Where the code lives

All step logic is Python in [`scripts/`](scripts/), one job per file:

| File | Job |
|---|---|
| `prepare_scan.py` | grype-policy-scan step 1: check inputs and the VEX file, pick the Grype version |
| `evaluate_scan.py` | grype-policy-scan step 3: SSVC, scoring, outputs, job summary, enforce |
| `grype_ssvc.py` | CISA SSVC values from Grype's database |
| `evaluate.py` | builds `decision.json` for one image (also the command running-image-scan runs per image) |
| `exposure.py` | is the image public? reads the `security.emvee.io/exposure` image and pod labels |
| `grype_match.py` | reads one Grype match: CVE, KEV, EPSS, CVSS impact guess, VEX reason |
| `bod_policy.py` | BOD 26-04 outcome, EPSS amplifier and guards, CI gate per finding |
| `report_markdown.py` | `report.md`; its fixed text is in `report_guide.md` |
| `running_images.py` | running-image-scan: list, merge and summarize images |
| `runtime_workloads.py` | running-image-scan: running containers and their digests from `kubectl get pods` |
| `validate_vex.py` | checks the OpenVEX file's structure before a scan |

## Run tests

```bash
python3 -m unittest discover -s tests -v
```

## Test without a live scan

```bash
python3 scripts/evaluate.py \
  --input tests/fixtures/grype-sample.json \
  --policy-dir policy \
  --image demo:build-1 \
  --output /tmp/decision.json \
  --markdown /tmp/report.md
```

## Next steps before enforcement

1. Pin the caller to the reviewed commit SHA of `EmVee-hub/github-actions`.
2. Grype is pinned: `grype-policy-scan` runs `anchore/scan-action` and `running-image-scan` (one Grype run per image, so it can't use scan-action) runs its `download-grype`, both pinned to the v7.4.0 commit SHA and installing `grype-version` (default `0.122.1`). Both fetch Grype's `install.sh` from Anchore's `main` branch; review that before enforcement.
3. Run the action in `shadow` mode across representative images.
4. Validate Grype JSON compatibility with the exact installed Grype version and representative GHSA/CVE matches.
5. Review which findings use CISA-supplied SSVC and which use defaults; live API requests still require a runner smoke test.
6. Define a safe way to change `mode` to `enforce`, with monitored failure behavior.
7. Implement a promotion step that verifies the evaluated image is the immutable image digest being deployed.

Upstream references:

- [CERTCC/SSVC BOD 26-04 decision table](https://github.com/CERTCC/SSVC/blob/main/data/json/decision_tables/cisa/cisa_bod_26_04_1_0_0.json)
- [Grype VEX and filtering](https://oss.anchore.com/docs/guides/vulnerability/filter-results/)
- [Grype JSON schema and formats](https://oss.anchore.com/docs/reference/grype/json/)
- [GitHub composite actions](https://docs.github.com/en/actions/tutorials/create-actions/create-a-composite-action)

## Workflows

| Workflow | Trigger | Purpose |
|---|---|---|
| [`ci.yml`](.github/workflows/ci.yml) | Pull requests, main push, manual | ShellCheck, unit tests, and an offline run of `running-image-scan` with a fake Grype. No cloud credentials. |

Do **not** upload live scan results into this public repository.

## Policy files

The single active EPSS amplifier is the `table` in
[`policy/epss-amplifier.json`](policy/epss-amplifier.json).
Its Q1–Q4 thresholds use **EPSS percentile**, not EPSS probability.
Both CI and runtime load that JSON at evaluation time. The BOD decision table
`policy/cisa_bod_26_04_1_0_0.json` is CERT/CC's file, unchanged.
`tests/test_policy_files.py` checks both files (16 BOD combinations, every
outcome and quartile in the amplifier, no 3DF created by EPSS). The old probability override
and alternate action switch are removed; review and update caller action SHA pins
when changing this policy.
