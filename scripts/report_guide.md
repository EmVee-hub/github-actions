
## How to read and use this report

1. Check Admission. ALLOW permits the image under the selected policy. BLOCK requires remediation or a reviewed, correctly scoped disposition. REVIEW_REQUIRED means assessment data is incomplete.
2. Use Final for the local remediation target and Base for the original BOD result. Group repeated CVEs across packages when reviewing.
3. Review the VEX-suppressed section for applicability evidence. FSU findings stay visible and are reassessed on subsequent scans.

| Field | Meaning |
|---|---|
| KEV | Y = listed as known exploited in the available intelligence; N = absent from the scan database enrichment, subject to its freshness. |
| PE | Public exposure, from the label `security.emvee.io/exposure` on the image or its pods. Y = labelled public, or no label (assumed public); N = labelled internal and nothing labelled public. |
| Automatable | Y/N = exploitation can/cannot be automated according to SSVC or the recorded fallback. |
| TI | P = Partial technical impact; T = Total. |
| SSVC lookup | FOUND = CISA values from Grype's database; NO_SSVC = no CISA assessment, defaults used; INVALID_SSVC = unreadable values, review required. |
| Severity | Scanner/vendor severity. The BOD 26-04 decision table uses KEV, exposure, automatable and technical impact. |
| EPSS bin | Q1–Q4 are FIRST EPSS percentile quartiles; missing EPSS uses neutral Q2. |
| Base / Final | CISA BOD 26-04 outcome / EPSS-amplified final outcome; 3DF includes forensic follow-up. |
| FSU | Address at a future scheduled upgrade/rebuild; no separate fixed-day deadline. Reevaluate each scan. |
| Decision rule | KEV_GUARD and URGENT_BASE_GUARD preserve BOD outcomes; AMPLIFIED applies the local EPSS table. |

In enforce mode, BLOCK and REVIEW_REQUIRED fail the scan step. Shadow mode reports those decisions while allowing the step to complete.
Download the security-* artifact: report.md is this summary; decision.json includes EPSS probability, input sources and decisions; grype.json and vulnrichment.json contain the scan and enrichment evidence.
Known limits of this policy: see "Policy and safety limits" in the EmVee-hub/github-actions README.

### Active BOD + EPSS quartile policy

CISA BOD 26-04 is evaluated first. The local EPSS amplifier is
configured in policy/epss-amplifier.json. KEV and base 3D/3DF outcomes
cannot be downgraded; EPSS cannot create a 3DF investigation.

| BOD base | Q1 | Q2 | Q3 | Q4 |
|---|---|---|---|---|
{amplifier_table}

The table is only applied where guards permit it.
Final 3D/3DF → BLOCK in enforce mode; FSU/60D/14D → ALLOW.
Incomplete assessment → REVIEW_REQUIRED; VEX-ignored matches remain visible.
