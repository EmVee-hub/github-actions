"""report.md: the decision.json report as Markdown (job summary and artifact).

Layout: scan results and findings table, then the fixed guide from
report_guide.md (with the active EPSS amplifier table filled in), then the
VEX-suppressed findings. Used by evaluate.py.
"""
from __future__ import annotations

from pathlib import Path

# The fixed "how to read" text of every report, with {amplifier_table} filled in.
REPORT_GUIDE_FILE = Path(__file__).resolve().parent / "report_guide.md"

FINDING_COLUMNS = ("| CVE/advisory | Package | Severity | KEV | PE | Automatable | TI "
                   "| SSVC lookup | EPSS bin | Base | Final | Decision rule |")


def table_cell(value) -> str:
    """A value made safe for one Markdown table cell."""
    return str(value or "").replace("|", "\\|").replace("\n", " ")


def table_row(values) -> str:
    return "| " + " | ".join(table_cell(value) for value in values) + " |"


def report_guide(report: dict) -> list[str]:
    table = report["amplifier_table"]
    table_rows = []
    for base in ("FSU", "60D", "14D", "3D", "3DF"):
        cells = [base] + [table[base][quartile] for quartile in ("Q1", "Q2", "Q3", "Q4")]
        table_rows.append("| " + " | ".join(cells) + " |")
    guide = REPORT_GUIDE_FILE.read_text(encoding="utf-8")
    guide = guide.replace("{amplifier_table}", "\n".join(table_rows))
    return guide.rstrip("\n").split("\n")


def scan_results(report: dict) -> list[str]:
    exposure = (
        "- Exposure: `" + table_cell(report["exposure"]) + "` → PE=`"
        + table_cell(report["publicly_exposed"]) + "` (`" + table_cell(report["exposure_source"]) + "`;"
        + " image label `" + table_cell(report["image_exposure_label"]) + "`,"
        + " pod label `" + table_cell(report["pod_exposure_label"]) + "`)"
    )
    return [
        "## Scan results",
        "",
        "- Image: `" + table_cell(report["image"]) + "`",
        exposure,
        "- Admission: **" + table_cell(report["admission"]) + "**",
        "- Admission policy: `" + table_cell(report["admission_policy"]) + "`",
        "- Base model: `" + table_cell(report["model"]) + "`",
        "- EPSS amplifier: `" + table_cell(report["amplifier"]) + "`",
        "- VEX-suppressed findings: " + str(report["vex_ignored_count"]),
        "",
    ]


def findings_table(report: dict) -> list[str]:
    lines = [FINDING_COLUMNS, "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for finding in report["findings"]:
        lines.append(table_row([
            finding.get("cve") or finding.get("vulnerability_id"),
            finding.get("package"),
            finding.get("severity"),
            finding.get("kev"),
            finding.get("publicly_exposed"),
            finding.get("automatable"),
            finding.get("technical_impact"),
            finding.get("vulnrichment_status"),
            finding.get("epss_bin"),
            finding.get("base_outcome"),
            finding.get("final_outcome"),
            finding.get("rule"),
        ]))
    if not report["findings"]:
        lines.append("| No active findings | — | — | — | — | — | — | — | — | — | — | — |")
    return lines


def vex_suppressed(report: dict) -> list[str]:
    lines = [
        "",
        "## VEX-suppressed findings",
        "",
        "VEX can change **applicability**, not the CVE severity. Only findings accepted by "
        "Grype's VEX matching are excluded from the active gate; the original records remain below.",
        "",
    ]
    if not report["ignored_matches"]:
        lines.append("_No findings suppressed. Having a VEX document alone does not prove a statement matched._")
        return lines

    lines += ["| Vulnerability | Package | Ignore evidence | Reason |", "|---|---|---|---|"]
    for item in report["ignored_matches"]:
        rule_names = []
        for rule in item.get("applied_ignore_rules", []):
            rule_names.append(str(rule.get("namespace") or rule.get("reason") or rule))
        lines.append(table_row([
            item.get("vulnerability_id"),
            item.get("package"),
            "; ".join(rule_names) or "unknown",
            item.get("reason") or "Not provided",
        ]))
    return lines


def markdown_report(report: dict) -> str:
    lines = ["# CI Vulnerability Assessment", ""]
    lines += scan_results(report)
    lines += findings_table(report)
    lines += report_guide(report)
    lines += vex_suppressed(report)
    return "\n".join(lines) + "\n"
