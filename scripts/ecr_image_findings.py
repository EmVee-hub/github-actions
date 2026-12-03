#!/usr/bin/env python3
"""Amazon ECR image scan findings for ONE digest-pinned image (CI use).

Reads ``aws ecr describe-image-scan-findings`` for basic scanning
(``findings``) and enhanced scanning by Amazon Inspector
(``enhancedFindings``), and writes a ``registry-findings/1.0`` document for
``registry_assess.py``. Unlike Defender, ECR reports a scan status, so an
empty result only counts as clean once the scan is COMPLETE (basic) or
ACTIVE (enhanced). Uses the AWS CLI v2 only; no Python dependencies.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

from registry_assess import SCHEMA, image_digest

SOURCE = "AWS_ECR"
IMAGE = re.compile(
    r"^(?P<account>\d{12})\.dkr\.ecr(?:-fips)?\.(?P<region>[a-z0-9-]+)\.amazonaws\.com(?:\.cn)?"
    r"/(?P<repository>[a-z0-9][a-z0-9._/-]*)@(?P<digest>sha256:[0-9a-f]{64})$")
DONE = {"COMPLETE", "ACTIVE"}  # basic / enhanced (continuous) scan finished
WAITING = {"IN_PROGRESS", "PENDING", "SCAN_NOT_FOUND"}  # scan-on-push may not have started yet
ERROR_CODE = re.compile(r"\(([A-Za-z]+(?:Exception|Error))\)")


class AwsError(RuntimeError):
    def __init__(self, code: str):
        super().__init__(f"AWS CLI call failed: {code}")
        self.code = code


def parse_image(image: str) -> dict:
    match = IMAGE.fullmatch(image or "")
    if not match:
        image_digest(image)  # clearer message when the digest itself is missing
        raise ValueError("Image must be <account>.dkr.ecr.<region>.amazonaws.com/<repository>@sha256:<64 hex>")
    return match.groupdict()


def aws(region: str, *args: str) -> dict:
    result = subprocess.run(
        ["aws", "ecr", *args, "--region", region, "--output", "json", "--no-cli-pager"],
        capture_output=True, text=True, timeout=120, check=False,
        env={**os.environ, "AWS_RETRY_MODE": "standard", "AWS_MAX_ATTEMPTS": "5"})
    if result.returncode:
        # Report only the AWS error code; never echo account details into logs.
        match = ERROR_CODE.search(result.stderr or "")
        raise AwsError(match.group(1) if match else f"exit {result.returncode}")
    return json.loads(result.stdout or "{}")


def describe_pages(target: dict, call=aws) -> list[dict]:
    """All pages of describe-image-scan-findings, with explicit token handling."""
    pages, seen, token = [], set(), None
    while True:
        args = ["describe-image-scan-findings", "--registry-id", target["account"],
                "--repository-name", target["repository"],
                "--image-id", "imageDigest=" + target["digest"],
                "--max-results", "1000", "--no-paginate"]
        if token:
            args += ["--next-token", token]
        try:
            page = call(target["region"], *args)
        except AwsError as exc:
            if exc.code == "ScanNotFoundException" and not pages:
                return [{"imageScanStatus": {"status": "SCAN_NOT_FOUND"}}]
            raise
        pages.append(page)
        token = page.get("nextToken")
        if not token:
            return pages
        if token in seen:
            raise ValueError("describe-image-scan-findings: repeated pagination token")
        seen.add(token)


def start_scan(target: dict, call=aws) -> str:
    try:
        call(target["region"], "start-image-scan", "--registry-id", target["account"],
             "--repository-name", target["repository"], "--image-id", "imageDigest=" + target["digest"])
        return "STARTED"
    except AwsError as exc:
        # LimitExceeded: already scanned in the last 24 h. Enhanced scanning
        # registries reject manual scans. The scan status decides either way.
        return exc.code


def attributes(finding: dict) -> dict:
    return {a.get("key"): a.get("value") for a in finding.get("attributes") or [] if isinstance(a, dict)}


def normalize_basic(finding: dict) -> dict:
    attrs = attributes(finding)
    return {
        "finding_id": "basic:" + str(finding.get("name")) + ":" + str(attrs.get("package_name")),
        "vulnerability_id": finding.get("name"),
        "related_ids": [],
        "cvss_vectors": [v for v in attrs.values() if isinstance(v, str) and v.startswith("CVSS:")],
        "package": attrs.get("package_name"),
        "package_version": attrs.get("package_version"),
        "fixed_version": None,
        "severity": finding.get("severity"),
        "provider_status": "BASIC_SCAN_FINDING",
        "active": True,
        "title": finding.get("uri"),
    }


def normalize_enhanced(finding: dict) -> list[dict]:
    details = finding.get("packageVulnerabilityDetails") or {}
    status = str(finding.get("status") or "UNKNOWN")
    common = {
        "vulnerability_id": details.get("vulnerabilityId"),
        "related_ids": [r for r in details.get("relatedVulnerabilities") or [] if isinstance(r, str)],
        "cvss_vectors": [c.get("scoringVector") for c in details.get("cvss") or []
                         if isinstance(c, dict) and isinstance(c.get("scoringVector"), str)],
        "severity": finding.get("severity"),
        "provider_status": status,
        # SUPPRESSED is an Inspector rule, not project VEX: it stays active.
        "active": status != "CLOSED",
        "title": finding.get("title"),
    }
    rows = []
    for package in details.get("vulnerablePackages") or [{}]:
        version = package.get("version")
        if version and package.get("release"):
            version = f"{version}-{package['release']}"
        rows.append({"finding_id": finding.get("findingArn"), **common,
                     "package": package.get("name"), "package_version": version,
                     "package_manager": package.get("packageManager"),
                     "fixed_version": package.get("fixedInVersion")})
    return rows


def summarize(pages: list[dict], digest: str) -> tuple[str, str | None, list[dict], list[dict]]:
    status = (pages[0].get("imageScanStatus") or {})
    basic, enhanced = [], []
    for page in pages:
        reported = (page.get("imageId") or {}).get("imageDigest")
        if reported and reported != digest:
            raise ValueError("ECR returned findings for a different image digest")
        findings = page.get("imageScanFindings") or {}
        basic += findings.get("findings") or []
        enhanced += findings.get("enhancedFindings") or []
    return str(status.get("status") or "UNKNOWN"), status.get("description"), basic, enhanced


def load_offline(path: Path) -> list[dict]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    pages = payload if isinstance(payload, list) else [payload]
    if not pages or any(not isinstance(p, dict) for p in pages):
        raise ValueError("Offline input must be a describe-image-scan-findings response or a list of pages")
    if pages[-1].get("nextToken"):
        raise ValueError("Offline input ends with nextToken: include every page")
    return pages


def run(image: str, region: str | None, offline: Path | None, wait_minutes: float,
        poll_seconds: float, request_scan: bool, call=aws, sleep=time.sleep,
        clock=time.monotonic) -> dict:
    target = parse_image(image)
    if region:
        target["region"] = region
    started = start_scan(target, call) if request_scan and not offline else None
    deadline = clock() + max(wait_minutes, 0) * 60
    attempts = 0
    while True:
        attempts += 1
        pages = load_offline(offline) if offline else describe_pages(target, call)
        status, description, basic, enhanced = summarize(pages, target["digest"])
        if status not in WAITING or offline or clock() >= deadline:
            break
        sleep(poll_seconds)
    findings = [normalize_basic(f) for f in basic]
    for finding in enhanced:
        findings += normalize_enhanced(finding)
    scan_type = ("ENHANCED" if enhanced or status == "ACTIVE" else
                 "BASIC" if basic or status == "COMPLETE" else "UNKNOWN")
    state = "COMPLETE" if status in DONE else "INCOMPLETE"
    return {
        "schema_version": SCHEMA,
        "source": SOURCE + "_" + scan_type,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "mode": "OFFLINE" if offline else "LIVE",
        "image": image,
        "image_digest": target["digest"],
        "registry_id": target["account"],
        "region": target["region"],
        "repository": target["repository"],
        "scan_type": scan_type,
        "start_scan": started,
        "attempts": attempts,
        "scan": {"state": state, "provider_status": status,
                 **({"detail": description} if description else {})},
        "vulnerability_source_updated_at": next(
            ((p.get("imageScanFindings") or {}).get("vulnerabilitySourceUpdatedAt") for p in pages
             if (p.get("imageScanFindings") or {}).get("vulnerabilitySourceUpdatedAt")), None),
        "stats": {"basic": len(basic), "enhanced": len(enhanced), "pages": len(pages)},
        "findings": findings,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--image", required=True,
                        help="<account>.dkr.ecr.<region>.amazonaws.com/<repository>@sha256:...")
    parser.add_argument("--region", help="Override the region parsed from the image host")
    parser.add_argument("--input", type=Path, help="Offline describe-image-scan-findings response (or list of pages)")
    parser.add_argument("--wait-minutes", type=float, default=0)
    parser.add_argument("--poll-seconds", type=float, default=15)
    parser.add_argument("--start-scan", action="store_true", help="Request a basic scan first (start-image-scan)")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = run(args.image, args.region, args.input, args.wait_minutes, args.poll_seconds, args.start_scan)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"ECR {result['scan_type'].lower()} scan {result['scan']['provider_status']}: "
          f"{len(result['findings'])} finding row(s)")


if __name__ == "__main__":
    main()
