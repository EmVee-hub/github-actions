#!/usr/bin/env python3
"""Amazon Inspector findings for ECR images that are running now.

One ``aws inspector2 list-findings`` query: ECR container images with
``ecrImageInUseCount >= 1`` (Inspector's count of ECS tasks / EKS pods using
the image), package vulnerabilities only, CLOSED findings excluded. Findings
are grouped per image digest into a ``registry-findings-set/1.0`` document
for ``registry_assess.py``. Scanner severity is not filtered: the BOD 26-04 +
EPSS policy decides, and a KEV CVE rated HIGH must still block.

Zero findings cannot prove the fleet is clean, so the collector also checks
that Inspector ECR scanning is ENABLED for the account; otherwise the scan
state is INCOMPLETE (-> REVIEW_REQUIRED). Uses the AWS CLI v2 only.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from registry_assess import SCHEMA, SET_SCHEMA

SOURCE = "AWS_INSPECTOR_ECR_RUNNING"
ERROR_CODE = re.compile(r"\(([A-Za-z]+(?:Exception|Error))\)")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
REPOSITORY = re.compile(r"^[a-z0-9][a-z0-9._/-]*$")


class AwsError(RuntimeError):
    def __init__(self, code: str):
        super().__init__(f"AWS CLI call failed: {code}")
        self.code = code


def aws(region: str, *args: str) -> dict:
    result = subprocess.run(
        ["aws", "inspector2", *args, "--region", region, "--output", "json", "--no-cli-pager"],
        capture_output=True, text=True, timeout=120, check=False,
        env={**os.environ, "AWS_RETRY_MODE": "standard", "AWS_MAX_ATTEMPTS": "5"})
    if result.returncode:
        # Report only the AWS error code; never echo account details into logs.
        match = ERROR_CODE.search(result.stderr or "")
        raise AwsError(match.group(1) if match else f"exit {result.returncode}")
    return json.loads(result.stdout or "{}")


def filter_criteria(repository: str | None) -> dict:
    criteria = {
        "resourceType": [{"comparison": "EQUALS", "value": "AWS_ECR_CONTAINER_IMAGE"}],
        "findingType": [{"comparison": "EQUALS", "value": "PACKAGE_VULNERABILITY"}],
        "findingStatus": [{"comparison": "NOT_EQUALS", "value": "CLOSED"}],
        "ecrImageInUseCount": [{"lowerInclusive": 1}],
    }
    if repository:
        if not REPOSITORY.fullmatch(repository):
            raise ValueError("repository is not a valid ECR repository name")
        criteria["ecrImageRepositoryName"] = [{"comparison": "EQUALS", "value": repository}]
    return criteria


def list_finding_pages(region: str, criteria: dict, call=aws) -> list[dict]:
    """Every page of list-findings, with explicit token handling."""
    pages, seen, token = [], set(), None
    while True:
        args = ["list-findings", "--filter-criteria", json.dumps(criteria, separators=(",", ":")),
                "--max-results", "100", "--no-paginate"]
        if token:
            args += ["--next-token", token]
        page = call(region, *args)
        if not isinstance(page.get("findings"), list):
            raise ValueError("list-findings: response has no findings array")
        pages.append(page)
        token = page.get("nextToken")
        if not token:
            return pages
        if token in seen:
            raise ValueError("list-findings: repeated pagination token")
        seen.add(token)


def ecr_scanning_status(region: str, call=aws) -> str:
    """Inspector ECR scanning state for the caller's account (ENABLED, DISABLED, ...)."""
    response = call(region, "batch-get-account-status")
    accounts = response.get("accounts") or []
    if len(accounts) != 1:
        return "UNKNOWN"
    ecr = ((accounts[0].get("resourceState") or {}).get("ecr") or {})
    return str(ecr.get("status") or "UNKNOWN")


def image_reference(image: dict, region: str) -> str:
    """<account>.dkr.ecr.<region>.amazonaws.com/<repository>@<digest>"""
    return (f"{image.get('registry')}.dkr.ecr.{region}.amazonaws.com/"
            f"{image.get('repositoryName')}@{image.get('imageHash')}")


def normalize(finding: dict) -> list[dict]:
    """One registry finding per vulnerable package."""
    details = finding.get("packageVulnerabilityDetails") or {}
    status = str(finding.get("status") or "UNKNOWN")
    common = {
        "finding_id": finding.get("findingArn"),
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
        rows.append({**common, "package": package.get("name"), "package_version": version,
                     "package_manager": package.get("packageManager"),
                     "fixed_version": package.get("fixedInVersion")})
    return rows


def group_by_image(findings: list[dict], default_region: str) -> list[dict]:
    """One registry-findings/1.0 document per running image digest."""
    images: dict[str, dict] = {}
    for finding in findings:
        for resource in finding.get("resources") or []:
            if resource.get("type") != "AWS_ECR_CONTAINER_IMAGE":
                continue
            image = (resource.get("details") or {}).get("awsEcrContainerImage") or {}
            digest = str(image.get("imageHash") or "")
            if not DIGEST.fullmatch(digest):
                raise ValueError("Inspector finding has an ECR image without a sha256 digest")
            region = resource.get("region") or default_region
            doc = images.setdefault(digest, {
                "schema_version": SCHEMA,
                "source": SOURCE,
                "image": image_reference(image, region),
                "image_digest": digest,
                "repository": image.get("repositoryName"),
                "image_tags": image.get("imageTags") or [],
                "in_use_count": image.get("inUseCount"),
                "last_in_use_at": image.get("lastInUseAt"),
                "scan": {"state": "COMPLETE", "provider_status": "INSPECTOR_CONTINUOUS"},
                "findings": [],
            })
            doc["findings"] += normalize(finding)
    return sorted(images.values(), key=lambda d: d["image"])


def load_offline(path: Path) -> list[dict]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    pages = payload if isinstance(payload, list) else [payload]
    if not pages or any(not isinstance(p, dict) or not isinstance(p.get("findings"), list) for p in pages):
        raise ValueError("Offline input must be a list-findings response or a list of pages")
    if pages[-1].get("nextToken"):
        raise ValueError("Offline input ends with nextToken: include every page")
    return pages


def run(region: str, repository: str | None, offline: Path | None, call=aws) -> dict:
    criteria = filter_criteria(repository)
    if offline:
        pages, scanning = load_offline(offline), "NOT_CHECKED_OFFLINE"
    else:
        scanning = ecr_scanning_status(region, call)
        pages = list_finding_pages(region, criteria, call)
    findings = [f for page in pages for f in page["findings"]]
    images = group_by_image(findings, region)
    if offline or scanning == "ENABLED":
        scan = {"state": "COMPLETE", "provider_status": "ECR_SCANNING_" + scanning}
    else:
        scan = {"state": "INCOMPLETE", "provider_status": "ECR_SCANNING_" + scanning,
                "detail": "Inspector ECR scanning is not ENABLED: zero findings would not mean clean"}
    return {
        "schema_version": SET_SCHEMA,
        "source": SOURCE,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "mode": "OFFLINE" if offline else "LIVE",
        "region": region,
        "scope": ("running ECR images (Inspector inUseCount >= 1)"
                  + (f", repository {repository}" if repository else "")),
        "filter_criteria": criteria,
        "scan": scan,
        "stats": {"pages": len(pages), "findings": len(findings), "images": len(images)},
        "images": images,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--region", required=True)
    parser.add_argument("--repository", help="Only this ECR repository")
    parser.add_argument("--input", type=Path, help="Offline list-findings response (or list of pages)")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = run(args.region, args.repository, args.input)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"Inspector: {result['stats']['images']} running image(s) with findings, "
          f"{result['stats']['findings']} finding(s); scan {result['scan']['state']}")


if __name__ == "__main__":
    main()
