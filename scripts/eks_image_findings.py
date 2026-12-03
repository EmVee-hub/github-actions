#!/usr/bin/env python3
"""Amazon Inspector findings for EVERY container image running in one EKS cluster.

The running images come from the cluster itself (``kubectl get pods -A``), not
from Inspector, so images without findings, images Inspector has not scanned
and images from other registries are all listed:

* ECR image, Inspector coverage ACTIVE  -> findings are evaluated (none -> clean)
* ECR image, coverage inactive/missing  -> scan INCOMPLETE -> REVIEW_REQUIRED
* image outside ECR (Docker Hub, ...)   -> scan INCOMPLETE -> REVIEW_REQUIRED
* container without a registry digest   -> listed as unresolved -> REVIEW_REQUIRED

Findings and coverage are read in each ECR image's own region with
``aws inspector2 list-findings`` / ``list-coverage``. Writes a
``registry-findings-set/1.0`` document for ``registry_assess.py``.
Uses the AWS CLI v2 and kubectl only; no Python dependencies.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from registry_assess import SCHEMA, SET_SCHEMA
from runtime_workloads import parse_pods

SOURCE = "AWS_INSPECTOR_EKS_RUNNING"
ECR_HOST = re.compile(r"^(?P<account>\d{12})\.dkr\.ecr(?:-fips)?\.(?P<region>[a-z0-9-]+)\.amazonaws\.com(?:\.cn)?$")
DIGEST_IN_TEXT = re.compile(r"sha256:[0-9a-f]{64}")
ERROR_CODE = re.compile(r"\(([A-Za-z]+(?:Exception|Error))\)")
FILTER_VALUES_PER_CALL = 10  # Inspector accepts at most 10 values per filter field


class CommandError(RuntimeError):
    def __init__(self, tool: str, code: str):
        super().__init__(f"{tool} call failed: {code}")
        self.code = code


def run_command(*argv: str) -> str:
    """Run aws/kubectl; on failure report only an error code, never stderr."""
    result = subprocess.run(argv, capture_output=True, text=True, timeout=180, check=False,
                            env={**os.environ, "AWS_RETRY_MODE": "standard", "AWS_MAX_ATTEMPTS": "5"})
    if result.returncode:
        # stderr can contain account IDs, ARNs and cluster names: keep it out of logs.
        match = ERROR_CODE.search(result.stderr or "")
        raise CommandError(argv[0], match.group(1) if match else f"exit {result.returncode}")
    return result.stdout


def run_json(*argv: str) -> dict:
    return json.loads(run_command(*argv) or "{}")


def inspector(region: str, *args: str) -> dict:
    return run_json("aws", "inspector2", *args, "--region", region, "--output", "json", "--no-cli-pager")


def read_cluster_pods(cluster: str, region: str) -> dict:
    """kubectl get pods for every namespace, with a throw-away kubeconfig."""
    with tempfile.TemporaryDirectory() as folder:
        kubeconfig = str(Path(folder) / "kubeconfig")
        run_command("aws", "eks", "update-kubeconfig", "--name", cluster, "--region", region,
                    "--kubeconfig", kubeconfig)
        return run_json("kubectl", "--kubeconfig", kubeconfig, "get", "pods", "--all-namespaces", "-o", "json")


# --- Running images ----------------------------------------------------------

def running_images(pods: dict, cluster: str, region: str, excluded_namespaces: set[str]) -> tuple[dict, list]:
    """Unique running images by digest, with every container that uses them."""
    observation = parse_pods(pods, "EKS", cluster, "", region)
    images: dict[str, dict] = {}
    for container in observation["workloads"]:
        if container["namespace"] in excluded_namespaces:
            continue
        digest = container["image_digest"]
        ecr = ECR_HOST.fullmatch(container["registry"])
        image = images.setdefault(digest, {
            "image": f"{container['registry']}/{container['repository']}@{digest}",
            "image_digest": digest,
            "registry": container["registry"],
            "repository": container["repository"],
            "ecr_account": ecr.group("account") if ecr else None,
            "ecr_region": ecr.group("region") if ecr else None,
            "workloads": [],
        })
        image["workloads"].append(f"{container['namespace']}/{container['workload']}/{container['container']}")
    unresolved = [{"workload": f"{c['namespace']}/{c['workload']}/{c['container']}",
                   "image": c["image"], "reason": c["reason"]}
                  for c in observation["unresolved"] if c["namespace"] not in excluded_namespaces]
    return images, unresolved


# --- Inspector -----------------------------------------------------------------

def chunks(values: list[str], size: int = FILTER_VALUES_PER_CALL) -> list[list[str]]:
    return [values[i:i + size] for i in range(0, len(values), size)]


def all_pages(call, region: str, operation: str, key: str, criteria: dict) -> list[dict]:
    """Every item of a paginated inspector2 list call, with explicit token handling."""
    items, seen, token = [], set(), None
    while True:
        args = [operation, "--filter-criteria", json.dumps(criteria, separators=(",", ":")),
                "--max-results", "100", "--no-paginate"]
        if token:
            args += ["--next-token", token]
        page = call(region, *args)
        if not isinstance(page.get(key), list):
            raise ValueError(f"{operation}: response has no {key} array")
        items += page[key]
        token = page.get("nextToken")
        if not token:
            return items
        if token in seen:
            raise ValueError(f"{operation}: repeated pagination token")
        seen.add(token)


def findings_for_digests(call, region: str, digests: list[str]) -> list[dict]:
    findings = []
    for batch in chunks(sorted(digests)):
        criteria = {
            "resourceType": [{"comparison": "EQUALS", "value": "AWS_ECR_CONTAINER_IMAGE"}],
            "findingType": [{"comparison": "EQUALS", "value": "PACKAGE_VULNERABILITY"}],
            "findingStatus": [{"comparison": "NOT_EQUALS", "value": "CLOSED"}],
            "ecrImageHash": [{"comparison": "EQUALS", "value": d} for d in batch],
        }
        findings += all_pages(call, region, "list-findings", "findings", criteria)
    return findings


def coverage_for_repositories(call, region: str, repositories: list[str]) -> list[dict]:
    covered = []
    for batch in chunks(sorted(repositories)):
        criteria = {
            "resourceType": [{"comparison": "EQUALS", "value": "AWS_ECR_CONTAINER_IMAGE"}],
            "ecrRepositoryName": [{"comparison": "EQUALS", "value": r} for r in batch],
        }
        covered += all_pages(call, region, "list-coverage", "coveredResources", criteria)
    return covered


def coverage_by_digest(covered: list[dict]) -> dict[str, dict]:
    """Scan status per image digest (the digest is the tail of the ECR resource id)."""
    result = {}
    for resource in covered:
        match = DIGEST_IN_TEXT.search(str(resource.get("resourceId") or ""))
        if match:
            result[match.group(0)] = resource.get("scanStatus") or {}
    return result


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


def finding_digests(finding: dict) -> set[str]:
    return {((r.get("details") or {}).get("awsEcrContainerImage") or {}).get("imageHash")
            for r in finding.get("resources") or [] if r.get("type") == "AWS_ECR_CONTAINER_IMAGE"}


def scan_state(image: dict, coverage: dict[str, dict]) -> dict:
    if not image["ecr_account"]:
        return {"state": "INCOMPLETE", "provider_status": "NOT_IN_ECR",
                "detail": "Inspector only scans ECR images; scan this image another way (e.g. Grype)"}
    status = coverage.get(image["image_digest"])
    if status is None:
        return {"state": "INCOMPLETE", "provider_status": "NOT_IN_INSPECTOR_COVERAGE",
                "detail": "Inspector has no scan for this digest (scanning off, other account, or not scanned yet)"}
    code, reason = str(status.get("statusCode") or "UNKNOWN"), status.get("reason")
    if code == "ACTIVE":
        return {"state": "COMPLETE", "provider_status": "INSPECTOR_ACTIVE"}
    return {"state": "INCOMPLETE", "provider_status": f"INSPECTOR_{code}",
            **({"detail": str(reason)} if reason else {})}


def image_document(image: dict, findings: list[dict], coverage: dict[str, dict]) -> dict:
    rows = [row for finding in findings if image["image_digest"] in finding_digests(finding)
            for row in normalize(finding)]
    return {
        "schema_version": SCHEMA,
        "source": SOURCE,
        "image": image["image"],
        "image_digest": image["image_digest"],
        "registry": image["registry"],
        "repository": image["repository"],
        "workloads": sorted(image["workloads"]),
        "scan": scan_state(image, coverage),
        "findings": rows,
    }


# --- Offline replay ---------------------------------------------------------------

def load_offline(path: Path) -> tuple[dict, dict]:
    """{"pods": <kubectl get pods -A -o json>, "inspector": {region: {"findings": [...], "coverage": [...]}}}"""
    bundle = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(bundle, dict) or not isinstance(bundle.get("pods"), dict) \
            or not isinstance(bundle.get("inspector"), dict):
        raise ValueError("Offline input needs a pods object and an inspector object keyed by region")
    return bundle["pods"], bundle["inspector"]


def offline_call(inspector_data: dict):
    """Answer list-findings / list-coverage from saved data, one page per call."""
    def call(region: str, operation: str, *args: str) -> dict:
        saved = inspector_data.get(region) or {}
        if operation == "list-findings":
            return {"findings": saved.get("findings") or []}
        return {"coveredResources": saved.get("coverage") or []}
    return call


# --- Main flow ------------------------------------------------------------------

def run(cluster: str, region: str, excluded_namespaces: set[str], offline: Path | None,
        call=inspector, read_pods=read_cluster_pods) -> dict:
    if offline:
        pods, inspector_data = load_offline(offline)
        call = offline_call(inspector_data)
    else:
        pods = read_pods(cluster, region)
    images, unresolved = running_images(pods, cluster, region, excluded_namespaces)

    findings, coverage = [], {}
    for ecr_region in sorted({i["ecr_region"] for i in images.values() if i["ecr_region"]}):
        in_region = [i for i in images.values() if i["ecr_region"] == ecr_region]
        findings += findings_for_digests(call, ecr_region, [i["image_digest"] for i in in_region])
        coverage.update(coverage_by_digest(
            coverage_for_repositories(call, ecr_region, sorted({i["repository"] for i in in_region}))))

    documents = [image_document(i, findings, coverage) for i in sorted(images.values(), key=lambda i: i["image"])]
    return {
        "schema_version": SET_SCHEMA,
        "source": SOURCE,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "mode": "OFFLINE" if offline else "LIVE",
        "scope": f"every running container image in EKS cluster {cluster} ({region})"
                 + (f", excluding namespaces {', '.join(sorted(excluded_namespaces))}" if excluded_namespaces else ""),
        "scan": {"state": "COMPLETE", "provider_status": "EKS_PODS_LISTED"},
        "stats": {
            "images": len(documents),
            "images_not_fully_scanned": sum(1 for d in documents if d["scan"]["state"] != "COMPLETE"),
            "unresolved_containers": len(unresolved),
            "findings": sum(len(d["findings"]) for d in documents),
        },
        "unresolved_containers": unresolved,
        "images": documents,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--cluster", required=True, help="EKS cluster name")
    parser.add_argument("--region", required=True, help="Region of the EKS cluster")
    parser.add_argument("--exclude-namespaces", default="", help="Comma-separated namespaces to skip")
    parser.add_argument("--input", type=Path, help="Offline bundle of pods + Inspector data (testing)")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    excluded = {n.strip() for n in args.exclude_namespaces.split(",") if n.strip()}
    result = run(args.cluster, args.region, excluded, args.input)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    stats = result["stats"]
    print(f"EKS: {stats['images']} running image(s), {stats['images_not_fully_scanned']} not fully scanned, "
          f"{stats['unresolved_containers']} container(s) without digest, {stats['findings']} finding row(s)")


if __name__ == "__main__":
    main()
