#!/usr/bin/env python3
"""Defender for Cloud findings for ONE container image digest (CI use).

Queries Azure Resource Graph for the individual ``SoftwareUpdate``
recommendations that replaced grouped container sub-assessments on
2026-07-31, keeps only rows that name the exact image digest, and writes a
``registry-findings/1.0`` document for ``registry_assess.py``.

Microsoft does not document where container rows carry the image digest, so
the digest is matched anywhere in the assessment properties (a sha256 content
digest is unique). Zero rows cannot distinguish a clean image from one Defender
has not scanned yet: that is reported as NO_RESULTS, never as clean.
"""
from __future__ import annotations

import argparse
import json
import time
from datetime import datetime, timezone
from pathlib import Path

from read_azure import collect, subscriptions
from registry_assess import SCHEMA, image_digest

SOURCE = "AZURE_DEFENDER_FOR_CLOUD"
QUERY = """securityresources
| where type =~ 'microsoft.security/assessments'
| where tostring(properties.metadata.recommendationCategory) =~ 'SoftwareUpdate'
| where tostring(properties) contains '{digest}'
| project id, name, subscriptionId, resourceGroup, properties
| order by id asc"""


def build_query(digest: str) -> str:
    image_digest("x@" + digest)  # strict sha256 format: no KQL injection possible
    return QUERY.format(digest=digest)


def parse_subscriptions(value: str) -> list[str]:
    value = (value or "").strip()
    if not value.startswith("["):
        value = json.dumps([v.strip() for v in value.replace("\n", ",").split(",") if v.strip()])
    return subscriptions(value)


def cvss_vectors(value) -> list[str]:
    """Collect any CVSS vector strings nested in a CvesDetails entry (shape unverified)."""
    found = []
    if isinstance(value, str):
        if value.startswith("CVSS:"):
            found.append(value)
    elif isinstance(value, dict):
        for item in value.values():
            found += cvss_vectors(item)
    elif isinstance(value, list):
        for item in value:
            found += cvss_vectors(item)
    return found


def text(value) -> str | None:
    if isinstance(value, list):
        value = ", ".join(str(v) for v in value if v not in (None, ""))
    return str(value) if value not in (None, "") else None


def normalize(rows: list[dict], digest: str) -> tuple[list[dict], dict]:
    findings, stats = [], {"rows": 0, "other_digest": 0, "unhealthy": 0, "inactive": 0, "missing_cves": 0}
    for row in rows:
        properties = row.get("properties") or {}
        if digest not in json.dumps(properties):
            stats["other_digest"] += 1
            continue  # defence in depth: never trust the query filter alone
        stats["rows"] += 1
        status = str((properties.get("status") or {}).get("code") or "UNKNOWN")
        active = status.lower() != "healthy" and status.lower() != "notapplicable"
        stats["unhealthy" if active else "inactive"] += 1
        additional = properties.get("additionalData") or {}
        cves = additional.get("CvesDetails")
        if isinstance(cves, str):
            try:
                cves = json.loads(cves)
            except json.JSONDecodeError:
                cves = None
        package = text(additional.get("PackageName") or additional.get("SoftwareName")
                       or additional.get("softwareName"))
        common = {
            "package": package,
            "package_version": text(additional.get("DetectedSoftwareVersions")),
            "fixed_version": text(additional.get("FixedVersion")),
            "severity": (properties.get("metadata") or {}).get("severity"),
            "provider_status": status,
            "active": active,
            "title": properties.get("displayName"),
        }
        if not isinstance(cves, list) or not cves:
            stats["missing_cves"] += 1
            findings.append({"finding_id": row.get("id"), "vulnerability_id": None,
                             "related_ids": [], "cvss_vectors": [], **common})
            continue
        for detail in cves:
            detail = detail if isinstance(detail, dict) else {}
            findings.append({"finding_id": row.get("id"),
                             "vulnerability_id": detail.get("CveId") or detail.get("cveId"),
                             "related_ids": [], "cvss_vectors": cvss_vectors(detail), **common,
                             # Per-CVE severity when present; display only, never scored.
                             "severity": detail.get("Severity") or common["severity"]})
    return findings, stats


def load_offline(path: Path) -> list[dict]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(payload, dict) and "data" in payload:
        if payload.get("$skipToken") or str(payload.get("resultTruncated", "false")).lower() == "true":
            raise ValueError("Offline Resource Graph response must not be truncated")
        payload = payload["data"]
    if not isinstance(payload, list) or any(not isinstance(r, dict) for r in payload):
        raise ValueError("Offline input must be a Resource Graph data array or {data: [...]}")
    return payload


def run(image: str, subs: list[str] | None, offline: Path | None, wait_minutes: float,
        poll_seconds: float, allow_empty: bool, send=None, sleep=time.sleep,
        clock=time.monotonic) -> dict:
    digest = image_digest(image)
    query = build_query(digest)
    deadline = clock() + max(wait_minutes, 0) * 60
    attempts = 0
    while True:
        attempts += 1
        if offline:
            rows = load_offline(offline)
        else:
            rows = []
            for subscription in subs or []:
                rows += collect(subscription, query, **({"send": send} if send else {}))
        findings, stats = normalize(rows, digest)
        if stats["rows"] or offline or clock() >= deadline:
            break
        sleep(poll_seconds)
    if stats["rows"]:
        scan = {"state": "COMPLETE", "provider_status": "DEFENDER_ROWS_FOUND"}
    elif allow_empty:
        scan = {"state": "COMPLETE", "provider_status": "NO_ROWS_ACCEPTED_BY_INPUT",
                "detail": "allow-empty-result=true: zero Defender rows treated as clean"}
    else:
        scan = {"state": "NO_RESULTS", "provider_status": "NO_DEFENDER_ROWS_FOR_DIGEST",
                "detail": "Defender has no findings for this digest yet; clean and not-yet-scanned look the same"}
    return {
        "schema_version": SCHEMA,
        "source": SOURCE,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "mode": "OFFLINE" if offline else "LIVE",
        "image": image,
        "image_digest": digest,
        "subscriptions": [] if offline else list(subs or []),
        "query": query,
        "attempts": attempts,
        "scan": scan,
        "stats": stats,
        "findings": findings,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--image", required=True, help="Digest-pinned image, e.g. myacr.azurecr.io/app@sha256:...")
    parser.add_argument("--subscriptions", default="", help="Subscription IDs: JSON array or comma-separated")
    parser.add_argument("--input", type=Path, help="Offline Resource Graph response; skips Azure entirely")
    parser.add_argument("--wait-minutes", type=float, default=0)
    parser.add_argument("--poll-seconds", type=float, default=60)
    parser.add_argument("--allow-empty", action="store_true")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    subs = None if args.input else parse_subscriptions(args.subscriptions)
    result = run(args.image, subs, args.input, args.wait_minutes, args.poll_seconds, args.allow_empty)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"Defender: {result['stats']['rows']} row(s) for digest, scan {result['scan']['state']}")


if __name__ == "__main__":
    main()
