#!/usr/bin/env python3
"""Defender for Cloud findings for EVERY container image running in one AKS cluster.

The running images come from the cluster itself (``kubectl get pods -A``), so
every image is listed, whatever registry it comes from. Defender for Cloud
findings are read from Azure Resource Graph (the same ``SoftwareUpdate``
recommendations as ``defender_image_findings.py``) and matched by digest:

* Defender rows for the digest       -> findings are evaluated
* no Defender rows for the digest    -> NO_RESULTS -> REVIEW_REQUIRED, because
                                        Defender has no "scanned" signal: clean
                                        and not-yet-scanned look the same
                                        (``--allow-empty`` treats them as clean)
* container without a registry digest -> listed as unresolved -> REVIEW_REQUIRED

Writes a ``registry-findings-set/1.0`` document for ``registry_assess.py``.
Uses the Azure CLI and kubectl only; no Python dependencies.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from defender_image_findings import normalize
from read_azure import collect
from registry_assess import DIGEST, SCHEMA, SET_SCHEMA
from runtime_workloads import running_images

SOURCE = "AZURE_DEFENDER_AKS_RUNNING"
DIGESTS_PER_QUERY = 20
QUERY = """securityresources
| where type =~ 'microsoft.security/assessments'
| where tostring(properties.metadata.recommendationCategory) =~ 'SoftwareUpdate'
| extend propertiesText = tostring(properties)
| where {digest_filter}
| project id, name, subscriptionId, resourceGroup, properties
| order by id asc"""


class CommandError(RuntimeError):
    def __init__(self, tool: str, step: str):
        super().__init__(f"{tool} failed: {step}")


def run_command(step: str, *argv: str) -> str:
    """Run az/kubectl/kubelogin. On failure name the step only, never stderr."""
    result = subprocess.run(argv, capture_output=True, text=True, timeout=180, check=False)
    if result.returncode:
        # stderr can hold tenant, subscription and cluster details: keep it out of logs.
        raise CommandError(argv[0], f"{step} (exit {result.returncode})")
    return result.stdout


def read_cluster_pods(cluster: str, resource_group: str, subscription: str) -> dict:
    """kubectl get pods for every namespace, with a throw-away kubeconfig."""
    with tempfile.TemporaryDirectory() as folder:
        kubeconfig = str(Path(folder) / "kubeconfig")
        run_command("get AKS credentials", "az", "aks", "get-credentials", "--name", cluster,
                    "--resource-group", resource_group, "--subscription", subscription,
                    "--file", kubeconfig, "--only-show-errors")
        # Entra ID clusters: let kubectl authenticate with the runner's az login.
        run_command("convert kubeconfig for az login", "kubelogin", "convert-kubeconfig",
                    "--login", "azurecli", "--kubeconfig", kubeconfig)
        output = run_command("list pods", "kubectl", "--kubeconfig", kubeconfig,
                             "get", "pods", "--all-namespaces", "-o", "json")
        return json.loads(output)


def build_query(digests: list[str]) -> str:
    """One Resource Graph query for up to DIGESTS_PER_QUERY digests."""
    for digest in digests:
        if not DIGEST.fullmatch(digest):  # strict sha256 format: no KQL injection possible
            raise ValueError("Image digest must be sha256:<64 lowercase hex>")
    return QUERY.format(digest_filter=" or ".join(f"propertiesText contains '{d}'" for d in digests))


def defender_rows(digests: list[str], subscriptions: list[str], send=None) -> list[dict]:
    rows = []
    for start in range(0, len(digests), DIGESTS_PER_QUERY):
        query = build_query(digests[start:start + DIGESTS_PER_QUERY])
        for subscription in subscriptions:
            rows += collect(subscription, query, **({"send": send} if send else {}))
    return rows


def image_document(image: dict, rows: list[dict], allow_empty: bool) -> dict:
    findings, stats = normalize(rows, image["image_digest"])
    if stats["rows"]:
        scan = {"state": "COMPLETE", "provider_status": "DEFENDER_ROWS_FOUND"}
    elif allow_empty:
        scan = {"state": "COMPLETE", "provider_status": "NO_ROWS_ACCEPTED_BY_INPUT",
                "detail": "allow-empty-result=true: no Defender rows treated as clean"}
    else:
        scan = {"state": "NO_RESULTS", "provider_status": "NO_DEFENDER_ROWS_FOR_DIGEST",
                "detail": "Defender has no findings for this digest; clean and not-yet-scanned look the same"}
    return {
        "schema_version": SCHEMA,
        "source": SOURCE,
        "image": image["image"],
        "image_digest": image["image_digest"],
        "registry": image["registry"],
        "repository": image["repository"],
        "workloads": sorted(image["workloads"]),
        "scan": scan,
        "stats": stats,
        "findings": findings,
    }


def parse_subscriptions(value: str) -> list[str]:
    items = [v.strip() for v in (value or "").replace("\n", ",").split(",") if v.strip()]
    if not items:
        raise ValueError("At least one subscription ID is required")
    return list(dict.fromkeys(str(UUID(item)) for item in items))


def load_offline(path: Path) -> tuple[dict, list[dict]]:
    """{"pods": <kubectl get pods -A -o json>, "defender": {"data": [<Resource Graph rows>]}}"""
    bundle = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(bundle, dict) or not isinstance(bundle.get("pods"), dict) \
            or not isinstance((bundle.get("defender") or {}).get("data"), list):
        raise ValueError("Offline input needs a pods object and defender.data rows")
    return bundle["pods"], bundle["defender"]["data"]


def run(cluster: str, resource_group: str, cluster_subscription: str, defender_subscriptions: list[str],
        excluded_namespaces: set[str], allow_empty: bool, offline: Path | None,
        read_pods=read_cluster_pods, send=None) -> dict:
    if offline:
        pods, rows = load_offline(offline)
    else:
        pods = read_pods(cluster, resource_group, cluster_subscription)
        rows = None
    images, unresolved = running_images(pods, "AKS", cluster, cluster_subscription, None, excluded_namespaces)
    if rows is None:
        rows = defender_rows(sorted(images), defender_subscriptions, send)

    documents = [image_document(i, rows, allow_empty) for i in sorted(images.values(), key=lambda i: i["image"])]
    return {
        "schema_version": SET_SCHEMA,
        "source": SOURCE,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "mode": "OFFLINE" if offline else "LIVE",
        "scope": f"every running container image in AKS cluster {cluster}"
                 + (f", excluding namespaces {', '.join(sorted(excluded_namespaces))}" if excluded_namespaces else ""),
        "defender_subscriptions": [] if offline else defender_subscriptions,
        "scan": {"state": "COMPLETE", "provider_status": "AKS_PODS_LISTED"},
        "stats": {
            "images": len(documents),
            "images_without_defender_rows": sum(1 for d in documents if not d["stats"]["rows"]),
            "unresolved_containers": len(unresolved),
            "findings": sum(len(d["findings"]) for d in documents),
        },
        "unresolved_containers": unresolved,
        "images": documents,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--cluster", required=True, help="AKS cluster name")
    parser.add_argument("--resource-group", required=True, help="Resource group of the AKS cluster")
    parser.add_argument("--subscription", required=True, help="Subscription ID of the AKS cluster")
    parser.add_argument("--defender-subscriptions", default="",
                        help="Comma-separated subscription IDs to read Defender findings from (default: the cluster's)")
    parser.add_argument("--exclude-namespaces", default="", help="Comma-separated namespaces to skip")
    parser.add_argument("--allow-empty", action="store_true", help="Treat images with no Defender rows as clean")
    parser.add_argument("--input", type=Path, help="Offline bundle of pods + Defender rows (testing)")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    excluded = {n.strip() for n in args.exclude_namespaces.split(",") if n.strip()}
    cluster_subscription = parse_subscriptions(args.subscription)[0]
    defender_subscriptions = parse_subscriptions(args.defender_subscriptions or cluster_subscription)
    result = run(args.cluster, args.resource_group, cluster_subscription, defender_subscriptions,
                 excluded, args.allow_empty, args.input)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    stats = result["stats"]
    print(f"AKS: {stats['images']} running image(s), {stats['images_without_defender_rows']} without Defender rows, "
          f"{stats['unresolved_containers']} container(s) without digest, {stats['findings']} finding row(s)")


if __name__ == "__main__":
    main()
