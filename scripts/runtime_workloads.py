"""Running AKS/EKS Pod containers from `kubectl get pods -A -o json`.

A point-in-time observation. Only registry manifest digests are trusted, so
the image that is scanned is exactly the image that runs.
"""
from __future__ import annotations
import re

import exposure

DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
LABEL_PROJECT = "security.example.com/project"
LABEL_EXPOSURE = exposure.EXPOSURE_LABEL  # see exposure.py
LABEL_CRITICAL = "security.example.com/prod-critical"


def locator(image: str) -> tuple[str | None, str | None]:
    """Require explicit registry/repository; never invent an implicit Docker Hub host."""
    ref = image.split("@", 1)[0]
    fields = ref.split("/")
    if len(fields) < 2 or not any(s in fields[0] for s in (".", ":", "localhost")):
        return None, None
    repository = "/".join(fields[1:]).rsplit(":", 1)[0] if ":" in fields[-1] else "/".join(fields[1:])
    return fields[0].lower(), repository.lower()


def manifest_digest(image_id: str, image: str) -> str | None:
    """containerd://sha256 may be a config digest: it is NOT a safe registry digest."""
    if "@sha256:" in image_id and not image_id.startswith("containerd://"):
        digest = "sha256:" + image_id.rsplit("@sha256:", 1)[-1]
    elif "@sha256:" in image:
        digest = "sha256:" + image.rsplit("@sha256:", 1)[-1]
    else:
        return None
    return digest if DIGEST.fullmatch(digest) else None


def labels(metadata: dict) -> dict:
    values = metadata.get("labels") or {}
    critical = values.get(LABEL_CRITICAL)
    return {
        "project": values.get(LABEL_PROJECT),
        "exposure": exposure.label_value(values),
        "prod_critical": True if critical == "true" else (False if critical == "false" else None),
    }


def parse_pods(payload: dict, platform: str, cluster: str, scope: str,
               region: str | None = None) -> dict:
    if platform not in ("AKS", "EKS"):
        raise ValueError("Kubernetes platform must be AKS or EKS")
    if not isinstance(payload.get("items"), list):
        raise ValueError("Expected kubectl get pods -A -o json object with items array")
    workloads, unresolved = [], []
    for pod in payload["items"]:
        if not isinstance(pod, dict):
            raise ValueError("Invalid Pod item")
        md, status, spec = pod.get("metadata") or {}, pod.get("status") or {}, pod.get("spec") or {}
        namespace, name = md.get("namespace"), md.get("name")
        if not namespace or not name:
            raise ValueError("Pod missing namespace/name")
        # A Pod in Pending may still have an actively running init container.
        # A terminating Pod may still contain running containers until it stops.
        # Never infer runtime presence from Pod phase alone.
        if status.get("phase") not in ("Running", "Pending"):
            continue
        groups = (
            ("app", "containers", "containerStatuses"),
            ("init", "initContainers", "initContainerStatuses"),
            ("ephemeral", "ephemeralContainers", "ephemeralContainerStatuses"),
        )
        for role, declared_key, statuses_key in groups:
            declared = {c.get("name"): c.get("image")
                        for c in (spec.get(declared_key) or [])}
            for c in status.get(statuses_key) or []:
                if not (c.get("state") or {}).get("running"):
                    continue
                image = c.get("image") or declared.get(c.get("name")) or ""
                image_id = c.get("imageID") or ""
                digest = manifest_digest(image_id, image)
                registry, repository = locator(image)
                if not registry and "@sha256:" in image_id and not image_id.startswith("containerd://"):
                    # A short name like "nginx:1.27": the runtime reports the
                    # full name in imageID (docker.io/library/nginx@sha256:...).
                    registry, repository = locator(image_id.removeprefix("docker-pullable://"))
                entry = {
                    "platform": platform, "cluster": cluster,
                    "account_id": scope if platform == "EKS" else None,
                    "subscription_id": scope if platform == "AKS" else None,
                    "region": region, "namespace": namespace, "workload": name,
                    "container": c.get("name"), "container_role": role,
                    "workload_uid": md.get("uid"), "image": image, "image_id": image_id,
                    "image_digest": digest, "registry": registry, "repository": repository,
                    "architecture": None, "state": "RUNNING",
                    "pod_terminating": bool(md.get("deletionTimestamp")), **labels(md),
                }
                if digest and registry and repository:
                    workloads.append(entry)
                else:
                    unresolved.append({**entry, "reason": "IMAGE_MANIFEST_DIGEST_OR_REGISTRY_UNKNOWN"})
    return {"workloads": workloads, "unresolved": unresolved}



def running_images(pods: dict, platform: str, cluster: str, scope: str, region: str | None,
                   excluded_namespaces: set[str]) -> tuple[dict[str, dict], list[dict]]:
    """Unique running images by registry digest, with every container using each one.

    Returns ({digest: image}, unresolved): containers without a safe registry
    digest are returned separately so callers can report them, never join them.
    """
    observation = parse_pods(pods, platform, cluster, scope, region)
    images: dict[str, dict] = {}
    pod_labels: dict[str, list[str]] = {}
    for container in observation["workloads"]:
        if container["namespace"] in excluded_namespaces:
            continue
        digest = container["image_digest"]
        image = images.setdefault(digest, {
            "image": f"{container['registry']}/{container['repository']}@{digest}",
            "image_digest": digest,
            "registry": container["registry"],
            "repository": container["repository"],
            "workloads": [],
        })
        pod_labels.setdefault(digest, []).append(container["exposure"])
        image["workloads"].append(f"{container['namespace']}/{container['workload']}/{container['container']}")
    for digest, image in images.items():
        # Pods running the same image may be labelled differently: worst case wins.
        image["pod_exposure"] = exposure.combine_pod_labels(pod_labels[digest])
    unresolved = [{"workload": f"{c['namespace']}/{c['workload']}/{c['container']}",
                   "image": c["image"], "reason": c["reason"]}
                  for c in observation["unresolved"] if c["namespace"] not in excluded_namespaces]
    return images, unresolved
