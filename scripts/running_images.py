"""Running images of an AKS or EKS cluster, scanned with Grype.

Subcommands, in the order actions/running-image-scan/run.sh calls them:

  list        kubectl get pods -> images.json: every running image digest,
              with the containers that use it
  refs        images.json -> "<number><TAB><image><TAB><pod exposure>" lines
              for the scan and evaluate loops
  registries  images.json -> one registry host per line, for docker login
  merge       every image's grype.json -> one file, so CISA-ADP SSVC is
              looked up once per CVE instead of once per image
  summarize   every image's decision.json -> one decision; the worst image wins
"""
import argparse
import json
import re
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from runtime_workloads import running_images  # noqa: E402

SCHEMA = "running-images/1.0"
ASSESSMENT_SCHEMA = "running-image-assessment/1.0"
ADMISSION_ORDER = ("ALLOW", "REVIEW_REQUIRED", "BLOCK")


# --- Cluster access ------------------------------------------------------------

class CommandError(RuntimeError):
    def __init__(self, tool: str, step: str):
        super().__init__(f"{tool} failed: {step}")


def run_command(step: str, *argv: str) -> str:
    """Run az/aws/kubelogin/kubectl. On failure name the step only, never stderr:
    it can hold tenant, subscription, account or cluster details."""
    result = subprocess.run(argv, capture_output=True, text=True, timeout=180, check=False)
    if result.returncode:
        raise CommandError(argv[0], f"{step} (exit {result.returncode})")
    return result.stdout


def read_aks_pods(cluster: str, resource_group: str, subscription: str) -> dict:
    """kubectl get pods in every namespace, with a throw-away kubeconfig."""
    with tempfile.TemporaryDirectory() as folder:
        kubeconfig = str(Path(folder) / "kubeconfig")
        run_command("get AKS credentials", "az", "aks", "get-credentials", "--name", cluster,
                    "--resource-group", resource_group, "--subscription", subscription,
                    "--file", kubeconfig, "--only-show-errors")
        # Entra ID clusters: let kubectl authenticate with the runner's az login.
        run_command("convert kubeconfig for az login", "kubelogin", "convert-kubeconfig",
                    "--login", "azurecli", "--kubeconfig", kubeconfig)
        return json.loads(run_command("list pods", "kubectl", "--kubeconfig", kubeconfig,
                                      "get", "pods", "--all-namespaces", "-o", "json"))


def read_eks_pods(cluster: str, region: str) -> dict:
    """kubectl get pods in every namespace, with a throw-away kubeconfig."""
    with tempfile.TemporaryDirectory() as folder:
        kubeconfig = str(Path(folder) / "kubeconfig")
        run_command("get EKS credentials", "aws", "eks", "update-kubeconfig", "--name", cluster,
                    "--region", region, "--kubeconfig", kubeconfig)
        return json.loads(run_command("list pods", "kubectl", "--kubeconfig", kubeconfig,
                                      "get", "pods", "--all-namespaces", "-o", "json"))


# --- list / refs / registries --------------------------------------------------

def parse_namespaces(text: str) -> set[str]:
    names = {name.strip() for name in text.split(",") if name.strip()}
    for name in names:
        if not re.fullmatch(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?", name):
            raise ValueError("exclude-namespaces must be Kubernetes namespace names, comma-separated")
    return names


def list_images(pods: dict, platform: str, cluster: str, region: str | None, excluded: set[str]) -> dict:
    scope = f"every running container image in {platform} cluster {cluster}"
    if excluded:
        scope += ", excluding namespaces " + ", ".join(sorted(excluded))
    images, unresolved = running_images(pods, platform, cluster, scope, region, excluded)
    return {
        "schema_version": SCHEMA,
        "platform": platform,
        "cluster": cluster,
        "scope": scope,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "images": sorted(images.values(), key=lambda image: image["image"]),
        "unresolved_containers": unresolved,
    }


def image_number(index: int) -> str:
    """Folder name of an image's scan results: 001, 002, ..."""
    return f"{index:03d}"


def image_refs(images_doc: dict) -> list[str]:
    lines = []
    for n, image in enumerate(images_doc["images"], start=1):
        pod_exposure = image.get("pod_exposure", "unknown")
        lines.append(f"{image_number(n)}\t{image['image']}\t{pod_exposure}")
    return lines


def registries(images_doc: dict) -> list[str]:
    return sorted({image["registry"] for image in images_doc["images"]})


# --- merge -----------------------------------------------------------------------

def merge_matches(scans_dir: Path) -> dict:
    matches = []
    for grype_report in sorted(scans_dir.glob("*/grype.json")):
        matches += json.loads(grype_report.read_text(encoding="utf-8")).get("matches") or []
    return {"matches": matches}


# --- summarize -------------------------------------------------------------------

def image_result(number: str, image: dict, scans_dir: Path) -> dict:
    decision_file = scans_dir / number / "decision.json"
    result = {"image": image["image"], "workloads": image["workloads"], "folder": f"images/{number}"}
    if not decision_file.is_file():
        # Grype couldn't pull or scan it: unknown is never ALLOW.
        return {**result, "scan": "SCAN_FAILED", "admission": "REVIEW_REQUIRED",
                "exposure": None, "exposure_source": None,
                "admission_counts": {}, "vex_ignored_count": 0}
    decision = json.loads(decision_file.read_text(encoding="utf-8"))
    return {**result, "scan": "SCANNED", "admission": decision["admission"],
            "exposure": decision.get("exposure"), "exposure_source": decision.get("exposure_source"),
            "admission_counts": decision.get("admission_counts", {}),
            "vex_ignored_count": decision.get("vex_ignored_count", 0)}


def summarize(images_doc: dict, scans_dir: Path) -> dict:
    results = [image_result(image_number(n), image, scans_dir)
               for n, image in enumerate(images_doc["images"], start=1)]
    unresolved = images_doc["unresolved_containers"]
    admission = max((r["admission"] for r in results), key=ADMISSION_ORDER.index, default="ALLOW")
    reasons = []
    failed = sum(r["scan"] == "SCAN_FAILED" for r in results)
    if failed:
        reasons.append(f"{failed} image(s) could not be scanned")
    if unresolved:
        reasons.append(f"{len(unresolved)} running container(s) without a registry image digest")
    if not results and not unresolved:
        reasons.append("no running images found")
    if reasons and admission == "ALLOW":
        admission = "REVIEW_REQUIRED"
    return {
        "schema_version": ASSESSMENT_SCHEMA,
        "platform": images_doc["platform"],
        "cluster": images_doc["cluster"],
        "scope": images_doc["scope"],
        "assessed_at": datetime.now(timezone.utc).isoformat(),
        "scanner": "grype",
        "admission": admission,
        "admission_reasons": reasons,
        "image_count": len(results),
        "image_admission_counts": dict(Counter(r["admission"] for r in results)),
        "images": results,
        "unresolved_containers": unresolved,
    }


def esc(text: str) -> str:
    return str(text).replace("|", "\\|").replace("`", "'")


def summary_markdown(report: dict) -> str:
    """Short report for the job summary: one row per image."""
    lines = [f"# Running images — {report['platform']} `{esc(report['cluster'])}`", "",
             f"**Result: {report['admission']}** · {report['image_count']} running image(s), scanned with Grype", ""]
    lines += [f"- {esc(reason)}" for reason in report["admission_reasons"]]
    lines += ["", "| Image | Result | Exposure | Running in | BLOCK | REVIEW_REQUIRED | ALLOW | VEX-suppressed |",
              "|---|---|---|---|---:|---:|---:|---:|"]
    for r in sorted(report["images"], key=lambda r: (-ADMISSION_ORDER.index(r["admission"]), r["image"])):
        counts = r["admission_counts"]
        result = r["admission"] if r["scan"] == "SCANNED" else f"{r['admission']} (scan failed)"
        exposure = "—"
        if r.get("exposure"):
            exposure = f"{r['exposure']} ({r['exposure_source']})"
        lines.append(f"| `{esc(r['image'])}` | **{result}** | {exposure} | {len(r['workloads'])} container(s) | "
                     f"{counts.get('BLOCK', 0)} | {counts.get('REVIEW_REQUIRED', 0)} | "
                     f"{counts.get('ALLOW', 0)} | {r['vex_ignored_count']} |")
    if report["unresolved_containers"]:
        lines += ["", "## Running containers without an image digest (REVIEW_REQUIRED)", "",
                  "| Container | Image |", "|---|---|"]
        lines += [f"| `{esc(u['workload'])}` | `{esc(u['image'])}` |" for u in report["unresolved_containers"]]
    return "\n".join(lines) + "\n"


def full_markdown(report: dict, scans_dir: Path) -> str:
    """Job summary plus, per image, where it runs and its full Grype policy report."""
    lines = [summary_markdown(report), "## Images", ""]
    for r in report["images"]:
        lines += [f"<details><summary><code>{esc(r['image'])}</code> — {r['admission']}</summary>", "",
                  "Running in: " + ", ".join(f"`{esc(w)}`" for w in r["workloads"]), ""]
        image_report = scans_dir.parent / r["folder"] / "report.md"
        lines.append(image_report.read_text(encoding="utf-8") if image_report.is_file()
                     else "Grype could not scan this image; see `grype.log` in its folder.")
        lines += ["", "</details>", ""]
    return "\n".join(lines)


# --- CLI -------------------------------------------------------------------------

def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, document: dict) -> None:
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def print_lines(lines: list[str]) -> None:
    """One item per line; nothing at all for an empty list (no blank line for bash)."""
    for line in lines:
        print(line)


def command_list(args: argparse.Namespace) -> None:
    excluded = parse_namespaces(args.exclude_namespaces)
    if args.pods_file:
        pods = read_json(args.pods_file)
    elif args.platform == "AKS":
        pods = read_aks_pods(args.cluster, args.resource_group, args.subscription)
    else:
        pods = read_eks_pods(args.cluster, args.region)
    document = list_images(pods, args.platform, args.cluster, args.region, excluded)
    write_json(args.output, document)
    print(f"{args.platform}: {len(document['images'])} running image(s), "
          f"{len(document['unresolved_containers'])} container(s) without a digest")


def command_summarize(args: argparse.Namespace) -> None:
    report = summarize(read_json(args.images), args.scans_dir)
    write_json(args.output, report)
    args.summary.write_text(summary_markdown(report), encoding="utf-8")
    args.markdown.write_text(full_markdown(report, args.scans_dir), encoding="utf-8")
    print(report["admission"])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)

    listing = commands.add_parser("list")
    listing.add_argument("--platform", choices=("AKS", "EKS"), required=True)
    listing.add_argument("--cluster", required=True)
    listing.add_argument("--resource-group")
    listing.add_argument("--subscription")
    listing.add_argument("--region")
    listing.add_argument("--exclude-namespaces", default="")
    listing.add_argument("--pods-file", type=Path, help="offline: saved kubectl get pods -A -o json")
    listing.add_argument("--output", type=Path, required=True)

    for name in ("refs", "registries"):
        commands.add_parser(name).add_argument("--images", type=Path, required=True)

    merge = commands.add_parser("merge")
    merge.add_argument("--scans-dir", type=Path, required=True)
    merge.add_argument("--output", type=Path, required=True)

    summary = commands.add_parser("summarize")
    summary.add_argument("--images", type=Path, required=True)
    summary.add_argument("--scans-dir", type=Path, required=True)
    summary.add_argument("--output", type=Path, required=True)
    summary.add_argument("--summary", type=Path, required=True)
    summary.add_argument("--markdown", type=Path, required=True)

    args = parser.parse_args()
    try:
        if args.command == "list":
            command_list(args)
        elif args.command == "refs":
            print_lines(image_refs(read_json(args.images)))
        elif args.command == "registries":
            print_lines(registries(read_json(args.images)))
        elif args.command == "merge":
            write_json(args.output, merge_matches(args.scans_dir))
        else:
            command_summarize(args)
    except (CommandError, ValueError) as error:
        sys.exit(f"ERROR: {error}")


if __name__ == "__main__":
    main()
