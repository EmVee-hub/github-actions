#!/usr/bin/env python3
"""CISA SSVC values (Automatable, Technical Impact) from Grype's own database.

The BOD 26-04 decision table needs CISA's SSVC assessment for each CVE.
Grype (v0.120.0 and later) already stores it: its vulnerability database has
a table `ssvc_handles`, built from NVD's copy of the CISA-ADP assessment.
anchore/scan-action downloads that database for every scan, so we only read
it here: no network calls, no retries.

Grype does not put these values in its scan JSON (anchore/grype#3725), so we
read the table directly with Python's built-in sqlite3, read-only. The table
is internal to Grype; it is stable because the actions pin the Grype version
(grype-version). Re-check this file when that version changes.

How this file runs
------------------
evaluate_scan.py (grype-policy-scan) imports it and calls collect().
running-image-scan runs it as a command:

    python3 scripts/grype_ssvc.py --input all-matches.json --output vulnrichment.json

Python first reads the whole file: the imports, constants and `def`s only
define things. The `if __name__ == "__main__":` block at the bottom then
calls main(). Importing the file (evaluate_scan.py, unit tests) skips it.

Result per CVE (read by evaluate.cisa_values):
  FOUND         CISA values: automatable Y/N, technical_impact T/P
  NO_SSVC       CISA has not assessed this CVE: the documented defaults apply
  INVALID_SSVC  CISA row with values we do not understand: REVIEW_REQUIRED
"""
import argparse
import json
import os
import sqlite3
import sys
from collections import Counter
from pathlib import Path

from grype_match import select_cve

# Which ssvc_handles rows we trust. The table holds SSVC assessments from
# several organisations, not only CISA. Grype 0.122.1's DB on 2026-12-06:
#
#   source                   role               rows
#   134c704f-... (CISA-ADP)  CISA Coordinator   231,390
#   9119a7d8-...             CISA Coordinator       196
#   5a6e4751-...             Supplier               132
#   ics-cert@hq.dhs.gov      CNA / CISA Coord.       31
#   other CNAs               CNA                    ~20
#
# CISA_ORG: only CISA-ADP's own assessment counts. BOD 26-04 is CISA's
# directive and its decision table expects CISA's view. A supplier or CNA row
# is the vendor or CVE publisher rating its own vulnerability; trusting it
# would let "automatable: no, impact: partial" lower a finding's deadline.
# It also keeps "newest row wins" comparing like with like: CVE-2025-3928 has
# two "CISA Coordinator" rows from different sources (exploitation "none"
# vs "active"). The old CVE Services lookup accepted the same provider only.
CISA_ORG = "134c704f-9b21-4f2e-91b3-4a467353bcc0"

# CISA_ROLE: the role CISA-ADP publishes its assessments under. Today every
# CISA-ADP row has it, so this is a second guard: if CISA-ADP ever publishes
# under another role, those rows are not taken as its coordinator decision
# without someone reviewing this file. The old lookup required it too.
CISA_ROLE = "CISA Coordinator"

AUTOMATABLE_VALUES = {"yes": "Y", "no": "N"}
TECHNICAL_IMPACT_VALUES = {"total": "T", "partial": "P"}

# Grype v6 database file, inside Grype's database cache folder.
GRYPE_DB_FILE = Path("6") / "vulnerability.db"

# CVEs per database query; SQLite limits the number of query parameters.
CVES_PER_QUERY = 500

# Exit codes when run as a command.
EXIT_OK = 0
EXIT_DB_ERROR = 2


class GrypeDbError(RuntimeError):
    """Grype's database, or its SSVC table, is missing: fail closed."""


def grype_db_path(env: dict) -> Path:
    """Where Grype keeps its database: GRYPE_DB_CACHE_DIR if set, otherwise
    the default cache folder ($XDG_CACHE_HOME/grype/db or ~/.cache/grype/db)."""
    cache_dir = env.get("GRYPE_DB_CACHE_DIR", "")
    if cache_dir == "":
        xdg_cache_home = env.get("XDG_CACHE_HOME", "")
        if xdg_cache_home == "":
            xdg_cache_home = str(Path.home() / ".cache")
        cache_dir = str(Path(xdg_cache_home) / "grype" / "db")

    db_path = Path(cache_dir) / GRYPE_DB_FILE
    if not db_path.is_file():
        raise GrypeDbError(f"Grype database not found: {db_path} (did the Grype scan run first?)")
    return db_path


def read_ssvc_rows(db_path: Path, cves: list[str]) -> list[sqlite3.Row]:
    """All CISA rows for these CVEs, newest first within each batch."""
    if not cves:
        return []
    database_uri = f"file:{db_path}?mode=ro"  # read-only: never change Grype's database
    connection = sqlite3.connect(database_uri, uri=True)
    connection.row_factory = sqlite3.Row
    try:
        table = connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'ssvc_handles'"
        ).fetchone()
        if table is None:
            raise GrypeDbError(
                f"Grype database has no ssvc_handles table: {db_path} (needs Grype 0.120.0 or later)"
            )

        rows = []
        for start in range(0, len(cves), CVES_PER_QUERY):
            batch = cves[start:start + CVES_PER_QUERY]
            placeholders = ", ".join("?" for _ in batch)
            query = (
                "SELECT cve, version, timestamp, automatable, technical_impact "
                "FROM ssvc_handles "
                f"WHERE source = ? AND role = ? AND cve IN ({placeholders}) "
                "ORDER BY timestamp DESC"
            )
            parameters = [CISA_ORG, CISA_ROLE, *batch]
            rows.extend(connection.execute(query, parameters).fetchall())
        return rows
    finally:
        connection.close()


def ssvc_result(row: sqlite3.Row | None) -> dict:
    """The result for one CVE from its newest CISA row (None: no row)."""
    if row is None:
        return {"status": "NO_SSVC", "reason": "CISA has no SSVC assessment"}

    automatable = AUTOMATABLE_VALUES.get(str(row["automatable"]).lower())
    technical_impact = TECHNICAL_IMPACT_VALUES.get(str(row["technical_impact"]).lower())
    if automatable is None or technical_impact is None:
        return {
            "status": "INVALID_SSVC",
            "reason": (
                f"Unexpected SSVC values: automatable={row['automatable']!r}, "
                f"technical_impact={row['technical_impact']!r}"
            ),
        }

    return {
        "status": "FOUND",
        "automatable": automatable,
        "technical_impact": technical_impact,
        "ssvc_version": row["version"],
        "ssvc_timestamp": row["timestamp"],
    }


def collect(grype_report: dict, db_path: Path) -> dict:
    """SSVC results for every distinct CVE in the Grype report's matches."""
    matches = grype_report.get("matches") if isinstance(grype_report, dict) else None
    if not isinstance(matches, list):
        raise ValueError("Expected Grype matches array")

    unique_cves = set()
    for match in matches:
        cve = select_cve(match)  # the CVE id of a match, or None (e.g. GHSA only)
        if cve is not None:
            unique_cves.add(cve)
    cves = sorted(unique_cves)

    rows = read_ssvc_rows(db_path, cves)

    newest_row_per_cve = {}
    for row in rows:  # newest first per CVE, so the first row seen per CVE wins
        if row["cve"] not in newest_row_per_cve:
            newest_row_per_cve[row["cve"]] = row

    results = {}
    for cve in cves:
        results[cve] = ssvc_result(newest_row_per_cve.get(cve))

    status_counts = Counter(result["status"] for result in results.values())
    return {
        "source": "GRYPE_DB_CISA_SSVC",
        "grype_db": str(db_path),
        "cves": results,
        "counts": dict(status_counts),
    }


def main() -> int:
    """Entry point for: python3 scripts/grype_ssvc.py --input ... --output ..."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--input", required=True, help="Grype JSON report (or merged matches)")
    parser.add_argument("--output", required=True, help="Where to write the SSVC results")
    parser.add_argument("--db", help="Grype database file; default: Grype's cache folder")
    arguments = parser.parse_args()

    try:
        if arguments.db:
            db_path = Path(arguments.db)
        else:
            db_path = grype_db_path(dict(os.environ))
        grype_report = json.loads(Path(arguments.input).read_text(encoding="utf-8"))
        ssvc = collect(grype_report, db_path)
    except (GrypeDbError, sqlite3.Error) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_DB_ERROR

    output_text = json.dumps(ssvc, indent=2) + "\n"
    Path(arguments.output).write_text(output_text, encoding="utf-8")
    print("CISA SSVC (Grype DB):", ssvc["counts"])
    return EXIT_OK


# True only when started with python3, not when another file imports this one.
if __name__ == "__main__":
    exit_code = main()
    sys.exit(exit_code)  # 0 = done, 2 = Grype database or SSVC table missing
