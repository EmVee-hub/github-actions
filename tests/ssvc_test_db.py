"""A tiny stand-in for Grype's vulnerability database, for unit tests.

Only the ssvc_handles table, with the exact columns Grype 0.122.1 creates
(schema v6.1.10). Rows default to a CISA-ADP assessment.
"""
import sqlite3
from pathlib import Path

CISA_ORG = "134c704f-9b21-4f2e-91b3-4a467353bcc0"

SSVC_TABLE = (
    "CREATE TABLE `ssvc_handles` (`id` integer PRIMARY KEY AUTOINCREMENT,"
    "`cve` text NOT NULL,`source` text,`role` text,`version` text,"
    "`timestamp` datetime,`exploitation` text,`automatable` text,"
    "`technical_impact` text)"
)


def ssvc_row(cve, automatable="no", technical_impact="total",
             timestamp="2026-09-01 12:43:52.000000+00:00",
             source=CISA_ORG, role="CISA Coordinator"):
    return {
        "cve": cve,
        "source": source,
        "role": role,
        "version": "2.0.3",
        "timestamp": timestamp,
        "exploitation": "none",
        "automatable": automatable,
        "technical_impact": technical_impact,
    }


def make_grype_db(folder: Path, rows: list, with_table: bool = True) -> Path:
    """Write <folder>/vulnerability.db and return its path."""
    db_path = folder / "vulnerability.db"
    connection = sqlite3.connect(db_path)
    try:
        if with_table:
            connection.execute(SSVC_TABLE)
            for row in rows:
                connection.execute(
                    "INSERT INTO ssvc_handles (cve, source, role, version, timestamp, "
                    "exploitation, automatable, technical_impact) "
                    "VALUES (:cve, :source, :role, :version, :timestamp, "
                    ":exploitation, :automatable, :technical_impact)",
                    row,
                )
        else:
            connection.execute("CREATE TABLE other_table (id integer)")
        connection.commit()
    finally:
        connection.close()
    return db_path
