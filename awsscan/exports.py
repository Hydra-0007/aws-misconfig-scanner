"""CSV and JSON downloads of every result in a scan."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime
from typing import Any, Iterator

from awsscan import textfmt
from awsscan.db import Database

CSV_COLUMNS = [
    ("result", "Result"),
    ("severity", "Severity"),
    ("service", "Service"),
    ("check_id", "Check ID"),
    ("issue", "Issue"),
    ("title", "Check"),
    ("region", "Region"),
    ("resource_name", "Resource name"),
    ("resource_uid", "Resource ARN or ID"),
    ("status_extended", "Details"),
    ("risk", "Impact"),
    ("recommendation", "Remediation"),
    ("recommendation_url", "More information"),
]


def filename(scan: dict[str, Any], extension: str) -> str:
    day = (scan.get("finished_at") or scan["created_at"])[:10]
    return f"aws-findings-{scan['account_id']}-{day}-scan{scan['id']}.{extension}"


def issue_label(row: dict[str, Any]) -> str:
    """The problem heading, only for failed (or muted failed) results."""
    return row["issue_title"] if row["status"] == "FAIL" else ""


def result_label(row: dict[str, Any]) -> str:
    if row["muted"]:
        return "MUTED"
    return row["status"]


def safe_cell(value: Any) -> str:
    """Stop spreadsheet apps from running cell text as a formula (CSV injection).

    Resource names and tags come from AWS and anyone with write access to the
    account can set them, so treat them as untrusted.
    """
    text = "" if value is None else str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def csv_chunks(db: Database, scan: dict[str, Any]) -> Iterator[str]:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    buffer.write("\ufeff")  # lets Excel detect UTF-8
    writer.writerow([label for _, label in CSV_COLUMNS])
    for index, row in enumerate(db.export_rows(scan["id"]), start=1):
        values = {
            **row,
            "result": result_label(row),
            "issue": issue_label(row),
            "risk": textfmt.to_plain(row["risk"]),
            "recommendation": textfmt.to_plain(row["recommendation"]),
        }
        writer.writerow([safe_cell(values[key]) for key, _ in CSV_COLUMNS])
        if index % 500 == 0:
            yield buffer.getvalue()
            buffer.seek(0)
            buffer.truncate()
    yield buffer.getvalue()


def json_chunks(db: Database, scan: dict[str, Any]) -> Iterator[str]:
    header = {
        "scan_id": scan["id"],
        "account_id": scan["account_id"],
        "scanned_as": scan["caller_arn"],
        "regions": scan["regions"] or "all enabled regions",
        "status": scan["status"],
        "started_at": scan["started_at"],
        "finished_at": scan["finished_at"],
        "prowler_version": scan["prowler_version"],
        "exported_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "demo": scan["demo"],
    }
    yield '{"scan": ' + json.dumps(header) + ', "findings": ['
    first = True
    for row in db.export_rows(scan["id"]):
        item = {
            "result": result_label(row),
            "severity": row["severity"],
            "service": row["service"],
            "check_id": row["check_id"],
            "issue_title": issue_label(row) or None,
            "check_title": row["title"],
            "region": row["region"],
            "resource_name": row["resource_name"],
            "resource_uid": row["resource_uid"],
            "details": row["status_extended"],
            "risk": row["risk"],
            "recommendation": row["recommendation"],
            "recommendation_url": row["recommendation_url"],
            "compliance": json.loads(row["compliance"] or "{}"),
        }
        yield ("\n" if first else ",\n") + json.dumps(item)
        first = False
    yield "\n]}\n"
