import csv
import io
import json
import re

import docx

from awsscan import exports, report
from awsscan.db import Database
from tests.helpers import make_check, make_finding, seed_scan


def seeded(tmp_path):
    db = Database(tmp_path / "scans.db")
    public = make_check("s3_bucket_public_access", "S3 bucket is not public", "s3", "critical")
    logs = make_check("cloudtrail_multi_region_enabled", "CloudTrail is enabled in all regions", "cloudtrail", "high")
    low = make_check("s3_bucket_versioning", "S3 bucket has versioning enabled", "s3", "low")
    findings = [make_finding(public, f"bucket-{i}") for i in range(60)]
    findings += [
        make_finding(logs, "trail", details="No trail\x07 logs all regions."),
        make_finding(low, "=HYPERLINK(\"http://evil\")", name="=HYPERLINK(\"http://evil\")"),
        make_finding(low, "bucket-ok", status="PASS"),
        make_finding(low, "bucket-muted", muted=1),
    ]
    return db, seed_scan(db, [public, logs, low], findings)


def test_word_report_contents(tmp_path):
    db, scan_id = seeded(tmp_path)
    document = docx.Document(io.BytesIO(report.build_report(db, scan_id)))
    text = "\n".join(p.text for p in document.paragraphs)
    headings = [p.text for p in document.paragraphs if p.style.name.startswith("Heading")]

    assert "AWS Security Assessment" in text
    assert "Overall risk: CRITICAL" in text
    assert headings.index("1. Summary") < headings.index("2. Findings")
    finding_titles = [h for h in headings if re.match(r"2\.\d+ ", h)]
    assert finding_titles[0].endswith("[CRITICAL] Failed: S3 bucket is not public")
    assert finding_titles[-1].endswith("[LOW] Failed: S3 bucket has versioning enabled")
    assert "Showing the first 50 of 60 resources." in text
    assert "<BUCKET_NAME>" in text  # placeholders from Prowler stay literal
    assert "\x07" not in text
    assert "Appendix C. About this scan" in headings


def test_report_filename(tmp_path):
    db, scan_id = seeded(tmp_path)
    name = report.filename(db.get_scan(scan_id))
    assert name.startswith("aws-security-report-123456789012-") and name.endswith(f"-scan{scan_id}.docx")


def test_csv_export_blocks_formula_injection(tmp_path):
    db, scan_id = seeded(tmp_path)
    content = "".join(exports.csv_chunks(db, db.get_scan(scan_id))).lstrip("\ufeff")
    rows = list(csv.DictReader(io.StringIO(content)))
    assert len(rows) == 64
    evil = [r for r in rows if "HYPERLINK" in r["Resource name"]][0]
    assert evil["Resource name"].startswith("'=")
    assert {r["Result"] for r in rows} == {"FAIL", "PASS", "MUTED"}


def test_json_export_is_valid(tmp_path):
    db, scan_id = seeded(tmp_path)
    data = json.loads("".join(exports.json_chunks(db, db.get_scan(scan_id))))
    assert data["scan"]["account_id"] == "123456789012"
    assert len(data["findings"]) == 64
    assert data["findings"][0]["severity"] == "critical"
    assert data["findings"][0]["compliance"] == {"CIS-3.0": ["5.2"], "PCI-4.0": ["1.3.1"]}


def test_compare_finds_new_and_fixed(tmp_path):
    db = Database(tmp_path / "scans.db")
    check = make_check("s3_bucket_public_access", "S3 bucket is not public", "s3", "critical")
    first = seed_scan(db, [check], [make_finding(check, "a"), make_finding(check, "b")])
    second = seed_scan(db, [check], [make_finding(check, "b"), make_finding(check, "c"),
                                     make_finding(check, "a", status="PASS")])
    assert db.previous_completed_scan(db.get_scan(second))["id"] == first
    changes = db.compare(second, first)
    assert [f["resource_name"] for f in changes["new"]] == ["c"]
    assert [f["resource_name"] for f in changes["fixed"]] == ["a"]
