import csv
import io
import json
import re

import docx

from awsscan import evidence, exports, report
from awsscan.attackpath import BlastRadius, PrivEscPath, RoleChain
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
    # Headings name the problem (from awsscan/data/issue_titles.csv), not Prowler's safe setting.
    assert finding_titles[0].endswith("[CRITICAL] S3 Bucket Is Publicly Accessible")
    assert "[HIGH] CloudTrail Logging Is Not Enabled Across All AWS Regions" in finding_titles[1]
    # s3_bucket_versioning is not a real Prowler check, so it falls back to "Failed: <Prowler title>".
    assert finding_titles[-1].endswith("[LOW] Failed: S3 bucket has versioning enabled")
    cells = [cell.text for table in document.tables for row in table.rows for cell in row.cells]
    # Each finding's table has no "Prowler check" or "Result" row, and the text doesn't mention them.
    assert "Prowler check" not in cells and "S3 bucket is not public" not in cells
    assert "Result" not in cells and not any(cell.startswith("Failed for ") for cell in cells)
    assert "Check ID" in cells and "Compliance" in cells
    assert "Prowler check" not in text
    assert "safe setting" not in text.split("How to read this report")[0]
    fix_first = text.split("Fix these first")[1].split("Failed findings by service")[0]
    assert "S3 Bucket Is Publicly Accessible" in fix_first
    assert "Showing the first 50 of 60 resources." in text
    assert "<BUCKET_NAME>" in text  # placeholders from Prowler stay literal
    assert "\x07" not in text
    assert "Appendix C. About this scan" in headings
    # Finding section labels (renamed from What was checked / Why it matters / How to fix it)
    for label in ("Summary", "Impact", "Remediation", "Steps in the AWS console", "AWS CLI"):
        assert label in text, label


def _with_attack_paths(tmp_path):
    db, scan_id = seeded(tmp_path)
    db.save_attack_paths(scan_id, [
        PrivEscPath("user", "build-bot", "arn:aws:iam::123456789012:user/build-bot", "critical",
                    methods=["CreatePolicyVersion"], actions=["iam:CreatePolicyVersion"],
                    via=["inline policy edit-managed-policies"]).to_row(),
        RoleChain("user", "jump-user", "arn:aws:iam::123456789012:user/jump-user", "critical",
                  hops=[{"name": "ci-runner", "arn": "arn:r1", "trust": "trusts the whole account"},
                        {"name": "legacy-admin", "arn": "arn:r2", "trust": "trusts the whole account"}],
                  target_name="legacy-admin", target_arn="arn:r2", detail="...").to_row(),
        BlastRadius("app-server-role", "arn:aws:iam::123456789012:role/app-server-role", "high",
                    used_by=["EC2 instances (instance profile)"],
                    capabilities=["Read and write all S3 data", "Read Secrets Manager secret values"],
                    detail="...").to_row(),
    ])
    return db, scan_id


def test_internal_report_has_the_attack_paths_section(tmp_path):
    db, scan_id = _with_attack_paths(tmp_path)
    document = docx.Document(io.BytesIO(report.build_report(db, scan_id)))
    headings = [p.text for p in document.paragraphs if p.style.name.startswith("Heading")]
    text = "\n".join(p.text for p in document.paragraphs)
    cells = [cell.text for table in document.tables for row in table.rows for cell in row.cells]
    blob = text + "\n" + "\n".join(cells)

    assert "3. Attack paths" in headings
    assert "Privilege escalation" in headings
    assert "Role assumption chains" in headings
    assert "Blast radius (compute roles)" in headings
    # It sits after Findings and before the appendices.
    assert headings.index("2. Findings") < headings.index("3. Attack paths") < headings.index("Appendix A. Checks that need manual review")
    # The actual paths show up.
    assert "build-bot" in blob and "CreatePolicyVersion" in blob
    assert "jump-user" in blob and "legacy-admin" in blob and "trusts the whole account" in blob
    assert "app-server-role" in blob and "Read and write all S3 data" in blob


def test_client_report_never_shows_attack_paths(tmp_path):
    db, scan_id = _with_attack_paths(tmp_path)
    document = docx.Document(io.BytesIO(report.build_report(db, scan_id, client=report.ClientDetails(name="Acme"))))
    text = "\n".join(p.text for p in document.paragraphs)
    cells = [cell.text for table in document.tables for row in table.rows for cell in row.cells]
    blob = text + "\n" + "\n".join(cells)

    assert "Attack paths" not in blob
    assert "Role assumption chains" not in blob and "Blast radius" not in blob
    # None of the attack-path principals leak into the client report.
    assert "build-bot" not in blob and "jump-user" not in blob and "app-server-role" not in blob
    assert "CreatePolicyVersion" not in blob


def test_empty_scan_still_lists_attack_paths_section_as_none(tmp_path):
    db, scan_id = seeded(tmp_path)  # no attack paths saved
    text = "\n".join(p.text for p in docx.Document(io.BytesIO(report.build_report(db, scan_id))).paragraphs)
    assert "3. Attack paths" in text
    assert "No attack paths were found" in text


def test_report_without_steps_omits_console_and_cli(tmp_path):
    db, scan_id = seeded(tmp_path)
    without = "\n".join(p.text for p in
                        docx.Document(io.BytesIO(report.build_report(db, scan_id, include_steps=False))).paragraphs)
    assert "Remediation" in without and "Impact" in without  # the text sections stay
    assert "Steps in the AWS console" not in without
    assert "AWS CLI" not in without
    with_steps = "\n".join(p.text for p in
                           docx.Document(io.BytesIO(report.build_report(db, scan_id, include_steps=True))).paragraphs)
    assert "Steps in the AWS console" in with_steps
    assert "AWS CLI" in with_steps


def test_report_filename(tmp_path):
    db, scan_id = seeded(tmp_path)
    name = report.filename(db.get_scan(scan_id))
    assert name.startswith("aws-security-report-123456789012-") and name.endswith(f"-scan{scan_id}.docx")


def test_csv_export_blocks_formula_injection(tmp_path):
    db, scan_id = seeded(tmp_path)
    content = "".join(exports.csv_chunks(db, db.get_scan(scan_id))).lstrip("\ufeff")
    reader = csv.DictReader(io.StringIO(content))
    rows = list(reader)
    assert len(rows) == 64
    # CSV column labels match the report/dashboard wording.
    assert "Impact" in reader.fieldnames and "Remediation" in reader.fieldnames
    assert "Why it matters" not in reader.fieldnames and "How to fix" not in reader.fieldnames
    evil = [r for r in rows if "HYPERLINK" in r["Resource name"]][0]
    assert evil["Resource name"].startswith("'=")
    assert {r["Result"] for r in rows} == {"FAIL", "PASS", "MUTED"}
    # "Issue" names the problem for failed rows only; "Check" keeps Prowler's title.
    public = [r for r in rows if r["Check ID"] == "s3_bucket_public_access"]
    assert {r["Issue"] for r in public} == {"S3 Bucket Is Publicly Accessible"}
    assert {r["Check"] for r in public} == {"S3 bucket is not public"}
    assert [r["Issue"] for r in rows if r["Result"] == "PASS"] == [""]


def test_json_export_is_valid(tmp_path):
    db, scan_id = seeded(tmp_path)
    data = json.loads("".join(exports.json_chunks(db, db.get_scan(scan_id))))
    assert data["scan"]["account_id"] == "123456789012"
    assert len(data["findings"]) == 64
    assert data["findings"][0]["severity"] == "critical"
    assert data["findings"][0]["compliance"] == {"CIS-3.0": ["5.2"], "PCI-4.0": ["1.3.1"]}
    assert data["findings"][0]["issue_title"] == "S3 Bucket Is Publicly Accessible"
    assert [f["issue_title"] for f in data["findings"] if f["result"] == "PASS"] == [None]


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


def test_evidence_stays_out_of_the_report_and_exports(tmp_path):
    """Evidence is only shown on the dashboard."""
    db = Database(tmp_path / "scans.db")
    check = make_check("ec2_instance_imdsv2_enabled", "EC2 instance has IMDSv2 enabled and required", "ec2", "high")
    digest, text = evidence.prepare({"http_tokens": "evidence-marker-value"})
    scan_id = seed_scan(db, [check], [dict(make_finding(check, "instance/i-1"), evidence_hash=digest)],
                        evidence=[(digest, text)])
    document = docx.Document(io.BytesIO(report.build_report(db, scan_id)))
    texts = [p.text for p in document.paragraphs]
    texts += [cell.text for table in document.tables for row in table.rows for cell in row.cells]
    assert not any("evidence-marker-value" in t or "Check it yourself" in t for t in texts)
    scan = db.get_scan(scan_id)
    assert "evidence-marker-value" not in "".join(exports.csv_chunks(db, scan))
    assert "evidence-marker-value" not in "".join(exports.json_chunks(db, scan))
