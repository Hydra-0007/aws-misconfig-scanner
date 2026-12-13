"""Evidence: masking before it is saved, the fields shown, read-only verify commands, and storage."""

import csv
import json
import re
import shlex
import sqlite3

import botocore.session
from botocore import xform_name
from prowler.lib.check.models import CheckMetadata

from awsscan import evidence
from awsscan.db import Database
from tests.helpers import make_check, make_finding, seed_scan

ACCOUNT = "123456789012"


def saved(metadata):
    return json.loads(evidence.prepare(metadata)[1])


def test_secrets_that_prowler_did_not_mask_are_masked_before_saving():
    data = saved({
        "http_tokens": "optional",  # IMDS setting, not a secret
        "password_enabled": True,  # true/false is never a secret
        "MasterUserPassword": "hunter2!",
        "Environment": {"Variables": {"DB_PASSWORD": "Winter2024!", "LOG_LEVEL": "info"}},
        "user_data": "IyEvYmluL2Jhc2gKZXhwb3J0IFBBU1M9eA==",
        "description": "Connect with postgres://app:S3cr3tPass@db.internal:5432/app",
        "notes": "export DB_PASSWORD='Winter2024!' && run",
        "config": '{"password":"Swordfish9"}',
        "key": "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
        "arn": "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod-db-AbCdEf",
    })
    text = json.dumps(data)
    for secret in ("hunter2!", "Winter2024!", "IyEvYmluL2Jhc2g", "S3cr3tPass", "Swordfish9", "MIIEowIBAAKCAQEA"):
        assert secret not in text, secret
    assert data["http_tokens"] == "optional"
    assert data["password_enabled"] is True
    assert data["Environment"]["Variables"]["LOG_LEVEL"] == "info"
    assert data["description"] == "Connect with postgres://app:REDACTED@db.internal:5432/app"
    assert data["notes"] == "export DB_PASSWORD='REDACTED' && run"
    assert data["arn"].endswith(":secret:prod-db-AbCdEf")  # names in ARNs are not secrets


def test_nothing_is_saved_without_a_configuration_and_hashes_are_stable():
    assert evidence.prepare({}) is None
    assert evidence.prepare(None) is None
    assert evidence.prepare({"b": 1, "a": [1, 2]}) == evidence.prepare({"a": [1, 2], "b": 1})


def test_big_configurations_are_shortened():
    data = saved({"state": "running", "huge": ["x" * 100] * 1000})
    assert data["state"] == "running"
    assert data["huge"].startswith("[omitted: ")
    assert len(evidence.prepare({"huge": ["x" * 100] * 1000})[1]) <= evidence.MAX_CHARS


def test_the_fields_shown_are_the_ones_the_check_reads():
    assert {"http_tokens", "http_endpoint"} <= set(evidence.fields_read("ec2_instance_imdsv2_enabled"))
    assert "ingress_rules" in evidence.fields_read("ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22")
    shown = evidence.observed("rds_instance_storage_encrypted",
                              {"encrypted": False, "status": "available", "engine": "mysql"})
    # report.status belongs to the check, so the database's own "status" field is not picked.
    assert shown == [{"key": "encrypted", "text": "false", "block": False}]
    # The credential report is read with [] lookups, so data/evidence.csv names its fields.
    credential_report = {"password_enabled": "true", "mfa_active": "false", "user": "alice"}
    assert [item["key"] for item in evidence.observed("iam_user_mfa_enabled_console_access", credential_report)] \
        == ["password_enabled", "mfa_active"]


def test_verify_commands_use_the_real_resource_and_region():
    commands = evidence.verify_commands(
        "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22",
        "arn:aws:ec2:eu-west-1:123456789012:security-group/sg-0abc123", "eu-west-1", {"ingress_rules": []}, ACCOUNT)
    assert commands == ["aws ec2 describe-security-groups --group-ids sg-0abc123 --region eu-west-1"]

    bucket = {"policy": {}, "public_access_block": {}, "acl_grantees": [], "name": "acme-public-website"}
    assert evidence.verify_commands("s3_bucket_public_access", "arn:aws:s3:::acme-public-website", "us-east-1",
                                    bucket, ACCOUNT) == [
        "aws s3api get-bucket-acl --bucket acme-public-website --region us-east-1",
        "aws s3api get-bucket-policy --bucket acme-public-website --region us-east-1",
        "aws s3api get-public-access-block --bucket acme-public-website --region us-east-1",
    ]

    inline = {"type": "Inline", "name": "deploy-everything", "document": {}, "attached": True}
    assert evidence.verify_commands("iam_inline_policy_no_administrative_privileges",
                                    "arn:aws:iam::123456789012:user/ci-deploy", "us-east-1", inline, ACCOUNT) == [
        "aws iam get-user-policy --user-name ci-deploy --policy-name deploy-everything --region us-east-1"]

    # Results about something missing: the command shows what was looked for.
    assert evidence.verify_commands("cloudtrail_multi_region_enabled", "arn:aws:cloudtrail:eu-west-1:123456789012:trail",
                                    "eu-west-1", None, ACCOUNT) == ["aws cloudtrail describe-trails --region eu-west-1"]
    assert evidence.verify_commands("iam_password_policy_minimum_length_14",
                                    "arn:aws:iam:us-east-1:123456789012:password-policy", "us-east-1",
                                    {"length": 8}, ACCOUNT) == ["aws iam get-account-password-policy --region us-east-1"]
    assert evidence.verify_commands("s3_account_level_public_access_blocks", "arn:aws:s3:us-east-1:123456789012:account",
                                    "us-east-1", {}, ACCOUNT) == [
        "aws s3control get-public-access-block --account-id 123456789012 --region us-east-1"]


def test_unsafe_values_never_go_into_commands():
    assert evidence.verify_commands("s3_bucket_public_access", "arn:aws:s3:::evil$(touch x)", "us-east-1",
                                    {"policy": {}}, ACCOUNT) == []
    assert evidence.verify_commands("ec2_instance_imdsv2_enabled", "arn:aws:ec2:us-east-1:1:instance/i-1;rm -rf",
                                    "us-east-1", {}, ACCOUNT) == []
    # IAM names may contain @ + = and commas: those values are quoted.
    assert evidence.verify_commands("iam_user_hardware_mfa_enabled", "arn:aws:iam::123456789012:user/jo@example.com",
                                    "not a region", {"mfa_devices": []}, ACCOUNT) == [
        'aws iam get-user --user-name "jo@example.com"', 'aws iam list-mfa-devices --user-name "jo@example.com"']


def test_every_verify_command_is_read_only_and_exists_in_aws():
    session = botocore.session.get_session()
    services = {"s3api": "s3", "configservice": "config"}
    global_options = {"region", "query", "output"}
    for template in evidence.command_templates():
        tokens = shlex.split(re.sub(r"\{\w+\}", "x", template))
        assert tokens[0] == "aws", template
        model = session.get_service_model(services.get(tokens[1], tokens[1]))
        operations = {xform_name(name, "-"): name for name in model.operation_names}
        assert tokens[2] in operations, template
        operation = model.operation_model(operations[tokens[2]])
        assert operation.name.startswith(("Describe", "Get", "List")), template
        members = {xform_name(name, "-") for name in (operation.input_shape.members if operation.input_shape else {})}
        for token in tokens[3:]:
            if token.startswith("--"):
                assert token[2:] in members | global_options, (template, token)


def test_evidence_csv_rows_are_valid():
    known = CheckMetadata.get_bulk("aws")
    with evidence.DATA_FILE.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        assert reader.fieldnames == ["check_id", "kind", "value"]
        rows = list(reader)
    assert rows
    for row in rows:
        assert row["check_id"] in known, row
        assert row["kind"] in ("field", "verify"), row
        assert row["value"].strip(), row


def test_evidence_is_saved_once_per_scan_and_deleted_with_it(tmp_path):
    db = Database(tmp_path / "scans.db")
    check = make_check("ec2_instance_imdsv2_enabled", "EC2 instance has IMDSv2 enabled and required", "ec2", "high")
    digest, text = evidence.prepare({"http_tokens": "optional"})
    findings = [dict(make_finding(check, f"instance/i-{n}"), evidence_hash=digest) for n in (1, 2)]
    scan_id = seed_scan(db, [check], findings, evidence=[(digest, text), (digest, text)])
    with db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] == 1
    assert db.evidence(scan_id, [digest, "", None])[digest]["data"] == text
    db.delete_scan(scan_id)
    with db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] == 0


def test_databases_from_older_versions_are_upgraded(tmp_path):
    path = tmp_path / "scans.db"
    with sqlite3.connect(path) as conn:  # the findings table as older versions created it
        conn.execute(
            "CREATE TABLE findings (id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER NOT NULL, "
            "check_id TEXT NOT NULL, uid TEXT NOT NULL, status TEXT NOT NULL, muted INTEGER NOT NULL DEFAULT 0, "
            "severity TEXT NOT NULL, service TEXT NOT NULL, region TEXT NOT NULL DEFAULT '', "
            "resource_uid TEXT NOT NULL DEFAULT '', resource_name TEXT NOT NULL DEFAULT '', "
            "status_extended TEXT NOT NULL DEFAULT '')"
        )
        conn.execute("INSERT INTO findings (scan_id, check_id, uid, status, severity, service) "
                     "VALUES (1, 's3_bucket_public_access', 'u', 'FAIL', 'critical', 's3')")
    conn.close()
    db = Database(path)
    with db.connect() as conn:
        assert "evidence_hash" in {row[1] for row in conn.execute("PRAGMA table_info(findings)")}
        assert conn.execute("SELECT evidence_hash FROM findings").fetchone()[0] is None  # older: no evidence
