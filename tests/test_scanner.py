"""Scan process tests. The end-to-end test runs real Prowler checks against simulated AWS (moto)."""

import io
import logging
from pathlib import Path

import docx
import prowler.lib.scan.scan as prowler_scan
import prowler.providers.aws.aws_provider as aws_provider

from awsscan import report
from awsscan.credentials import Identity, parse_keys
from awsscan.db import Database
from awsscan.demo import DEMO_ACCESS_KEY_ID, DEMO_SECRET_ACCESS_KEY
from awsscan.scanner import KEYS_EXPIRED_MESSAGE, ScanAlreadyRunning, ScanManager, ScanRequest, run_scan
from tests.helpers import FAKE_KEY_ID, FAKE_SECRET, confirm_token, csrf_token, sleep_forever, wait_for

IDENTITY = Identity("123456789012", "arn:aws:iam::123456789012:user/scanner", "AIDA")


def test_demo_scan_end_to_end(make_client):
    """Dashboard flow with a real scan process: keys -> confirm -> scan -> results -> report."""
    client = make_client(demo=True, fake_manager=False)
    form = {"csrf_token": csrf_token(client), "access_key_id": DEMO_ACCESS_KEY_ID,
            "secret_access_key": DEMO_SECRET_ACCESS_KEY, "session_token": ""}
    token = confirm_token(client.post("/scans/verify", data=form).text)
    response = client.post("/scans/start", data={"csrf_token": form["csrf_token"], "token": token})
    assert response.status_code == 303

    scan = wait_for(lambda: (s := client.db.get_scan(1)) and s["status"] not in ("queued", "running") and s,
                    timeout=600, interval=1)
    assert scan["status"] == "completed", scan["error"]
    assert scan["prowler_version"]

    public = client.db.results(1, status="failed", check_id="s3_bucket_public_access")[0]
    assert [r["resource_name"] for r in public] == ["acme-public-website"]
    open_ssh = client.db.results(1, status="failed",
                                 check_id="ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22")[0]
    assert {r["region"] for r in open_ssh} == {"us-east-1", "eu-west-1"}
    assert client.db.summary(1)["by_severity"]["critical"]["findings"] >= 3

    report = client.get("/scans/1/report.docx")
    assert report.status_code == 200
    assert report.content[:2] == b"PK"  # a DOCX file is a ZIP archive

    # Evidence: the IMDS setting Prowler read, with a read-only command for the real instance.
    imds = client.get("/scans/1/checks/ec2_instance_imdsv2_enabled").text
    assert "http_tokens" in imds and "&#34;optional&#34;" in imds
    assert "aws ec2 describe-instances --instance-ids i-" in imds and "--region us-east-1" in imds

    # Attack paths, all three kinds, from the demo account:
    privesc = {p["principal_name"] for p in client.db.attack_paths(1, "privesc")}
    chains = {p["principal_name"] for p in client.db.attack_paths(1, "role_chain")}
    blast = {p["principal_name"] for p in client.db.attack_paths(1, "blast_radius")}
    assert "build-bot" in privesc  # can rewrite managed policies -> escalate
    assert "jump-user" in chains  # jump-user -> ci-runner -> legacy-admin
    assert "app-server-role" in blast  # EC2 role that can read all S3 and secrets
    attack_page = client.get("/scans/1/attack-paths").text
    for text in ("build-bot", "jump-user", "legacy-admin", "app-server-role", "Blast radius"):
        assert text in attack_page, text

    # The secret key must not be anywhere in the stored data, and neither must the demo account's
    # passwords (EC2 user data, IAM console password, RDS master password).
    for path in Path(client.db.path).parent.glob("demo.db*"):
        content = path.read_bytes()
        for secret in (DEMO_SECRET_ACCESS_KEY.encode(), b"Winter2024!", b"Example-Passw0rd"):
            assert secret not in content, (path, secret)


def test_failed_scan_records_a_redacted_error(tmp_path, monkeypatch):
    class BrokenProvider:
        def __init__(self, **kwargs):
            raise RuntimeError(f"could not use key {kwargs['aws_secret_access_key']}")

    monkeypatch.setattr(aws_provider, "AwsProvider", BrokenProvider)
    db = Database(tmp_path / "scans.db")
    scan_id = db.create_scan(account_id="123456789012", caller_arn=IDENTITY.arn, regions=[], demo=False)
    run_scan(ScanRequest(str(db.path), scan_id, FAKE_KEY_ID, FAKE_SECRET, None, [], False))
    scan = db.get_scan(scan_id)
    assert scan["status"] == "failed"
    assert FAKE_SECRET not in scan["error"]
    assert "[REDACTED]" in scan["error"]


def test_scan_stops_when_temporary_keys_expire(tmp_path, monkeypatch):
    progress = {"third_check_ran": False}

    class Provider:
        def __init__(self, **kwargs):
            pass

    class ExpiringScan:
        def __init__(self, provider, **kwargs):
            self.checks_to_execute = ["iam_root_mfa_enabled", "ec2_ebs_default_encryption", "s3_bucket_versioning"]
            self._done = set()

        def get_completed_checks(self):
            return set(self._done)

        def scan(self):
            self._done.add("iam_root_mfa_enabled")
            yield 33.3, []
            logging.getLogger().error(
                "us-east-1 -- ClientError[42]: An error occurred (ExpiredToken) when calling the "
                "DescribeVolumes operation: The security token included in the request is expired"
            )
            self._done.add("ec2_ebs_default_encryption")
            yield 66.6, []
            progress["third_check_ran"] = True
            yield 100.0, []

    monkeypatch.setattr(aws_provider, "AwsProvider", Provider)
    monkeypatch.setattr(prowler_scan, "Scan", ExpiringScan)
    db = Database(tmp_path / "scans.db")
    scan_id = db.create_scan(account_id="123456789012", caller_arn=IDENTITY.arn, regions=[], demo=False)
    run_scan(ScanRequest(str(db.path), scan_id, "ASIAIOSFODNN7EXAMPLE", FAKE_SECRET, "FwoGZXIvYXdzEPrFAKE", [], False))

    scan = db.get_scan(scan_id)
    assert not progress["third_check_ran"]
    assert scan["status"] == "failed"
    assert scan["error"] == KEYS_EXPIRED_MESSAGE
    assert db.problem_counts(scan_id)["expired"] == 1

    document = docx.Document(io.BytesIO(report.build_report(db, scan_id)))
    assert "temporary AWS keys expired during this scan" in "\n".join(p.text for p in document.paragraphs)


def test_cancel_stops_the_scan_process(tmp_path):
    db = Database(tmp_path / "scans.db")
    manager = ScanManager(db, target=sleep_forever)
    keys = parse_keys(FAKE_KEY_ID, FAKE_SECRET, "")
    scan_id = manager.start(keys=keys, identity=IDENTITY, regions=[], demo=False)
    wait_for(lambda: db.get_scan(scan_id)["status"] == "running")
    try:
        manager.start(keys=keys, identity=IDENTITY, regions=[], demo=False)
        raise AssertionError("a second scan should not start")
    except ScanAlreadyRunning:
        pass
    assert manager.cancel(scan_id)
    scan = wait_for(lambda: (s := db.get_scan(scan_id))["status"] == "cancelled" and s)
    assert scan["error"] == "You cancelled this scan."
    assert not manager.is_running(scan_id)


def test_shutdown_marks_running_scans_interrupted(tmp_path):
    db = Database(tmp_path / "scans.db")
    manager = ScanManager(db, target=sleep_forever)
    scan_id = manager.start(keys=parse_keys(FAKE_KEY_ID, FAKE_SECRET, ""), identity=IDENTITY, regions=[], demo=False)
    wait_for(lambda: db.get_scan(scan_id)["status"] == "running")
    manager.shutdown()
    assert db.get_scan(scan_id)["status"] == "interrupted"
