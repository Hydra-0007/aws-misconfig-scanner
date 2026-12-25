"""Tests for Level 2/3 active validation. Everything here is non-destructive."""

from __future__ import annotations

import json
import socket

import boto3
from botocore.exceptions import ClientError
from moto import mock_aws

from awsscan import validate
from awsscan.attackpath import PrivEscPath, RoleChain
from awsscan.credentials import AwsKeys
from awsscan.db import Database
from awsscan.validate import ValidationResult
from tests.helpers import make_check, make_finding, seed_scan

KEYS = AwsKeys("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", None)


class FakeSts:
    def __init__(self, allowed):
        self.allowed = allowed

    def assume_role(self, **kwargs):
        if self.allowed:
            return {"Credentials": {"AccessKeyId": "ASIA", "SecretAccessKey": "s", "SessionToken": "t"}}
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "AssumeRole")


class FakeIam:
    def __init__(self, decisions):
        self.decisions = decisions

    def simulate_principal_policy(self, **kwargs):
        return {"EvaluationResults": [{"EvalActionName": a, "EvalDecision": d} for a, d in self.decisions]}


# ------------------------------------------------------------------- S3 anon read


@mock_aws
def test_s3_public_read_confirmed():
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="pub")
    s3.put_object(Bucket="pub", Key="a.txt", Body=b"x")
    result = validate._check_s3_public_read("pub", "us-east-1")
    assert result.status == "confirmed" and "without credentials" in result.detail.lower() or "no credentials" in result.detail.lower()
    assert result.kind == "s3_public_read"


@mock_aws
def test_s3_missing_bucket_is_unavailable():
    result = validate._check_s3_public_read("does-not-exist-xyz", "us-east-1")
    assert result.status == "unavailable"


# ---------------------------------------------------------------------- TCP ports


def test_port_open_confirmed_then_safe():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    try:
        opened = validate._check_port_open("127.0.0.1", port, "SSH", "EC2 i-1")
        assert opened.status == "confirmed" and str(port) in opened.target
    finally:
        server.close()
    closed = validate._check_port_open("127.0.0.1", port, "SSH", "EC2 i-1")
    assert closed.status == "safe"  # nothing is listening now


# -------------------------------------------------------------------- assume role


@mock_aws
def test_assume_role_confirmed_against_moto():
    iam = boto3.client("iam", region_name="us-east-1")
    iam.create_role(RoleName="admin", AssumeRolePolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
         "Principal": {"AWS": "arn:aws:iam::123456789012:root"}, "Action": "sts:AssumeRole"}]}))
    sts = boto3.client("sts", region_name="us-east-1")
    result = validate._check_assume_role(sts, "arn:aws:iam::123456789012:role/admin")
    assert result.status == "confirmed"


def test_assume_role_denied_is_reported_as_blocked():
    result = validate._check_assume_role(FakeSts(allowed=False), "arn:aws:iam::123456789012:role/x")
    assert result.status == "denied"


# -------------------------------------------------- privilege-escalation simulation


def test_privesc_simulate_confirmed_and_safe():
    confirmed = validate._check_privesc_simulate(
        FakeIam([("iam:CreatePolicyVersion", "allowed")]), "arn:aws:iam::1:user/u", ["iam:CreatePolicyVersion"])
    assert confirmed.status == "confirmed" and "iam:CreatePolicyVersion" in confirmed.detail
    safe = validate._check_privesc_simulate(
        FakeIam([("iam:CreatePolicyVersion", "implicitDeny")]), "arn:aws:iam::1:user/u", ["iam:CreatePolicyVersion"])
    assert safe.status == "safe"


@mock_aws
def test_privesc_simulate_unavailable_when_api_is_not_supported():
    # moto does not implement SimulatePrincipalPolicy; it must degrade gracefully.
    iam = boto3.client("iam", region_name="us-east-1")
    result = validate._check_privesc_simulate(iam, "arn:aws:iam::123456789012:user/u", ["iam:CreatePolicyVersion"])
    assert result.status == "unavailable"


# ----------------------------------------------------------------- run end-to-end


@mock_aws
def test_run_validates_public_s3_and_role_assumption(tmp_path):
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="pub")
    s3.put_object(Bucket="pub", Key="k", Body=b"x")
    iam = boto3.client("iam", region_name="us-east-1")
    iam.create_role(RoleName="admin", AssumeRolePolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
         "Principal": {"AWS": "arn:aws:iam::123456789012:root"}, "Action": "sts:AssumeRole"}]}))

    db = Database(tmp_path / "s.db")
    check = make_check("s3_bucket_public_access", "S3 bucket is not public", "s3", "critical")
    scan_id = seed_scan(db, [check], [make_finding(check, "pub", name="pub")], pt_mode=True)
    db.save_attack_paths(scan_id, [RoleChain(
        "user", "jump", "arn:aws:iam::123456789012:user/jump", "critical",
        hops=[{"name": "admin", "arn": "arn:aws:iam::123456789012:role/admin", "trust": "trusts the whole account"}],
        target_name="admin", target_arn="arn:aws:iam::123456789012:role/admin").to_row()])

    rows = validate.run(db, scan_id, KEYS)
    by_kind = {r["kind"]: r for r in rows}
    assert by_kind["s3_public_read"]["status"] == "confirmed"
    assert by_kind["assume_role"]["status"] == "confirmed"


# --------------------------------------------------------------------- storage


def test_pt_mode_and_validations_persist(tmp_path):
    db = Database(tmp_path / "s.db")
    scan_id = seed_scan(db, [], [], pt_mode=True)
    assert db.get_scan(scan_id)["pt_mode"] is True

    db.replace_validations(scan_id, [
        ValidationResult("assume_role", "arn", "critical", "denied", "blocked").to_row(),
        ValidationResult("s3_public_read", "pub", "critical", "confirmed", "open").to_row(),
    ])
    stored = db.validations(scan_id)
    assert stored[0]["status"] == "confirmed"  # confirmed sorts before denied
    summary = db.validation_summary(scan_id)
    assert summary["confirmed"] == 1 and summary["denied"] == 1 and summary["total"] == 2 and summary["ran_at"]

    db.replace_validations(scan_id, [])  # a new run replaces the old one
    assert db.validations(scan_id) == [] and db.validation_summary(scan_id)["total"] == 0
