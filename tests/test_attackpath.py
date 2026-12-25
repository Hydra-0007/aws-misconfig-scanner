"""Tests for the Level 1 attack-path analysis (IAM privilege-escalation paths).

The pure-analysis tests build the same shape of data that
iam:GetAccountAuthorizationDetails returns, so they need no AWS. The integration
test drives the real analysis against simulated AWS (moto).
"""

from __future__ import annotations

import json
from urllib.parse import quote

from moto import mock_aws

from awsscan.attackpath import (
    BlastRadius,
    PrivEscPath,
    RoleChain,
    collect_authorization_details,
    find_blast_radius,
    find_privilege_escalation_paths,
    find_role_assumption_chains,
)
from awsscan.db import Database
from tests.helpers import make_check, make_finding, seed_scan

ROOT = f"arn:aws:iam::{'123456789012'}:root"


def trust(*aws_principals, services=()):
    statements = [{"Effect": "Allow", "Principal": {"AWS": p}, "Action": "sts:AssumeRole"}
                  for p in aws_principals]
    statements += [{"Effect": "Allow", "Principal": {"Service": s}, "Action": "sts:AssumeRole"}
                   for s in services]
    return {"Version": "2012-10-17", "Statement": statements}

ACCOUNT = "123456789012"


def allow(actions, resource="*"):
    return {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": actions, "Resource": resource}]}


def user(name, inline=None, attached=None, groups=None):
    return {
        "UserName": name,
        "Arn": f"arn:aws:iam::{ACCOUNT}:user/{name}",
        "UserPolicyList": [{"PolicyName": n, "PolicyDocument": d} for n, d in (inline or {}).items()],
        "AttachedManagedPolicies": [{"PolicyName": n, "PolicyArn": a} for n, a in (attached or {}).items()],
        "GroupList": groups or [],
    }


def role(name, inline=None, attached=None, path="/", assume=None, instance_profiles=None):
    entry = {
        "RoleName": name,
        "Arn": f"arn:aws:iam::{ACCOUNT}:role/{name}",
        "Path": path,
        "RolePolicyList": [{"PolicyName": n, "PolicyDocument": d} for n, d in (inline or {}).items()],
        "AttachedManagedPolicies": [{"PolicyName": n, "PolicyArn": a} for n, a in (attached or {}).items()],
    }
    if assume is not None:
        entry["AssumeRolePolicyDocument"] = assume
    if instance_profiles:
        entry["InstanceProfileList"] = [{"InstanceProfileName": p} for p in instance_profiles]
    return entry


def role_arn(name):
    return f"arn:aws:iam::{ACCOUNT}:role/{name}"


def group(name, inline=None, attached=None):
    return {
        "GroupName": name,
        "Arn": f"arn:aws:iam::{ACCOUNT}:group/{name}",
        "GroupPolicyList": [{"PolicyName": n, "PolicyDocument": d} for n, d in (inline or {}).items()],
        "AttachedManagedPolicies": [{"PolicyName": n, "PolicyArn": a} for n, a in (attached or {}).items()],
    }


def managed(name, arn, document):
    return {
        "PolicyName": name,
        "Arn": arn,
        "DefaultVersionId": "v2",
        "PolicyVersionList": [
            {"VersionId": "v1", "IsDefaultVersion": False, "Document": allow("s3:GetObject")},
            {"VersionId": "v2", "IsDefaultVersion": True, "Document": document},
        ],
    }


def auth(users=None, roles=None, groups=None, policies=None):
    return {
        "UserDetailList": users or [],
        "RoleDetailList": roles or [],
        "GroupDetailList": groups or [],
        "Policies": policies or [],
    }


def by_name(paths):
    return {p.principal_name: p for p in paths}


def test_detects_policy_editing_escalation():
    paths = find_privilege_escalation_paths(
        auth(users=[user("build-bot", inline={"edit": allow(["iam:CreatePolicyVersion"])})])
    )
    assert len(paths) == 1
    path = paths[0]
    assert path.principal_type == "user" and path.principal_name == "build-bot"
    assert path.severity == "critical"  # pure-IAM technique grants arbitrary permissions
    assert "CreatePolicyVersion" in path.methods
    assert "iam:CreatePolicyVersion" in path.actions
    assert path.via == ["inline policy edit"]


def test_full_admin_is_flagged_without_listing_every_technique():
    paths = find_privilege_escalation_paths(auth(users=[user("ci-deploy", inline={"all": allow("*")})]))
    assert paths[0].severity == "critical"
    assert paths[0].methods == []  # we don't dump all 100 techniques for an admin
    assert "full administrative access" in paths[0].detail


def test_full_iam_access_collapses_to_one_technique():
    paths = find_privilege_escalation_paths(auth(users=[user("iam-admin", inline={"iam": allow("iam:*")})]))
    assert paths[0].severity == "critical"
    assert paths[0].methods == ["OverPermissiveIAM"]
    assert "full IAM access" in paths[0].detail


def test_passrole_to_lambda_is_high_not_critical():
    doc = allow(["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"])
    paths = find_privilege_escalation_paths(
        auth(
            roles=[role("deployer", attached={"Deploy": "arn:aws:iam::123456789012:policy/Deploy"})],
            policies=[managed("Deploy", "arn:aws:iam::123456789012:policy/Deploy", doc)],
        )
    )
    assert paths[0].principal_type == "role" and paths[0].severity == "high"
    assert "PassRole+CreateLambda+Invoke" in paths[0].methods
    assert paths[0].via == ["managed policy Deploy"]


def test_permissions_inherited_from_a_group_are_followed():
    paths = find_privilege_escalation_paths(
        auth(
            users=[user("dev", groups=["builders"])],
            groups=[group("builders", inline={"edit": allow(["iam:CreatePolicyVersion"])})],
        )
    )
    assert paths[0].principal_name == "dev"
    assert paths[0].via == ["group builders: inline policy edit"]


def test_deny_in_another_policy_removes_the_path():
    deny_iam = {"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "iam:*", "Resource": "*"}]}
    paths = find_privilege_escalation_paths(
        auth(users=[user("safe", inline={"edit": allow(["iam:CreatePolicyVersion"]), "deny": deny_iam})])
    )
    assert paths == []


def test_read_only_user_has_no_path():
    paths = find_privilege_escalation_paths(
        auth(users=[user("auditor", inline={"ro": allow(["s3:GetObject", "ec2:Describe*"])})])
    )
    assert paths == []


def test_service_linked_roles_are_skipped():
    paths = find_privilege_escalation_paths(
        auth(roles=[role("AWSServiceRoleForX", inline={"all": allow("*")}, path="/aws-service-role/")])
    )
    assert paths == []


def test_url_encoded_policy_documents_are_parsed():
    encoded = quote(json.dumps(allow(["iam:CreatePolicyVersion"])))
    paths = find_privilege_escalation_paths(
        auth(users=[user("enc", inline={"edit": encoded})])
    )
    assert paths and "CreatePolicyVersion" in paths[0].methods


def test_critical_paths_sort_before_high():
    doc = allow(["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"])
    paths = find_privilege_escalation_paths(
        auth(
            users=[
                user("high-one", inline={"p": doc}),
                user("crit-one", inline={"p": allow(["iam:CreatePolicyVersion"])}),
            ]
        )
    )
    assert [p.severity for p in paths] == ["critical", "high"]


# ------------------------------------------------------------- role chains (point 2)


def test_direct_chain_from_user_to_admin_role():
    chains = find_role_assumption_chains(
        auth(
            users=[user("jump", inline={"a": allow("sts:AssumeRole", role_arn("admin"))})],
            roles=[role("admin", inline={"all": allow("*")}, assume=trust(ROOT))],
        )
    )
    assert len(chains) == 1
    chain = chains[0]
    assert chain.source_name == "jump" and chain.severity == "critical"
    assert [h["name"] for h in chain.hops] == ["admin"]
    assert chain.target_name == "admin"


def test_multi_hop_chain_is_followed():
    chains = by_name_chains(
        find_role_assumption_chains(
            auth(
                users=[user("jump", inline={"a": allow("sts:AssumeRole", role_arn("ci"))})],
                roles=[
                    role("ci", inline={"a": allow("sts:AssumeRole", role_arn("admin"))}, assume=trust(ROOT)),
                    role("admin", inline={"all": allow("*")}, assume=trust(ROOT)),
                ],
            )
        )
    )
    # jump reaches admin only through ci; ci can also reach admin on its own.
    assert [h["name"] for h in chains["jump"].hops] == ["ci", "admin"]
    assert "ci" in chains  # ci -> admin is a chain in its own right


def test_no_chain_when_trust_does_not_allow_the_principal():
    chains = find_role_assumption_chains(
        auth(
            users=[user("jump", inline={"a": allow("sts:AssumeRole", role_arn("admin"))})],
            roles=[role("admin", inline={"all": allow("*")},
                        assume=trust("arn:aws:iam::123456789012:user/someone-else"))],
        )
    )
    assert chains == []


def test_no_chain_without_assume_permission():
    chains = find_role_assumption_chains(
        auth(
            users=[user("reader", inline={"ro": allow(["s3:GetObject"])})],
            roles=[role("admin", inline={"all": allow("*")}, assume=trust(ROOT))],
        )
    )
    assert chains == []


def test_resource_scoped_assume_does_not_reach_other_roles():
    chains = find_role_assumption_chains(
        auth(
            users=[user("jump", inline={"a": allow("sts:AssumeRole", role_arn("harmless"))})],
            roles=[
                role("harmless", inline={"ro": allow(["s3:GetObject"])}, assume=trust(ROOT)),
                role("admin", inline={"all": allow("*")}, assume=trust(ROOT)),
            ],
        )
    )
    assert chains == []  # jump can only assume "harmless", which isn't privileged


def test_already_admin_principal_is_not_a_chain_source():
    chains = find_role_assumption_chains(
        auth(
            users=[user("root-like", inline={"all": allow("*")})],  # already admin
            roles=[role("admin", inline={"all": allow("*")}, assume=trust(ROOT))],
        )
    )
    assert chains == []


# ----------------------------------------------------------- blast radius (point 3)


def test_ec2_role_with_broad_data_access_is_high():
    blast = find_blast_radius(
        auth(roles=[role("app", inline={"d": allow(["s3:*", "secretsmanager:GetSecretValue"])},
                         assume=trust(services=["ec2.amazonaws.com"]))])
    )
    assert len(blast) == 1
    assert blast[0].role_name == "app" and blast[0].severity == "high"
    assert "Read and write all S3 data" in blast[0].capabilities
    assert "Read Secrets Manager secret values" in blast[0].capabilities
    assert any("EC2" in used for used in blast[0].used_by)


def test_admin_compute_role_is_critical():
    blast = find_blast_radius(
        auth(roles=[role("admin-node", inline={"all": allow("*")}, assume=trust(services=["lambda.amazonaws.com"]))])
    )
    assert blast[0].severity == "critical"
    assert "Full administrator access" in blast[0].capabilities


def test_instance_profile_role_counts_as_a_workload():
    blast = find_blast_radius(
        auth(roles=[role("legacy", inline={"s": allow("secretsmanager:GetSecretValue")},
                         assume=trust(ROOT), instance_profiles=["legacy-profile"])])
    )
    assert blast and "EC2 instances (instance profile)" in blast[0].used_by


def test_non_workload_role_is_not_blast_radius():
    blast = find_blast_radius(
        auth(roles=[role("human-admin", inline={"all": allow("*")}, assume=trust(ROOT))])
    )
    assert blast == []  # trusted by a person, not a compute service


def test_workload_role_without_sensitive_access_is_ignored():
    blast = find_blast_radius(
        auth(roles=[role("worker", inline={"ro": allow(["ec2:DescribeInstances"])},
                         assume=trust(services=["ec2.amazonaws.com"]))])
    )
    assert blast == []


def by_name_chains(chains):
    return {c.source_name: c for c in chains}


# --------------------------------------------------------------------- database


def test_save_and_count_attack_paths(tmp_path):
    db = Database(tmp_path / "scans.db")
    scan_id = seed_scan(db, [], [])
    rows = [
        PrivEscPath("user", "build-bot", "arn:u", "critical", methods=["CreatePolicyVersion"],
                    actions=["iam:CreatePolicyVersion"], via=["inline policy edit"]).to_row(),
        PrivEscPath("role", "deployer", "arn:r", "high", methods=["PassRole+EC2"],
                    actions=["iam:PassRole"], via=["managed policy Deploy"]).to_row(),
    ]
    db.save_attack_paths(scan_id, rows)

    paths = db.attack_paths(scan_id)
    assert [p["principal_name"] for p in paths] == ["build-bot", "deployer"]  # critical first
    assert paths[0]["methods"] == ["CreatePolicyVersion"]
    assert paths[0]["via"] == ["inline policy edit"]

    counts = db.attack_path_counts(scan_id)
    assert counts["critical"] == 1 and counts["high"] == 1 and counts["total"] == 2


def test_chain_and_blast_rows_round_trip_their_structured_data(tmp_path):
    db = Database(tmp_path / "scans.db")
    scan_id = seed_scan(db, [], [])
    chain = RoleChain("user", "jump", "arn:u", "critical",
                      hops=[{"name": "ci", "arn": "arn:r1", "trust": "trusts the whole account"},
                            {"name": "admin", "arn": "arn:r2", "trust": "trusts the whole account"}],
                      target_name="admin", target_arn="arn:r2", detail="...").to_row()
    blast = BlastRadius("app", "arn:r3", "high", used_by=["EC2 instances (instance profile)"],
                        capabilities=["Read and write all S3 data"], detail="...").to_row()
    db.save_attack_paths(scan_id, [chain, blast])

    assert db.attack_path_counts(scan_id, "role_chain")["total"] == 1
    assert db.attack_path_counts(scan_id, "blast_radius")["total"] == 1
    stored_chain = db.attack_paths(scan_id, "role_chain")[0]
    assert [h["name"] for h in stored_chain["data"]["hops"]] == ["ci", "admin"]
    assert stored_chain["data"]["target"]["name"] == "admin"
    stored_blast = db.attack_paths(scan_id, "blast_radius")[0]
    assert stored_blast["data"]["capabilities"] == ["Read and write all S3 data"]


def test_deleting_a_scan_removes_its_attack_paths(tmp_path):
    db = Database(tmp_path / "scans.db")
    scan_id = seed_scan(db, [], [])
    db.save_attack_paths(scan_id, [PrivEscPath("user", "x", "arn", "high").to_row()])
    db.delete_scan(scan_id)
    assert db.attack_paths(scan_id) == []


# ------------------------------------------------------------------ integration


@mock_aws
def test_analysis_against_simulated_iam():
    import boto3

    iam = boto3.client("iam", region_name="us-east-1")
    iam.create_user(UserName="build-bot")
    iam.put_user_policy(
        UserName="build-bot",
        PolicyName="edit",
        PolicyDocument=json.dumps(allow(["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"])),
    )
    iam.create_user(UserName="auditor")
    iam.put_user_policy(UserName="auditor", PolicyName="ro", PolicyDocument=json.dumps(allow(["ec2:Describe*"])))

    collected = collect_authorization_details(iam)
    paths = by_name(find_privilege_escalation_paths(collected))

    assert "build-bot" in paths
    assert paths["build-bot"].severity == "critical"
    assert "CreatePolicyVersion" in paths["build-bot"].methods
    assert "auditor" not in paths
