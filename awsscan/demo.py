"""Demo mode: a simulated AWS account full of deliberately broken settings.

Uses moto, which imitates AWS inside the Python process. Nothing here talks to
real AWS. The keys below are the example keys from the AWS documentation.
"""

from __future__ import annotations

import json
from typing import Any

import boto3

DEMO_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
DEMO_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

_ALLOW_ALL = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}


def start_simulated_aws(seed: bool = False) -> Any:
    """Start moto for this process. Call .stop() on the result when done."""
    from moto import mock_aws

    mock = mock_aws()
    mock.start()
    if seed:
        seed_demo_account()
    return mock


def seed_demo_account() -> None:
    _seed_iam()
    _seed_s3()
    groups = {region: _seed_network(region) for region in ("us-east-1", "eu-west-1")}
    _seed_compute("us-east-1", groups["us-east-1"], imds_v1=True)
    _seed_compute("eu-west-1", groups["eu-west-1"], imds_v1=False)
    _seed_storage("us-east-1")
    _seed_rds("us-east-1")
    boto3.client("kms", region_name="us-east-1").create_key(Description="app-encryption-key")


def _seed_iam() -> None:
    iam = boto3.client("iam", region_name="us-east-1")
    iam.update_account_password_policy(
        MinimumPasswordLength=8,
        RequireSymbols=False,
        RequireNumbers=False,
        RequireUppercaseCharacters=False,
        RequireLowercaseCharacters=True,
        AllowUsersToChangePassword=True,
    )
    # Console user without MFA.
    iam.create_user(UserName="alice")
    iam.create_login_profile(UserName="alice", Password="Example-Passw0rd!", PasswordResetRequired=False)
    # Automation user with an access key and full admin rights in an inline policy.
    iam.create_user(UserName="ci-deploy")
    iam.create_access_key(UserName="ci-deploy")
    iam.put_user_policy(UserName="ci-deploy", PolicyName="deploy-everything", PolicyDocument=json.dumps(_ALLOW_ALL))
    # Not an admin, but can rewrite any customer-managed policy and so become one:
    # a classic privilege-escalation path the attack-path analysis should catch.
    iam.create_user(UserName="build-bot")
    iam.create_access_key(UserName="build-bot")
    iam.put_user_policy(
        UserName="build-bot",
        PolicyName="edit-managed-policies",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"],
                        "Resource": "*",
                    }
                ],
            }
        ),
    )
    # Custom policy that grants full admin, attached to a role.
    policy_arn = iam.create_policy(PolicyName="LegacyFullAdmin", PolicyDocument=json.dumps(_ALLOW_ALL))["Policy"]["Arn"]
    iam.create_role(
        RoleName="legacy-admin",
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
    )
    iam.attach_role_policy(RoleName="legacy-admin", PolicyArn=policy_arn)
    # Role assumption chain: jump-user can't do much directly, but it can assume ci-runner,
    # which can assume the admin role. So jump-user -> ci-runner -> legacy-admin reaches admin.
    iam.create_role(
        RoleName="ci-runner",
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
    )
    iam.put_role_policy(
        RoleName="ci-runner",
        PolicyName="assume-admin",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "sts:AssumeRole",
                        "Resource": "arn:aws:iam::123456789012:role/legacy-admin",
                    }
                ],
            }
        ),
    )
    iam.create_user(UserName="jump-user")
    iam.create_access_key(UserName="jump-user")
    iam.put_user_policy(
        UserName="jump-user",
        PolicyName="assume-ci-runner",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "sts:AssumeRole",
                        "Resource": "arn:aws:iam::123456789012:role/ci-runner",
                    }
                ],
            }
        ),
    )
    # Blast radius: an EC2 instance role that can read every S3 bucket and every secret.
    # A public instance using it would hand those over if it were compromised.
    app_access = iam.create_policy(
        PolicyName="AppServerAccess",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
                    {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": "*"},
                ],
            }
        ),
    )["Policy"]["Arn"]
    iam.create_role(
        RoleName="app-server-role",
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}
                ],
            }
        ),
    )
    iam.attach_role_policy(RoleName="app-server-role", PolicyArn=app_access)
    iam.create_instance_profile(InstanceProfileName="app-server-profile")
    iam.add_role_to_instance_profile(InstanceProfileName="app-server-profile", RoleName="app-server-role")
    # A well-configured user for comparison: read-only access through a group.
    read_only = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:GetBucketPolicy", "ec2:Describe*"], "Resource": "*"}],
    }
    read_only_arn = iam.create_policy(PolicyName="AuditorsReadOnly", PolicyDocument=json.dumps(read_only))[
        "Policy"
    ]["Arn"]
    iam.create_group(GroupName="auditors")
    iam.attach_group_policy(GroupName="auditors", PolicyArn=read_only_arn)
    iam.create_user(UserName="auditor")
    iam.add_user_to_group(GroupName="auditors", UserName="auditor")


def _seed_s3() -> None:
    s3 = boto3.client("s3", region_name="us-east-1")
    # Public bucket: anyone on the internet can read its objects.
    s3.create_bucket(Bucket="acme-public-website")
    s3.put_bucket_policy(
        Bucket="acme-public-website",
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "PublicRead",
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::acme-public-website/*",
                    }
                ],
            }
        ),
    )
    # Bucket with no protections configured.
    s3.create_bucket(Bucket="acme-app-logs")
    # Well-configured bucket.
    s3.create_bucket(Bucket="acme-customer-data")
    s3.put_public_access_block(
        Bucket="acme-customer-data",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    s3.put_bucket_versioning(Bucket="acme-customer-data", VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(
        Bucket="acme-customer-data",
        ServerSideEncryptionConfiguration={
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]
        },
    )
    s3.put_bucket_policy(
        Bucket="acme-customer-data",
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Sid": "DenyInsecureTransport",
                        "Effect": "Deny",
                        "Principal": "*",
                        "Action": "s3:*",
                        "Resource": ["arn:aws:s3:::acme-customer-data", "arn:aws:s3:::acme-customer-data/*"],
                        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                    }
                ],
            }
        ),
    )
    boto3.client("s3", region_name="eu-west-1").create_bucket(
        Bucket="acme-backups-eu", CreateBucketConfiguration={"LocationConstraint": "eu-west-1"}
    )


def _seed_network(region: str) -> dict[str, str]:
    ec2 = boto3.client("ec2", region_name=region)
    vpc_id = ec2.describe_vpcs(Filters=[{"Name": "isDefault", "Values": ["true"]}])["Vpcs"][0]["VpcId"]

    def group(name: str, description: str, rules: list[tuple[int, str]]) -> str:
        group_id = ec2.create_security_group(GroupName=name, Description=description, VpcId=vpc_id)["GroupId"]
        ec2.authorize_security_group_ingress(
            GroupId=group_id,
            IpPermissions=[
                {"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "IpRanges": [{"CidrIp": cidr}]}
                for port, cidr in rules
            ],
        )
        return group_id

    return {
        "admin": group("admin-access-open", "SSH and RDP from anywhere", [(22, "0.0.0.0/0"), (3389, "0.0.0.0/0")]),
        "database": group("database-open", "Databases from anywhere", [(3306, "0.0.0.0/0"), (5432, "0.0.0.0/0")]),
        "internal": group("internal-https", "HTTPS from the private network", [(443, "10.0.0.0/8")]),
    }


def _seed_compute(region: str, groups: dict[str, str], imds_v1: bool) -> None:
    ec2 = boto3.client("ec2", region_name=region)
    image_id = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    ec2.run_instances(
        ImageId=image_id,
        InstanceType="t3.micro",
        MinCount=1,
        MaxCount=1,
        SecurityGroupIds=[groups["admin"], groups["database"]],
        MetadataOptions={"HttpTokens": "optional" if imds_v1 else "required", "HttpEndpoint": "enabled"},
        UserData="#!/bin/bash\nexport DB_PASSWORD='Winter2024!'\n" if imds_v1 else "#!/bin/bash\necho ok\n",
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": f"legacy-web-{region}"}]}
        ],
    )


def _seed_storage(region: str) -> None:
    ec2 = boto3.client("ec2", region_name=region)
    volume_id = ec2.create_volume(AvailabilityZone=f"{region}a", Size=20, Encrypted=False)["VolumeId"]
    snapshot_id = ec2.create_snapshot(VolumeId=volume_id, Description="nightly backup")["SnapshotId"]
    # Anyone with an AWS account can copy this snapshot.
    ec2.modify_snapshot_attribute(
        SnapshotId=snapshot_id, Attribute="createVolumePermission", OperationType="add", GroupNames=["all"]
    )


def _seed_rds(region: str) -> None:
    boto3.client("rds", region_name=region).create_db_instance(
        DBInstanceIdentifier="customers-db",
        DBInstanceClass="db.t3.micro",
        Engine="mysql",
        MasterUsername="admin",
        MasterUserPassword="Example-Passw0rd1",
        AllocatedStorage=20,
        PubliclyAccessible=True,
        StorageEncrypted=False,
        BackupRetentionPeriod=0,
        DeletionProtection=False,
        MultiAZ=False,
        AutoMinorVersionUpgrade=False,
    )
