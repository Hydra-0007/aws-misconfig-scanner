"""Level 2/3 active validation for penetration-testing mode.

This runs only when the user turns on PT mode AND confirms they are authorised to
test the account. Every probe here is NON-DESTRUCTIVE: it proves exposure or
access, and it never writes, deletes, modifies, escalates privileges, logs in,
or floods anything. Destructive exploitation (creating backdoor users,
exfiltrating data, changing resources) is deliberately out of scope; use a
dedicated, sandboxed red-team tool for that.

What it does, all read-only or connect-only:
  - Level 2 (exposure): anonymous S3 read, a single TCP connect to ports that
    the scan found open to the internet (EC2 and RDS).
  - Level 3 (access / exploitability proof): confirm the provided identity can
    assume a role on an attack-path chain, and confirm a privilege-escalation
    path with the AWS IAM policy simulator (iam:SimulatePrincipalPolicy, which
    only evaluates policy; it performs nothing).
"""

from __future__ import annotations

import socket
from dataclasses import dataclass
from typing import Any

# Keep every probe small and bounded so a run stays quick and safe.
MAX_PER_KIND = 25
CONNECT_TIMEOUT = 3.0
_AWS_TIMEOUT = {"connect_timeout": 8, "read_timeout": 15, "retries": {"max_attempts": 2, "mode": "standard"}}

# Ports worth a reachability check when a security group opens them to the internet.
SENSITIVE_PORTS = {
    22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server",
    6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch", 11211: "Memcached", 23: "Telnet",
}
_INTERNET_CIDRS = {"0.0.0.0/0", "::/0"}


@dataclass
class ValidationResult:
    kind: str  # 's3_public_read' | 'port_open' | 'assume_role' | 'privesc_simulate'
    target: str
    severity: str
    status: str  # 'confirmed' | 'denied' | 'safe' | 'unavailable' | 'error'
    detail: str

    def to_row(self) -> dict[str, Any]:
        return {"kind": self.kind, "target": self.target, "severity": self.severity,
                "status": self.status, "detail": self.detail}


def describe_plan(db: Any, scan_id: int) -> dict[str, int]:
    """Counts of what a run would check, derived without AWS keys (for the preview)."""
    buckets = len(_public_buckets(db, scan_id))
    privesc = len(db.attack_paths(scan_id, "privesc"))
    chains = len(db.attack_paths(scan_id, "role_chain"))
    return {"s3": buckets, "privesc": privesc, "chains": chains}


def run(db: Any, scan_id: int, keys: Any) -> list[dict[str, Any]]:
    """Execute every non-destructive probe for this scan and return result rows."""
    import boto3
    from botocore.config import Config

    session = boto3.session.Session(
        aws_access_key_id=keys.access_key_id,
        aws_secret_access_key=keys.secret_access_key,
        aws_session_token=keys.session_token or None,
    )
    config = Config(**_AWS_TIMEOUT)
    scan = db.get_scan(scan_id)
    regions = scan["regions"] if scan and scan["regions"] else _common_regions(session)

    results: list[ValidationResult] = []
    results += _validate_s3(db, scan_id)
    results += _validate_ports(session, config, regions)
    results += _validate_rds(session, config, regions)
    results += _validate_assume_roles(session, config, db, scan_id)
    results += _validate_privesc(session, config, db, scan_id)
    return [result.to_row() for result in results]


# -------------------------------------------------------------- S3 anonymous read


def _public_buckets(db: Any, scan_id: int) -> list[tuple[str, str]]:
    """(bucket, region) pairs the scan flagged as public, newest-severity first, de-duplicated."""
    rows, _ = db.results(scan_id, status="failed", service="s3", limit=2000)
    seen: dict[str, str] = {}
    for row in rows:
        if "public" not in row["check_id"]:
            continue
        name = row["resource_name"] or row["resource_uid"]
        if name and name not in seen:
            seen[name] = row["region"] or ""
    return list(seen.items())[:MAX_PER_KIND]


def _validate_s3(db: Any, scan_id: int) -> list[ValidationResult]:
    return [_check_s3_public_read(bucket, region) for bucket, region in _public_buckets(db, scan_id)]


def _check_s3_public_read(bucket: str, region: str) -> ValidationResult:
    import boto3
    from botocore import UNSIGNED
    from botocore.config import Config
    from botocore.exceptions import BotoCoreError, ClientError

    client = boto3.client("s3", region_name=region or "us-east-1",
                          config=Config(signature_version=UNSIGNED, **_AWS_TIMEOUT))
    try:
        response = client.list_objects_v2(Bucket=bucket, MaxKeys=1)
    except ClientError as error:
        code = error.response.get("Error", {}).get("Code", "")
        if code in ("AccessDenied", "AllAccessDisabled"):
            return ValidationResult("s3_public_read", bucket, "critical", "safe",
                                    "An anonymous request was denied, so it is not publicly listable.")
        if code == "NoSuchBucket":
            return ValidationResult("s3_public_read", bucket, "critical", "unavailable", "Bucket not found.")
        return ValidationResult("s3_public_read", bucket, "critical", "error", f"Anonymous request failed: {code}.")
    except (BotoCoreError, OSError) as error:
        return ValidationResult("s3_public_read", bucket, "critical", "error", type(error).__name__)
    count = response.get("KeyCount", 0)
    return ValidationResult("s3_public_read", bucket, "critical", "confirmed",
                            f"Anyone can list this bucket with no credentials ({count}+ object(s) visible). "
                            "Object contents were not downloaded.")


# -------------------------------------------------------------- open ports (EC2)


def _validate_ports(session: Any, config: Any, regions: list[str]) -> list[ValidationResult]:
    targets = _ec2_internet_targets(session, config, regions)
    return [_check_port_open(ip, port, label, f"EC2 {instance}") for ip, port, label, instance in targets]


def _ec2_internet_targets(session: Any, config: Any, regions: list[str]) -> list[tuple[str, int, str, str]]:
    from botocore.exceptions import BotoCoreError, ClientError

    targets: list[tuple[str, int, str, str]] = []
    for region in regions:
        if len(targets) >= MAX_PER_KIND:
            break
        try:
            ec2 = session.client("ec2", region_name=region, config=config)
            reservations = ec2.describe_instances(
                Filters=[{"Name": "instance-state-name", "Values": ["running"]}]
            ).get("Reservations", [])
            open_ports = _open_ports_by_group(ec2)
        except (BotoCoreError, ClientError, OSError):
            continue
        for reservation in reservations:
            for instance in reservation.get("Instances", []):
                ip = instance.get("PublicIpAddress")
                if not ip:
                    continue
                ports: set[int] = set()
                for group in instance.get("SecurityGroups", []):
                    ports |= open_ports.get(group.get("GroupId", ""), set())
                for port in sorted(ports):
                    targets.append((ip, port, SENSITIVE_PORTS[port], instance.get("InstanceId", "")))
                    if len(targets) >= MAX_PER_KIND:
                        return targets
    return targets


def _open_ports_by_group(ec2: Any) -> dict[str, set[int]]:
    """Security group -> sensitive ports it opens to the internet."""
    groups: dict[str, set[int]] = {}
    for group in ec2.describe_security_groups().get("SecurityGroups", []):
        open_ports: set[int] = set()
        for rule in group.get("IpPermissions", []):
            if (rule.get("IpProtocol") not in ("tcp", "-1")
                    or not any(r.get("CidrIp") in _INTERNET_CIDRS for r in rule.get("IpRanges", []))
                    and not any(r.get("CidrIpv6") in _INTERNET_CIDRS for r in rule.get("Ipv6Ranges", []))):
                continue
            low, high = rule.get("FromPort"), rule.get("ToPort")
            if low is None:
                continue
            open_ports |= {port for port in SENSITIVE_PORTS if low <= port <= high}
        if open_ports:
            groups[group.get("GroupId", "")] = open_ports
    return groups


def _check_port_open(host: str, port: int, label: str, owner: str) -> ValidationResult:
    target = f"{host}:{port} ({label}, {owner})"
    try:
        with socket.create_connection((host, port), timeout=CONNECT_TIMEOUT):
            return ValidationResult("port_open", target, "high", "confirmed",
                                    f"{label} port {port} is reachable from the internet (TCP connect "
                                    "succeeded). No login was attempted and no data was sent.")
    except (socket.timeout, TimeoutError):
        return ValidationResult("port_open", target, "high", "safe",
                                "No response within the timeout; the port appears filtered.")
    except OSError as error:
        return ValidationResult("port_open", target, "high", "safe",
                                f"Not reachable ({error.__class__.__name__}).")


# -------------------------------------------------------------- public RDS


def _validate_rds(session: Any, config: Any, regions: list[str]) -> list[ValidationResult]:
    from botocore.exceptions import BotoCoreError, ClientError

    results: list[ValidationResult] = []
    for region in regions:
        if len(results) >= MAX_PER_KIND:
            break
        try:
            rds = session.client("rds", region_name=region, config=config)
            instances = rds.describe_db_instances().get("DBInstances", [])
        except (BotoCoreError, ClientError, OSError):
            continue
        for instance in instances:
            endpoint = instance.get("Endpoint") or {}
            address, port = endpoint.get("Address"), endpoint.get("Port")
            if instance.get("PubliclyAccessible") and address and port:
                results.append(_check_port_open(address, int(port), "database",
                                                f"RDS {instance.get('DBInstanceIdentifier', '')}"))
                if len(results) >= MAX_PER_KIND:
                    break
    return results


# -------------------------------------------------------------- assume role (L3)


def _validate_assume_roles(session: Any, config: Any, db: Any, scan_id: int) -> list[ValidationResult]:
    arns: list[str] = []
    for chain in db.attack_paths(scan_id, "role_chain"):
        hops = chain.get("data", {}).get("hops", [])
        if hops and hops[0].get("arn"):
            arns.append(hops[0]["arn"])
    unique = list(dict.fromkeys(arns))[:MAX_PER_KIND]
    if not unique:
        return []
    sts = session.client("sts", region_name="us-east-1", config=config)
    return [_check_assume_role(sts, arn) for arn in unique]


def _check_assume_role(sts: Any, role_arn: str) -> ValidationResult:
    from botocore.exceptions import BotoCoreError, ClientError

    try:
        sts.assume_role(RoleArn=role_arn, RoleSessionName="awsscan-pt-validate", DurationSeconds=900)
    except ClientError as error:
        code = error.response.get("Error", {}).get("Code", "")
        if code in ("AccessDenied",):
            return ValidationResult("assume_role", role_arn, "critical", "denied",
                                    "The provided identity is not allowed to assume this role.")
        return ValidationResult("assume_role", role_arn, "critical", "error", f"AssumeRole failed: {code}.")
    except (BotoCoreError, OSError) as error:
        return ValidationResult("assume_role", role_arn, "critical", "error", type(error).__name__)
    return ValidationResult("assume_role", role_arn, "critical", "confirmed",
                            "The provided identity can assume this role. The temporary credentials were "
                            "issued and immediately discarded; nothing was done with them.")


# ------------------------------------------------- privilege-escalation proof (L3)


def _validate_privesc(session: Any, config: Any, db: Any, scan_id: int) -> list[ValidationResult]:
    paths = db.attack_paths(scan_id, "privesc")[:MAX_PER_KIND]
    if not paths:
        return []
    iam = session.client("iam", region_name="us-east-1", config=config)
    results = []
    for path in paths:
        actions = [a for a in path.get("actions", []) if a and a != "*" and ":" in a][:20]
        if not actions:  # full-admin paths have "*": nothing specific to simulate
            continue
        results.append(_check_privesc_simulate(iam, path["principal_arn"], actions))
    return results


def _check_privesc_simulate(iam: Any, principal_arn: str, actions: list[str]) -> ValidationResult:
    from botocore.exceptions import BotoCoreError, ClientError

    try:
        response = iam.simulate_principal_policy(PolicySourceArn=principal_arn, ActionNames=actions)
    except ClientError as error:
        code = error.response.get("Error", {}).get("Code", "")
        return ValidationResult("privesc_simulate", principal_arn, "critical", "unavailable",
                                f"Could not simulate the policy ({code}).")
    except (BotoCoreError, OSError, NotImplementedError) as error:
        return ValidationResult("privesc_simulate", principal_arn, "critical", "unavailable",
                                f"Policy simulation unavailable ({type(error).__name__}).")
    allowed = [r["EvalActionName"] for r in response.get("EvaluationResults", [])
               if r.get("EvalDecision") == "allowed"]
    if allowed:
        return ValidationResult("privesc_simulate", principal_arn, "critical", "confirmed",
                                "AWS policy simulation confirms the escalation actions are allowed: "
                                f"{', '.join(allowed[:8])}. No action was performed.")
    return ValidationResult("privesc_simulate", principal_arn, "critical", "safe",
                            "Policy simulation did not allow the escalation actions "
                            "(a condition or boundary may block them).")


def _common_regions(session: Any) -> list[str]:
    try:
        return sorted(session.get_available_regions("ec2"))[:17]
    except Exception:  # noqa: BLE001 - fall back to a safe default
        return ["us-east-1"]
