"""Evidence for each scan result, shown on the dashboard.

Prowler gives every finding the configuration of the resource it checked, as it
read it from AWS (``resource_metadata``). Prowler has already replaced the secret
fields it knows about, such as EC2 user data and Lambda environment variables,
with "REDACTED". This module:

- masks more secret-looking values before anything is saved (a second layer),
- keeps saved configurations small, so each distinct one is saved once per scan,
- picks the fields a check reads, so the dashboard shows the few values that
  explain a result instead of the whole resource,
- builds read-only AWS CLI commands, so readers can check the evidence themselves.

Evidence is only shown on the dashboard. The Word report and the CSV and JSON
exports don't include it.
"""

from __future__ import annotations

import ast
import csv
import functools
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

DATA_FILE = Path(__file__).parent / "data" / "evidence.csv"
REDACTED = "REDACTED"  # the same word Prowler uses for the fields it masks
MAX_CHARS = 32_000  # per saved configuration; the largest one in the demo scan has about 3,600
MAX_BLOCK_LINES = 40

# Every resource has these. The dashboard already shows them next to the result.
_IDENTITY_FIELDS = frozenset({"id", "arn", "name", "region", "tags"})

# ------------------------------------------------------------------ masking

# Field names whose text values are masked, after CamelCase and dashes become snake_case.
_SECRET_NAME = re.compile(
    r"^(?:password|passwd|passphrase|secret|token|credentials?|private_key|api_key|client_secret"
    r"|session_token|auth_token|access_token|refresh_token|secret_access_key|secret_string"
    r"|secret_value|secret_binary|user_data)$"
    r"|_(?:password|passwd|passphrase|secret|private_key|api_key|secret_key|secret_access_key|token)$"
)
_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
# Secrets inside any text value.
_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)", re.DOTALL
)
_URL_PASSWORD = re.compile(r"(?P<head>\b[A-Za-z][A-Za-z0-9+.-]*://[^\s:/@]+:)[^\s/@]+(?=@)")
_ASSIGNED_SECRET = re.compile(
    r"(?P<head>\b[A-Za-z0-9_]*(?:password|passwd|pwd|secret|token|api_?key|access_?key)"
    r"(?:[\"']?\s*=\s*|[\"']\s*:\s*|\s*:\s+)[\"']?)[^\s\"',;]+",
    re.IGNORECASE,
)


def _snake(name: Any) -> str:
    return _CAMEL_BOUNDARY.sub("_", str(name)).replace("-", "_").lower()


def _mask_text(text: str) -> str:
    text = _PRIVATE_KEY.sub(f"{REDACTED} (private key)", text)
    text = _URL_PASSWORD.sub(rf"\g<head>{REDACTED}", text)
    return _ASSIGNED_SECRET.sub(rf"\g<head>{REDACTED}", text)


def _mask_every_text(value: Any) -> Any:
    """Mask all text inside a secret field. Numbers, true/false and null are never secrets, so they stay."""
    if isinstance(value, dict):
        return {key: _mask_every_text(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_mask_every_text(item) for item in value]
    if isinstance(value, str) and value:
        return REDACTED
    return value


def mask(value: Any) -> Any:
    """Mask secret-looking values that Prowler's own masking can miss."""
    if isinstance(value, dict):
        return {
            key: _mask_every_text(item) if _SECRET_NAME.search(_snake(key)) else mask(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [mask(item) for item in value]
    if isinstance(value, str):
        return _mask_text(value)
    return value


def _dumps(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _fit(data: Any, limit: int = MAX_CHARS) -> Any:
    """Keep a saved configuration small: replace the largest values with a short note until it fits."""
    original = total = len(_dumps(data))
    if total <= limit:
        return data
    if not isinstance(data, dict):
        return {"omitted": f"too large to save ({original:,} characters)"}
    data = dict(data)
    sizes = {key: len(_dumps(value)) for key, value in data.items()}
    for key in sorted(sizes, key=sizes.__getitem__, reverse=True):
        note = f"[omitted: {sizes[key]:,} characters]"
        data[key] = note
        total += len(_dumps(note)) - sizes[key]
        if total <= limit:
            break
    if len(_dumps(data)) > limit:
        return {"omitted": f"too large to save ({original:,} characters)"}
    return data


def prepare(metadata: Any) -> tuple[str, str] | None:
    """The masked configuration as JSON text, with a hash so each one is saved once per scan.

    Runs in the scan process, before anything is written to the database.
    Returns None when Prowler had no configuration for the result.
    """
    if not metadata:
        return None
    data = _fit(mask(json.loads(json.dumps(metadata, default=str))))
    text = _dumps(data)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:32], text


# ------------------------------------------------------------ which fields


@dataclass(frozen=True)
class Overrides:
    fields: dict[str, tuple[str, ...]] = field(default_factory=dict)
    commands: dict[str, tuple[str, ...]] = field(default_factory=dict)


@functools.lru_cache(maxsize=1)
def overrides() -> Overrides:
    """data/evidence.csv: the fields to show, or the verify commands, for checks that need them."""
    fields: dict[str, list[str]] = {}
    commands: dict[str, list[str]] = {}
    if DATA_FILE.exists():
        # utf-8-sig also reads files saved by Excel, which adds a byte-order mark.
        with DATA_FILE.open(encoding="utf-8-sig", newline="") as handle:
            for row in csv.DictReader(handle):
                check_id = (row.get("check_id") or "").strip()
                value = (row.get("value") or "").strip()
                target = {"field": fields, "verify": commands}.get((row.get("kind") or "").strip())
                if check_id and value and target is not None:
                    target.setdefault(check_id, []).append(value)
    return Overrides({k: tuple(v) for k, v in fields.items()}, {k: tuple(v) for k, v in commands.items()})


@functools.lru_cache(maxsize=1)
def _check_sources() -> dict[str, Path]:
    import prowler

    root = Path(prowler.__file__).parent / "providers" / "aws" / "services"
    # Each check lives in services/<service>/<check_id>/<check_id>.py.
    return {path.stem: path for path in root.glob("*/*/*.py") if path.parent.name == path.stem}


@functools.lru_cache(maxsize=4096)
def fields_read(check_id: str) -> tuple[str, ...]:
    """Names the check's code reads from the resource, for example http_tokens for the IMDSv2 check.

    Found by reading the check's source in the installed Prowler. Only the names
    that are also fields of the saved configuration are shown. Rows in
    data/evidence.csv replace the list where this doesn't work, for example for
    checks that read the IAM credential report with [] lookups.
    """
    chosen = overrides().fields.get(check_id)
    if chosen:
        return chosen
    path = _check_sources().get(check_id)
    if path is None:
        return ()
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, SyntaxError, ValueError):
        return ()
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            owner = node.value
            # report.status and ec2_client.instances belong to the check, not to the resource.
            if isinstance(owner, ast.Name) and (owner.id in ("self", "report") or owner.id.endswith("_client")):
                continue
            names.add(node.attr)
    return tuple(sorted(names - _IDENTITY_FIELDS))


def observed(check_id: str, data: Any) -> list[dict[str, Any]]:
    """The fields of a saved configuration that the check reads, ready to show."""
    if not isinstance(data, dict):
        return []
    return [_shown(key, data[key]) for key in fields_read(check_id) if key in data]


def _shown(key: str, value: Any) -> dict[str, Any]:
    if isinstance(value, (dict, list)) and value:
        lines = json.dumps(value, indent=2, ensure_ascii=False).splitlines()
        if len(lines) > MAX_BLOCK_LINES:
            lines = lines[:MAX_BLOCK_LINES] + ["… (the full configuration has the rest)"]
        return {"key": key, "text": "\n".join(lines), "block": True}
    return {"key": key, "text": json.dumps(value, ensure_ascii=False), "block": False}


# -------------------------------------------------------- verify commands

# Read-only AWS CLI commands that show the same data, by the kind of resource in
# the ARN. {id} and {name} come from the ARN and {arn} is the whole ARN. Every
# value is checked before it goes into a command. The tests check that each
# command is a describe, get or list call that exists in AWS.
_BY_RESOURCE: dict[tuple[str, str], tuple[str, ...]] = {
    ("ec2", "instance"): ("aws ec2 describe-instances --instance-ids {id}",),
    ("ec2", "security-group"): ("aws ec2 describe-security-groups --group-ids {id}",),
    ("ec2", "network-acl"): ("aws ec2 describe-network-acls --network-acl-ids {id}",),
    ("ec2", "volume"): ("aws ec2 describe-volumes --volume-ids {id}",),
    ("ec2", "snapshot"): ("aws ec2 describe-snapshots --snapshot-ids {id}",),
    ("ec2", "vpc"): ("aws ec2 describe-vpcs --vpc-ids {id}",),
    ("ec2", "subnet"): ("aws ec2 describe-subnets --subnet-ids {id}",),
    ("rds", "db"): ("aws rds describe-db-instances --db-instance-identifier {id}",),
    ("rds", "cluster"): ("aws rds describe-db-clusters --db-cluster-identifier {id}",),
    ("rds", "snapshot"): ("aws rds describe-db-snapshots --db-snapshot-identifier {id}",),
    ("rds", "cluster-snapshot"): ("aws rds describe-db-cluster-snapshots --db-cluster-snapshot-identifier {id}",),
    ("kms", "key"): ("aws kms describe-key --key-id {id}",),
    ("iam", "user"): ("aws iam get-user --user-name {name}",),
    ("iam", "role"): ("aws iam get-role --role-name {name}",),
    ("iam", "group"): ("aws iam get-group --group-name {name}",),
    ("iam", "policy"): ("aws iam get-policy --policy-arn {arn}",),
    ("cloudtrail", "trail"): (
        "aws cloudtrail describe-trails --trail-name-list {arn}",
        "aws cloudtrail get-trail-status --name {arn}",
    ),
    ("guardduty", "detector"): ("aws guardduty get-detector --detector-id {id}",),
}
# ARNs that name no single resource, for results about a whole account or region.
_WITHOUT_ID: dict[tuple[str, str], tuple[str, ...]] = {
    ("ec2", "vpc"): ("aws ec2 describe-vpcs",),
    ("cloudtrail", "trail"): ("aws cloudtrail describe-trails",),
    ("guardduty", "detector"): ("aws guardduty list-detectors",),
    ("iam", "password-policy"): ("aws iam get-account-password-policy",),
    ("s3", "account"): ("aws s3control get-public-access-block --account-id {account}",),
}
# Extra commands for the fields a check reads, where one command doesn't show everything.
_BY_FIELD: dict[tuple[str, str], dict[str, str]] = {
    ("s3", "bucket"): {
        "acl_grantees": "aws s3api get-bucket-acl --bucket {id}",
        "encryption": "aws s3api get-bucket-encryption --bucket {id}",
        "lifecycle": "aws s3api get-bucket-lifecycle-configuration --bucket {id}",
        "logging": "aws s3api get-bucket-logging --bucket {id}",
        "mfa_delete": "aws s3api get-bucket-versioning --bucket {id}",
        "notification_config": "aws s3api get-bucket-notification-configuration --bucket {id}",
        "object_lock": "aws s3api get-object-lock-configuration --bucket {id}",
        "ownership": "aws s3api get-bucket-ownership-controls --bucket {id}",
        "policy": "aws s3api get-bucket-policy --bucket {id}",
        "public_access_block": "aws s3api get-public-access-block --bucket {id}",
        "replication_rules": "aws s3api get-bucket-replication --bucket {id}",
        "versioning": "aws s3api get-bucket-versioning --bucket {id}",
    },
    ("ec2", "snapshot"): {
        "public": "aws ec2 describe-snapshot-attribute --snapshot-id {id} --attribute createVolumePermission",
    },
    ("ec2", "vpc"): {"flow_log": 'aws ec2 describe-flow-logs --filter "Name=resource-id,Values={id}"'},
    ("kms", "key"): {"rotation_enabled": "aws kms get-key-rotation-status --key-id {id}"},
    ("iam", "user"): {
        "attached_policies": "aws iam list-attached-user-policies --user-name {name}",
        "console_access": "aws iam get-login-profile --user-name {name}",
        "inline_policies": "aws iam list-user-policies --user-name {name}",
        "mfa_devices": "aws iam list-mfa-devices --user-name {name}",
    },
}
# Prowler reports an inline policy with the ARN of the user, role or group it belongs to.
_INLINE_POLICY = {
    "user": "aws iam get-user-policy --user-name {name} --policy-name {policy}",
    "role": "aws iam get-role-policy --role-name {name} --policy-name {policy}",
    "group": "aws iam get-group-policy --group-name {name} --policy-name {policy}",
}
_POLICY_VERSION = "aws iam get-policy-version --policy-arn {arn} --version-id {version}"

# Values from AWS go into commands only if they can be pasted safely into bash, cmd
# and PowerShell. Values with @ + = or , are wrapped in double quotes.
_SAFE = re.compile(r"^[A-Za-z0-9._:/][A-Za-z0-9._:/-]{0,511}$")
_SAFE_IN_QUOTES = re.compile(r"^[A-Za-z0-9._:/@+=,][A-Za-z0-9._:/@+=,-]{0,511}$")
_REGION = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-\d{1,2}$")
_ACCOUNT = re.compile(r"^\d{12}$")
_PLACEHOLDER = re.compile(r"\{(\w+)\}")


def _resource(uid: str) -> dict[str, str]:
    """Service, kind and ID of the resource an ARN names."""
    parts = (uid or "").split(":", 5)
    if len(parts) != 6 or parts[0] != "arn":
        return {}
    service, region, account, resource = parts[2], parts[3], parts[4], parts[5]
    if service == "s3" and not region and not account:
        kind, ident = "bucket", resource
    else:
        match = re.match(r"([A-Za-z0-9-]+)[/:](.*)", resource, re.DOTALL)
        kind, ident = (match.group(1), match.group(2)) if match else (resource, "")
    return {"service": service, "region": region, "account": account, "kind": kind, "id": ident,
            "name": ident.rsplit("/", 1)[-1], "arn": uid}


def _fill(template: str, values: Mapping[str, Any]) -> str | None:
    """Put the values into a command. None if one is missing or isn't safe to paste."""
    inside_quotes = '"' in template

    def value(match: re.Match[str]) -> str:
        text = str(values.get(match.group(1)) or "")
        if _SAFE.match(text):
            return text
        if not inside_quotes and _SAFE_IN_QUOTES.match(text):
            return f'"{text}"'
        raise ValueError(match.group(1))

    try:
        return _PLACEHOLDER.sub(value, template)
    except ValueError:
        return None


def _templates(resource: Mapping[str, str], data: Mapping[str, Any], fields: list[str]) -> list[str]:
    service, kind, ident = resource.get("service", ""), resource.get("kind", ""), resource.get("id", "")
    if service == "iam" and kind in _INLINE_POLICY and data.get("type") == "Inline" and data.get("name"):
        return [_INLINE_POLICY[kind]]
    if service == "guardduty" and ident == "unknown":  # Prowler's ID when GuardDuty is off
        ident = ""
    key = (service, kind)
    templates = list(_BY_RESOURCE.get(key, ()) if ident else _WITHOUT_ID.get(key, ()))
    if key == ("iam", "policy") and data.get("version_id"):
        templates.append(_POLICY_VERSION)
    by_field = _BY_FIELD.get(key, {})
    return templates + [by_field[name] for name in fields if name in by_field]


def verify_commands(check_id: str, resource_uid: str, region: str, data: Any, account_id: str) -> list[str]:
    """Read-only AWS CLI commands that show the evidence for one result, with the real IDs filled in."""
    resource = _resource(resource_uid)
    details = data if isinstance(data, dict) else {}
    values = {
        **resource,
        "account": resource.get("account") if _ACCOUNT.match(resource.get("account", "")) else account_id,
        "policy": details.get("name"),
        "version": details.get("version_id"),
    }
    templates = list(overrides().commands.get(check_id, ()))
    if not templates:
        templates = _templates(resource, details, [name for name in fields_read(check_id) if name in details])
    where = region if _REGION.match(region or "") else resource.get("region", "")
    suffix = f" --region {where}" if _REGION.match(where) else ""
    commands: list[str] = []
    for template in templates:
        command = _fill(template, values)
        if command and command + suffix not in commands:
            commands.append(command + suffix)
    return commands


def command_templates() -> list[str]:
    """Every command template, for the tests that check they're read-only and exist in AWS."""
    templates = [t for group in (_BY_RESOURCE, _WITHOUT_ID) for ts in group.values() for t in ts]
    templates += [t for by_field in _BY_FIELD.values() for t in by_field.values()]
    templates += [*_INLINE_POLICY.values(), _POLICY_VERSION]
    templates += [t for ts in overrides().commands.values() for t in ts]
    return sorted(set(templates))


# --------------------------------------------------------------- the view


def view(row: Mapping[str, Any], record: Mapping[str, Any] | None, scan: Mapping[str, Any]) -> dict[str, Any]:
    """What the dashboard shows under one result.

    row is a result with check_id, title, resource_uid and region. record is the
    saved configuration (data and collected_at), or None when Prowler had none.
    """
    data = json.loads(record["data"]) if record else None
    check_id = row["check_id"]
    commands = verify_commands(check_id, row.get("resource_uid") or "", row.get("region") or "", data,
                               scan.get("account_id") or "")
    return {
        "check_id": check_id,
        "observed": observed(check_id, data),
        "has_data": bool(data),
        "full": json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) if data else "",
        "expected": row.get("title") or "",
        "commands": "\n".join(commands),
        "recorded_at": record.get("collected_at") if record else None,
        "prowler_version": scan.get("prowler_version") or "",
    }
