"""Level 1 attack-path analysis (read-only).

All three analyses read the account's IAM configuration with one call,
``iam:GetAccountAuthorizationDetails`` (a read-only call already in the
SecurityAudit policy), and only reason about data the scanner is allowed to read.
Nothing is changed and nothing is actually exploited; each result is a *possible*
path that still needs a human to confirm.

1. Privilege escalation: users or roles that could raise their own privileges,
   using Prowler's own catalogue of techniques (so it tracks the pinned version).
2. Role assumption chains: a limited principal that can reach a privileged role by
   assuming one or more roles (``sts:AssumeRole`` plus the role's trust policy).
3. Blast radius: roles used by compute (EC2 instance profiles, or trusted by a
   service such as Lambda) that hold dangerous permissions, so compromising a
   workload that uses them is costly.

Known limitations of this first version (some noted in Prowler's own code):
resource scoping on most actions, IAM conditions, permissions boundaries and SCPs
are not evaluated; role chains ignore trust conditions (for example ExternalId) and
only follow AWS principals inside the account. So a path can be a false positive.
"""

from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote

# IAM is a global service, so any region works for the one API call.
IAM_REGION = "us-east-1"
# Service-linked roles are controlled by AWS, not by an attacker, so skip them.
_SERVICE_LINKED_PATH = "/aws-service-role/"
_MAX_PRINCIPALS = 5000
_ASSUME_ROLE = "sts:assumerole"

# Compute service principals whose roles are "workload roles" for blast radius.
_COMPUTE_SERVICES = {
    "ec2.amazonaws.com": "EC2",
    "lambda.amazonaws.com": "Lambda",
    "ecs-tasks.amazonaws.com": "ECS tasks",
    "eks.amazonaws.com": "EKS",
    "glue.amazonaws.com": "Glue",
    "sagemaker.amazonaws.com": "SageMaker",
    "codebuild.amazonaws.com": "CodeBuild",
    "batch.amazonaws.com": "Batch",
}
# Dangerous "full service" access on a workload role (service -> plain-language label).
_SENSITIVE_FULL = (
    ("s3", "Read and write all S3 data"),
    ("dynamodb", "Full DynamoDB access"),
    ("secretsmanager", "Full Secrets Manager access"),
    ("kms", "Full KMS key access"),
    ("rds", "Full RDS access"),
    ("ssm", "Full SSM access"),
)
# Dangerous individual actions (lower-case) -> label. Service -> skip if full access already noted.
_SENSITIVE_ACTIONS = (
    ("secretsmanager:getsecretvalue", "Read Secrets Manager secret values"),
    ("kms:decrypt", "Decrypt data with KMS keys"),
    ("ssm:getparameter", "Read SSM parameters"),
    ("ssm:getparameters", "Read SSM parameters"),
    ("ssm:getparametersbypath", "Read SSM parameters"),
)


def _row(kind: str, ptype: str, pname: str, parn: str, severity: str, methods: list[str],
         actions: list[str], via: list[str], detail: str, data: dict[str, Any]) -> dict[str, Any]:
    return {
        "kind": kind,
        "principal_type": ptype,
        "principal_name": pname,
        "principal_arn": parn,
        "severity": severity,
        "methods": json.dumps(methods),
        "actions": json.dumps(actions),
        "via": json.dumps(via),
        "detail": detail,
        "data": json.dumps(data),
    }


@dataclass
class PrivEscPath:
    """One principal that could raise its privileges, and why."""

    principal_type: str  # "user" or "role"
    principal_name: str
    principal_arn: str
    severity: str  # "critical" or "high"
    methods: list[str] = field(default_factory=list)  # matched technique names
    actions: list[str] = field(default_factory=list)  # the enabling IAM actions
    via: list[str] = field(default_factory=list)  # where the permissions come from
    detail: str = ""
    full_admin: bool = False  # already has Action "*" (not an escalation, the destination)

    def to_row(self) -> dict[str, Any]:
        return _row("privesc", self.principal_type, self.principal_name, self.principal_arn,
                    self.severity, self.methods, self.actions, self.via, self.detail, {})


@dataclass
class RoleChain:
    """A limited principal that can reach a privileged role by assuming roles."""

    source_type: str
    source_name: str
    source_arn: str
    severity: str
    hops: list[dict[str, str]]  # ordered roles, each {"name", "arn", "trust"}
    target_name: str
    target_arn: str
    detail: str = ""

    def to_row(self) -> dict[str, Any]:
        data = {"hops": self.hops, "target": {"name": self.target_name, "arn": self.target_arn}}
        return _row("role_chain", self.source_type, self.source_name, self.source_arn,
                    self.severity, [], [], [], self.detail, data)


@dataclass
class BlastRadius:
    """A compute role whose compromise would be costly."""

    role_name: str
    role_arn: str
    severity: str
    used_by: list[str]
    capabilities: list[str]
    detail: str = ""

    def to_row(self) -> dict[str, Any]:
        data = {"used_by": self.used_by, "capabilities": self.capabilities}
        return _row("blast_radius", "role", self.role_name, self.role_arn,
                    self.severity, [], [], [], self.detail, data)


def collect_authorization_details(iam_client: Any) -> dict[str, list[dict[str, Any]]]:
    """Read the whole IAM configuration in one paginated, read-only call."""
    auth: dict[str, list[dict[str, Any]]] = {
        "UserDetailList": [],
        "GroupDetailList": [],
        "RoleDetailList": [],
        "Policies": [],
    }
    paginator = iam_client.get_paginator("get_account_authorization_details")
    for page in paginator.paginate():
        for key in auth:
            auth[key].extend(page.get(key, []))
    return auth


def analyze(iam_client: Any) -> list[dict[str, Any]]:
    """Collect IAM data once and return every attack path as database rows."""
    auth = collect_authorization_details(iam_client)
    privesc = find_privilege_escalation_paths(auth)
    rows = [path.to_row() for path in privesc]
    rows += [chain.to_row() for chain in find_role_assumption_chains(auth, privesc)]
    rows += [blast.to_row() for blast in find_blast_radius(auth, privesc)]
    return rows


# -------------------------------------------------------------- privilege escalation


def find_privilege_escalation_paths(auth: dict[str, list[dict[str, Any]]]) -> list[PrivEscPath]:
    """Pure analysis of collected IAM data. No AWS calls, no changes."""
    managed = _managed_policy_documents(auth.get("Policies", []))
    groups = {g.get("GroupName", ""): g for g in auth.get("GroupDetailList", [])}

    paths: list[PrivEscPath] = []
    for user in auth.get("UserDetailList", [])[:_MAX_PRINCIPALS]:
        statements, sources = _user_permissions(user, groups, managed)
        path = _evaluate("user", user.get("UserName", ""), user.get("Arn", ""), statements, sources)
        if path:
            paths.append(path)
    for role in _real_roles(auth):
        statements, sources = _role_permissions(role, managed)
        path = _evaluate("role", role.get("RoleName", ""), role.get("Arn", ""), statements, sources)
        if path:
            paths.append(path)

    paths.sort(key=_severity_key)
    return paths


def _evaluate(principal_type: str, name: str, arn: str, statements: list[dict[str, Any]],
              sources: list[str]) -> PrivEscPath | None:
    if not statements:
        return None
    from prowler.providers.aws.services.iam.lib.policy import check_full_service_access, get_effective_actions

    policy = {"Version": "2012-10-17", "Statement": statements}
    via = list(dict.fromkeys(sources))  # keep order, drop duplicates

    if check_full_service_access("*", policy):
        return PrivEscPath(
            principal_type, name, arn, "critical", methods=[], actions=["*"], via=via,
            detail='Already has full administrative access (Action "*" on all resources).',
            full_admin=True,
        )
    if check_full_service_access("iam", policy):
        return PrivEscPath(
            principal_type, name, arn, "critical", methods=["OverPermissiveIAM"], actions=["iam:*"],
            via=via, detail="Has full IAM access (iam:*), so it can grant itself any permission.",
        )

    effective = get_effective_actions(policy)
    matched = _matched_methods(effective)
    if not matched:
        return None
    methods = [key for key, _ in matched]
    actions = sorted({action for _, required in matched for action in required})
    severity = "critical" if any(_is_admin_granting(required) for _, required in matched) else "high"
    return PrivEscPath(principal_type, name, arn, severity, methods=methods, actions=actions, via=via)


def _matched_methods(effective_actions: set[str]) -> list[tuple[str, set[str]]]:
    """Techniques whose required actions are all present, mirroring Prowler's own check."""
    from py_iam_expand.actions import InvalidActionPatternError, expand_actions
    from prowler.providers.aws.services.iam.lib.privilege_escalation import (
        privilege_escalation_policies_combination,
    )

    matched: list[tuple[str, set[str]]] = []
    for combo_key, required_patterns in privilege_escalation_policies_combination.items():
        expanded: set[str] = set()
        try:
            for pattern in required_patterns:
                expanded.update(expand_actions(pattern))
        except InvalidActionPatternError:
            continue
        if expanded and expanded.issubset(effective_actions):
            matched.append((combo_key, set(required_patterns)))
    return matched


def _is_admin_granting(required_actions: set[str]) -> bool:
    """IAM-only techniques grant arbitrary permissions directly, so rank them critical.

    Techniques that also need another service (for example PassRole plus Lambda) depend
    on an existing privileged resource, so they are ranked high.
    """
    return all(action.split(":", 1)[0].lower() == "iam" for action in required_actions)


# ------------------------------------------------------------- role assumption chains


def find_role_assumption_chains(auth: dict[str, list[dict[str, Any]]],
                                privesc: list[PrivEscPath] | None = None) -> list[RoleChain]:
    """Principals that can reach a privileged role by assuming one or more roles."""
    if privesc is None:
        privesc = find_privilege_escalation_paths(auth)
    managed = _managed_policy_documents(auth.get("Policies", []))
    groups = {g.get("GroupName", ""): g for g in auth.get("GroupDetailList", [])}
    roles = {r.get("Arn", ""): r for r in _real_roles(auth)}
    account = _account_id(auth)

    # Which roles are worth reaching, and how severe, from the privilege-escalation pass.
    target_severity = {p.principal_arn: p.severity for p in privesc if p.principal_type == "role"}
    # A principal that is already privileged is not an interesting starting point: the chain
    # is only news when a limited principal can reach something powerful.
    skip_as_source = {p.principal_arn for p in privesc}

    # Who can assume which roles: principal ARN -> set of role ARNs.
    principals: dict[str, tuple[str, str, list[dict[str, Any]]]] = {}
    for user in auth.get("UserDetailList", [])[:_MAX_PRINCIPALS]:
        statements, _ = _user_permissions(user, groups, managed)
        principals[user.get("Arn", "")] = ("user", user.get("UserName", ""), statements)
    for arn, role in roles.items():
        statements, _ = _role_permissions(role, managed)
        principals[arn] = ("role", role.get("RoleName", ""), statements)

    # Parse each role's trust policy once, not once per (principal, role) pair.
    trusted_by = {arn: _trusted_principals(role)[0] for arn, role in roles.items()}

    adjacency: dict[str, set[str]] = {}
    for arn, (_ptype, _pname, statements) in principals.items():
        targets = _assume_targets(statements)
        reachable = set()
        for role_arn in roles:
            if role_arn == arn:
                continue
            if _target_matches(targets, role_arn) and _trust_match(trusted_by[role_arn], arn, account)[0]:
                reachable.add(role_arn)
        adjacency[arn] = reachable

    chains: list[RoleChain] = []
    for arn, (ptype, pname, _statements) in principals.items():
        if arn in skip_as_source:  # already privileged; the chain FROM it is not the story
            continue
        route = _shortest_route(adjacency, arn, set(target_severity))
        if not route:
            continue
        hops, previous = [], arn
        for role_arn in route:
            hops.append({
                "name": roles[role_arn].get("RoleName", ""),
                "arn": role_arn,
                "trust": _trust_match(trusted_by[role_arn], previous, account)[1],
            })
            previous = role_arn
        target_arn = route[-1]
        target_name = roles[target_arn].get("RoleName", "")
        step = "role" if len(route) == 1 else "roles"
        chains.append(RoleChain(
            source_type=ptype, source_name=pname, source_arn=arn,
            severity=target_severity[target_arn], hops=hops,
            target_name=target_name, target_arn=target_arn,
            detail=(f"Can reach the privileged role {target_name} by assuming "
                    f"{len(route)} {step}: " + " \u2192 ".join(h["name"] for h in hops) + "."),
        ))

    chains.sort(key=_severity_key)
    return chains


def _assume_targets(statements: list[dict[str, Any]]) -> Any:
    """Role ARNs a principal may assume (identity side). Returns True for "any role"."""
    patterns: set[str] = set()
    for statement in statements:
        if not _is_allow(statement):
            continue
        if not _actions_include(statement.get("Action"), _ASSUME_ROLE):
            continue
        for resource in _as_list(statement.get("Resource")):
            if resource == "*":
                return True
            patterns.add(resource)
    return patterns


def _target_matches(targets: Any, role_arn: str) -> bool:
    if targets is True:
        return True
    return any(fnmatch.fnmatchcase(role_arn, pattern) for pattern in targets)


def _trust_match(aws_principals: set[str], principal_arn: str, account: str) -> tuple[bool, str]:
    """Whether a trust policy's AWS principals let principal_arn assume the role, and a reason."""
    if "*" in aws_principals:
        return True, "trusts any principal (*)"
    if account and (f"arn:aws:iam::{account}:root" in aws_principals or account in aws_principals):
        return True, "trusts the whole account"
    if principal_arn in aws_principals:
        return True, f"trusts {principal_arn.rsplit('/', 1)[-1]}"
    return False, ""


def _trusted_principals(role: dict[str, Any]) -> tuple[set[str], set[str]]:
    """AWS principal ARNs/accounts and service principals allowed by the trust policy."""
    aws_principals: set[str] = set()
    services: set[str] = set()
    for statement in _statements(role.get("AssumeRolePolicyDocument")):
        if not _is_allow(statement) or not _actions_include(statement.get("Action"), _ASSUME_ROLE):
            continue
        principal = statement.get("Principal")
        if principal == "*":
            aws_principals.add("*")
            continue
        if not isinstance(principal, dict):
            continue
        aws_principals.update(_as_list(principal.get("AWS")))
        services.update(_as_list(principal.get("Service")))
    return aws_principals, services


def _shortest_route(adjacency: dict[str, set[str]], source: str, targets: set[str]) -> list[str] | None:
    """Breadth-first search for the shortest chain of roles from source to any target."""
    queue: list[tuple[str, list[str]]] = [(source, [])]
    visited = {source}
    while queue:
        node, route = queue.pop(0)
        for nxt in sorted(adjacency.get(node, ())):
            if nxt in visited:
                continue
            extended = route + [nxt]
            if nxt in targets:
                return extended
            visited.add(nxt)
            queue.append((nxt, extended))
    return None


# -------------------------------------------------------------------- blast radius


def find_blast_radius(auth: dict[str, list[dict[str, Any]]],
                      privesc: list[PrivEscPath] | None = None) -> list[BlastRadius]:
    """Compute roles (EC2/Lambda/etc.) that hold dangerous permissions."""
    if privesc is None:
        privesc = find_privilege_escalation_paths(auth)
    managed = _managed_policy_documents(auth.get("Policies", []))
    privesc_by_arn = {p.principal_arn: p for p in privesc if p.principal_type == "role"}

    results: list[BlastRadius] = []
    for role in _real_roles(auth):
        used_by = _workload_usage(role)
        if not used_by:
            continue
        statements, _ = _role_permissions(role, managed)
        if not statements:
            continue
        severity, capabilities = _role_capabilities(statements, privesc_by_arn.get(role.get("Arn", "")))
        if not capabilities:
            continue
        name = role.get("RoleName", "")
        results.append(BlastRadius(
            role_name=name, role_arn=role.get("Arn", ""), severity=severity,
            used_by=used_by, capabilities=capabilities,
            detail=(f"Used by {', '.join(used_by)}. If a workload using this role is compromised, "
                    f"the attacker gains: {', '.join(capabilities)}."),
        ))

    results.sort(key=_severity_key)
    return results


def _workload_usage(role: dict[str, Any]) -> list[str]:
    usage: list[str] = []
    if role.get("InstanceProfileList"):
        usage.append("EC2 instances (instance profile)")
    _aws, services = _trusted_principals(role)
    for service in sorted(services):
        label = _COMPUTE_SERVICES.get(service.lower())
        if label:
            usage.append(f"{label} ({service})")
    return list(dict.fromkeys(usage))


def _role_capabilities(statements: list[dict[str, Any]],
                       privesc: PrivEscPath | None) -> tuple[str, list[str]]:
    from prowler.providers.aws.services.iam.lib.policy import check_full_service_access, get_effective_actions

    policy = {"Version": "2012-10-17", "Statement": statements}
    capabilities: list[str] = []
    severity = "high"
    if privesc is not None:
        severity = "critical"
        capabilities.append(
            "Full administrator access" if privesc.full_admin else "Can escalate its own privileges"
        )

    full_services: set[str] = set()
    for service, label in _SENSITIVE_FULL:
        if check_full_service_access(service, policy):
            full_services.add(service)
            capabilities.append(label)

    effective = {action.lower() for action in get_effective_actions(policy)}
    for action, label in _SENSITIVE_ACTIONS:
        if action in effective and action.split(":", 1)[0] not in full_services:
            capabilities.append(label)

    return severity, list(dict.fromkeys(capabilities))


# --------------------------------------------------------------------------- shared


def _real_roles(auth: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """Roles a person or workload could use, skipping AWS service-linked roles."""
    roles = []
    for role in auth.get("RoleDetailList", [])[:_MAX_PRINCIPALS]:
        if (role.get("Path") or "").startswith(_SERVICE_LINKED_PATH):
            continue
        roles.append(role)
    return roles


def _account_id(auth: dict[str, list[dict[str, Any]]]) -> str:
    for key in ("UserDetailList", "RoleDetailList"):
        for item in auth.get(key, []):
            parts = (item.get("Arn") or "").split(":")
            if len(parts) > 4 and parts[4]:
                return parts[4]
    return ""


def _severity_key(path: Any) -> tuple[int, str, str]:
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return (rank.get(path.severity, 9), path.principal_type if hasattr(path, "principal_type") else "",
            getattr(path, "principal_name", getattr(path, "source_name", getattr(path, "role_name", ""))))


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _is_allow(statement: dict[str, Any]) -> bool:
    effect = statement.get("Effect")
    return isinstance(effect, str) and effect.strip().lower() == "allow"


def _actions_include(actions: Any, wanted_lower: str) -> bool:
    """Whether an Action field grants a specific action (lower-case), expanding wildcards."""
    from py_iam_expand.actions import InvalidActionPatternError, expand_actions

    for pattern in _as_list(actions):
        if not isinstance(pattern, str):
            continue
        try:
            if any(action.lower() == wanted_lower for action in expand_actions(pattern)):
                return True
        except InvalidActionPatternError:
            if fnmatch.fnmatchcase(wanted_lower, pattern.lower()):
                return True
    return False


def _as_document(value: Any) -> dict[str, Any]:
    """A policy document as a dict, whether AWS returned a dict or a URL-encoded string."""
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        for candidate in (unquote(value), value):
            try:
                parsed = json.loads(candidate)
            except (ValueError, TypeError):
                continue
            if isinstance(parsed, dict):
                return parsed
    return {}


def _statements(document: Any) -> list[dict[str, Any]]:
    statement = _as_document(document).get("Statement", [])
    if isinstance(statement, dict):
        return [statement]
    return [s for s in statement if isinstance(s, dict)]


def _managed_policy_documents(policies: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Map each managed policy ARN to its default version's document."""
    documents: dict[str, dict[str, Any]] = {}
    for policy in policies:
        arn = policy.get("Arn")
        if not arn:
            continue
        default = policy.get("DefaultVersionId")
        versions = policy.get("PolicyVersionList", [])
        chosen = next((v for v in versions if v.get("VersionId") == default), None)
        chosen = chosen or next((v for v in versions if v.get("IsDefaultVersion")), None)
        if chosen:
            documents[arn] = _as_document(chosen.get("Document"))
    return documents


def _attached(managed_list: list[dict[str, Any]], managed: dict[str, dict[str, Any]],
              statements: list[dict[str, Any]], sources: list[str], label: str) -> None:
    for attached in managed_list:
        arn = attached.get("PolicyArn")
        name = attached.get("PolicyName") or arn or "?"
        document = managed.get(arn or "")
        if document is not None:
            statements.extend(_statements(document))
            sources.append(f"{label}managed policy {name}")


def _inline(policy_list: list[dict[str, Any]], statements: list[dict[str, Any]],
            sources: list[str], label: str) -> None:
    for policy in policy_list:
        statements.extend(_statements(policy.get("PolicyDocument")))
        sources.append(f"{label}inline policy {policy.get('PolicyName') or '?'}")


def _user_permissions(user: dict[str, Any], groups: dict[str, dict[str, Any]],
                      managed: dict[str, dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
    statements: list[dict[str, Any]] = []
    sources: list[str] = []
    _inline(user.get("UserPolicyList", []), statements, sources, "")
    _attached(user.get("AttachedManagedPolicies", []), managed, statements, sources, "")
    for group_name in user.get("GroupList", []):
        group = groups.get(group_name)
        if not group:
            continue
        label = f"group {group_name}: "
        _inline(group.get("GroupPolicyList", []), statements, sources, label)
        _attached(group.get("AttachedManagedPolicies", []), managed, statements, sources, label)
    return statements, sources


def _role_permissions(role: dict[str, Any],
                      managed: dict[str, dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
    statements: list[dict[str, Any]] = []
    sources: list[str] = []
    _inline(role.get("RolePolicyList", []), statements, sources, "")
    _attached(role.get("AttachedManagedPolicies", []), managed, statements, sources, "")
    return statements, sources
