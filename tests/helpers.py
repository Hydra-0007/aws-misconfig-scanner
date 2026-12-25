"""Shared test helpers. This is a module (not conftest) so spawned scan processes can import it."""

from __future__ import annotations

import json
import os
import re
import time
from typing import Any

from awsscan.db import Database

FAKE_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
FAKE_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"


def make_check(check_id: str, title: str, service: str, severity: str, **overrides: Any) -> dict[str, Any]:
    check = {
        "check_id": check_id,
        "title": title,
        "service": service,
        "severity": severity,
        "resource_type": "AwsResource",
        "description": f"**{title}** is checked. Placeholder `<BUCKET_NAME>` stays literal.",
        "risk": "- Data exposure\n- Account takeover",
        "recommendation": "Apply **least privilege**.",
        "recommendation_url": "https://hub.prowler.com/check/" + check_id,
        "remediation_cli": f"aws {service} fix --id <RESOURCE_ID>",
        "remediation_console": "1. Open the console\n2. Fix it\n   - carefully",
        "remediation_terraform": "",
        "remediation_cloudformation": "",
        "additional_urls": json.dumps(["https://docs.aws.amazon.com/"]),
        "categories": json.dumps(["internet-exposed"]),
        "compliance": json.dumps({"CIS-3.0": ["5.2"], "PCI-4.0": ["1.3.1"]}),
    }
    check.update(overrides)
    return check


def make_finding(check: dict[str, Any], resource: str, status: str = "FAIL", region: str = "us-east-1",
                 muted: int = 0, details: str | None = None, name: str | None = None) -> dict[str, Any]:
    return {
        "check_id": check["check_id"],
        "uid": f"prowler-aws-{check['check_id']}-123456789012-{region}-{resource}",
        "status": status,
        "muted": muted,
        "severity": check["severity"],
        "service": check["service"],
        "region": region,
        "resource_uid": f"arn:aws:{check['service']}:{region}:123456789012:{resource}",
        "resource_name": name if name is not None else resource,
        "status_extended": details if details is not None else f"{resource} has a problem.",
    }


def seed_scan(db: Database, checks: list[dict[str, Any]], findings: list[dict[str, Any]],
              status: str = "completed", regions: list[str] | None = None,
              evidence: list[tuple[str, str]] | None = None, pt_mode: bool = False) -> int:
    scan_id = db.create_scan(account_id="123456789012", caller_arn="arn:aws:iam::123456789012:user/auditor",
                             regions=regions or [], demo=False, pt_mode=pt_mode)
    db.mark_running(scan_id, pid=os.getpid(), prowler_version="5.55.0", checks_total=len(checks))
    db.save_progress(scan_id, checks=checks, findings=findings, evidence=evidence or [], progress=50,
                     checks_done=len(checks))
    if status != "running":
        db.finish_scan(scan_id, status)
    return scan_id


def sleep_forever(request: Any) -> None:
    """Stand-in for a scan process, used to test cancelling."""
    db = Database(request.db_path)
    db.mark_running(request.scan_id, pid=os.getpid(), prowler_version="test", checks_total=1)
    while True:
        time.sleep(0.2)


def csrf_token(client: Any) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', client.get("/scans/new").text)
    assert match, "CSRF token missing from the form"
    return match.group(1)


def confirm_token(html: str) -> str:
    match = re.search(r'name="token" value="([^"]+)"', html)
    assert match, "confirmation token missing"
    return match.group(1)


def wait_for(condition: Any, timeout: float = 30, interval: float = 0.2) -> Any:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = condition()
        if value:
            return value
        time.sleep(interval)
    raise AssertionError("Timed out waiting for condition")
