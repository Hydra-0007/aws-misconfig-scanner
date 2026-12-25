"""Runs Prowler scans in a separate process and stores the results.

Each scan runs in a fresh child process:
- Prowler keeps global state, so a fresh process gives every scan a clean start.
- The keys reach the child through a private pipe, not the command line or a file.
- When the scan ends, the process exits and the keys are gone with it.
"""

from __future__ import annotations

import json
import logging
import multiprocessing
import os
import re
import signal
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from awsscan import attackpath, evidence
from awsscan.credentials import AwsKeys, Identity
from awsscan.db import Database

log = logging.getLogger("awsscan")

# Demo mode scans a simulated account, so it keeps the scan small and fast.
DEMO_REGIONS = ["eu-west-1", "us-east-1"]
DEMO_SERVICES = [
    "accessanalyzer", "cloudtrail", "ec2", "guardduty", "iam", "kms", "rds", "s3", "vpc",
]
# The simulated account ships hundreds of built-in unencrypted snapshots,
# which would bury the interesting demo findings.
DEMO_EXCLUDED_CHECKS = ["ec2_ebs_snapshots_encrypted"]

_PERMISSION_ERROR = re.compile(
    r"AccessDenied|UnauthorizedOperation|AuthorizationError|AuthFailure|not authorized|"
    r"UnrecognizedClient|InvalidClientTokenId|OptInRequired|SubscriptionRequired",
    re.IGNORECASE,
)
# Temporary keys (for example from SSO) stop working when their session ends.
_EXPIRED_KEYS = re.compile(r"ExpiredToken|security token included in the request is expired", re.IGNORECASE)
KEYS_EXPIRED_MESSAGE = (
    "Your temporary AWS keys expired during the scan, so the scan was stopped. The results found "
    "before that are kept, but they are incomplete. Get fresh keys and scan again. If this keeps "
    "happening, ask your AWS admin for a longer session duration, or scan fewer regions."
)
_MAX_PROBLEMS = 2000


class ScanAlreadyRunning(RuntimeError):
    pass


@dataclass
class ScanRequest:
    """Everything the scan process needs. Sent to it over a private pipe."""

    db_path: str
    scan_id: int
    access_key_id: str = field(repr=False)
    secret_access_key: str = field(repr=False)
    session_token: str | None = field(repr=False)
    regions: list[str]
    demo: bool = False
    pt_mode: bool = False


def redact(text: str, secrets: list[str]) -> str:
    for value in secrets:
        if value:
            text = text.replace(value, "[REDACTED]")
    return text


class _ProblemCollector(logging.Handler):
    """Collects Prowler's warnings and errors so the dashboard can show them.

    Missing permissions are the important ones: they mean some checks could not
    look at everything, so a "pass" there is not a full pass.
    """

    def __init__(self, secrets: list[str]):
        super().__init__(logging.WARNING)
        self._secrets = secrets
        self._items: list[dict[str, str]] = []
        self._lock = threading.Lock()
        self.total = 0
        self.keys_expired = False

    def emit(self, record: logging.LogRecord) -> None:
        try:
            message = record.getMessage()
        except Exception:  # noqa: BLE001 - a broken log call must not stop the scan
            message = str(record.msg)
        message = redact(message, self._secrets).strip()[:2000]
        if _EXPIRED_KEYS.search(message):
            kind = "expired"
        elif _PERMISSION_ERROR.search(message):
            kind = "permission"
        else:
            kind = "other"
        with self._lock:
            self.total += 1
            if kind == "expired":
                self.keys_expired = True
            if self.total > _MAX_PROBLEMS:
                return
            self._items.append({"kind": kind, "level": record.levelname, "source": record.module, "message": message})

    def drain(self) -> list[dict[str, str]]:
        with self._lock:
            items, self._items = self._items, []
        return items


def _value(item: Any) -> str:
    return str(getattr(item, "value", item))


def finding_rows(finding: Any) -> tuple[dict[str, Any], dict[str, Any], tuple[str, str] | None]:
    """Turn a Prowler Finding into a check row, a finding row and its evidence (hash and JSON text)."""
    meta = finding.metadata
    remediation = meta.Remediation
    severity = _value(meta.Severity).lower()
    status = _value(finding.status).upper()
    muted = bool(finding.muted) or status == "MUTED"
    if status == "MUTED":
        status = "FAIL"
    urls = [u for u in [meta.RelatedUrl, *(meta.AdditionalURLs or [])] if u]
    check = {
        "check_id": meta.CheckID,
        "title": meta.CheckTitle,
        "service": meta.ServiceName,
        "severity": severity,
        "resource_type": meta.ResourceType or "",
        "description": meta.Description or "",
        "risk": meta.Risk or "",
        "recommendation": remediation.Recommendation.Text or "",
        "recommendation_url": remediation.Recommendation.Url or "",
        "remediation_cli": remediation.Code.CLI or "",
        "remediation_console": remediation.Code.Other or "",
        "remediation_terraform": remediation.Code.Terraform or "",
        "remediation_cloudformation": remediation.Code.NativeIaC or "",
        "additional_urls": json.dumps(list(dict.fromkeys(urls))),
        "categories": json.dumps(list(meta.Categories or [])),
        "compliance": json.dumps(finding.compliance or {}),
    }
    row = {
        "check_id": meta.CheckID,
        "uid": finding.uid,
        "status": status,
        "muted": int(muted),
        "severity": severity,
        "service": meta.ServiceName,
        "region": finding.region or "",
        "resource_uid": finding.resource_uid or "",
        "resource_name": finding.resource_name or "",
        "status_extended": finding.status_extended or "",
    }
    try:
        # Masked here, in the scan process, before anything reaches the database.
        record = evidence.prepare(getattr(finding, "resource_metadata", None))
        row["evidence_hash"] = record[0] if record else ""  # "": Prowler had no configuration
    except Exception as error:  # noqa: BLE001 - evidence is extra; it must never stop a scan
        log.warning("Couldn't save the evidence for a %s result (%s).", meta.CheckID, type(error).__name__)
        record, row["evidence_hash"] = None, None
    return check, row, record


def collect_attack_paths(request: ScanRequest) -> list[dict[str, Any]]:
    """Read-only IAM privilege-escalation analysis for this scan.

    Best-effort: any failure (for example missing iam:GetAccountAuthorizationDetails)
    is logged as a scan message and never stops the scan. Uses the keys only here,
    then lets them go.
    """
    try:
        import boto3
        from botocore.config import Config

        client = boto3.client(
            "iam",
            aws_access_key_id=request.access_key_id,
            aws_secret_access_key=request.secret_access_key,
            aws_session_token=request.session_token or None,
            region_name=attackpath.IAM_REGION,
            config=Config(connect_timeout=15, read_timeout=60, retries={"max_attempts": 3, "mode": "standard"}),
        )
        return attackpath.analyze(client)
    except Exception as error:  # noqa: BLE001 - analysis is extra; it must never stop a scan
        log.warning("Couldn't analyse IAM privilege-escalation paths: %s", error)
        return []


def run_scan(request: ScanRequest) -> None:
    """Entry point of the scan process (also called directly by the tests)."""
    if multiprocessing.parent_process() is not None:
        # In the scan process: Ctrl+C in the terminal stops the dashboard,
        # which then stops this process. Ignore the signal here to avoid a
        # second traceback.
        signal.signal(signal.SIGINT, signal.SIG_IGN)

    db = Database(Path(request.db_path))
    secrets = [s for s in (request.secret_access_key, request.session_token) if s]
    collector = _ProblemCollector(secrets)
    root = logging.getLogger()  # Prowler logs through the root logger.
    previous_handlers, previous_level = root.handlers[:], root.level
    root.handlers = [collector]
    root.setLevel(logging.WARNING)

    demo_aws = None
    try:
        if request.demo:
            from awsscan.demo import start_simulated_aws

            demo_aws = start_simulated_aws(seed=True)

        from prowler.config.config import prowler_version
        from prowler.lib.scan.scan import Scan
        from prowler.providers.aws.aws_provider import AwsProvider

        provider = AwsProvider(
            aws_access_key_id=request.access_key_id,
            aws_secret_access_key=request.secret_access_key,
            aws_session_token=request.session_token or None,
            regions=set(request.regions),
        )
        # Read-only attack-path analysis while the keys are still in hand.
        # Only in penetration-testing mode; a normal scan stays pure VA.
        attack_rows = collect_attack_paths(request) if request.pt_mode else []
        # Prowler now has its own session; drop our copies of the keys.
        request.secret_access_key = ""
        request.session_token = None

        scan = Scan(
            provider,
            services=DEMO_SERVICES if request.demo else None,
            excluded_checks=DEMO_EXCLUDED_CHECKS if request.demo else None,
        )
        db.mark_running(
            request.scan_id,
            pid=os.getpid(),
            prowler_version=prowler_version,
            checks_total=len(scan.checks_to_execute),
        )

        completed: set[str] = set()
        for progress, findings in scan.scan():
            now_completed = set(scan.get_completed_checks())
            just_finished = sorted(now_completed - completed)
            completed = now_completed
            checks, rows, records = [], [], {}
            for finding in findings:
                check, row, record = finding_rows(finding)
                checks.append(check)
                rows.append(row)
                if record:
                    records[record[0]] = record[1]
            db.save_progress(
                request.scan_id,
                checks=checks,
                findings=rows,
                evidence=records.items(),
                problems=collector.drain(),
                progress=min(progress, 99.9),
                checks_done=len(completed),
                current_check=just_finished[-1] if just_finished else None,
            )
            if collector.keys_expired:
                break  # every remaining check would fail, so stop and say why
        if attack_rows:
            try:
                db.save_attack_paths(request.scan_id, attack_rows)
            except Exception as error:  # noqa: BLE001 - an extra result must not fail the scan
                log.warning("Couldn't save the attack-path results (%s).", type(error).__name__)
        db.save_progress(request.scan_id, problems=collector.drain())
        if collector.keys_expired:
            db.finish_scan(request.scan_id, "failed", error=KEYS_EXPIRED_MESSAGE)
        else:
            db.finish_scan(request.scan_id, "completed")
    except Exception as error:  # noqa: BLE001 - every failure must reach the dashboard
        message = redact(f"{type(error).__name__}: {error}", secrets)[:1000]
        if collector.keys_expired or _EXPIRED_KEYS.search(message):
            message = KEYS_EXPIRED_MESSAGE
        try:
            db.save_progress(request.scan_id, problems=collector.drain())
        finally:
            db.finish_scan(request.scan_id, "failed", error=message)
    finally:
        if demo_aws is not None:
            demo_aws.stop()
        root.handlers, root.level = previous_handlers, previous_level


class ScanManager:
    """Starts, watches and cancels scan processes for the dashboard."""

    def __init__(self, db: Database, target: Any = None):
        self.db = db
        self._target = target or run_scan  # the tests swap in a stand-in
        self._context = multiprocessing.get_context("spawn")
        self._processes: dict[int, Any] = {}
        # Why a scan process was stopped on purpose: scan id -> (status, message).
        self._stop_reasons: dict[int, tuple[str, str]] = {}
        self._lock = threading.Lock()

    def start(self, *, keys: AwsKeys, identity: Identity, regions: list[str], demo: bool,
              pt_mode: bool = False) -> int:
        with self._lock:
            if self.db.active_scan():
                raise ScanAlreadyRunning("A scan is already running.")
            scan_id = self.db.create_scan(
                account_id=identity.account_id, caller_arn=identity.arn, regions=regions, demo=demo,
                pt_mode=pt_mode,
            )
            request = ScanRequest(
                db_path=str(self.db.path),
                scan_id=scan_id,
                access_key_id=keys.access_key_id,
                secret_access_key=keys.secret_access_key,
                session_token=keys.session_token,
                regions=list(regions),
                demo=demo,
                pt_mode=pt_mode,
            )
            process = self._context.Process(
                target=self._target, args=(request,), name=f"awsscan-scan-{scan_id}"
            )
            try:
                process.start()
            except Exception as error:  # noqa: BLE001
                self.db.finish_scan(scan_id, "failed", error=f"Couldn't start the scan: {error}")
                raise
            finally:
                del request
            self._processes[scan_id] = process
        threading.Thread(target=self._watch, args=(scan_id, process), daemon=True).start()
        log.info("Started scan %s for account %s", scan_id, identity.account_id)
        return scan_id

    def _watch(self, scan_id: int, process: Any) -> None:
        process.join()
        with self._lock:
            self._processes.pop(scan_id, None)
            status, message = self._stop_reasons.pop(
                scan_id,
                ("failed", f"The scan process stopped unexpectedly (exit code {process.exitcode})."),
            )
        # finish_scan only changes scans that are still marked as running, so a
        # scan that saved its own result keeps it.
        self.db.finish_scan(scan_id, status, error=message)

    def _stop(self, scan_id: int, status: str, message: str) -> Any:
        with self._lock:
            process = self._processes.get(scan_id)
            if process is not None:
                self._stop_reasons[scan_id] = (status, message)
        if process is not None:
            process.terminate()
        return process

    def cancel(self, scan_id: int) -> bool:
        return self._stop(scan_id, "cancelled", "You cancelled this scan.") is not None

    def is_running(self, scan_id: int) -> bool:
        with self._lock:
            return scan_id in self._processes

    def shutdown(self) -> None:
        with self._lock:
            scan_ids = list(self._processes)
        message = "The dashboard was stopped while this scan was running."
        for scan_id in scan_ids:
            process = self._stop(scan_id, "interrupted", message)
            if process is not None:
                process.join(timeout=10)
            # The watcher thread may not get to run before the program exits.
            self.db.finish_scan(scan_id, "interrupted", error=message)
