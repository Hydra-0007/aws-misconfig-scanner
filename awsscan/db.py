"""SQLite storage for scans, check details, findings, evidence and scan problems.

AWS keys are never written here. The database only holds what the scan found.
Evidence is the resource configuration Prowler read, masked before it is saved
(see evidence.py). Each distinct configuration is saved once per scan.
"""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

from awsscan.issue_titles import check_ids_matching, issue_title

SEVERITIES = ("critical", "high", "medium", "low", "informational")
ACTIVE_STATUSES = ("queued", "running")

# Result filters used by the dashboard. "failed" means a real, unmuted failure.
STATUS_FILTERS = {
    "failed": "f.status = 'FAIL' AND f.muted = 0",
    "passed": "f.status = 'PASS' AND f.muted = 0",
    "manual": "f.status = 'MANUAL' AND f.muted = 0",
    "muted": "f.muted = 1",
    "all": "1 = 1",
}

_FAILED = STATUS_FILTERS["failed"]
_SEVERITY_RANK = (
    "CASE {col} WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 "
    "WHEN 'low' THEN 3 ELSE 4 END"
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    status TEXT NOT NULL,
    progress REAL NOT NULL DEFAULT 0,
    checks_total INTEGER NOT NULL DEFAULT 0,
    checks_done INTEGER NOT NULL DEFAULT 0,
    current_check TEXT,
    account_id TEXT NOT NULL,
    caller_arn TEXT NOT NULL,
    regions TEXT NOT NULL DEFAULT '[]',
    demo INTEGER NOT NULL DEFAULT 0,
    pt_mode INTEGER NOT NULL DEFAULT 0,
    prowler_version TEXT,
    error TEXT,
    pid INTEGER
);
CREATE TABLE IF NOT EXISTS checks (
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    check_id TEXT NOT NULL,
    title TEXT NOT NULL,
    service TEXT NOT NULL,
    severity TEXT NOT NULL,
    resource_type TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    risk TEXT NOT NULL DEFAULT '',
    recommendation TEXT NOT NULL DEFAULT '',
    recommendation_url TEXT NOT NULL DEFAULT '',
    remediation_cli TEXT NOT NULL DEFAULT '',
    remediation_console TEXT NOT NULL DEFAULT '',
    remediation_terraform TEXT NOT NULL DEFAULT '',
    remediation_cloudformation TEXT NOT NULL DEFAULT '',
    additional_urls TEXT NOT NULL DEFAULT '[]',
    categories TEXT NOT NULL DEFAULT '[]',
    compliance TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (scan_id, check_id)
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    check_id TEXT NOT NULL,
    uid TEXT NOT NULL,
    status TEXT NOT NULL,
    muted INTEGER NOT NULL DEFAULT 0,
    severity TEXT NOT NULL,
    service TEXT NOT NULL,
    region TEXT NOT NULL DEFAULT '',
    resource_uid TEXT NOT NULL DEFAULT '',
    resource_name TEXT NOT NULL DEFAULT '',
    status_extended TEXT NOT NULL DEFAULT '',
    -- NULL: saved by an older version, without evidence. '': Prowler had no configuration.
    evidence_hash TEXT
);
CREATE INDEX IF NOT EXISTS idx_findings_scan_status ON findings (scan_id, status, muted);
CREATE INDEX IF NOT EXISTS idx_findings_scan_check ON findings (scan_id, check_id);
CREATE TABLE IF NOT EXISTS evidence (
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    hash TEXT NOT NULL,
    data TEXT NOT NULL,
    collected_at TEXT NOT NULL,
    PRIMARY KEY (scan_id, hash)
);
CREATE TABLE IF NOT EXISTS scan_problems (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    level TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_problems_scan ON scan_problems (scan_id, kind);
CREATE TABLE IF NOT EXISTS attack_paths (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    principal_type TEXT NOT NULL,
    principal_name TEXT NOT NULL,
    principal_arn TEXT NOT NULL,
    severity TEXT NOT NULL,
    methods TEXT NOT NULL DEFAULT '[]',
    actions TEXT NOT NULL DEFAULT '[]',
    via TEXT NOT NULL DEFAULT '[]',
    detail TEXT NOT NULL DEFAULT '',
    data TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_attack_paths_scan ON attack_paths (scan_id, kind);
CREATE TABLE IF NOT EXISTS validations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    target TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'high',
    status TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_validations_scan ON validations (scan_id);
"""

VALIDATION_COLUMNS = ("kind", "target", "severity", "status", "detail")

ATTACK_PATH_COLUMNS = (
    "kind", "principal_type", "principal_name", "principal_arn", "severity", "methods", "actions",
    "via", "detail", "data",
)

CHECK_COLUMNS = (
    "check_id", "title", "service", "severity", "resource_type", "description", "risk",
    "recommendation", "recommendation_url", "remediation_cli", "remediation_console",
    "remediation_terraform", "remediation_cloudformation", "additional_urls", "categories",
    "compliance",
)
FINDING_COLUMNS = (
    "check_id", "uid", "status", "muted", "severity", "service", "region", "resource_uid",
    "resource_name", "status_extended",
)


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _like(text: str) -> str:
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def _with_issue_title(row: dict[str, Any]) -> dict[str, Any]:
    """Add the problem heading next to Prowler's safe-setting title."""
    row["issue_title"] = issue_title(row["check_id"], row.get("title") or row["check_id"])
    return row


def _heading_search(q: str, column: str) -> tuple[str, list[Any]]:
    """SQL that also matches checks whose problem heading contains the search text."""
    ids = check_ids_matching(q)
    if not ids:
        return "", []
    return f" OR {column} IN ({', '.join('?' for _ in ids)})", ids


def _scan_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    scan = dict(row)
    scan["regions"] = json.loads(scan.get("regions") or "[]")
    scan["demo"] = bool(scan.get("demo"))
    scan["pt_mode"] = bool(scan.get("pt_mode"))
    return scan


class Database:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        _restrict(self.path.parent, 0o700)
        with self.connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(SCHEMA)
            _upgrade(conn)
        _restrict(self.path, 0o600)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    # ------------------------------------------------------------------ scans

    def create_scan(self, *, account_id: str, caller_arn: str, regions: list[str], demo: bool,
                    pt_mode: bool = False) -> int:
        with self.connect() as conn:
            cur = conn.execute(
                "INSERT INTO scans (created_at, status, account_id, caller_arn, regions, demo, pt_mode) "
                "VALUES (?, 'queued', ?, ?, ?, ?, ?)",
                (utcnow(), account_id, caller_arn, json.dumps(sorted(regions)), int(demo), int(pt_mode)),
            )
            return int(cur.lastrowid)

    def mark_running(self, scan_id: int, *, pid: int, prowler_version: str, checks_total: int) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE scans SET status = 'running', started_at = ?, pid = ?, prowler_version = ?, "
                "checks_total = ? WHERE id = ? AND status IN ('queued', 'running')",
                (utcnow(), pid, prowler_version, checks_total, scan_id),
            )

    def finish_scan(self, scan_id: int, status: str, error: str | None = None) -> bool:
        """Set the final status. Does nothing if the scan already finished."""
        with self.connect() as conn:
            cur = conn.execute(
                "UPDATE scans SET status = ?, error = ?, finished_at = ?, "
                "progress = CASE WHEN ? = 'completed' THEN 100 ELSE progress END "
                "WHERE id = ? AND status IN ('queued', 'running')",
                (status, error, utcnow(), status, scan_id),
            )
            return cur.rowcount > 0

    def mark_interrupted(self, message: str) -> int:
        """Mark scans left running by a previous dashboard session."""
        with self.connect() as conn:
            cur = conn.execute(
                "UPDATE scans SET status = 'interrupted', error = ?, finished_at = ? "
                "WHERE status IN ('queued', 'running')",
                (message, utcnow()),
            )
            return cur.rowcount

    def get_scan(self, scan_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return _scan_dict(row)

    def active_scan(self) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM scans WHERE status IN ('queued', 'running') ORDER BY id DESC LIMIT 1"
            ).fetchone()
        return _scan_dict(row)

    def latest_completed_scan(self) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM scans WHERE status = 'completed' ORDER BY id DESC LIMIT 1"
            ).fetchone()
        return _scan_dict(row)

    def previous_completed_scan(self, scan: dict[str, Any]) -> dict[str, Any] | None:
        """The last completed scan before this one, for the same account and regions."""
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM scans WHERE status = 'completed' AND id < ? AND account_id = ? "
                "AND regions = ? AND demo = ? ORDER BY id DESC LIMIT 1",
                (scan["id"], scan["account_id"], json.dumps(sorted(scan["regions"])), int(scan["demo"])),
            ).fetchone()
        return _scan_dict(row)

    def list_scans(self, limit: int = 200) -> list[dict[str, Any]]:
        sums = ", ".join(
            f"SUM(CASE WHEN f.severity = '{sev}' THEN 1 ELSE 0 END) AS failed_{sev}"
            for sev in SEVERITIES
        )
        with self.connect() as conn:
            rows = conn.execute(
                f"SELECT s.*, COUNT(f.id) AS failed, {sums} FROM scans s "
                f"LEFT JOIN findings f ON f.scan_id = s.id AND f.status = 'FAIL' AND f.muted = 0 "
                f"GROUP BY s.id ORDER BY s.id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [_scan_dict(r) for r in rows]

    def delete_scan(self, scan_id: int) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))

    # ------------------------------------------------------- worker writes

    def save_progress(
        self,
        scan_id: int,
        *,
        checks: Iterable[dict[str, Any]] = (),
        findings: Iterable[dict[str, Any]] = (),
        problems: Iterable[dict[str, Any]] = (),
        evidence: Iterable[tuple[str, str]] = (),
        progress: float | None = None,
        checks_done: int | None = None,
        current_check: str | None = None,
    ) -> None:
        """Store one batch of scan output in a single transaction.

        evidence: (hash, JSON text) pairs from evidence.prepare(). Findings point
        to them with their evidence_hash.
        """
        with self.connect() as conn:
            check_rows = [tuple(c[col] for col in CHECK_COLUMNS) for c in checks]
            if check_rows:
                conn.executemany(
                    f"INSERT OR IGNORE INTO checks (scan_id, {', '.join(CHECK_COLUMNS)}) "
                    f"VALUES (?, {', '.join('?' for _ in CHECK_COLUMNS)})",
                    [(scan_id, *row) for row in check_rows],
                )
            finding_rows = [(*(f[col] for col in FINDING_COLUMNS), f.get("evidence_hash")) for f in findings]
            if finding_rows:
                conn.executemany(
                    f"INSERT INTO findings (scan_id, {', '.join(FINDING_COLUMNS)}, evidence_hash) "
                    f"VALUES (?, {', '.join('?' for _ in FINDING_COLUMNS)}, ?)",
                    [(scan_id, *row) for row in finding_rows],
                )
            evidence_rows = [(scan_id, digest, text, utcnow()) for digest, text in evidence]
            if evidence_rows:
                conn.executemany(
                    "INSERT OR IGNORE INTO evidence (scan_id, hash, data, collected_at) VALUES (?, ?, ?, ?)",
                    evidence_rows,
                )
            problem_rows = [(scan_id, p["kind"], p["level"], p["source"], p["message"]) for p in problems]
            if problem_rows:
                conn.executemany(
                    "INSERT INTO scan_problems (scan_id, kind, level, source, message) VALUES (?, ?, ?, ?, ?)",
                    problem_rows,
                )
            if progress is not None:
                conn.execute(
                    "UPDATE scans SET progress = ?, checks_done = COALESCE(?, checks_done), "
                    "current_check = COALESCE(?, current_check) WHERE id = ?",
                    (round(progress, 1), checks_done, current_check, scan_id),
                )

    # ------------------------------------------------------------ summaries

    def summary(self, scan_id: int) -> dict[str, Any]:
        """Counts used by the overview page, scan page and report."""
        with self.connect() as conn:
            counts = conn.execute(
                "SELECT "
                "SUM(CASE WHEN status = 'PASS' AND muted = 0 THEN 1 ELSE 0 END) AS passed, "
                "SUM(CASE WHEN status = 'FAIL' AND muted = 0 THEN 1 ELSE 0 END) AS failed, "
                "SUM(CASE WHEN status = 'MANUAL' AND muted = 0 THEN 1 ELSE 0 END) AS manual, "
                "SUM(CASE WHEN muted = 1 THEN 1 ELSE 0 END) AS muted, "
                "COUNT(*) AS total, COUNT(DISTINCT region) AS regions "
                "FROM findings WHERE scan_id = ?",
                (scan_id,),
            ).fetchone()
            by_severity = {sev: {"findings": 0, "checks": 0} for sev in SEVERITIES}
            for row in conn.execute(
                f"SELECT f.severity, COUNT(*) AS n, COUNT(DISTINCT f.check_id) AS c FROM findings f "
                f"WHERE f.scan_id = ? AND {_FAILED} GROUP BY f.severity",
                (scan_id,),
            ):
                if row["severity"] in by_severity:
                    by_severity[row["severity"]] = {"findings": row["n"], "checks": row["c"]}
            checks_run = conn.execute(
                "SELECT COUNT(DISTINCT check_id) FROM findings WHERE scan_id = ?", (scan_id,)
            ).fetchone()[0]
        passed, failed = counts["passed"] or 0, counts["failed"] or 0
        highest = next((sev for sev in SEVERITIES if by_severity[sev]["findings"]), None)
        return {
            "passed": passed,
            "failed": failed,
            "manual": counts["manual"] or 0,
            "muted": counts["muted"] or 0,
            "total": counts["total"] or 0,
            "regions_with_results": counts["regions"] or 0,
            "pass_rate": round(passed * 100 / (passed + failed), 1) if passed + failed else None,
            "by_severity": by_severity,
            "failed_checks": sum(v["checks"] for v in by_severity.values()),
            "checks_with_results": checks_run,
            "highest_severity": highest,
        }

    def failed_resource_count(self, scan_id: int) -> int:
        """How many different resources have at least one failed finding."""
        with self.connect() as conn:
            return conn.execute(
                f"SELECT COUNT(DISTINCT f.resource_uid) FROM findings f WHERE f.scan_id = ? AND {_FAILED}",
                (scan_id,),
            ).fetchone()[0]

    def failed_by_service(self, scan_id: int, limit: int | None = None) -> list[dict[str, Any]]:
        sums = ", ".join(
            f"SUM(CASE WHEN f.severity = '{sev}' THEN 1 ELSE 0 END) AS {sev}" for sev in SEVERITIES
        )
        sql = (
            f"SELECT f.service, COUNT(*) AS total, {sums} FROM findings f "
            f"WHERE f.scan_id = ? AND {_FAILED} GROUP BY f.service ORDER BY total DESC, f.service"
        )
        params: list[Any] = [scan_id]
        if limit:
            sql += " LIMIT ?"
            params.append(limit)
        with self.connect() as conn:
            return [dict(r) for r in conn.execute(sql, params)]

    def trend(self, account_id: str, demo: bool, limit: int = 10) -> list[dict[str, Any]]:
        sums = ", ".join(
            f"SUM(CASE WHEN f.severity = '{sev}' THEN 1 ELSE 0 END) AS {sev}" for sev in SEVERITIES
        )
        with self.connect() as conn:
            rows = conn.execute(
                f"SELECT s.id, s.finished_at, COUNT(f.id) AS total, {sums} FROM scans s "
                f"LEFT JOIN findings f ON f.scan_id = s.id AND f.status = 'FAIL' AND f.muted = 0 "
                f"WHERE s.status = 'completed' AND s.account_id = ? AND s.demo = ? "
                f"GROUP BY s.id ORDER BY s.id DESC LIMIT ?",
                (account_id, int(demo), limit),
            ).fetchall()
        return [dict(r) for r in reversed(rows)]

    # --------------------------------------------------------------- issues

    def issues(
        self,
        scan_id: int,
        *,
        severity: str | None = None,
        service: str | None = None,
        q: str | None = None,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        """Failed checks, grouped, with how many resources fail each one."""
        where = [f"f.scan_id = ?", _FAILED]
        params: list[Any] = [scan_id]
        if severity:
            where.append("c.severity = ?")
            params.append(severity)
        if service:
            where.append("c.service = ?")
            params.append(service)
        if q:
            heading_sql, heading_ids = _heading_search(q, "c.check_id")
            where.append(f"(c.title LIKE ? ESCAPE '\\' OR c.check_id LIKE ? ESCAPE '\\'{heading_sql})")
            params += [_like(q), _like(q), *heading_ids]
        sql = (
            "SELECT c.check_id, c.title, c.service, c.severity, COUNT(f.id) AS failed, "
            "COUNT(DISTINCT f.region) AS regions FROM findings f "
            "JOIN checks c ON c.scan_id = f.scan_id AND c.check_id = f.check_id "
            f"WHERE {' AND '.join(where)} GROUP BY c.check_id "
            f"ORDER BY {_SEVERITY_RANK.format(col='c.severity')}, failed DESC, c.title"
        )
        if limit:
            sql += " LIMIT ?"
            params.append(limit)
        with self.connect() as conn:
            return [_with_issue_title(dict(r)) for r in conn.execute(sql, params)]

    def get_check(self, scan_id: int, check_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM checks WHERE scan_id = ? AND check_id = ?", (scan_id, check_id)
            ).fetchone()
            if row is None:
                return None
            check = dict(row)
            counts = conn.execute(
                "SELECT "
                "SUM(CASE WHEN status = 'FAIL' AND muted = 0 THEN 1 ELSE 0 END) AS failed, "
                "SUM(CASE WHEN status = 'PASS' AND muted = 0 THEN 1 ELSE 0 END) AS passed, "
                "SUM(CASE WHEN status = 'MANUAL' AND muted = 0 THEN 1 ELSE 0 END) AS manual, "
                "SUM(CASE WHEN muted = 1 THEN 1 ELSE 0 END) AS muted "
                "FROM findings WHERE scan_id = ? AND check_id = ?",
                (scan_id, check_id),
            ).fetchone()
        for key in ("additional_urls", "categories", "compliance"):
            check[key] = json.loads(check[key] or ("{}" if key == "compliance" else "[]"))
        check["counts"] = {k: counts[k] or 0 for k in ("failed", "passed", "manual", "muted")}
        return _with_issue_title(check)

    def checks_by_status(self, scan_id: int, status: str) -> list[dict[str, Any]]:
        """Checks that have at least one result with the given status filter."""
        condition = STATUS_FILTERS[status]
        with self.connect() as conn:
            return [
                _with_issue_title(dict(r))
                for r in conn.execute(
                    "SELECT c.check_id, c.title, c.service, c.severity, COUNT(f.id) AS results "
                    "FROM findings f JOIN checks c ON c.scan_id = f.scan_id AND c.check_id = f.check_id "
                    f"WHERE f.scan_id = ? AND {condition} GROUP BY c.check_id "
                    f"ORDER BY c.service, c.title",
                    (scan_id,),
                )
            ]

    # -------------------------------------------------------------- results

    def results(
        self,
        scan_id: int,
        *,
        status: str = "failed",
        severity: str | None = None,
        service: str | None = None,
        region: str | None = None,
        check_id: str | None = None,
        q: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        where = ["f.scan_id = ?", STATUS_FILTERS.get(status, _FAILED)]
        params: list[Any] = [scan_id]
        for column, value in (("f.severity", severity), ("f.service", service), ("f.region", region),
                              ("f.check_id", check_id)):
            if value:
                where.append(f"{column} = ?")
                params.append(value)
        if q:
            heading_sql, heading_ids = _heading_search(q, "f.check_id")
            where.append(
                "(f.resource_uid LIKE ? ESCAPE '\\' OR f.resource_name LIKE ? ESCAPE '\\' "
                f"OR f.status_extended LIKE ? ESCAPE '\\' OR c.title LIKE ? ESCAPE '\\'{heading_sql})"
            )
            params += [_like(q)] * 4 + heading_ids
        base = (
            "FROM findings f JOIN checks c ON c.scan_id = f.scan_id AND c.check_id = f.check_id "
            f"WHERE {' AND '.join(where)}"
        )
        with self.connect() as conn:
            total = conn.execute(f"SELECT COUNT(*) {base}", params).fetchone()[0]
            rows = conn.execute(
                f"SELECT f.*, c.title {base} ORDER BY {_SEVERITY_RANK.format(col='f.severity')}, "
                "c.title, f.region, f.resource_uid LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
        return [_with_issue_title(dict(r)) for r in rows], total

    def evidence(self, scan_id: int, hashes: Iterable[str | None]) -> dict[str, dict[str, str]]:
        """Saved configurations by hash (data and collected_at), for the results on one page."""
        wanted = sorted({digest for digest in hashes if digest})
        found: dict[str, dict[str, str]] = {}
        if not wanted:
            return found
        with self.connect() as conn:
            for start in range(0, len(wanted), 500):
                chunk = wanted[start:start + 500]
                for row in conn.execute(
                    f"SELECT hash, data, collected_at FROM evidence WHERE scan_id = ? "
                    f"AND hash IN ({', '.join('?' for _ in chunk)})",
                    [scan_id, *chunk],
                ):
                    found[row["hash"]] = {"data": row["data"], "collected_at": row["collected_at"]}
        return found

    def filter_options(self, scan_id: int) -> dict[str, list[str]]:
        with self.connect() as conn:
            services = [r[0] for r in conn.execute(
                "SELECT DISTINCT service FROM findings WHERE scan_id = ? ORDER BY service", (scan_id,))]
            regions = [r[0] for r in conn.execute(
                "SELECT DISTINCT region FROM findings WHERE scan_id = ? ORDER BY region", (scan_id,))]
        return {"services": services, "regions": regions}

    def compare(self, scan_id: int, previous_id: int, limit: int = 100) -> dict[str, Any]:
        """Failures that are new since the previous scan, and failures that were fixed."""
        query = (
            "SELECT f.uid, f.check_id, c.title, f.severity, f.region, f.resource_uid, f.resource_name "
            "FROM findings f JOIN checks c ON c.scan_id = f.scan_id AND c.check_id = f.check_id "
            "WHERE f.scan_id = ? AND f.status = 'FAIL' AND f.muted = 0 AND f.uid NOT IN "
            "(SELECT uid FROM findings WHERE scan_id = ? AND status = 'FAIL' AND muted = 0) "
            f"ORDER BY {_SEVERITY_RANK.format(col='f.severity')}, c.title"
        )
        count = (
            "SELECT COUNT(*) FROM findings f WHERE f.scan_id = ? AND f.status = 'FAIL' AND f.muted = 0 "
            "AND f.uid NOT IN (SELECT uid FROM findings WHERE scan_id = ? AND status = 'FAIL' AND muted = 0)"
        )
        with self.connect() as conn:
            new = [_with_issue_title(dict(r)) for r in conn.execute(query + " LIMIT ?", (scan_id, previous_id, limit))]
            fixed = [_with_issue_title(dict(r)) for r in conn.execute(query + " LIMIT ?", (previous_id, scan_id, limit))]
            new_total = conn.execute(count, (scan_id, previous_id)).fetchone()[0]
            fixed_total = conn.execute(count, (previous_id, scan_id)).fetchone()[0]
        return {"new": new, "fixed": fixed, "new_total": new_total, "fixed_total": fixed_total}

    # ------------------------------------------------------------- problems

    def problem_counts(self, scan_id: int) -> dict[str, int]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT kind, COUNT(*) AS n FROM scan_problems WHERE scan_id = ? GROUP BY kind", (scan_id,)
            ).fetchall()
        counts = {"expired": 0, "permission": 0, "other": 0}
        counts.update({r["kind"]: r["n"] for r in rows})
        return counts

    def problems(self, scan_id: int, kind: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        sql = "SELECT kind, level, source, message FROM scan_problems WHERE scan_id = ?"
        params: list[Any] = [scan_id]
        if kind:
            sql += " AND kind = ?"
            params.append(kind)
        sql += " ORDER BY id LIMIT ?"
        params.append(limit)
        with self.connect() as conn:
            return [dict(r) for r in conn.execute(sql, params)]

    # ---------------------------------------------------------- attack paths

    def save_attack_paths(self, scan_id: int, paths: Iterable[dict[str, Any]]) -> None:
        rows = [(scan_id, *(p[col] for col in ATTACK_PATH_COLUMNS)) for p in paths]
        if not rows:
            return
        with self.connect() as conn:
            conn.executemany(
                f"INSERT INTO attack_paths (scan_id, {', '.join(ATTACK_PATH_COLUMNS)}) "
                f"VALUES (?, {', '.join('?' for _ in ATTACK_PATH_COLUMNS)})",
                rows,
            )

    def attack_paths(self, scan_id: int, kind: str = "privesc") -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM attack_paths WHERE scan_id = ? AND kind = ? "
                f"ORDER BY {_SEVERITY_RANK.format(col='severity')}, principal_type, principal_name",
                (scan_id, kind),
            ).fetchall()
        paths = []
        for row in rows:
            path = dict(row)
            for key in ("methods", "actions", "via"):
                path[key] = json.loads(path[key] or "[]")
            path["data"] = json.loads(path.get("data") or "{}")
            paths.append(path)
        return paths

    def attack_path_counts(self, scan_id: int, kind: str = "privesc") -> dict[str, int]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT severity, COUNT(*) AS n FROM attack_paths WHERE scan_id = ? AND kind = ? "
                "GROUP BY severity",
                (scan_id, kind),
            ).fetchall()
        counts = {sev: 0 for sev in SEVERITIES}
        for row in rows:
            if row["severity"] in counts:
                counts[row["severity"]] = row["n"]
        counts["total"] = sum(counts[sev] for sev in SEVERITIES)
        return counts

    def replace_validations(self, scan_id: int, rows: Iterable[dict[str, Any]]) -> None:
        """Store the results of an active-validation run, replacing any previous run."""
        rows = list(rows)
        with self.connect() as conn:
            conn.execute("DELETE FROM validations WHERE scan_id = ?", (scan_id,))
            if rows:
                conn.executemany(
                    f"INSERT INTO validations (scan_id, {', '.join(VALIDATION_COLUMNS)}, created_at) "
                    f"VALUES (?, {', '.join('?' for _ in VALIDATION_COLUMNS)}, ?)",
                    [(scan_id, *(r[c] for c in VALIDATION_COLUMNS), utcnow()) for r in rows],
                )

    def validations(self, scan_id: int) -> list[dict[str, Any]]:
        rank = {"status": "CASE status WHEN 'confirmed' THEN 0 WHEN 'denied' THEN 1 "
                          "WHEN 'safe' THEN 2 WHEN 'unavailable' THEN 3 ELSE 4 END"}
        with self.connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM validations WHERE scan_id = ? ORDER BY {rank['status']}, kind, target",
                (scan_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def validation_summary(self, scan_id: int) -> dict[str, Any]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT status, COUNT(*) AS n FROM validations WHERE scan_id = ? GROUP BY status", (scan_id,)
            ).fetchall()
            last = conn.execute(
                "SELECT MAX(created_at) FROM validations WHERE scan_id = ?", (scan_id,)
            ).fetchone()[0]
        counts = {status: 0 for status in ("confirmed", "denied", "safe", "unavailable", "error")}
        for row in rows:
            counts[row["status"]] = row["n"]
        counts["total"] = sum(counts.values())
        counts["ran_at"] = last
        return counts

    def internet_exposed_count(self, scan_id: int) -> int:
        """Distinct resources with a failed, internet-exposure finding (for blast-radius context)."""
        with self.connect() as conn:
            return conn.execute(
                "SELECT COUNT(DISTINCT f.resource_uid) FROM findings f "
                "JOIN checks c ON c.scan_id = f.scan_id AND c.check_id = f.check_id "
                f"WHERE f.scan_id = ? AND {_FAILED} AND c.categories LIKE '%internet-exposed%'",
                (scan_id,),
            ).fetchone()[0]

    # --------------------------------------------------------------- export

    def export_rows(self, scan_id: int) -> Iterator[dict[str, Any]]:
        with self.connect() as conn:
            cursor = conn.execute(
                "SELECT f.check_id, c.title, f.service, f.severity, f.status, f.muted, f.region, "
                "f.resource_uid, f.resource_name, f.status_extended, c.risk, c.recommendation, "
                "c.recommendation_url, c.compliance FROM findings f "
                "JOIN checks c ON c.scan_id = f.scan_id AND c.check_id = f.check_id "
                f"WHERE f.scan_id = ? ORDER BY {_SEVERITY_RANK.format(col='f.severity')}, c.title, "
                "f.region, f.resource_uid",
                (scan_id,),
            )
            for row in cursor:
                yield _with_issue_title(dict(row))


def _upgrade(conn: sqlite3.Connection) -> None:
    """Bring a database made by an older version up to date. New tables come from SCHEMA."""
    columns = {row[1] for row in conn.execute("PRAGMA table_info(findings)")}
    if "evidence_hash" not in columns:
        conn.execute("ALTER TABLE findings ADD COLUMN evidence_hash TEXT")
    attack_columns = {row[1] for row in conn.execute("PRAGMA table_info(attack_paths)")}
    if attack_columns and "data" not in attack_columns:
        conn.execute("ALTER TABLE attack_paths ADD COLUMN data TEXT NOT NULL DEFAULT '{}'")
    scan_columns = {row[1] for row in conn.execute("PRAGMA table_info(scans)")}
    if "pt_mode" not in scan_columns:
        conn.execute("ALTER TABLE scans ADD COLUMN pt_mode INTEGER NOT NULL DEFAULT 0")


def _restrict(path: Path, mode: int) -> None:
    """Limit file access to the current user (no effect on Windows)."""
    if os.name == "nt":
        return
    try:
        os.chmod(path, mode)
    except OSError:
        pass
