"""The dashboard: a FastAPI app that serves HTML pages on 127.0.0.1."""

from __future__ import annotations

import functools
import re
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import boto3
from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from prowler.config.config import prowler_version
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from awsscan import __version__, evidence, exports, report, textfmt, validate
from awsscan.credentials import CredentialError, PendingScans, parse_keys, verify_keys
from awsscan.db import ACTIVE_STATUSES, SEVERITIES, STATUS_FILTERS, Database
from awsscan.demo import DEMO_ACCESS_KEY_ID, DEMO_SECRET_ACCESS_KEY
from awsscan.scanner import DEMO_REGIONS, DEMO_SERVICES, ScanAlreadyRunning, ScanManager
from awsscan.settings import Settings
from awsscan.web import charts
from awsscan.web.security import ALLOWED_HOSTS, SecurityHeadersMiddleware, new_csrf_token, require_csrf

WEB_DIR = Path(__file__).parent
PAGE_SIZE = 50
PENDING_MINUTES = 10
DOCX_MEDIA_TYPE = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
_CHECK_ID = re.compile(r"^[a-z0-9_]{3,200}$")


class FormError(ValueError):
    pass


@functools.lru_cache(maxsize=1)
def aws_regions() -> list[str]:
    """Commercial AWS regions known to this version of boto3 (no network call)."""
    return sorted(boto3.session.Session().get_available_regions("ec2"))


@functools.lru_cache(maxsize=1)
def aws_check_count() -> int:
    from prowler.lib.check.models import CheckMetadata

    return len(CheckMetadata.get_bulk("aws"))


def format_datetime(value: str | None) -> str:
    if not value:
        return "—"
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        return value
    # The dashboard runs on your laptop, so local time is your time.
    return moment.astimezone().strftime("%d %b %Y, %H:%M")


def format_duration(scan: dict[str, Any]) -> str:
    start = scan.get("started_at") or scan.get("created_at")
    if not start:
        return "—"
    end = scan.get("finished_at")
    finish = datetime.fromisoformat(end) if end else datetime.now(timezone.utc)
    seconds = max(int((finish - datetime.fromisoformat(start)).total_seconds()), 0)
    hours, rest = divmod(seconds, 3600)
    minutes, seconds = divmod(rest, 60)
    if hours:
        return f"{hours} h {minutes} min"
    if minutes:
        return f"{minutes} min {seconds} s"
    return f"{seconds} s"


def format_number(value: Any) -> str:
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return "0"


def regions_label(regions: list[str]) -> str:
    return ", ".join(regions) if regions else "All enabled regions"


def one_line(value: str, limit: int = 100) -> str:
    """Typed text for the client report: one line, no extra spaces, at most `limit` characters."""
    return " ".join(value.split())[:limit].strip()


def url_with(request: Request, **changes: Any) -> str:
    """Current URL with some query parameters changed (None removes one)."""
    params = dict(request.query_params)
    for key, value in changes.items():
        if value is None or value == "":
            params.pop(key, None)
        else:
            params[key] = str(value)
    query = urlencode(params)
    return f"{request.url.path}?{query}" if query else request.url.path


def create_app(settings: Settings, scan_manager: ScanManager | None = None) -> FastAPI:
    db = Database(settings.db_path)
    db.mark_interrupted("The dashboard was stopped while this scan was running.")
    manager = scan_manager or ScanManager(db)
    pending = PendingScans(ttl_seconds=PENDING_MINUTES * 60)

    templates = Jinja2Templates(directory=str(WEB_DIR / "templates"))
    templates.env.filters.update(
        md=textfmt.to_html, dt=format_datetime, duration=format_duration, number=format_number,
        regions_label=regions_label,
    )
    templates.env.globals.update(
        version=__version__, prowler_version=prowler_version, demo=settings.demo,
        data_dir=str(settings.data_dir), severities=SEVERITIES, url_with=url_with,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        simulated_aws = None
        if settings.demo:
            # In demo mode the key check also goes to simulated AWS.
            from awsscan.demo import start_simulated_aws

            simulated_aws = start_simulated_aws(seed=False)
        try:
            yield
        finally:
            manager.shutdown()
            if simulated_aws is not None:
                simulated_aws.stop()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.csrf_token = new_csrf_token()
    app.state.db = db
    app.state.manager = manager
    app.state.pending = pending
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)  # outermost
    app.mount("/static", StaticFiles(directory=str(WEB_DIR / "static")), name="static")

    def render(request: Request, name: str, status_code: int = 200, **context: Any) -> HTMLResponse:
        context.setdefault("nav", "")
        context["csrf_token"] = app.state.csrf_token
        context["active_scan"] = db.active_scan()
        return templates.TemplateResponse(request, name, context, status_code=status_code)

    def message(request: Request, title: str, text: str, status_code: int = 200,
                link: tuple[str, str] | None = None) -> HTMLResponse:
        return render(request, "message.html", status_code=status_code, title=title, text=text, link=link)

    def get_scan(scan_id: int) -> dict[str, Any]:
        scan = db.get_scan(scan_id)
        if scan is None:
            raise HTTPException(status_code=404, detail="This scan doesn't exist. It may have been deleted.")
        return scan

    def finished_scan(scan_id: int) -> dict[str, Any]:
        scan = get_scan(scan_id)
        if scan["status"] in ACTIVE_STATUSES:
            raise HTTPException(status_code=409, detail="This scan is still running. Wait for it to finish.")
        return scan

    def add_evidence(scan: dict[str, Any], rows: list[dict[str, Any]]) -> bool:
        """Attach the evidence to each result. True when none of them has any (scans by older versions)."""
        saved = db.evidence(scan["id"], (row.get("evidence_hash") for row in rows))
        for row in rows:
            digest = row.get("evidence_hash")
            row["evidence"] = None if digest is None else evidence.view(row, saved.get(digest), scan)
        return bool(rows) and all(row.get("evidence_hash") is None for row in rows)

    def attack_path_summary(scan_id: int) -> dict[str, Any]:
        kinds = {kind: db.attack_path_counts(scan_id, kind)
                 for kind in ("privesc", "role_chain", "blast_radius")}
        return {**kinds, "total": sum(kind["total"] for kind in kinds.values())}

    def scan_context(scan: dict[str, Any]) -> dict[str, Any]:
        summary = db.summary(scan["id"])
        context: dict[str, Any] = {
            "scan": scan, "summary": summary, "problem_counts": db.problem_counts(scan["id"]),
        }
        if scan["pt_mode"]:  # attack paths and validation only exist in penetration-testing mode
            context["attack_paths"] = attack_path_summary(scan["id"])
            context["validation"] = db.validation_summary(scan["id"])
        if summary["total"]:
            context["top_issues"] = db.issues(scan["id"], limit=10)
            context["service_bars"] = charts.service_bars(db.failed_by_service(scan["id"], limit=12))
        if scan["status"] == "completed":
            trend_rows = db.trend(scan["account_id"], scan["demo"])
            context["trend"] = charts.trend_columns(trend_rows) if len(trend_rows) > 1 else None
            previous = db.previous_completed_scan(scan)
            if previous:
                context["previous"] = previous
                context["changes"] = db.compare(scan["id"], previous["id"], limit=5)
        return context

    def new_scan_page(request: Request, form: dict[str, Any] | None = None, error: str | None = None,
                      status_code: int = 200) -> HTMLResponse:
        defaults = {"access_key_id": DEMO_ACCESS_KEY_ID if settings.demo else "", "region_mode": "all",
                    "regions": [], "pt_mode": settings.demo}
        return render(
            request, "scan_new.html", status_code=status_code, nav="new", error=error,
            form={**defaults, **(form or {})}, regions=aws_regions(),
            demo_secret=DEMO_SECRET_ACCESS_KEY if settings.demo else "",
            demo_regions=DEMO_REGIONS, pending_minutes=PENDING_MINUTES,
        )

    def confirm_page(request: Request, token: str, item: Any, error: str | None = None,
                     status_code: int = 200) -> HTMLResponse:
        return render(
            request, "scan_confirm.html", status_code=status_code, nav="new", error=error, token=token,
            identity=item.identity, masked_key=item.keys.masked_id, temporary=item.keys.is_temporary,
            chosen_regions=item.regions, check_count=None if settings.demo else aws_check_count(),
            demo_services=DEMO_SERVICES, pending_minutes=PENDING_MINUTES, pt_mode=item.pt_mode,
        )

    def resolve_regions(mode: str, regions: list[str]) -> list[str]:
        if settings.demo:
            return list(DEMO_REGIONS)
        if mode == "all":
            return []
        if mode != "selected":
            raise FormError("Choose which regions to scan.")
        chosen = sorted(set(regions))
        if not chosen:
            raise FormError("Pick at least one region, or choose all enabled regions.")
        unknown = [r for r in chosen if r not in aws_regions()]
        if unknown:
            raise FormError("Unknown region selected. Reload the page and try again.")
        return chosen

    # ----------------------------------------------------------------- pages

    @app.get("/", response_class=HTMLResponse)
    def overview(request: Request):
        scan = db.latest_completed_scan()
        if scan is None:
            return render(request, "overview_empty.html", nav="overview")
        return render(request, "scan_detail.html", nav="overview", overview=True, **scan_context(scan))

    @app.get("/scans/new", response_class=HTMLResponse)
    def new_scan(request: Request):
        return new_scan_page(request)

    @app.post("/scans/verify", response_class=HTMLResponse, dependencies=[Depends(require_csrf)])
    def verify(
        request: Request,
        access_key_id: str = Form(""),
        secret_access_key: str = Form(""),
        session_token: str = Form(""),
        region_mode: str = Form("all"),
        regions: list[str] = Form([]),
        pt_mode: str = Form(""),
    ):
        # Demo always showcases PT mode; otherwise it's opt-in from the checkbox.
        want_pt = settings.demo or pt_mode == "on"
        # Never send the secret or token back to the browser, not even on errors.
        form = {"access_key_id": access_key_id.strip()[:128], "region_mode": region_mode, "regions": regions,
                "pt_mode": want_pt}
        try:
            if db.active_scan():
                raise FormError("A scan is already running. Wait for it to finish or cancel it first.")
            chosen = resolve_regions(region_mode, regions)
            keys = parse_keys(access_key_id, secret_access_key, session_token)
            identity = verify_keys(keys)
        except (FormError, CredentialError) as error:
            return new_scan_page(request, form=form, error=str(error), status_code=400)
        token = pending.add(keys, identity, chosen, want_pt)
        return confirm_page(request, token, pending.get(token))

    @app.post("/scans/start", dependencies=[Depends(require_csrf)])
    def start(request: Request, token: str = Form(""), root_ack: str = Form("")):
        item = pending.get(token)
        if item is None:
            return message(
                request, "This confirmation has expired",
                f"For safety, checked keys are forgotten after one use or after {PENDING_MINUTES} minutes. "
                "Enter them again to start a scan.",
                status_code=410, link=("/scans/new", "Enter keys again"),
            )
        if item.identity.is_root and root_ack != "yes":
            return confirm_page(
                request, token, item, status_code=400,
                error="Tick the box to confirm that you want to scan with root user keys.",
            )
        item = pending.pop(token)
        if item is None:
            return message(request, "This confirmation has expired", "Enter the keys again.", status_code=410,
                           link=("/scans/new", "Enter keys again"))
        try:
            scan_id = manager.start(keys=item.keys, identity=item.identity, regions=item.regions,
                                    demo=settings.demo, pt_mode=item.pt_mode)
        except ScanAlreadyRunning:
            return message(request, "A scan is already running", "Wait for it to finish or cancel it first.",
                           status_code=409, link=("/scans", "Go to scan history"))
        return RedirectResponse(f"/scans/{scan_id}", status_code=303)

    @app.post("/scans/discard", dependencies=[Depends(require_csrf)])
    def discard(token: str = Form("")):
        pending.pop(token)
        return RedirectResponse("/", status_code=303)

    @app.get("/scans", response_class=HTMLResponse)
    def history(request: Request):
        return render(request, "scans.html", nav="history", scans=db.list_scans())

    @app.get("/scans/{scan_id}", response_class=HTMLResponse)
    def scan_page(request: Request, scan_id: int):
        scan = get_scan(scan_id)
        if scan["status"] in ACTIVE_STATUSES:
            return render(request, "scan_progress.html", nav="history", scan=scan, summary=db.summary(scan_id))
        return render(request, "scan_detail.html", nav="history", overview=False, **scan_context(scan))

    @app.get("/scans/{scan_id}/status")
    def scan_status(scan_id: int):
        scan = get_scan(scan_id)
        summary = db.summary(scan_id)
        return JSONResponse(
            {
                "status": scan["status"],
                "progress": scan["progress"],
                "checks_done": scan["checks_done"],
                "checks_total": scan["checks_total"],
                "current_check": scan["current_check"] or "",
                "failed": summary["failed"],
                "passed": summary["passed"],
                "by_severity": {sev: summary["by_severity"][sev]["findings"] for sev in SEVERITIES},
                "duration": format_duration(scan),
            }
        )

    @app.post("/scans/{scan_id}/cancel", dependencies=[Depends(require_csrf)])
    def cancel(scan_id: int):
        get_scan(scan_id)
        manager.cancel(scan_id)
        return RedirectResponse(f"/scans/{scan_id}", status_code=303)

    @app.post("/scans/{scan_id}/delete", dependencies=[Depends(require_csrf)])
    def delete(request: Request, scan_id: int):
        finished_scan(scan_id)
        db.delete_scan(scan_id)
        return RedirectResponse("/scans", status_code=303)

    @app.get("/scans/{scan_id}/issues", response_class=HTMLResponse)
    def issues(request: Request, scan_id: int, severity: str = "", service: str = "", q: str = ""):
        scan = finished_scan(scan_id)
        severity = severity if severity in SEVERITIES else ""
        q = q.strip()[:200]
        rows = db.issues(scan_id, severity=severity or None, service=service or None, q=q or None)
        return render(
            request, "issues.html", nav="history", scan=scan, issues=rows, summary=db.summary(scan_id),
            options=db.filter_options(scan_id), filters={"severity": severity, "service": service, "q": q},
        )

    @app.get("/scans/{scan_id}/checks/{check_id}", response_class=HTMLResponse)
    def check_page(request: Request, scan_id: int, check_id: str, status: str = "failed", region: str = "",
                   page: int = 1):
        scan = finished_scan(scan_id)
        if not _CHECK_ID.match(check_id):
            raise HTTPException(status_code=404, detail="This check doesn't exist in this scan.")
        check = db.get_check(scan_id, check_id)
        if check is None:
            raise HTTPException(status_code=404, detail="This check doesn't exist in this scan.")
        status = status if status in STATUS_FILTERS else "failed"
        page = max(page, 1)
        rows, total = db.results(scan_id, status=status, check_id=check_id, region=region or None,
                                 limit=PAGE_SIZE, offset=(page - 1) * PAGE_SIZE)
        return render(
            request, "check_detail.html", nav="history", scan=scan, check=check, rows=rows, total=total,
            page=page, pages=max((total + PAGE_SIZE - 1) // PAGE_SIZE, 1),
            filters={"status": status, "region": region}, options=db.filter_options(scan_id),
            evidence_missing=add_evidence(scan, rows),
        )

    @app.get("/scans/{scan_id}/results", response_class=HTMLResponse)
    def results(request: Request, scan_id: int, status: str = "failed", severity: str = "", service: str = "",
                region: str = "", q: str = "", page: int = 1):
        scan = finished_scan(scan_id)
        status = status if status in STATUS_FILTERS else "failed"
        severity = severity if severity in SEVERITIES else ""
        q = q.strip()[:200]
        page = max(page, 1)
        rows, total = db.results(
            scan_id, status=status, severity=severity or None, service=service or None, region=region or None,
            q=q or None, limit=PAGE_SIZE, offset=(page - 1) * PAGE_SIZE,
        )
        return render(
            request, "results.html", nav="history", scan=scan, rows=rows, total=total, page=page,
            pages=max((total + PAGE_SIZE - 1) // PAGE_SIZE, 1), options=db.filter_options(scan_id),
            filters={"status": status, "severity": severity, "service": service, "region": region, "q": q},
            evidence_missing=add_evidence(scan, rows),
        )

    @app.get("/scans/{scan_id}/attack-paths", response_class=HTMLResponse)
    def attack_paths(request: Request, scan_id: int):
        scan = finished_scan(scan_id)
        return render(
            request, "attack_paths.html", nav="history", scan=scan,
            privesc=db.attack_paths(scan_id, "privesc"),
            chains=db.attack_paths(scan_id, "role_chain"),
            blast=db.attack_paths(scan_id, "blast_radius"),
            counts=attack_path_summary(scan_id), exposed=db.internet_exposed_count(scan_id),
            validations=db.validations(scan_id), validation=db.validation_summary(scan_id),
            can_validate=scan["pt_mode"] and not settings.demo,
        )

    def validate_render(request: Request, scan: dict[str, Any], error: str | None = None,
                        status_code: int = 200) -> HTMLResponse:
        return render(request, "validate.html", status_code=status_code, nav="history", scan=scan,
                      plan=validate.describe_plan(db, scan["id"]), error=error)

    @app.get("/scans/{scan_id}/validate", response_class=HTMLResponse)
    def validate_page(request: Request, scan_id: int):
        scan = finished_scan(scan_id)
        if not scan["pt_mode"]:
            return message(request, "Not available",
                           "This scan was not run in penetration-testing mode, so there is nothing to validate.",
                           status_code=400, link=(f"/scans/{scan_id}", "Back to the scan"))
        if settings.demo:
            return message(request, "Not available in demo mode",
                           "Active validation needs a real AWS account and network access, so it is turned off "
                           "in demo mode. The attack-path analysis above still works.",
                           status_code=400, link=(f"/scans/{scan_id}/attack-paths", "Back to attack paths"))
        return validate_render(request, scan)

    @app.post("/scans/{scan_id}/validate", dependencies=[Depends(require_csrf)])
    def validate_run(request: Request, scan_id: int, access_key_id: str = Form(""),
                     secret_access_key: str = Form(""), session_token: str = Form(""),
                     authorized: str = Form("")):
        scan = finished_scan(scan_id)
        if not scan["pt_mode"] or settings.demo:
            raise HTTPException(status_code=400, detail="Active validation isn't available for this scan.")
        if db.active_scan():
            return validate_render(request, scan, "A scan is running. Wait for it to finish first.", 409)
        if authorized != "yes":
            return validate_render(request, scan,
                                   "Tick the box to confirm you are authorised to actively test this account.", 400)
        try:
            keys = parse_keys(access_key_id, secret_access_key, session_token)
            identity = verify_keys(keys)
        except (FormError, CredentialError) as error:
            return validate_render(request, scan, str(error), 400)
        if identity.account_id != scan["account_id"]:
            return validate_render(request, scan, f"These keys belong to account {identity.account_id}, but this "
                                   f"scan is for account {scan['account_id']}. Use keys for the scanned account.", 400)
        db.replace_validations(scan_id, validate.run(db, scan_id, keys))
        return RedirectResponse(f"/scans/{scan_id}/attack-paths", status_code=303)

    @app.get("/scans/{scan_id}/problems", response_class=HTMLResponse)
    def problems(request: Request, scan_id: int):
        scan = finished_scan(scan_id)
        return render(
            request, "problems.html", nav="history", scan=scan, counts=db.problem_counts(scan_id),
            expired=db.problems(scan_id, kind="expired", limit=50),
            permission=db.problems(scan_id, kind="permission", limit=500),
            other=db.problems(scan_id, kind="other", limit=500),
        )

    # ------------------------------------------------------------- downloads

    @app.get("/scans/{scan_id}/report", response_class=HTMLResponse)
    def report_options(request: Request, scan_id: int):
        # Ask, before building the file, whether to include the hands-on fix
        # steps (AWS console walkthrough and AWS CLI command).
        scan = finished_scan(scan_id)
        return render(request, "report_options.html", nav="history", scan=scan, summary=db.summary(scan_id))

    @app.get("/scans/{scan_id}/report.docx")
    def report_docx(scan_id: int, steps: str = "yes", audience: str = "", client_name: str = "",
                    prepared_by: str = "", reference: str = ""):
        scan = finished_scan(scan_id)
        include_steps = steps != "no"
        client = None
        if audience == "client":  # the "Download for client" button
            client = report.ClientDetails(
                name=one_line(client_name), prepared_by=one_line(prepared_by), reference=one_line(reference),
            )
        content = report.build_report(db, scan_id, include_steps=include_steps, client=client)
        return Response(
            content, media_type=DOCX_MEDIA_TYPE,
            headers={"Content-Disposition": f'attachment; filename="{report.filename(scan, client)}"'},
        )

    @app.get("/scans/{scan_id}/export.csv")
    def export_csv(scan_id: int):
        scan = finished_scan(scan_id)
        return StreamingResponse(
            exports.csv_chunks(db, scan), media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{exports.filename(scan, "csv")}"'},
        )

    @app.get("/scans/{scan_id}/export.json")
    def export_json(scan_id: int):
        scan = finished_scan(scan_id)
        return StreamingResponse(
            exports.json_chunks(db, scan), media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{exports.filename(scan, "json")}"'},
        )

    # ---------------------------------------------------------------- errors

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, error: StarletteHTTPException):
        if request.url.path.endswith("/status"):
            return JSONResponse({"detail": error.detail}, status_code=error.status_code)
        titles = {403: "Request blocked", 404: "Not found", 409: "Not ready yet"}
        text = error.detail if isinstance(error.detail, str) else "Something went wrong."
        if error.status_code == 404 and text == "Not Found":
            text = "This page doesn't exist."
        return message(request, titles.get(error.status_code, "Something went wrong"), text,
                       status_code=error.status_code, link=("/", "Go to the overview"))

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, _error: RequestValidationError):
        return message(request, "Not found", "This page doesn't exist.", status_code=404,
                       link=("/", "Go to the overview"))

    return app
