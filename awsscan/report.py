"""Word (DOCX) report for one scan.

Layout: cover page, summary, one section per failed check (summary, impact,
remediation, affected resources), then appendices.

Each finding's remediation can include the AWS console steps and the AWS CLI
command. The dashboard asks the reader whether to include those before the
download, and passes include_steps through to build_report.
"""

from __future__ import annotations

import io
import re
from datetime import datetime
from typing import Any

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.opc.constants import RELATIONSHIP_TYPE
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

from awsscan import __version__, textfmt
from awsscan.db import SEVERITIES, Database

MAX_RESOURCES_PER_CHECK = 50
MAX_MANUAL_CHECKS = 200
MAX_PERMISSION_ERRORS = 40
MAX_FRAMEWORKS = 12

SEVERITY_FILL = {"critical": "7A1212", "high": "D0342C", "medium": "E8710A", "low": "C99A06", "informational": "6B7785"}
SEVERITY_FONT = {"critical": "FFFFFF", "high": "FFFFFF", "medium": "FFFFFF", "low": "1C1600", "informational": "FFFFFF"}
HEADER_FILL = "1C2430"
TEXT_GREY = RGBColor(0x5C, 0x68, 0x78)
_ILLEGAL_XML = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")

# Child elements that must come after w:shd (Word rejects files with the wrong order).
_AFTER_SHD_IN_PPR = (
    "w:tabs", "w:suppressAutoHyphens", "w:kinsoku", "w:wordWrap", "w:overflowPunct", "w:topLinePunct",
    "w:autoSpaceDE", "w:autoSpaceDN", "w:bidi", "w:adjustRightInd", "w:snapToGrid", "w:spacing", "w:ind",
    "w:contextualSpacing", "w:mirrorIndents", "w:suppressOverlap", "w:jc", "w:textDirection",
    "w:textAlignment", "w:textboxTightWrap", "w:outlineLvl", "w:divId", "w:cnfStyle", "w:rPr", "w:sectPr",
    "w:pPrChange",
)
_AFTER_SHD_IN_TCPR = (
    "w:noWrap", "w:tcMar", "w:textDirection", "w:tcFitText", "w:vAlign", "w:hideMark", "w:headers",
    "w:cellIns", "w:cellDel", "w:cellMerge", "w:tcPrChange",
)


def clean(value: Any) -> str:
    """Text without characters that are not allowed in Word files."""
    return _ILLEGAL_XML.sub("", "" if value is None else str(value))


def _shorten(text: str, limit: int = 1000) -> str:
    """Some Prowler details list hundreds of IAM actions. The CSV export keeps the full text."""
    return text if len(text) <= limit else text[:limit].rstrip() + " … (shortened, see the CSV export)"


def filename(scan: dict[str, Any]) -> str:
    day = (scan.get("finished_at") or scan["created_at"])[:10]
    return f"aws-security-report-{scan['account_id']}-{day}-scan{scan['id']}.docx"


def _when(value: str | None) -> str:
    if not value:
        return "—"
    return datetime.fromisoformat(value).astimezone().strftime("%d %B %Y, %H:%M %Z").strip()


def _duration(scan: dict[str, Any]) -> str:
    start, end = scan.get("started_at") or scan.get("created_at"), scan.get("finished_at")
    if not start or not end:
        return "—"
    seconds = max(int((datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds()), 0)
    hours, rest = divmod(seconds, 3600)
    minutes, seconds = divmod(rest, 60)
    if hours:
        return f"{hours} h {minutes} min"
    return f"{minutes} min {seconds} s" if minutes else f"{seconds} s"


def _plural(count: int, word: str, plural: str | None = None) -> str:
    return f"{count:,} {word if count == 1 else (plural or word + 's')}"


def _regions_text(regions: list[str]) -> str:
    if not regions:
        return "all enabled regions"
    if len(regions) == 1:
        return f"region {regions[0]}"
    return f"{len(regions)} regions ({', '.join(regions)})"


# ------------------------------------------------------------ docx helpers


def _shade_cell(cell: Any, fill: str) -> None:
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    cell._tc.get_or_add_tcPr().insert_element_before(shd, *_AFTER_SHD_IN_TCPR)


def _shade_paragraph(paragraph: Any, fill: str) -> None:
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    paragraph._p.get_or_add_pPr().insert_element_before(shd, *_AFTER_SHD_IN_PPR)


def _repeat_header(row: Any) -> None:
    header = OxmlElement("w:tblHeader")
    header.set(qn("w:val"), "true")
    row._tr.get_or_add_trPr().append(header)


def _set_cell(cell: Any, text: Any, *, bold: bool = False, size: float = 9, color: str | None = None,
              mono: bool = False) -> None:
    cell.text = ""
    paragraph = cell.paragraphs[0]
    paragraph.paragraph_format.space_after = Pt(0)
    run = paragraph.add_run(clean(text))
    run.bold = bold
    run.font.size = Pt(size)
    if color:
        run.font.color.rgb = RGBColor.from_string(color)
    if mono:
        run.font.name = "Consolas"


def _table(doc: Any, headers: list[str], rows: list[list[Any]], widths_cm: list[float],
           mono_columns: tuple[int, ...] = ()) -> Any:
    table = doc.add_table(rows=1 + len(rows), cols=len(headers))
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    all_rows = table.rows
    header_cells = all_rows[0].cells
    for cell, title in zip(header_cells, headers):
        _set_cell(cell, title, bold=True, color="FFFFFF")
        _shade_cell(cell, HEADER_FILL)
    _repeat_header(all_rows[0])
    for row, values in zip(all_rows[1:], rows):
        for index, (cell, value) in enumerate(zip(row.cells, values)):
            _set_cell(cell, value, mono=index in mono_columns)
    for row in all_rows:
        for cell, width in zip(row.cells, widths_cm):
            cell.width = Cm(width)
    return table


def _kv_table(doc: Any, pairs: list[tuple[str, Any]], key_width: float = 4.5, value_width: float = 12.5) -> Any:
    table = doc.add_table(rows=len(pairs), cols=2)
    table.style = "Table Grid"
    table.autofit = False
    for row, (key, value) in zip(table.rows, pairs):
        key_cell, value_cell = row.cells
        _set_cell(key_cell, key, bold=True)
        _shade_cell(key_cell, "EEF1F5")
        _set_cell(value_cell, value)
        key_cell.width, value_cell.width = Cm(key_width), Cm(value_width)
    return table


def _severity_cell(cell: Any, severity: str) -> None:
    _set_cell(cell, severity.capitalize(), bold=True, color=SEVERITY_FONT[severity])
    _shade_cell(cell, SEVERITY_FILL[severity])


def _add_field(paragraph: Any, instruction: str) -> None:
    """Insert a Word field such as PAGE or NUMPAGES."""
    parts = [("fldChar", "begin"), ("instrText", f" {instruction} "), ("fldChar", "separate"), ("t", "1"),
             ("fldChar", "end")]
    for tag, value in parts:
        run = paragraph.add_run()
        run.font.size = Pt(8)
        element = OxmlElement(f"w:{tag}")
        if tag == "fldChar":
            element.set(qn("w:fldCharType"), value)
        else:
            element.set(qn("xml:space"), "preserve")
            element.text = value
        run._r.append(element)


def _hyperlink(paragraph: Any, url: str, text: str | None = None) -> None:
    if not url.startswith(("https://", "http://")):
        paragraph.add_run(clean(text or url))
        return
    rel_id = paragraph.part.relate_to(url, RELATIONSHIP_TYPE.HYPERLINK, is_external=True)
    link = OxmlElement("w:hyperlink")
    link.set(qn("r:id"), rel_id)
    run = OxmlElement("w:r")
    props = OxmlElement("w:rPr")
    color = OxmlElement("w:color")
    color.set(qn("w:val"), "2459D6")
    underline = OxmlElement("w:u")
    underline.set(qn("w:val"), "single")
    props.append(color)
    props.append(underline)
    run.append(props)
    text_element = OxmlElement("w:t")
    text_element.set(qn("xml:space"), "preserve")
    text_element.text = clean(text or url)
    run.append(text_element)
    link.append(run)
    paragraph._p.append(link)


def _inline(paragraph: Any, text: str) -> None:
    for kind, value in textfmt.parse_inline(clean(text)):
        run = paragraph.add_run(value)
        if kind == "bold":
            run.bold = True
        elif kind == "italic":
            run.italic = True
        elif kind == "code":
            run.font.name = "Consolas"
            run.font.size = Pt(9)


def _code(doc: Any, text: str) -> None:
    paragraph = doc.add_paragraph()
    _shade_paragraph(paragraph, "F1F3F6")  # before other formatting, to keep element order valid
    paragraph.paragraph_format.left_indent = Cm(0.2)
    paragraph.paragraph_format.space_after = Pt(6)
    lines = clean(text).strip("\n").split("\n")
    for index, line in enumerate(lines):
        run = paragraph.add_run(line)
        run.font.name = "Consolas"
        run.font.size = Pt(8.5)
        if index < len(lines) - 1:
            run.add_break()


def _markdown(doc: Any, text: str | None) -> None:
    for block in textfmt.parse_blocks(text):
        if block.kind == "paragraph":
            paragraph = doc.add_paragraph()
            for index, line in enumerate(block.lines):
                if index:
                    paragraph.add_run().add_break()
                _inline(paragraph, line)
        elif block.kind == "code":
            _code(doc, "\n".join(block.lines))
        else:
            for item in block.items:
                if item.ordered:
                    # Plain paragraphs keep the original numbers. Word's own
                    # numbering would continue across the whole document.
                    paragraph = doc.add_paragraph()
                    paragraph.paragraph_format.left_indent = Cm(0.9 + 0.6 * item.level)
                    paragraph.paragraph_format.first_line_indent = Cm(-0.6)
                    paragraph.paragraph_format.space_after = Pt(2)
                    paragraph.add_run(f"{item.number}.\t")
                else:
                    paragraph = doc.add_paragraph(style="List Bullet" if item.level == 0 else "List Bullet 2")
                    paragraph.paragraph_format.space_after = Pt(2)
                _inline(paragraph, item.text)


def _label(doc: Any, text: str) -> None:
    paragraph = doc.add_paragraph()
    paragraph.paragraph_format.space_before = Pt(8)
    paragraph.paragraph_format.space_after = Pt(2)
    paragraph.paragraph_format.keep_with_next = True
    run = paragraph.add_run(text)
    run.bold = True
    run.font.color.rgb = RGBColor(0x1C, 0x24, 0x30)


def _note(doc: Any, text: str, size: float = 9) -> Any:
    paragraph = doc.add_paragraph()
    run = paragraph.add_run(clean(text))
    run.italic = True
    run.font.size = Pt(size)
    run.font.color.rgb = TEXT_GREY
    return paragraph


# ------------------------------------------------------------- document


def _new_document(scan: dict[str, Any]) -> Any:
    doc = Document()
    styles = doc.styles
    normal = styles["Normal"]
    normal.font.name = "Calibri"
    normal.font.size = Pt(10.5)
    normal.paragraph_format.space_after = Pt(4)
    for name, size in (("Heading 1", 17), ("Heading 2", 13.5), ("Heading 3", 11.5)):
        style = styles[name]
        style.font.name = "Calibri"
        style.font.size = Pt(size)
        style.font.color.rgb = RGBColor(0x1C, 0x24, 0x30)
    styles["Title"].font.name = "Calibri"
    styles["Title"].font.size = Pt(30)
    styles["Title"].font.color.rgb = RGBColor(0x1C, 0x24, 0x30)

    section = doc.sections[0]
    section.page_width, section.page_height = Cm(21), Cm(29.7)  # A4
    for side in ("left_margin", "right_margin"):
        setattr(section, side, Cm(2))
    section.top_margin, section.bottom_margin = Cm(2), Cm(1.8)
    section.different_first_page_header_footer = True  # clean cover page

    header = section.header.paragraphs[0]
    header.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    run = header.add_run(f"AWS security assessment · account {scan['account_id']} · Confidential")
    run.font.size = Pt(8)
    run.font.color.rgb = TEXT_GREY

    footer = section.footer.paragraphs[0]
    footer.alignment = WD_ALIGN_PARAGRAPH.CENTER
    footer.add_run("Page ").font.size = Pt(8)
    _add_field(footer, "PAGE")
    footer.add_run(" of ").font.size = Pt(8)
    _add_field(footer, "NUMPAGES")

    props = doc.core_properties
    props.title = f"AWS security assessment for account {scan['account_id']}"
    props.subject = "AWS misconfiguration scan"
    props.author = "aws-misconfig-scanner"
    props.comments = f"Created by aws-misconfig-scanner {__version__} with Prowler {scan.get('prowler_version') or ''}"
    return doc


def _page_break(doc: Any) -> None:
    doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)


def _cover(doc: Any, scan: dict[str, Any], summary: dict[str, Any], problem_counts: dict[str, int]) -> None:
    for _ in range(3):
        doc.add_paragraph()
    doc.add_paragraph("AWS Security Assessment", style="Title")
    subtitle = doc.add_paragraph()
    run = subtitle.add_run(f"Misconfiguration scan of AWS account {scan['account_id']}")
    run.font.size = Pt(14)
    run.font.color.rgb = TEXT_GREY

    rating = doc.add_paragraph()
    rating.paragraph_format.space_before = Pt(18)
    rating.paragraph_format.space_after = Pt(18)
    highest = summary["highest_severity"]
    label = rating.add_run("Overall risk: ")
    label.font.size = Pt(14)
    level = rating.add_run(highest.upper() if highest else "NO FAILED CHECKS")
    level.bold = True
    level.font.size = Pt(14)
    level.font.color.rgb = RGBColor.from_string(SEVERITY_FILL.get(highest or "", "157F3B"))
    if highest:
        hint = rating.add_run("  (the most severe problem found)")
        hint.font.size = Pt(10)
        hint.font.color.rgb = TEXT_GREY

    _kv_table(
        doc,
        [
            ("AWS account", scan["account_id"]),
            ("Scanned as", scan["caller_arn"]),
            ("Regions", _regions_text(scan["regions"]).capitalize()),
            ("Scan started", _when(scan.get("started_at") or scan["created_at"])),
            ("Scan finished", _when(scan.get("finished_at"))),
            ("Duration", _duration(scan)),
            ("Checks run", f"{scan['checks_done']:,} of {scan['checks_total']:,}"),
            ("Scan status", scan["status"].capitalize()),
            ("Scanner", f"aws-misconfig-scanner {__version__} with Prowler {scan.get('prowler_version') or '—'}"),
            ("Report created", datetime.now().astimezone().strftime("%d %B %Y, %H:%M %Z").strip()),
        ],
    )
    doc.add_paragraph()
    if scan["demo"]:
        _note(doc, "Demo report: this scan ran against a simulated AWS account, not a real one.", size=10)
    if scan["status"] != "completed":
        _note(doc, f"This scan did not finish ({scan['status']}). The report only covers the checks that ran.", 10)
    if problem_counts["expired"]:
        _note(doc, "The temporary AWS keys expired during this scan, so the results are incomplete. "
                   "Scan again with fresh keys for a complete report.", 10)
    _note(
        doc,
        "This report describes security weaknesses in an AWS account. Share it only with people who need it.",
        size=10,
    )
    _page_break(doc)


def _summary(doc: Any, scan: dict[str, Any], summary: dict[str, Any], issues: list[dict[str, Any]],
             services: list[dict[str, Any]]) -> None:
    doc.add_heading("1. Summary", level=1)
    severe = summary["by_severity"]["critical"]["findings"] + summary["by_severity"]["high"]["findings"]
    text = (
        f"The scan ran {_plural(scan['checks_done'], 'check')} against AWS account {scan['account_id']} in "
        f"{_regions_text(scan['regions'])}. "
    )
    if summary["failed"]:
        text += (
            f"It found {_plural(summary['failed'], 'failed finding')} in {_plural(summary['failed_checks'], 'check')}. "
            f"{_plural(severe, 'finding is', 'findings are')} critical or high severity"
            f"{'. Fix those first.' if severe else '.'}"
        )
    else:
        text += "It found no failed findings."
    doc.add_paragraph(text)
    _note(doc, "A finding is one resource checked by one check. For example, one security group that is open "
               "to the internet is one failed finding.")

    table = doc.add_table(rows=1 + len(SEVERITIES), cols=3)
    table.style = "Table Grid"
    table.autofit = False
    for cell, title in zip(table.rows[0].cells, ["Severity", "Failed findings", "Failed checks"]):
        _set_cell(cell, title, bold=True, color="FFFFFF")
        _shade_cell(cell, HEADER_FILL)
    for row, severity in zip(table.rows[1:], SEVERITIES):
        cells = row.cells
        _severity_cell(cells[0], severity)
        _set_cell(cells[1], f"{summary['by_severity'][severity]['findings']:,}")
        _set_cell(cells[2], f"{summary['by_severity'][severity]['checks']:,}")
    for row in table.rows:
        for cell, width in zip(row.cells, (5, 4.5, 4.5)):
            cell.width = Cm(width)

    pass_rate = f"{summary['pass_rate']:.1f}%" if summary["pass_rate"] is not None else "—"
    doc.add_paragraph()
    doc.add_paragraph(
        f"Passed: {summary['passed']:,}   ·   Failed: {summary['failed']:,}   ·   Manual review: {summary['manual']:,}"
        f"   ·   Muted: {summary['muted']:,}   ·   Pass rate: {pass_rate}"
    )

    if issues:
        doc.add_heading("Fix these first", level=2)
        doc.add_paragraph("The most severe failed checks. Each title is the safe setting that some resources don't meet.")
        for index, issue in enumerate(issues[:10], start=1):
            paragraph = doc.add_paragraph()
            paragraph.paragraph_format.left_indent = Cm(0.8)
            paragraph.paragraph_format.first_line_indent = Cm(-0.6)
            paragraph.add_run(f"{index}.\t")
            tag = paragraph.add_run(f"[{issue['severity'].upper()}] ")
            tag.bold = True
            tag.font.color.rgb = RGBColor.from_string(SEVERITY_FILL[issue["severity"]])
            paragraph.add_run(clean(issue["title"]))
            count = paragraph.add_run(f"  ({_plural(issue['failed'], 'resource')}, {issue['service']})")
            count.font.color.rgb = TEXT_GREY

    if services:
        doc.add_heading("Failed findings by service", level=2)
        _table(
            doc,
            ["Service", "Critical", "High", "Medium", "Low", "Info", "Total"],
            [[s["service"], s["critical"], s["high"], s["medium"], s["low"], s["informational"], s["total"]]
             for s in services[:20]],
            [4.6, 2, 2, 2, 2, 2, 2.4],
        )
        if len(services) > 20:
            _note(doc, f"Showing the 20 services with the most failed findings out of {len(services)}.")

    doc.add_heading("How to read this report", level=2)
    for line in (
        "Each check title describes the **safe setting**. A failed check means some resources don't meet it. "
        "For example, if the check \u201cEBS snapshot is not public\u201d failed, at least one snapshot is public.",
        "**Critical** and **high** findings can lead directly to data exposure or account takeover. Fix them first.",
        "**Medium** and **low** findings weaken your defences or your ability to detect attacks.",
        "**Manual review** means the scanner can't decide on its own. Someone needs to check it.",
        "**Muted** findings belong to resources that AWS Control Tower manages. Prowler mutes them by default "
        "because you shouldn't change those resources by hand.",
        "A passed check means no problem was found in the resources the scanner could read. "
        "It doesn't guarantee that the account is secure.",
    ):
        paragraph = doc.add_paragraph(style="List Bullet")
        _inline(paragraph, line)
    _page_break(doc)


def _finding(doc: Any, number: int, check: dict[str, Any], rows: list[dict[str, Any]], total: int,
             include_steps: bool) -> None:
    heading = doc.add_heading(level=3)
    heading.add_run(f"2.{number}  ")
    tag = heading.add_run(f"[{check['severity'].upper()}] ")
    tag.font.color.rgb = RGBColor.from_string(SEVERITY_FILL[check["severity"]])
    heading.add_run(f"Failed: {clean(check['title'])}")

    frameworks = sorted(check["compliance"])
    framework_text = ", ".join(frameworks[:MAX_FRAMEWORKS])
    if len(frameworks) > MAX_FRAMEWORKS:
        framework_text += f" and {len(frameworks) - MAX_FRAMEWORKS} more"
    _kv_table(
        doc,
        [
            ("Severity", check["severity"].capitalize()),
            ("Service", check["service"]),
            ("Check ID", check["check_id"]),
            ("Result", f"Failed for {_plural(total, 'resource')}"),
            ("Compliance", framework_text or "—"),
        ],
        key_width=3.6,
        value_width=13.4,
    )

    _label(doc, "Summary")
    _markdown(doc, check["description"])
    _label(doc, "Impact")
    _markdown(doc, check["risk"])
    _label(doc, "Remediation")
    _markdown(doc, check["recommendation"])
    # The reader chooses on the download page whether to include the hands-on
    # steps (AWS console walkthrough and AWS CLI command).
    if include_steps and check["remediation_console"]:
        _label(doc, "Steps in the AWS console")
        _markdown(doc, check["remediation_console"])
    if include_steps and check["remediation_cli"]:
        _label(doc, "AWS CLI")
        _code(doc, check["remediation_cli"])
    links = [u for u in [check["recommendation_url"], *check["additional_urls"]] if u]
    if links:
        _label(doc, "More information")
        for url in list(dict.fromkeys(links))[:5]:
            paragraph = doc.add_paragraph(style="List Bullet")
            paragraph.paragraph_format.space_after = Pt(1)
            _hyperlink(paragraph, url)

    _label(doc, "Affected resources")
    _table(
        doc,
        ["Resource", "Region", "Details"],
        [[f"{r['resource_name']}\n{r['resource_uid']}" if r["resource_name"] and r["resource_name"] != r["resource_uid"]
          else r["resource_uid"] or r["resource_name"], r["region"], _shorten(r["status_extended"])] for r in rows],
        [5.6, 2.4, 9],
    )
    if total > len(rows):
        _note(doc, f"Showing the first {len(rows):,} of {total:,} resources. The CSV export in the dashboard has the full list.")
    doc.add_paragraph()


def _findings(doc: Any, db: Database, scan_id: int, issues: list[dict[str, Any]], include_steps: bool) -> None:
    doc.add_heading("2. Findings", level=1)
    if not issues:
        doc.add_paragraph("No checks failed.")
        return
    doc.add_paragraph(
        "Each failed check below has a summary, its impact and the remediation, followed by "
        "the resources that failed. The most severe problems come first."
    )
    number = 0
    for severity in SEVERITIES:
        group = [issue for issue in issues if issue["severity"] == severity]
        if not group:
            continue
        doc.add_heading(f"{severity.capitalize()} severity ({_plural(len(group), 'check')})", level=2)
        for issue in group:
            number += 1
            check = db.get_check(scan_id, issue["check_id"])
            rows, total = db.results(scan_id, status="failed", check_id=issue["check_id"], limit=MAX_RESOURCES_PER_CHECK)
            _finding(doc, number, check, rows, total, include_steps)


def _appendices(doc: Any, db: Database, scan: dict[str, Any], summary: dict[str, Any]) -> None:
    _page_break(doc)
    doc.add_heading("Appendix A. Checks that need manual review", level=1)
    manual = db.checks_by_status(scan["id"], "manual")
    if manual:
        doc.add_paragraph("The scanner can't decide these on its own. Ask someone who knows the account to review them.")
        _table(doc, ["Service", "Check"], [[c["service"], c["title"]] for c in manual[:MAX_MANUAL_CHECKS]], [3.5, 13.5])
    else:
        doc.add_paragraph("None.")

    doc.add_heading("Appendix B. Permission errors during the scan", level=1)
    counts = db.problem_counts(scan["id"])
    if counts["expired"]:
        doc.add_paragraph(
            f"The temporary keys expired during the scan. AWS refused {_plural(counts['expired'], 'request')} "
            "after that, and the scan was stopped early."
        )
    if counts["permission"]:
        doc.add_paragraph(
            f"AWS refused {_plural(counts['permission'], 'request')} because the scanning user lacked permissions. "
            "Checks that needed these requests could not look at everything. Give the scanning user the AWS managed "
            "SecurityAudit and ViewOnlyAccess policies, plus the extra read-only policy shipped with the scanner "
            "(iam/scanner-extra-permissions.json), and scan again."
        )
        problems = db.problems(scan["id"], kind="permission", limit=MAX_PERMISSION_ERRORS)
        _table(doc, ["Where", "Message"], [[p["source"], p["message"]] for p in problems], [3.5, 13.5],
               mono_columns=(1,))
        if counts["permission"] > len(problems):
            _note(doc, f"Showing the first {len(problems)} of {counts['permission']:,}. The dashboard lists them all.")
    elif not counts["expired"]:
        doc.add_paragraph("None. The scanning user could read everything the checks asked for.")
    if counts["other"]:
        _note(doc, f"Prowler also logged {_plural(counts['other'], 'other message')}. Most are harmless. "
                   "They are listed in the dashboard under Scan messages.")

    doc.add_heading("Appendix C. About this scan", level=1)
    for line in (
        f"The scan used Prowler {scan.get('prowler_version') or ''}, an open-source cloud security tool, "
        "through aws-misconfig-scanner. It only made read-only AWS API calls and changed nothing in the account.",
        f"It checked {_regions_text(scan['regions'])} and recorded {summary['total']:,} results.",
        "The AWS keys used for the scan were kept in memory only. They are not stored in this report or anywhere else.",
        "Many checks map to compliance frameworks such as CIS, PCI DSS, ISO 27001 and the AWS Foundational "
        "Security Best Practices. The Compliance row of each finding lists them.",
    ):
        doc.add_paragraph(clean(line), style="List Bullet")


def build_report(db: Database, scan_id: int, include_steps: bool = True) -> bytes:
    """Build the Word report.

    include_steps: when True, each finding also shows the AWS console steps and
    the AWS CLI command. When False, those two blocks are left out and the
    report keeps only the summary, impact and remediation text.
    """
    scan = db.get_scan(scan_id)
    if scan is None:
        raise ValueError(f"Scan {scan_id} doesn't exist.")
    summary = db.summary(scan_id)
    issues = db.issues(scan_id)
    doc = _new_document(scan)
    _cover(doc, scan, summary, db.problem_counts(scan_id))
    _summary(doc, scan, summary, issues, db.failed_by_service(scan_id))
    _findings(doc, db, scan_id, issues, include_steps)
    _appendices(doc, db, scan, summary)
    buffer = io.BytesIO()
    doc.save(buffer)
    return buffer.getvalue()
