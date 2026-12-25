"""Word (DOCX) report for one scan.

Layout: cover page, summary, one section per failed check (summary, impact,
remediation, affected resources), then appendices.

Each finding's remediation can include the AWS console steps and the AWS CLI
command. The dashboard asks the reader whether to include those before the
download, and passes include_steps through to build_report.

The client version (build_report with client details) is written for the
account owner instead of the person who ran the scan: a cover with the client's
name, an executive summary, a findings table with IDs (F-01, F-02, ...), a
remediation plan, and no scanner internals such as check IDs, the scanning
user or links to the dashboard.
"""

from __future__ import annotations

import io
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from docx import Document
from docx.enum.table import WD_ROW_HEIGHT_RULE, WD_TABLE_ALIGNMENT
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
ACCENT_FILL = "FFB547"  # the dashboard's brand colour
TEXT_GREY = RGBColor(0x5C, 0x68, 0x78)
_ILLEGAL_XML = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")
_LIST_MARKER = re.compile(r"^\s*(?:[-*•]|\d+[.)])\s+")

# The Word report doesn't name the scanning tool (Prowler) or link to its website (hub.prowler.com,
# docs.prowler.com). A few of its check texts mention it; these rules turn that into neutral words.
_TOOL_URL = re.compile(r"https?://\S*prowler\S*", re.IGNORECASE)
_TOOL_NAME_RULES = (
    (re.compile(r"\b([Tt])he Prowler finding\b"), r"\1he finding"),
    (re.compile(r"\bRe-run Prowler\b", re.IGNORECASE), "Re-run the scan"),
    (re.compile(r"\bProwler Cloud\b"), "the scanner"),
    (re.compile(r"\b([Tt])he Prowler\b"), r"\1he scanner"),
    (re.compile(r"\bProwler's\b"), "the scanner's"),
    (re.compile(r"\bProwler\b"), "the scanner"),
    (re.compile(r"prowler", re.IGNORECASE), "scanner"),  # inside tag names and other words
)

# Client report: suggested time to fix each severity, and what each level means.
FIX_WITHIN = {"critical": "7 days", "high": "30 days", "medium": "90 days", "low": "90 days",
              "informational": "When convenient"}
SEVERITY_MEANING = {
    "critical": "Can lead directly to data exposure or account takeover.",
    "high": "A serious weakness that can lead to data exposure or account takeover.",
    "medium": "Weakens your defences or your ability to detect attacks.",
    "low": "A small weakness or a missed best practice.",
    "informational": "Good to know. No direct risk.",
}


@dataclass(frozen=True)
class ClientDetails:
    """Who a client report is for and who prepared it. Every field is optional."""

    name: str = ""
    prepared_by: str = ""
    reference: str = ""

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


def _tool_free(text: str | None) -> str:
    """A check text (summary, impact, fix steps) without the scanning tool's name or links to its website."""
    text = _TOOL_URL.sub("", text or "")
    for pattern, replacement in _TOOL_NAME_RULES:
        text = pattern.sub(replacement, text)
    return text


def _tool_free_details(text: str) -> str:
    """Result details contain real resource names, which must stay exact. Only the tool's own wording changes."""
    return re.sub(r"\bProwler's\b", "the scanner's", text)


def _shorten(text: str, limit: int = 1000, client: bool = False) -> str:
    """Some Prowler details list hundreds of IAM actions. The CSV export keeps the full text."""
    if len(text) <= limit:
        return text
    # The client doesn't have the dashboard, so don't point them to its CSV export.
    return text[:limit].rstrip() + (" … (shortened)" if client else " … (shortened, see the CSV export)")


def _slug(text: str) -> str:
    """Letters, digits and dashes only, so typed text is safe in a download file name."""
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:60].strip("-")


def filename(scan: dict[str, Any], client: ClientDetails | None = None) -> str:
    day = (scan.get("finished_at") or scan["created_at"])[:10]
    if client is not None:
        return f"aws-security-report-{_slug(client.name) or scan['account_id']}-{day}.docx"
    return f"aws-security-report-{scan['account_id']}-{day}-scan{scan['id']}.docx"


def _when(value: str | None) -> str:
    if not value:
        return "—"
    return datetime.fromisoformat(value).astimezone().strftime("%d %B %Y, %H:%M %Z").strip()


def _day(value: str | None) -> str:
    """A date without the time, for example 4 December 2026."""
    moment = datetime.fromisoformat(value).astimezone() if value else datetime.now().astimezone()
    return f"{moment.day} {moment:%B %Y}"


def _first_sentence(text: str | None, limit: int = 220) -> str:
    """The first sentence of a Prowler text, without Markdown, as a one-line reason."""
    lines = [_LIST_MARKER.sub("", line).strip() for line in textfmt.to_plain(text).split("\n")]
    lines = [line for line in lines if line]
    if not lines:
        return ""
    first = lines[0]
    if first.endswith(":") and len(lines) > 1:  # "Without timely rotation:" followed by a list
        first = f"{first} {lines[1]}"
    match = re.match(r"(.+?[.!?])(?:\s|$)", first)
    sentence = match.group(1) if match else first
    if len(sentence) > limit:
        sentence = sentence[:limit].rsplit(" ", 1)[0].rstrip(",;:") + " …"
    elif sentence[-1] not in ".!?":
        sentence += "."
    return clean(sentence)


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


def _cell_border(cell: Any, color: str, size: int, sides: tuple[str, ...] = ("left", "right")) -> None:
    """Border on some sides of a cell. size is in eighths of a point."""
    borders = OxmlElement("w:tcBorders")
    for side in ("top", "left", "bottom", "right"):  # the order Word expects
        if side in sides:
            edge = OxmlElement(f"w:{side}")
            edge.set(qn("w:val"), "single")
            edge.set(qn("w:sz"), str(size))
            edge.set(qn("w:space"), "0")
            edge.set(qn("w:color"), color)
            borders.append(edge)
    cell._tc.get_or_add_tcPr().insert_element_before(borders, "w:shd", *_AFTER_SHD_IN_TCPR)


def _keep_rows_whole(table: Any) -> None:
    """Don't split a table row across two pages."""
    for row in table.rows:
        cant_split = OxmlElement("w:cantSplit")
        row._tr.get_or_add_trPr().insert_element_before(
            cant_split, "w:trHeight", "w:tblHeader", "w:tblCellSpacing", "w:jc", "w:hidden", "w:ins", "w:del",
            "w:trPrChange",
        )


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
    _grid_widths(table, widths_cm)
    return table


def _grid_widths(table: Any, widths_cm: list[float]) -> None:
    """Word sizes columns from the cell widths, LibreOffice and Google Docs from the table grid. Set both."""
    for column, width in zip(table.columns, widths_cm):
        column.width = Cm(width)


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
    _grid_widths(table, [key_width, value_width])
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


def _client_label(scan: dict[str, Any], client: ClientDetails) -> str:
    return clean(client.name) or f"AWS account {scan['account_id']}"


def _new_document(scan: dict[str, Any], client: ClientDetails | None = None) -> Any:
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
    if client is None:
        header_text = f"AWS security assessment · account {scan['account_id']} · Confidential"
    else:
        header_text = f"{_client_label(scan, client)} · AWS Security Assessment · Confidential"
    run = header.add_run(header_text)
    run.font.size = Pt(8)
    run.font.color.rgb = TEXT_GREY

    footer = section.footer.paragraphs[0]
    footer.alignment = WD_ALIGN_PARAGRAPH.CENTER
    if client is not None and client.prepared_by:
        prepared = footer.add_run(f"Prepared by {clean(client.prepared_by)}   ·   ")
        prepared.font.size = Pt(8)
        prepared.font.color.rgb = TEXT_GREY
    footer.add_run("Page ").font.size = Pt(8)
    _add_field(footer, "PAGE")
    footer.add_run(" of ").font.size = Pt(8)
    _add_field(footer, "NUMPAGES")

    props = doc.core_properties
    if client is None:
        props.title = f"AWS security assessment for account {scan['account_id']}"
        props.subject = "AWS misconfiguration scan"
        props.author = "aws-misconfig-scanner"
        props.comments = f"Created by aws-misconfig-scanner {__version__}"
    else:
        props.title = f"AWS security assessment for {_client_label(scan, client)}"
        props.subject = "AWS security assessment"
        props.author = clean(client.prepared_by)
        props.last_modified_by = clean(client.prepared_by)
        props.comments = ""
        # Otherwise the file properties show the date of python-docx's built-in template.
        props.created = props.modified = datetime.now(timezone.utc).replace(microsecond=0)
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
            ("Scanner", f"aws-misconfig-scanner {__version__}"),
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
        doc.add_paragraph("The most severe problems found in this scan.")
        for index, issue in enumerate(issues[:10], start=1):
            paragraph = doc.add_paragraph()
            paragraph.paragraph_format.left_indent = Cm(0.8)
            paragraph.paragraph_format.first_line_indent = Cm(-0.6)
            paragraph.add_run(f"{index}.\t")
            tag = paragraph.add_run(f"[{issue['severity'].upper()}] ")
            tag.bold = True
            tag.font.color.rgb = RGBColor.from_string(SEVERITY_FILL[issue["severity"]])
            paragraph.add_run(clean(issue["issue_title"]))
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
        "Each heading in section 2 names the **problem** found, for example \u201cEBS Snapshot Is Publicly Shared\u201d.",
        "**Critical** and **high** findings can lead directly to data exposure or account takeover. Fix them first.",
        "**Medium** and **low** findings weaken your defences or your ability to detect attacks.",
        "**Manual review** means the scanner can't decide on its own. Someone needs to check it.",
        "**Muted** findings belong to resources that AWS Control Tower manages. The scanner mutes them by default "
        "because you shouldn't change those resources by hand.",
        "A passed check means no problem was found in the resources the scanner could read. "
        "It doesn't guarantee that the account is secure.",
    ):
        paragraph = doc.add_paragraph(style="List Bullet")
        _inline(paragraph, line)
    _page_break(doc)


def _finding(doc: Any, label: str, check: dict[str, Any], rows: list[dict[str, Any]], total: int,
             include_steps: bool, client: bool = False) -> None:
    heading = doc.add_heading(level=3)
    heading.add_run(f"{label}  ")
    tag = heading.add_run(f"[{check['severity'].upper()}] ")
    tag.font.color.rgb = RGBColor.from_string(SEVERITY_FILL[check["severity"]])
    heading.add_run(clean(check["issue_title"]))

    # Prowler's own score (ProwlerThreatScore) is not a framework the reader needs.
    frameworks = sorted(name for name in check["compliance"] if "prowler" not in name.lower())
    framework_text = ", ".join(frameworks[:MAX_FRAMEWORKS])
    if len(frameworks) > MAX_FRAMEWORKS:
        framework_text += f" and {len(frameworks) - MAX_FRAMEWORKS} more"
    if client:
        # No Prowler check ID: it means nothing to the client. The F-ID identifies the finding.
        pairs = [
            ("Severity", check["severity"].capitalize()),
            ("Affected resources", f"{total:,}"),
            ("Fix within", FIX_WITHIN.get(check["severity"], "—")),
            ("Service", check["service"]),
            ("Compliance", framework_text or "—"),
        ]
    else:
        pairs = [
            ("Severity", check["severity"].capitalize()),
            ("Service", check["service"]),
            ("Check ID", check["check_id"]),
            ("Compliance", framework_text or "—"),
        ]
    _kv_table(doc, pairs, key_width=3.6, value_width=13.4)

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
    # No links to Prowler's website (hub.prowler.com, docs.prowler.com). The AWS documentation links stay.
    links = [u for u in [check["recommendation_url"], *check["additional_urls"]] if u and "prowler" not in u.lower()]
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
          else r["resource_uid"] or r["resource_name"], r["region"],
          _shorten(_tool_free_details(r["status_extended"]), client=client)]
         for r in rows],
        [5.6, 2.4, 9],
    )
    if total > len(rows):
        more = "The full list is available on request." if client else "The CSV export in the dashboard has the full list."
        _note(doc, f"Showing the first {len(rows):,} of {total:,} resources. {more}")
    doc.add_paragraph()


def _load_check(db: Database, scan_id: int, check_id: str) -> dict[str, Any] | None:
    """A check with its texts ready for the report (see _tool_free)."""
    check = db.get_check(scan_id, check_id)
    if check is not None:
        for key in ("title", "issue_title", "description", "risk", "recommendation", "remediation_console",
                    "remediation_cli"):
            check[key] = _tool_free(check[key])
    return check


def _by_severity(issues: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Failed checks in report order: grouped by severity, most severe first."""
    return [issue for severity in SEVERITIES for issue in issues if issue["severity"] == severity]


def _finding_ids(issues: list[dict[str, Any]]) -> dict[str, str]:
    """Client report IDs (F-01, F-02, ...) by check ID, in report order."""
    ordered = _by_severity(issues)
    width = max(2, len(str(len(ordered))))
    return {issue["check_id"]: f"F-{number:0{width}d}" for number, issue in enumerate(ordered, start=1)}


def _findings(doc: Any, db: Database, scan_id: int, issues: list[dict[str, Any]], include_steps: bool,
              client: bool = False) -> None:
    doc.add_heading("5. Detailed findings" if client else "2. Findings", level=1)
    if not issues:
        doc.add_paragraph("No problems found." if client else "No checks failed.")
        return
    if client:
        doc.add_paragraph(
            "Each finding below has a summary, its impact and the remediation, followed by the affected "
            "resources. The IDs match the table in section 4."
        )
    else:
        doc.add_paragraph(
            "Each problem below has a summary, its impact and the remediation, followed by "
            "the affected resources. The most severe problems come first."
        )
    ids = _finding_ids(issues)
    number = 0
    for severity in SEVERITIES:
        group = [issue for issue in issues if issue["severity"] == severity]
        if not group:
            continue
        noun = "finding" if client else "check"
        doc.add_heading(f"{severity.capitalize()} severity ({_plural(len(group), noun)})", level=2)
        for issue in group:
            number += 1
            check = _load_check(db, scan_id, issue["check_id"])
            rows, total = db.results(scan_id, status="failed", check_id=issue["check_id"], limit=MAX_RESOURCES_PER_CHECK)
            label = ids[issue["check_id"]] if client else f"2.{number}"
            _finding(doc, label, check, rows, total, include_steps, client)


def _appendices(doc: Any, db: Database, scan: dict[str, Any], summary: dict[str, Any]) -> None:
    _page_break(doc)
    doc.add_heading("Appendix A. Checks that need manual review", level=1)
    manual = db.checks_by_status(scan["id"], "manual")
    if manual:
        doc.add_paragraph("The scanner can't decide these on its own. Ask someone who knows the account to review them.")
        _table(doc, ["Service", "Check"], [[c["service"], _tool_free(c["title"])] for c in manual[:MAX_MANUAL_CHECKS]],
               [3.5, 13.5])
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
        _note(doc, f"The scan also logged {_plural(counts['other'], 'other message')}. Most are harmless. "
                   "They are listed in the dashboard under Scan messages.")

    doc.add_heading("Appendix C. About this scan", level=1)
    for line in (
        f"The scan used aws-misconfig-scanner {__version__}. It only made read-only AWS API calls and changed "
        "nothing in the account.",
        f"It checked {_regions_text(scan['regions'])} and recorded {summary['total']:,} results.",
        "The AWS keys used for the scan were kept in memory only. They are not stored in this report or anywhere else.",
        "Many checks map to compliance frameworks such as CIS, PCI DSS, ISO 27001 and the AWS Foundational "
        "Security Best Practices. The Compliance row of each finding lists them.",
    ):
        doc.add_paragraph(clean(line), style="List Bullet")


# ------------------------------------------------------- attack paths (internal only)


def _principal_cell(path: dict[str, Any]) -> str:
    name, arn = path["principal_name"], path["principal_arn"]
    return f"{name}\n{arn}" if arn and arn != name else (name or arn)


def _privesc_how(path: dict[str, Any]) -> str:
    parts = []
    if path.get("detail"):
        parts.append(path["detail"])
    if path.get("methods"):
        parts.append("Techniques: " + ", ".join(path["methods"][:12]))
    if path.get("actions"):
        parts.append("Enabling actions: " + ", ".join(path["actions"][:12]))
    return "\n".join(parts)


def _chain_path(chain: dict[str, Any]) -> str:
    hops = chain["data"].get("hops", [])
    path = chain["principal_name"] + "".join(f"  \u2192  {hop['name']}" for hop in hops)
    reasons = [f"{hop['name']}: {hop['trust']}" for hop in hops]
    return "\n".join([path, *reasons])


def _attack_paths(doc: Any, db: Database, scan_id: int) -> None:
    """Section 3 of the internal report. Deliberately left out of the client report."""
    privesc = db.attack_paths(scan_id, "privesc")
    chains = db.attack_paths(scan_id, "role_chain")
    blast = db.attack_paths(scan_id, "blast_radius")

    doc.add_heading("3. Attack paths", level=1)
    doc.add_paragraph(
        "This section analyses IAM to show where an attacker could gain more access than they start with. "
        "The paths come from read-only data; nothing in the account was changed or actually exploited."
    )
    _note(doc, "These are possible paths, not confirmed exploits. IAM conditions, permissions boundaries, SCPs "
               "and (for most actions) resource limits are not evaluated, so confirm each one before acting.")

    if not (privesc or chains or blast):
        doc.add_paragraph("No attack paths were found in what the scanner could read. "
                          "This does not prove that none exist.")
        return

    if privesc:
        doc.add_heading("Privilege escalation", level=2)
        doc.add_paragraph("Users or roles that could raise their own privileges.")
        table = _table(
            doc, ["Severity", "Principal", "How it could escalate", "Permissions from"],
            [["", _principal_cell(p), _privesc_how(p), "\n".join(p["via"][:6])] for p in privesc],
            [2.4, 4.6, 6.7, 3.3],
        )
        for row, path in zip(table.rows[1:], privesc):
            _severity_cell(row.cells[0], path["severity"])
        _keep_rows_whole(table)

    if chains:
        doc.add_heading("Role assumption chains", level=2)
        doc.add_paragraph("A limited principal that can reach a privileged role by assuming one or more roles "
                          "(sts:AssumeRole plus the role's trust policy).")
        table = _table(
            doc, ["Severity", "Starts from", "Path to a privileged role"],
            [["", _principal_cell(chain), _chain_path(chain)] for chain in chains],
            [2.4, 4.6, 10.0],
        )
        for row, chain in zip(table.rows[1:], chains):
            _severity_cell(row.cells[0], chain["severity"])
        _keep_rows_whole(table)

    if blast:
        doc.add_heading("Blast radius (compute roles)", level=2)
        exposed = db.internet_exposed_count(scan_id)
        text = ("Roles used by compute (EC2, Lambda and similar) that hold dangerous permissions. If a workload "
                "using one is compromised, the attacker gains these permissions.")
        if exposed:
            text += (f" This account also has {_plural(exposed, 'internet-exposed resource')} among the failed "
                     "findings, which raises the chance of such a compromise.")
        doc.add_paragraph(text)
        table = _table(
            doc, ["Severity", "Role", "Used by", "What a compromise grants"],
            [["", _principal_cell(role), "\n".join(role["data"].get("used_by", [])),
              "\n".join(role["data"].get("capabilities", []))] for role in blast],
            [2.0, 4.5, 4.5, 6.0],
        )
        for row, role in zip(table.rows[1:], blast):
            _severity_cell(row.cells[0], role["severity"])
        _keep_rows_whole(table)


# ------------------------------------------------------- client report


def _owner_text(scan: dict[str, Any], client: ClientDetails) -> str:
    if client.name:
        return f"the AWS account of {clean(client.name)} ({scan['account_id']})"
    return f"AWS account {scan['account_id']}"


def _cover_band(doc: Any) -> None:
    """Dark title band with a thin accent line under it, across the page."""
    band = doc.add_table(rows=2, cols=1)
    band.alignment = WD_TABLE_ALIGNMENT.CENTER
    band.autofit = False
    title_cell, line_cell = band.rows[0].cells[0], band.rows[1].cells[0]
    for cell, fill in ((title_cell, HEADER_FILL), (line_cell, ACCENT_FILL)):
        cell.width = Cm(17)
        _shade_cell(cell, fill)
    band.rows[1].height = Cm(0.18)
    band.rows[1].height_rule = WD_ROW_HEIGHT_RULE.EXACTLY
    title = title_cell.paragraphs[0]
    title.paragraph_format.space_before = Pt(30)
    title.paragraph_format.space_after = Pt(2)
    title.paragraph_format.left_indent = Cm(0.5)
    run = title.add_run("AWS Security Assessment")
    run.font.size = Pt(30)
    run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
    subtitle = title_cell.add_paragraph()
    subtitle.paragraph_format.space_after = Pt(30)
    subtitle.paragraph_format.left_indent = Cm(0.5)
    run = subtitle.add_run("Cloud security configuration review")
    run.font.size = Pt(13)
    run.font.color.rgb = RGBColor(0xC9, 0xD2, 0xDE)


def _client_cover(doc: Any, scan: dict[str, Any], summary: dict[str, Any], problem_counts: dict[str, int],
                  client: ClientDetails) -> None:
    doc.add_paragraph()
    _cover_band(doc)

    label = doc.add_paragraph()
    label.paragraph_format.space_before = Pt(36)
    label.paragraph_format.space_after = Pt(0)
    run = label.add_run("PREPARED FOR")
    run.bold = True
    run.font.size = Pt(9)
    run.font.color.rgb = TEXT_GREY
    name = doc.add_paragraph()
    name.paragraph_format.space_after = Pt(18)
    run = name.add_run(_client_label(scan, client))
    run.bold = True
    run.font.size = Pt(22)
    run.font.color.rgb = RGBColor(0x1C, 0x24, 0x30)

    pairs: list[tuple[str, Any]] = []
    if client.prepared_by:
        pairs.append(("Prepared by", clean(client.prepared_by)))
    if client.reference:
        pairs.append(("Reference", clean(client.reference)))
    pairs += [
        ("AWS account", scan["account_id"]),
        ("Regions", _regions_text(scan["regions"]).capitalize()),
        ("Assessment date", _day(scan.get("finished_at") or scan["created_at"])),
        ("Report date", _day(None)),
        ("Classification", "Confidential"),
    ]
    _kv_table(doc, pairs)

    doc.add_paragraph()
    highest = summary["highest_severity"]
    badge = doc.add_table(rows=1, cols=2)
    badge.autofit = False
    key, value = badge.rows[0].cells
    _set_cell(key, "Overall risk", bold=True, size=12)
    _shade_cell(key, "EEF1F5")
    _set_cell(value, highest.upper() if highest else "NO PROBLEMS FOUND", bold=True, size=12,
              color=SEVERITY_FONT.get(highest or "", "FFFFFF"))
    _shade_cell(value, SEVERITY_FILL.get(highest or "", "157F3B"))
    for cell, width in ((key, 4.5), (value, 5.5)):
        cell.width = Cm(width)
        cell.paragraphs[0].paragraph_format.space_before = Pt(5)
        cell.paragraphs[0].paragraph_format.space_after = Pt(5)
    _grid_widths(badge, [4.5, 5.5])
    value.paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.CENTER
    _note(doc, "Based on the most severe problem found." if highest else "No problems found in this review.")

    doc.add_paragraph()
    if scan["demo"]:
        _note(doc, "Demo report: this review ran against a simulated AWS account, not a real one.", size=10)
    if scan["status"] != "completed":
        _note(doc, "This review did not finish. The report only covers the checks that ran.", size=10)
    if problem_counts["expired"]:
        _note(doc, "The temporary access expired during the review, so the results are incomplete.", size=10)
    _note(doc, f"Confidential. This report describes security weaknesses in {_owner_text(scan, client)}. "
               "Share it only with people who need it.", size=10)
    _page_break(doc)


def _severity_tiles(doc: Any, summary: dict[str, Any]) -> None:
    """One coloured tile per severity with the number of problems."""
    tiles = doc.add_table(rows=2, cols=len(SEVERITIES))
    tiles.alignment = WD_TABLE_ALIGNMENT.CENTER
    tiles.autofit = False
    for index, severity in enumerate(SEVERITIES):
        count = summary["by_severity"][severity]["checks"]
        fill = SEVERITY_FILL[severity] if count else "E3E8EF"
        font = SEVERITY_FONT[severity] if count else "8A94A3"
        number, name = tiles.rows[0].cells[index], tiles.rows[1].cells[index]
        _set_cell(number, f"{count:,}", bold=True, size=24, color=font)
        _set_cell(name, "Info" if severity == "informational" else severity.capitalize(), bold=True, size=9,
                  color=font)
        number.paragraphs[0].paragraph_format.space_before = Pt(6)
        name.paragraphs[0].paragraph_format.space_after = Pt(6)
        for cell in (number, name):
            cell.paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.CENTER
            cell.width = Cm(17 / len(SEVERITIES))
            _shade_cell(cell, fill)
            _cell_border(cell, "FFFFFF", 36)  # white gaps between the tiles


def _recommendations(summary: dict[str, Any]) -> list[str]:
    """Fix-by advice per severity. Severities with the same deadline share one line."""
    by_severity = summary["by_severity"]
    phases: list[tuple[list[str], str]] = []
    for severity in SEVERITIES[:-1]:  # informational has no deadline
        if phases and phases[-1][1] == FIX_WITHIN[severity]:
            phases[-1][0].append(severity)
        else:
            phases.append(([severity], FIX_WITHIN[severity]))
    lines = []
    for severities, when in phases:
        count = sum(by_severity[s]["checks"] for s in severities)
        if not count:
            continue
        line = f"**Fix the {_plural(count, 'problem')} rated {' or '.join(severities)} within {when}.**"
        if severities == ["critical"]:
            line += " They can lead directly to data exposure or account takeover."
        lines.append(line)
    info = by_severity["informational"]["checks"]
    if info:
        lines.append(f"**Review the {_plural(info, 'informational item')}** when convenient.")
    lines.append("**Scan the account again after the fixes** to confirm them, and repeat the review regularly, "
                 "for example every quarter.")
    return lines


def _executive_summary(doc: Any, db: Database, scan: dict[str, Any], summary: dict[str, Any],
                       issues: list[dict[str, Any]], client: ClientDetails, ids: dict[str, str]) -> None:
    doc.add_heading("1. Executive summary", level=1)
    doc.add_paragraph(
        f"On {_day(scan.get('finished_at') or scan['created_at'])}, we reviewed the security settings of "
        f"{_owner_text(scan, client)} in {_regions_text(scan['regions'])}. We ran "
        f"{_plural(scan['checks_done'], 'automated check')}. The review only read settings, so nothing in the "
        "account was changed."
    )
    highest = summary["highest_severity"]
    by_severity = summary["by_severity"]
    severe = by_severity["critical"]["checks"] + by_severity["high"]["checks"]
    paragraph = doc.add_paragraph()
    paragraph.add_run("Overall risk: ").bold = True
    level = paragraph.add_run(highest.upper() if highest else "NO PROBLEMS FOUND")
    level.bold = True
    level.font.color.rgb = RGBColor.from_string(SEVERITY_FILL.get(highest or "", "157F3B"))
    if summary["failed_checks"]:
        text = (f". We found {_plural(summary['failed_checks'], 'security problem')} affecting "
                f"{_plural(db.failed_resource_count(scan['id']), 'resource')}.")
        if severe:
            text += f" {_plural(severe, 'of them is', 'of them are')} critical or high severity. Fix those first."
        paragraph.add_run(text)
    else:
        paragraph.add_run(". We found no security problems in the settings we could read.")
    if summary["pass_rate"] is not None:
        checked = summary["passed"] + summary["failed"]
        _note(doc, f"Of the {checked:,} resource settings we checked, {summary['passed']:,} "
                   f"({summary['pass_rate']:.1f}%) were configured correctly.", size=10)

    doc.add_paragraph().paragraph_format.space_after = Pt(0)
    _severity_tiles(doc, summary)
    _note(doc, "Number of problems found, by severity.")

    if issues:
        doc.add_heading("Most important problems", level=2)
        for index, issue in enumerate(_by_severity(issues)[:5], start=1):
            paragraph = doc.add_paragraph()
            paragraph.paragraph_format.left_indent = Cm(0.8)
            paragraph.paragraph_format.first_line_indent = Cm(-0.6)
            paragraph.paragraph_format.space_after = Pt(0)
            paragraph.paragraph_format.keep_with_next = True
            paragraph.add_run(f"{index}.\t")
            tag = paragraph.add_run(f"[{issue['severity'].upper()}] ")
            tag.bold = True
            tag.font.color.rgb = RGBColor.from_string(SEVERITY_FILL[issue["severity"]])
            paragraph.add_run(clean(issue["issue_title"])).bold = True
            extra = paragraph.add_run(f"  ({ids[issue['check_id']]}, {_plural(issue['failed'], 'resource')})")
            extra.font.color.rgb = TEXT_GREY
            check = _load_check(db, scan["id"], issue["check_id"])
            reason = _first_sentence(check["risk"] if check else "")
            if reason:
                line = doc.add_paragraph()
                line.paragraph_format.left_indent = Cm(0.8)
                line.paragraph_format.space_after = Pt(5)
                run = line.add_run(reason)
                run.font.size = Pt(9.5)
                run.font.color.rgb = TEXT_GREY

    doc.add_heading("What we recommend", level=2)
    for line in _recommendations(summary):
        _inline(doc.add_paragraph(style="List Bullet"), line)
    _page_break(doc)


def _scope(doc: Any, db: Database, scan: dict[str, Any], summary: dict[str, Any], problem_counts: dict[str, int],
           client: ClientDetails) -> None:
    doc.add_heading("2. Scope and approach", level=1)
    day = _day(scan.get("finished_at") or scan["created_at"])
    pairs: list[tuple[str, Any]] = [("Client", clean(client.name))] if client.name else []
    pairs += [
        ("AWS account", scan["account_id"]),
        ("Regions", _regions_text(scan["regions"]).capitalize()),
        ("Assessment date", day),
        ("Checks run", f"{scan['checks_done']:,}"),
        ("Access used", "Read-only"),
    ]
    _kv_table(doc, pairs)

    doc.add_heading("Approach", level=2)
    for line in (
        "We used read-only access, so the review could not change anything in the account.",
        "Automated checks compared the account's settings with AWS security best practices. The checks map to "
        "frameworks such as the CIS AWS Foundations Benchmark, PCI DSS, ISO 27001 and the AWS Foundational "
        "Security Best Practices.",
        "Each problem found has a severity from Critical to Low. Appendix A explains what each level means.",
    ):
        doc.add_paragraph(line, style="List Bullet")

    doc.add_heading("Limitations", level=2)
    lines = [
        f"This is a point-in-time review of the settings on {day}. Changes made after that are not covered.",
        "The checks look at AWS settings only. They don't test applications, try to break in, or review people "
        "and processes.",
        "A passed check means no problem was found in what the review could read. It doesn't guarantee that the "
        "account is secure.",
    ]
    if scan["status"] != "completed":
        lines.append("The review did not finish, so the results only cover the checks that ran.")
    if problem_counts["expired"]:
        lines.append("The temporary access expired during the review, so some checks did not run.")
    if problem_counts["permission"]:
        lines.append(f"AWS refused {_plural(problem_counts['permission'], 'read request')} because the review's "
                     "access was limited, so some areas were not fully reviewed.")
    manual = len(db.checks_by_status(scan["id"], "manual"))
    if manual:
        lines.append(f"{_plural(manual, 'check needs', 'checks need')} a manual review by someone who knows the "
                     "account (Appendix B).")
    if summary["muted"]:
        lines.append(f"{_plural(summary['muted'], 'result')} for resources managed by AWS Control Tower "
                     f"{'was' if summary['muted'] == 1 else 'were'} left out, because those resources shouldn't "
                     "be changed by hand.")
    for line in lines:
        doc.add_paragraph(line, style="List Bullet")
    # The remediation plan follows on the same page: both are short.


def _findings_at_a_glance(doc: Any, issues: list[dict[str, Any]], ids: dict[str, str]) -> None:
    doc.add_heading("4. Findings at a glance", level=1)
    if not issues:
        doc.add_paragraph("No problems found.")
        _page_break(doc)
        return
    doc.add_paragraph("Every problem found, most severe first. Section 5 describes each one under the same ID.")
    ordered = _by_severity(issues)
    table = _table(
        doc,
        ["ID", "Finding", "Severity", "Resources", "Fix within"],
        [[ids[i["check_id"]], i["issue_title"], "", f"{i['failed']:,}", FIX_WITHIN.get(i["severity"], "—")]
         for i in ordered],
        [1.6, 8.9, 2.2, 2.0, 2.3],
    )
    for row, issue in zip(table.rows[1:], ordered):
        _severity_cell(row.cells[2], issue["severity"])
    _keep_rows_whole(table)
    _page_break(doc)


def _remediation_plan(doc: Any, issues: list[dict[str, Any]], ids: dict[str, str]) -> None:
    doc.add_heading("3. Remediation plan", level=1)
    if not issues:
        doc.add_paragraph("Nothing to fix. Repeat the review regularly, for example every quarter.")
        _page_break(doc)
        return
    doc.add_paragraph("We suggest fixing the problems in this order. The time frames are our recommendation; "
                      "adjust them to your own risk policy if needed.")
    rows, severities = [], []
    for severity in SEVERITIES:
        group = [issue for issue in issues if issue["severity"] == severity]
        if not group:
            continue
        first, last = ids[group[0]["check_id"]], ids[group[-1]["check_id"]]
        rows.append([len(rows) + 1, "", f"{len(group):,}  ({first if first == last else f'{first} to {last}'})",
                     f"{sum(issue['failed'] for issue in group):,}", FIX_WITHIN.get(severity, "—")])
        severities.append(severity)
    table = _table(doc, ["Priority", "Severity", "Findings", "Resources", "Fix within"], rows,
                   [2.0, 3.0, 6.2, 2.6, 3.2])
    for row, severity in zip(table.rows[1:], severities):
        _severity_cell(row.cells[1], severity)
    doc.add_paragraph()
    for line in (
        "Section 4 lists every finding. Section 5 explains what is wrong, why it matters and how to fix it.",
        "After each step, scan the account again to confirm the fixes.",
    ):
        doc.add_paragraph(line, style="List Bullet")
    _page_break(doc)


def _client_appendices(doc: Any, db: Database, scan: dict[str, Any], client: ClientDetails) -> None:
    _page_break(doc)
    doc.add_heading("Appendix A. Severity levels", level=1)
    table = _table(doc, ["Severity", "What it means", "Fix within"],
                   [["", SEVERITY_MEANING[s], FIX_WITHIN[s]] for s in SEVERITIES], [3.0, 10.8, 3.2])
    for row, severity in zip(table.rows[1:], SEVERITIES):
        _severity_cell(row.cells[0], severity)

    doc.add_heading("Appendix B. Checks that need manual review", level=1)
    manual = db.checks_by_status(scan["id"], "manual")
    if manual:
        doc.add_paragraph("The automated checks can't decide these. Someone who knows the account should review them.")
        _table(doc, ["Service", "Check"], [[c["service"], _tool_free(c["title"])] for c in manual[:MAX_MANUAL_CHECKS]],
               [3.5, 13.5])
    else:
        doc.add_paragraph("None.")

    doc.add_heading("Appendix C. About this report", level=1)
    lines = []
    if client.prepared_by:
        lines.append(f"{clean(client.prepared_by)} prepared this report for {_client_label(scan, client)}.")
    lines += [
        f"The report describes the AWS settings as they were on {_day(scan.get('finished_at') or scan['created_at'])}. "
        "It is not a guarantee that the account is secure, and it does not replace a full security audit or a "
        "penetration test.",
        "The review used read-only access keys. They were kept in memory only and are not in this report.",
        "This report is confidential. Share it only with people who need it.",
    ]
    for line in lines:
        doc.add_paragraph(clean(line), style="List Bullet")


def build_report(db: Database, scan_id: int, include_steps: bool = True,
                 client: ClientDetails | None = None) -> bytes:
    """Build the Word report.

    include_steps: when True, each finding also shows the AWS console steps and
    the AWS CLI command. When False, those two blocks are left out and the
    report keeps only the summary, impact and remediation text.

    client: when given, build the client version instead (see the module
    docstring). Every field of ClientDetails is optional.
    """
    scan = db.get_scan(scan_id)
    if scan is None:
        raise ValueError(f"Scan {scan_id} doesn't exist.")
    summary = db.summary(scan_id)
    issues = db.issues(scan_id)
    for issue in issues:
        issue["issue_title"] = _tool_free(issue["issue_title"])
    problem_counts = db.problem_counts(scan_id)
    doc = _new_document(scan, client)
    if client is None:
        _cover(doc, scan, summary, problem_counts)
        _summary(doc, scan, summary, issues, db.failed_by_service(scan_id))
        _findings(doc, db, scan_id, issues, include_steps)
        _attack_paths(doc, db, scan_id)  # internal report only; never in the client version
        _appendices(doc, db, scan, summary)
    else:
        ids = _finding_ids(issues)
        _client_cover(doc, scan, summary, problem_counts, client)
        _executive_summary(doc, db, scan, summary, issues, client, ids)
        _scope(doc, db, scan, summary, problem_counts, client)
        _remediation_plan(doc, issues, ids)
        _findings_at_a_glance(doc, issues, ids)
        _findings(doc, db, scan_id, issues, include_steps, client=True)
        _client_appendices(doc, db, scan, client)
    buffer = io.BytesIO()
    doc.save(buffer)
    return buffer.getvalue()
