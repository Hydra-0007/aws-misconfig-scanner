"""A small, safe parser for the Markdown used in Prowler's check texts.

Prowler writes descriptions, risks and fix steps with a few Markdown features:
bold, italics, inline code, bullet and numbered lists, and code blocks. This
module turns them into HTML for the dashboard and into blocks the Word report
can use. Everything is HTML-escaped first, so text such as `<BUCKET_NAME>`
shows up literally and can never inject markup.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from markupsafe import Markup, escape

_INLINE = re.compile(
    r"`(?P<code>[^`\n]+)`"
    r"|\*\*(?P<bold>[^*\n]+?)\*\*"
    # Italics only when the text starts with a letter, so policy snippets
    # such as "*" or "s3:*" are left alone.
    r"|(?<![\w*])\*(?P<italic>[A-Za-z][^*\n]*?[\w.!?)])\*(?![\w*])"
)
_BULLET = re.compile(r"^(?P<indent>\s*)[-*•]\s+(?P<text>.*)$")
_NUMBER = re.compile(r"^(?P<indent>\s*)(?P<num>\d+)[.)]\s+(?P<text>.*)$")
_FENCE = re.compile(r"^\s*```\s*(?P<lang>[\w+-]*)\s*$")


@dataclass
class ListItem:
    level: int
    ordered: bool
    number: int | None
    text: str


@dataclass
class Block:
    kind: str  # "paragraph", "list" or "code"
    lines: list[str] = field(default_factory=list)
    items: list[ListItem] = field(default_factory=list)
    lang: str = ""


def parse_inline(text: str) -> list[tuple[str, str]]:
    """Split a line into (style, text) parts. Styles: text, bold, italic, code."""
    parts: list[tuple[str, str]] = []
    pos = 0
    for match in _INLINE.finditer(text):
        if match.start() > pos:
            parts.append(("text", text[pos:match.start()]))
        kind = match.lastgroup or "text"
        parts.append((kind, match.group(kind)))
        pos = match.end()
    if pos < len(text):
        parts.append(("text", text[pos:]))
    return parts


def parse_blocks(text: str | None) -> list[Block]:
    text = (text or "").replace("\r\n", "\n").replace("\r", "\n")
    blocks: list[Block] = []
    paragraph: list[str] = []
    items: list[ListItem] = []
    code: Block | None = None

    def flush() -> None:
        if paragraph:
            blocks.append(Block("paragraph", lines=paragraph.copy()))
            paragraph.clear()
        if items:
            blocks.append(Block("list", items=items.copy()))
            items.clear()

    for line in text.split("\n"):
        if code is not None:
            if _FENCE.match(line):
                blocks.append(code)
                code = None
            else:
                code.lines.append(line)
            continue
        fence = _FENCE.match(line)
        if fence:
            flush()
            code = Block("code", lang=fence["lang"])
            continue
        if not line.strip():
            flush()
            continue
        bullet, number = _BULLET.match(line), _NUMBER.match(line)
        match = bullet or number
        if match:
            if paragraph:
                blocks.append(Block("paragraph", lines=paragraph.copy()))
                paragraph.clear()
            indent = len(match["indent"].expandtabs(4))
            items.append(
                ListItem(
                    level=min(indent // 2, 3),
                    ordered=number is not None and bullet is None,
                    number=int(number["num"]) if number and not bullet else None,
                    text=match["text"].strip(),
                )
            )
            continue
        if items and line[:1] in (" ", "\t"):
            items[-1].text += " " + line.strip()  # wrapped list item
            continue
        if items:
            blocks.append(Block("list", items=items.copy()))
            items.clear()
        paragraph.append(line.strip())
    if code is not None:  # unclosed code block
        blocks.append(code)
    flush()
    return blocks


def _inline_html(text: str) -> str:
    out = []
    for kind, value in parse_inline(text):
        safe = escape(value)
        if kind == "code":
            out.append(f"<code>{safe}</code>")
        elif kind == "bold":
            out.append(f"<strong>{safe}</strong>")
        elif kind == "italic":
            out.append(f"<em>{safe}</em>")
        else:
            out.append(str(safe))
    return "".join(out)


def _list_html(items: list[ListItem]) -> str:
    html: list[str] = []
    stack: list[tuple[int, str]] = []
    for item in items:
        tag = "ol" if item.ordered else "ul"
        while stack and stack[-1][0] > item.level:
            html.append(f"</li></{stack.pop()[1]}>")
        if stack and stack[-1][0] == item.level and stack[-1][1] == tag:
            html.append("</li><li>")
        else:
            if stack and stack[-1][0] == item.level:  # list type changes at the same level
                html.append(f"</li></{stack.pop()[1]}>")
            start = f' start="{item.number}"' if item.ordered and item.number not in (None, 1) else ""
            html.append(f"<{tag}{start}><li>")
            stack.append((item.level, tag))
        html.append(_inline_html(item.text))
    while stack:
        html.append(f"</li></{stack.pop()[1]}>")
    return "".join(html)


def to_html(text: str | None) -> Markup:
    out = []
    for block in parse_blocks(text):
        if block.kind == "paragraph":
            out.append("<p>" + "<br>".join(_inline_html(line) for line in block.lines) + "</p>")
        elif block.kind == "code":
            out.append(f'<pre class="code"><code>{escape(chr(10).join(block.lines))}</code></pre>')
        else:
            out.append(_list_html(block.items))
    return Markup("".join(out))


def to_plain(text: str | None) -> str:
    """Markdown-free text, for CSV exports."""
    lines: list[str] = []
    for block in parse_blocks(text):
        if block.kind == "paragraph":
            lines.append(" ".join("".join(v for _, v in parse_inline(line)) for line in block.lines))
        elif block.kind == "code":
            lines.extend(block.lines)
        else:
            for item in block.items:
                marker = f"{item.number}." if item.ordered else "-"
                text_only = "".join(v for _, v in parse_inline(item.text))
                lines.append(f"{'  ' * item.level}{marker} {text_only}")
    return "\n".join(lines)
