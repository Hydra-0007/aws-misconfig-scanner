"""Headings that name the problem a failed check found.

Prowler check titles describe the safe setting, for example
"EBS snapshot is not public". When a check fails, the dashboard and the report
show the problem instead: "EBS Snapshot Is Publicly Shared".

The headings live in data/issue_titles.csv, one row per check, so they can be
reviewed and edited (in Excel, for example) without touching code. Changes are
picked up the next time the dashboard starts.
"""

from __future__ import annotations

import csv
import functools
import re
from pathlib import Path

DATA_FILE = Path(__file__).parent / "data" / "issue_titles.csv"
FIELDS = ("check_id", "severity", "service", "prowler_title", "issue_title")
MAX_LENGTH = 100

# Short words that stay lowercase inside a title (AP-style title case).
_SMALL_WORDS = frozenset(
    "a an the and but or nor for as at by in of on to via per vs".split()
)
# Of those, the ones that are never part of a phrasal verb. A capitalized
# "In" or "On" is kept on purpose ("Sign In", "Turned On"), but a capitalized
# "The" or "And" in the middle of a title is always a mistake.
_ALWAYS_LOWER = frozenset("a an the and but or nor".split())
# Words containing code, numbers, paths or quotes are kept exactly as written,
# for example "iam:PassRole", "TLSv1.1", "0.0.0.0/0" or "'dev'".
_KEEP_AS_WRITTEN = re.compile(r"[:*/.\d'\"\\=]")
_LEADING = re.compile(r"^[(\[\"'\u201c]+")
_TRAILING = re.compile(r"[)\],;!?\u201d]+$")
# Network ranges are not "numbers" a heading has to keep.
_CIDR = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}|::/\d{1,3}")
_NUMBER = re.compile(r"\b\d+(?:\.\d+)?\b")


def _case_part(part: str, force_capital: bool) -> str:
    if not part:
        return part
    if part.islower():
        if part in _SMALL_WORDS and not force_capital:
            return part
        return part[0].upper() + part[1:]
    plain_capitalized = part[0].isupper() and part[1:].islower()
    if plain_capitalized and part.lower() in _ALWAYS_LOWER and not force_capital:
        return part.lower()
    return part  # capitalized words, acronyms and product names such as IAM, CloudTrail, IMDSv2


def _case_word(word: str, force_capital: bool) -> str:
    lead = _LEADING.match(word)
    trail = _TRAILING.search(word)
    start = lead.end() if lead else 0
    end = trail.start() if trail else len(word)
    core = word[start:end]
    if not core or _KEEP_AS_WRITTEN.search(core):
        return word
    force_capital = force_capital or bool(lead)
    parts = core.split("-")
    cased = [_case_part(parts[0], force_capital)] + [_case_part(p, False) for p in parts[1:]]
    return word[:start] + "-".join(cased) + word[end:]


def title_case(text: str) -> str:
    """AP-style title case that leaves acronyms, product names and code alone."""
    words = text.split(" ")
    last = len(words) - 1
    return " ".join(_case_word(w, force_capital=(i == 0 or i == last)) for i, w in enumerate(words))


def numbers_missing(prowler_title: str, issue_title: str) -> list[str]:
    """Numbers from the Prowler title (ports, days, versions) that the heading lost."""
    numbers = _NUMBER.findall(_CIDR.sub(" ", prowler_title))
    return [n for n in dict.fromkeys(numbers) if n not in issue_title]


@functools.lru_cache(maxsize=1)
def load() -> dict[str, str]:
    """check_id -> heading. Read once per process (restart the dashboard to reload)."""
    if not DATA_FILE.exists():
        return {}
    # utf-8-sig also reads files saved by Excel, which adds a byte-order mark.
    with DATA_FILE.open(encoding="utf-8-sig", newline="") as handle:
        return {
            row["check_id"].strip(): row["issue_title"].strip()
            for row in csv.DictReader(handle)
            if row.get("check_id") and row.get("issue_title")
        }


def issue_title(check_id: str, prowler_title: str) -> str:
    """The heading for a failed check.

    A check without a heading (for example a new check after a Prowler upgrade)
    falls back to its Prowler title with a "Failed:" prefix, so nothing breaks.
    """
    return load().get(check_id) or f"Failed: {prowler_title}"


def check_ids_matching(text: str) -> list[str]:
    """Checks whose heading contains the text (case-insensitive), for search boxes."""
    needle = text.strip().lower()
    if not needle:
        return []
    return [check_id for check_id, title in load().items() if needle in title.lower()]
