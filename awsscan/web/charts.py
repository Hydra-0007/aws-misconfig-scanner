"""Geometry for the small SVG charts. Drawn server-side, so no chart library is needed."""

from __future__ import annotations

from typing import Any

from awsscan.db import SEVERITIES


def service_bars(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Horizontal stacked bars (0-100 wide) of failed findings per service."""
    largest = max((row["total"] for row in rows), default=0) or 1
    bars = []
    for row in rows:
        x = 0.0
        segments = []
        for severity in SEVERITIES:
            width = row.get(severity, 0) * 100 / largest
            if width:
                segments.append({"severity": severity, "x": round(x, 3), "width": round(width, 3)})
                x += width
        bars.append({"service": row["service"], "total": row["total"], "segments": segments})
    return bars


def trend_columns(rows: list[dict[str, Any]], min_slots: int = 6) -> dict[str, Any]:
    """Stacked columns of failed findings per scan, oldest first.

    Each scan gets a slot 10 units wide in an SVG that is 100 units high. There
    are at least `min_slots` slots, so a few scans don't become huge blocks.
    """
    slots = max(len(rows), min_slots)
    largest = max((row["total"] for row in rows), default=0) or 1
    columns = []
    for index, row in enumerate(rows):
        bottom = 100.0
        segments = []
        for severity in SEVERITIES:
            height = row.get(severity, 0) * 92 / largest
            if height:
                bottom -= height
                segments.append({"severity": severity, "y": round(bottom, 3), "height": round(height, 3)})
        columns.append({"x": index * 10 + 2, "segments": segments, "total": row["total"], "scan_id": row["id"],
                        "finished_at": row["finished_at"]})
    return {"width": slots * 10, "columns": columns, "empty_slots": slots - len(rows)}
