"""Shared HTML helpers for the four report generators.

Every function here was previously copied verbatim into each generator; keeping
one definition guarantees the reports render severity, badges and escaping the
same way. Generator-specific variants (e.g. Manifest's risk_label) stay local.
"""
from __future__ import annotations

import html
from collections import Counter
from pathlib import Path
from typing import Any

from report_module.common import render_pdf_atomic
from report_module.privacy import redact_text

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}


def esc(value: Any) -> str:
    """Redact detected secrets, then escape the value for HTML."""
    return html.escape(redact_text("" if value is None else str(value)))


def severity_class(severity: Any) -> str:
    return {
        "CRITICAL": "critical",
        "HIGH": "high",
        "MEDIUM": "medium",
        "LOW": "low",
        "UNKNOWN": "unknown",
    }.get(str(severity).upper(), "unknown")


# Nhãn trạng thái hiển thị bằng tiếng Việt; tên severity (CRITICAL...) và nhãn
# phân loại (ACTIONABLE...) là thuật ngữ kỹ thuật nên giữ nguyên.
STATE_TEXT = {
    "SUCCESS": "THÀNH CÔNG", "ERROR": "LỖI", "PARTIAL": "MỘT PHẦN",
    "VALID": "HỢP LỆ", "CHECK": "CẦN KIỂM TRA", "YES": "CÓ", "NO": "KHÔNG",
    "NOT SCANNED": "CHƯA QUÉT", "NO INPUT": "KHÔNG CÓ ĐẦU VÀO",
    "NO FINDING": "KHÔNG CÓ PHÁT HIỆN", "NO REPORTED FINDING": "KHÔNG CÓ PHÁT HIỆN",
    "UNKNOWN SEVERITY": "CHƯA RÕ MỨC ĐỘ",
}


def state_text(text: Any) -> str:
    return STATE_TEXT.get(str(text), str(text))


def badge(text: Any, css_class: str = "neutral") -> str:
    return f'<span class="badge {css_class}">{esc(state_text(text))}</span>'


def sev_badge(severity: str) -> str:
    return badge(severity, severity_class(severity))


def short_text(value: Any, limit: int = 180) -> str:
    """Collapse whitespace and shorten long text so tables do not overflow."""
    text = " ".join(str(value or "").split())
    if not text:
        return "N/A"
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def risk_label(counts: Counter) -> tuple[str, str]:
    if counts.get("CRITICAL", 0):
        return "CRITICAL", "danger"
    if counts.get("HIGH", 0):
        return "HIGH", "high-risk"
    if counts.get("MEDIUM", 0):
        return "MEDIUM", "medium-risk"
    if counts.get("LOW", 0):
        return "LOW", "low-risk"
    if counts.get("UNKNOWN", 0):
        return "UNKNOWN", "medium-risk"
    return "NO FINDING", "ok"


def max_severity(counts: Counter | dict[str, int]) -> str:
    for level in SEVERITY_ORDER:
        if counts.get(level, 0):
            return level
    return "UNKNOWN"


def norm_severity(value: Any) -> str:
    sev = str(value or "UNKNOWN").upper()
    return sev if sev in SEVERITY_RANK else "UNKNOWN"


def make_pdf(html_text: str, pdf_path: Path, *, source_ids=None) -> bool:
    return render_pdf_atomic(html_text, pdf_path, source_ids=source_ids)
