"""Navigation and concise execution summaries for all generated reports."""
import html
import os
from pathlib import Path
import re
from urllib.parse import quote

from report_module.paths import RESULTS_DIR, REPORTS_DIR
from report_module.catalog import load_json


# Nhãn tiếng Việt cho các giá trị trạng thái; giá trị gốc vẫn được in kèm để đối chiếu với JSON.
STATUS_LABELS = {
    "success": "thành công", "partial": "một phần", "error": "lỗi", "unknown": "không rõ",
    "matched": "khớp metadata", "unavailable": "không có metadata", "mismatch": "không khớp",
    "complete": "đầy đủ", "observed": "có quan sát", "reported": "theo target được báo cáo",
    "inconclusive": "chưa kết luận",
    "node_collector": "node collector",
    "node_collector_and_reported_diagnostics": "node collector và chẩn đoán đã báo cáo",
    "reported_image_targets": "các target của image được báo cáo",
    "remote_observations": "quan sát từ xa",
}


def status_label(value):
    """'thành công (success)'; giá trị chưa có nhãn giữ nguyên."""
    raw = str(value)
    label = STATUS_LABELS.get(raw)
    return html.escape(label) + " (" + html.escape(raw) + ")" if label else html.escape(raw)


def scan_status_html(scan, label=""):
    scan = scan or {}
    values = [("Thực thi", scan.get("status", "unknown")),
              ("Xác minh", scan.get("verification", "unavailable")),
              ("Phạm vi", (scan.get("coverage") or {}).get("status", "unknown"))]
    coverage = scan.get('coverage') or {}
    scope = coverage.get('scope') or ('node_collector' if scan.get('schema') == 'cluster-scan-metadata/1' else None)
    if scope:
        values.append(('Loại phạm vi', scope))
    title = html.escape(label) + ": " if label else ""
    note = coverage.get('note') or ('Phạm vi node không xác minh độc lập toàn bộ resource/image.' if scope == 'node_collector' else '')
    return '<p class="scan-status">' + title + " · ".join(
        "<b>" + key + ":</b> " + status_label(value) for key, value in values) + ("<br>" + html.escape(str(note)) if note else '') + "</p>"


def data_paths(inputs):
    paths, seen = [], set()
    for value in inputs:
        if value is None:
            continue
        path = Path(value).expanduser().resolve()
        if not path.is_file() or str(path) in seen:
            continue
        seen.add(str(path))
        paths.append(path)
        data = load_json(path) if path.suffix == ".json" else {}
        candidates = [item.get("path") for item in data.get("source_files", []) if isinstance(item, dict)]
        scan = data.get("scan") or {}
        candidates.extend((data.get("source_file"), scan.get("output_path"), scan.get("log_path")))
        candidates.append(str(path.with_suffix(".meta.json")) if path.suffix == ".json" else None)
        for candidate in candidates:
            if candidate:
                source = Path(candidate).expanduser()
                if source.is_absolute() and source.is_file() and str(source) not in seen:
                    seen.add(str(source))
                    paths.append(source)
    return paths


def enhance_report(text, *, family, output_path, input_paths=(), artifact_paths=()):
    """Add heading anchors and relative links while preserving report content."""
    base = Path(output_path).resolve().parent
    headings = []
    counter = 0
    def anchor(match):
        nonlocal counter
        level, attrs, content = match.groups()
        counter += 1
        label = html.unescape(re.sub(r"<[^>]*>", "", content)).strip()
        existing = re.search(r'\bid=["\']([^"\']+)["\']', attrs)
        identity = existing.group(1) if existing else "section-" + str(counter)
        if not existing:
            attrs += ' id="' + identity + '"'
        headings.append((identity, label))
        return "<h" + level + attrs + ">" + content + "</h" + level + ">"
    text = re.sub(r"<h(2)\b([^>]*)>(.*?)</h\1>", anchor, text, flags=re.I | re.S)
    toc = "".join('<li><a href="#' + html.escape(identity, quote=True) + '">'
                  + html.escape(label) + "</a></li>" for identity, label in headings)
    links, seen = [], set()
    paths = [*data_paths(input_paths), *[Path(p) for p in artifact_paths if p is not None]]
    sid = os.environ.get("THESIS_SESSION_ID", "")
    if sid:
        paths.append(RESULTS_DIR / family / sid / "session.meta.json")
    for path in paths:
        path = Path(path).resolve()
        # CSV files are written before HTML; missing/failed outputs never get links.
        if str(path) in seen or not path.is_file():
            continue
        seen.add(str(path))
        label = ("Metadata phiên" if path.name == "session.meta.json" else
                 ("CSV: " if path.suffix == ".csv" else "JSON: " if path.suffix == ".json" else "") + path.name)
        url = quote(os.path.relpath(path, base), safe="/")
        links.append('<a href="' + html.escape(url, quote=True) + '">' + html.escape(label) + "</a>")
    index = quote(os.path.relpath(REPORTS_DIR / family / "index.html", base), safe="/")
    navigation = ('<nav class="report-navigation" aria-label="Mục lục báo cáo">'
                  '<p><b>Phiên xử lý:</b> <code>' + html.escape(sid or "Không có session") + "</code>"
                  + '</p><p class="report-files">'
                  '<a href="' + index + '">Chỉ mục các phiên ' + html.escape(family) + "</a>"
                  + (" · " + " · ".join(links) if links else "") + "</p>"
                  '<b>Mục lục</b><ol>' + toc + "</ol></nav>")
    position = re.search(r"<h2\b", text, flags=re.I)
    if position:
        text = text[:position.start()] + navigation + text[position.start():]
    else:
        text = text.replace("<body>", "<body>" + navigation, 1)
    css = """<style>
.report-navigation{border:1px solid #cbd5e1;background:#f8fafc;padding:12px 16px;margin:18px 0}
.report-navigation ol{columns:2;column-gap:28px;margin:6px 0;padding-left:20px}
.report-navigation li{margin:4px 0;break-inside:avoid}
.report-navigation a{color:#164c8c;text-decoration:underline;overflow-wrap:anywhere}
.report-navigation p{margin:4px 0 8px}.report-files{font-size:11px}
.scan-status{border-left:3px solid #52799b;background:#f1f5f9;padding:7px 9px;font-size:10px;line-height:1.45}
h2[id]{scroll-margin-top:12px}
@media print{.report-files{display:none}.report-navigation{break-inside:avoid}}
</style>"""
    return text.replace("</head>", css + "</head>", 1)
