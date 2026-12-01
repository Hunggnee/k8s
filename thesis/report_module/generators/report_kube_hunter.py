#!/usr/bin/env python3
"""
report_kube_hunter.py

Sinh báo cáo HTML/PDF từ output `kube-hunter --report json`.

Nguồn dữ liệu:
  - Không có --json: đọc 2 file mặc định trong results/kube-hunter/<session>/raw/
        kube-hunter-master.json   (master)
        kube-hunter-worker.json   (worker)
    Thiếu một trong hai vẫn tạo báo cáo (mục tiêu thiếu được ghi chú rõ trong PDF);
    chỉ báo lỗi khi cả hai đều không có.
  - Có --json: chỉ dùng các file được chỉ định. Có thể truyền đường dẫn đầy đủ
    hoặc chỉ tên file (sẽ tìm trong results/kube-hunter/<session>/raw/).

Ví dụ:
  python report_module/generators/report_kube_hunter.py
  python report_module/generators/report_kube_hunter.py --json kube-hunter-master.json
  python report_module/generators/report_kube_hunter.py --json kube-hunter-192.168.10.20.json
  python report_module/generators/report_kube_hunter.py --json a.json b.json --output out/hunter.pdf

Output mặc định (không có --output):
  reports/kube-hunter/<session>/kube_hunter_report[_<tên>].html / .pdf / .csv
Khi có --output FILE: ghi tên file đó trong thư mục timestamp (.pdf hoặc .html); CSV chỉ ghi nếu có --csv.

Yêu cầu PDF: WeasyPrint (`pip install weasyprint`).
"""

from __future__ import annotations

import argparse
import csv
import html
import json
import os
import re
import shutil
import subprocess
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from report_module.sessions import (
    session_entrypoint,
    result_path,
    report_path,
    output_directory as session_dir,
    output_file as session_file,
    latest_result_dir,
    ensure_new_files,
    record_inputs,
)
from report_module.paths import PROJECT_ROOT
from report_module.presentation import enhance_report, scan_status_html
from report_module.common import (
    render_pdf_atomic, provenance_html, read_scan_metadata, validate_hunter_payload,
    atomic_json, now_iso, new_run_id, sha256,
)
from report_module.provenance import raw_source, raw_reference, references_html, references_json

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}

DEFAULT_FILES = [
    ("Master", "kube-hunter-master.json"),
    ("Worker", "kube-hunter-worker.json"),
]


# -----------------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------------


from report_module.privacy import sanitized, redact_text, csv_safe
from report_module.provenance import verify_references
from report_module.common import processing_run_id, hunter_report_state


def esc(value: Any) -> str:
    return html.escape(redact_text("" if value is None else str(value)))


def project_root() -> Path:
    """Thư mục gốc được quản lý bởi report_module.paths."""
    return PROJECT_ROOT


def severity_class(severity: Any) -> str:
    return {
        "CRITICAL": "critical",
        "HIGH": "high",
        "MEDIUM": "medium",
        "LOW": "low",
        "UNKNOWN": "unknown",
    }.get(str(severity).upper(), "unknown")


def badge(text: Any, css_class: str = "neutral") -> str:
    return f'<span class="badge {css_class}">{esc(text)}</span>'


def sev_badge(severity: str) -> str:
    return badge(severity, severity_class(severity))


def short_text(value: Any, limit: int = 180) -> str:
    text = " ".join(str(value or "").split())
    if not text:
        return "N/A"
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def norm_severity(value: Any) -> str:
    sev = str(value or "UNKNOWN").upper()
    return sev if sev in SEVERITY_RANK else "UNKNOWN"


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


def max_severity(counts: Counter) -> str:
    for level in SEVERITY_ORDER:
        if counts.get(level, 0):
            return level
    return "UNKNOWN"


def safe_stem(value: str) -> str:
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("_")
    return stem[:80] or "report"


def host_of(location: str) -> str:
    """'192.168.10.20:6443' -> '192.168.10.20'."""
    location = (location or "").strip()
    return location.rsplit(":", 1)[0] if re.search(r":\d+$", location) else location


# -----------------------------------------------------------------------------
# Đọc và chuẩn hóa dữ liệu kube-hunter
# -----------------------------------------------------------------------------


def load_kube_hunter(path: Path) -> dict[str, Any]:
    """Đọc JSON kube-hunter, báo lỗi rõ ràng nếu không đúng định dạng."""
    if not path.is_file():
        raise FileNotFoundError(f"Không tìm thấy file JSON: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"JSON không hợp lệ: {path} ({exc})") from exc
    if not isinstance(data, dict):
        raise ValueError(f"JSON phải có root là object: {path}")
    validate_hunter_payload(data)
    return sanitized(data)


def detect_role(path: Path, data: dict[str, Any]) -> str:
    name = path.name.lower()
    if "master" in name:
        return "Master"
    if "worker" in name:
        return "Worker"
    node_types = " ".join(str(n.get("type", "")) for n in data.get("nodes") or [] if isinstance(n, dict)).lower()
    if "master" in node_types:
        return "Master"
    return "Thủ công"


def detect_address(path: Path, data: dict[str, Any]) -> str:
    for node in data.get("nodes") or []:
        if isinstance(node, dict) and node.get("location"):
            return str(node["location"])
    match = re.search(r"\d{1,3}(?:\.\d{1,3}){3}", path.name)
    if match:
        return match.group(0)
    for key in ("services", "vulnerabilities"):
        for item in data.get(key) or []:
            if isinstance(item, dict) and item.get("location"):
                return host_of(str(item["location"]))
    return "N/A"


def build_target(path: Path, role: str | None = None) -> dict[str, Any]:
    scan = read_scan_metadata(path)
    if path.with_suffix(".meta.json").is_file() and (scan.get("verification") != "matched" or scan.get("status") != "success"):
        target = missing_target(role or detect_role(path, {}), path.name)
        target.update(scan=scan, stale=True)
        return target
    data = load_kube_hunter(path)
    role = role or detect_role(path, data)
    address = detect_address(path, data)
    mtime = datetime.fromtimestamp(path.stat().st_mtime).astimezone().strftime("%d/%m/%Y %H:%M:%S")

    source = raw_source(path, scan)
    nodes = [dict(n, _raw_refs=[raw_reference(source, "nodes", index)])
             for index, n in enumerate(data["nodes"])]
    services = [dict(s, _raw_refs=[raw_reference(source, "services", index)])
                for index, s in enumerate(data["services"])]
    vulns: list[dict[str, Any]] = []
    for finding_index, item in enumerate(data.get("vulnerabilities") or []):
        if not isinstance(item, dict):
            continue
        vulns.append(
            {
                "role": role,
                "address": address,
                "location": str(item.get("location") or ""),
                "vid": str(item.get("vid") or ""),
                "category": str(item.get("category") or ""),
                "severity": norm_severity(item.get("severity")),
                "name": str(item.get("vulnerability") or ""),
                "description": str(item.get("description") or ""),
                "evidence": str(item.get("evidence") or ""),
                "avd": str(item.get("avd_reference") or ""),
                "hunter": str(item.get("hunter") or ""),
                "raw_refs": [raw_reference(source, "vulnerabilities", finding_index)],
                "raw_references": references_json([raw_reference(source, "vulnerabilities", finding_index)]),
                "scan_run_id": source.get('run_id'),
            }
        )
    target = {
        "role": role,
        "address": address,
        "file": path.name,
        "mtime": mtime,
        "missing": False,
        "scan": scan,
        "nodes": nodes,
        "services": services,
        "vulns": vulns,
    }
    target['evidence_verification'] = verify_references(target)
    return target


def missing_target(role: str, filename: str) -> dict[str, Any]:
    return {
        "role": role,
        "address": "N/A",
        "file": filename,
        "mtime": "N/A",
        "missing": True,
        "nodes": [],
        "services": [],
        "vulns": [],
    }


def resolve_json_arg(raw: Path, default_dir: Path) -> Path:
    """Chấp nhận đường dẫn đầy đủ hoặc chỉ tên file (tìm trong results/kube-hunter/<session>/raw/)."""
    direct = raw.expanduser()
    if direct.is_file() or direct.is_absolute() or len(direct.parts) > 1:
        return direct.resolve()
    candidate = default_dir / direct.name
    if candidate.is_file():
        return candidate.resolve()
    return direct.resolve()  # để load_kube_hunter báo lỗi đúng đường dẫn người dùng nhập


# -----------------------------------------------------------------------------
# HTML sections
# -----------------------------------------------------------------------------


def targets_table(targets: list[dict[str, Any]]) -> str:
    rows: list[str] = []
    for t in targets:
        if t["missing"]:
            rows.append(
                "<tr>"
                f"<td><b>{esc(t['role'])}</b></td>"
                "<td>N/A</td><td class='num'>-</td><td class='num'>-</td><td class='num'>-</td>"
                f"<td>{badge('KHÔNG CÓ DỮ LIỆU', 'neutral')}</td>"
                f"<td><code>{esc(t['file'])}</code><br>chưa có file</td>"
                "</tr>"
            )
            continue
        counts = Counter(v["severity"] for v in t["vulns"])
        verified = (t.get("scan") or {}).get("verification") == "matched"
        observed = (t.get("scan") or {}).get("coverage", {}).get("status") == "observed"
        top = sev_badge(max_severity(counts)) if t["vulns"] else badge("NO FINDING" if verified and observed else "CHƯA XÁC MINH", "ok" if verified and observed else "neutral")
        rows.append(
            "<tr>"
            f"<td><b>{esc(t['role'])}</b></td>"
            f"<td><code>{esc(t['address'])}</code></td>"
            f"<td class='num'>{len(t['nodes'])}</td>"
            f"<td class='num'>{len(t['services'])}</td>"
            f"<td class='num'>{len(t['vulns'])}</td>"
            f"<td>{top}</td>"
            f"<td><code>{esc(t['file'])}</code><br>{esc(t['mtime'])}</td>"
            "</tr>"
        )
    return (
        '<table class="targets"><thead><tr><th>Vai trò</th><th>Địa chỉ</th><th>Node</th><th>Service</th>'
        "<th>Vuln</th><th>Mức cao nhất</th><th>Dữ liệu từ file (thời điểm ghi)</th></tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table>"
    )


def category_table(rows: list[dict[str, Any]]) -> str:
    if not rows:
        return '<div class="empty">Không có lỗ hổng nào để thống kê.</div>'
    buckets: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        buckets.setdefault(r["category"] or "Không phân loại", []).append(r)
    ordered = sorted(
        buckets.items(),
        key=lambda kv: (-SEVERITY_RANK[max_severity(Counter(x["severity"] for x in kv[1]))], -len(kv[1]), kv[0]),
    )
    body: list[str] = []
    for category, items in ordered:
        counts = Counter(x["severity"] for x in items)
        body.append(
            "<tr>"
            f"<td>{esc(category)}</td>"
            f"<td class='num'>{len(items)}</td>"
            f"<td class='num'>{len({x['vid'] for x in items})}</td>"
            f"<td>{sev_badge(max_severity(counts))}</td>"
            "</tr>"
        )
    return (
        '<table class="overview"><thead><tr><th>Nhóm (MITRE ATT&amp;CK for Containers)</th><th>Finding</th>'
        "<th>Loại lỗ hổng</th><th>Mức cao nhất</th></tr></thead><tbody>" + "".join(body) + "</tbody></table>"
    )


def services_table(target: dict[str, Any]) -> str:
    services = target["services"]
    if not services:
        return '<div class="empty">Không phát hiện service Kubernetes nào.</div>'
    ordered = sorted(services, key=lambda s: (str(s.get("service", "")).lower(), str(s.get("location", ""))))
    body = "".join(
        "<tr>"
        f"<td class='center'>{i}</td>"
        f"<td><b>{esc(s.get('service'))}</b></td>"
        f"<td><code>{esc(s.get('location'))}</code></td>"
        f"<td>{references_html(s.get('_raw_refs'))}</td>"
        "</tr>"
        for i, s in enumerate(ordered, start=1)
    )
    return (
        '<table class="services"><thead><tr><th>#</th><th>Service</th><th>Địa chỉ : cổng</th><th>Tham chiếu raw</th></tr></thead>'
        f"<tbody>{body}</tbody></table>"
    )


def vuln_table(rows: list[dict[str, Any]]) -> str:
    if not rows:
        return '<div class="empty">Không phát hiện lỗ hổng.</div>'
    ordered = sorted(rows, key=lambda r: (-SEVERITY_RANK[r["severity"]], r["vid"], r["location"]))
    body: list[str] = []
    for idx, r in enumerate(ordered, start=1):
        body.append(
            "<tr>"
            f"<td class='center'>{idx}</td>"
            f"<td><b>{esc(r['vid'])}</b></td>"
            f"<td>{sev_badge(r['severity'])}</td>"
            f"<td><b>{esc(r['name'])}</b><br>{esc(short_text(r['description'], 160))}</td>"
            f"<td><code>{esc(r['location'])}</code></td>"
            f"<td>{esc(short_text(r['evidence'], 110))}</td>"
            f"<td>{references_html(r.get('raw_refs'))}</td>"
            "</tr>"
        )
    return (
        '<table class="vuln-list"><thead><tr><th>#</th><th>VID</th><th>Severity</th><th>Lỗ hổng</th>'
        "<th>Vị trí</th><th>Bằng chứng</th><th>Tham chiếu raw</th></tr></thead><tbody>" + "".join(body) + "</tbody></table>"
    )


def reference_table(rows: list[dict[str, Any]]) -> str:
    """Mỗi VID một dòng: nhóm, hunter, link tham chiếu AVD."""
    if not rows:
        return '<div class="empty">Không có tham chiếu.</div>'
    seen: dict[str, dict[str, Any]] = {}
    for r in rows:
        seen.setdefault(r["vid"], r)
    ordered = sorted(seen.values(), key=lambda r: (-SEVERITY_RANK[r["severity"]], r["vid"]))
    body = "".join(
        "<tr>"
        f"<td><b>{esc(r['vid'])}</b></td>"
        f"<td>{esc(r['name'])}</td>"
        f"<td>{esc(r['category'])}</td>"
        f"<td>{esc(r['hunter'])}</td>"
        f"<td><code>{esc(r['avd'] or 'N/A')}</code></td>"
        "</tr>"
        for r in ordered
    )
    return (
        '<table class="refs"><thead><tr><th>VID</th><th>Lỗ hổng</th><th>Nhóm</th><th>Hunter</th>'
        f"<th>Tham chiếu (Aqua AVD)</th></tr></thead><tbody>{body}</tbody></table>"
    )


CSS = """
@page { size: A4; margin: 13mm 13mm 15mm 13mm; @bottom-right { content: counter(page) " / " counter(pages); font-size: 8px; color: #777; } }
* { box-sizing: border-box; }
body { font-family: Arial, "DejaVu Sans", sans-serif; color: #222; font-size: 11px; line-height: 1.4; margin: 0; }
h1 { font-size: 23px; margin: 0 0 5px; }
h2 { font-size: 17px; border-bottom: 1px solid #aaa; padding-bottom: 5px; margin: 20px 0 9px; page-break-after: avoid; }
h3 { font-size: 14px; margin: 14px 0 6px; page-break-after: avoid; }
.header { border-bottom: 2px solid #222; padding-bottom: 9px; }
.meta { font-size: 9px; color: #666; }
.grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 7px; margin: 9px 0; }
.grid.five { grid-template-columns: repeat(5, 1fr); }
.metric { border: 1px solid #cfcfcf; padding: 7px; text-align: center; border-radius: 4px; }
.metric b { display: block; font-size: 18px; }
.metric span { font-size: 8px; color: #666; }
.severity-card { border: 1px solid #ccc; padding: 6px; text-align: center; border-radius: 4px; }
.severity-card b { display: block; font-size: 17px; }
.severity-card span { font-size: 8px; font-weight: 700; }
.risk-banner { display: flex; justify-content: space-between; align-items: center; border: 1px solid #bbb; border-left: 6px solid #777; padding: 8px 10px; margin: 9px 0; border-radius: 4px; }
.risk-banner span { display: inline-block; margin-left: 8px; font-size: 15px; font-weight: 800; }
.risk-count { font-weight: 700; }
.risk-banner.danger { background: #fff0f0; border-left-color: #b00020; }
.risk-banner.high-risk { background: #fff6e8; border-left-color: #d97706; }
.risk-banner.medium-risk { background: #fffde7; border-left-color: #a67c00; }
.risk-banner.low-risk, .risk-banner.ok { background: #eff9f0; border-left-color: #2e7d32; }
table { width: 100%; border-collapse: collapse; margin: 6px 0 11px; page-break-inside: auto; }
thead { display: table-header-group; }
th, td { border: 1px solid #d0d0d0; padding: 4px 5px; vertical-align: top; overflow-wrap: anywhere; }
th { background: #f1f1f1; text-align: left; font-size: 9px; }
td { font-size: 9.5px; }
.center { text-align: center; }
.num { text-align: center; font-weight: 600; }
code { font-family: "DejaVu Sans Mono", Consolas, monospace; font-size: 8.5px; }
.badge { display: inline-block; padding: 2px 6px; border: 1px solid #999; border-radius: 9px; font-size: 8px; font-weight: 700; white-space: nowrap; }
.ok { background: #e8f5e9; }
.danger { background: #ffebee; }
.neutral { background: #f5f5f5; }
.critical { background: #ffebee; }
.high { background: #fff3e0; }
.medium { background: #fffde7; }
.low { background: #f1f8e9; }
.unknown { background: #f5f5f5; }
.note { background: #f7f7f7; border-left: 4px solid #777; padding: 7px 9px; margin: 8px 0; font-size: 9.5px; }
.note.warn { background: #fff0f0; border-left-color: #b00020; }
.empty { border: 1px dashed #aaa; padding: 9px; color: #666; margin: 6px 0 10px; }
.section-note { font-size: 9px; color: #666; margin: 3px 0 6px; }
.appendix { page-break-before: always; }
ul { margin-top: 4px; }
.footer { margin-top: 18px; border-top: 1px solid #ddd; padding-top: 6px; color: #777; font-size: 8px; }
tr { page-break-inside: avoid; }
/* Bảng mục tiêu quét */
table.targets { table-layout: fixed; }
table.targets th:nth-child(1), table.targets td:nth-child(1) { width: 10%; }
table.targets th:nth-child(2), table.targets td:nth-child(2) { width: 17%; }
table.targets th:nth-child(3), table.targets td:nth-child(3),
table.targets th:nth-child(4), table.targets td:nth-child(4),
table.targets th:nth-child(5), table.targets td:nth-child(5) { width: 8%; }
table.targets th:nth-child(6), table.targets td:nth-child(6) { width: 17%; }
table.targets th:nth-child(7), table.targets td:nth-child(7) { width: 32%; }
/* Bảng tổng quan */
table.overview th:nth-child(n+2), table.overview td:nth-child(n+2) { white-space: nowrap; overflow-wrap: normal; }
/* Bảng service */
table.services { table-layout: fixed; }
table.services th:nth-child(1), table.services td:nth-child(1) { width: 6%; }
table.services th:nth-child(2), table.services td:nth-child(2) { width: 34%; }
/* Bảng lỗ hổng */
table.vuln-list { table-layout: fixed; }
table.vuln-list th:nth-child(1), table.vuln-list td:nth-child(1) { width: 4%; }
table.vuln-list th:nth-child(2), table.vuln-list td:nth-child(2) { width: 9%; }
table.vuln-list th:nth-child(3), table.vuln-list td:nth-child(3) { width: 11%; }
table.vuln-list th:nth-child(4), table.vuln-list td:nth-child(4) { width: 36%; }
table.vuln-list th:nth-child(5), table.vuln-list td:nth-child(5) { width: 18%; }
table.vuln-list th:nth-child(6), table.vuln-list td:nth-child(6) { width: 22%; }
table.vuln-list th:nth-child(-n+3), table.vuln-list td:nth-child(-n+3) { white-space: nowrap; overflow-wrap: normal; }
/* Bảng tham chiếu */
table.refs { table-layout: fixed; }
table.refs th:nth-child(1), table.refs td:nth-child(1) { width: 9%; white-space: nowrap; overflow-wrap: normal; }
table.refs th:nth-child(2), table.refs td:nth-child(2) { width: 22%; }
table.refs th:nth-child(3), table.refs td:nth-child(3) { width: 24%; }
table.refs th:nth-child(4), table.refs td:nth-child(4) { width: 15%; }
@media print { a { color: #222; text-decoration: none; } }
"""


def build_html(
    targets: list[dict[str, Any]],
    *,
    source_names: list[str],
    csv_name: str | None,
) -> str:
    generated = datetime.now().astimezone().strftime("%d/%m/%Y %H:%M:%S %z")
    aggregate = hunter_report_state(targets)
    present = [t for t in targets if not t["missing"]]
    rows = [v for t in present for v in t["vulns"]]
    severity = Counter(r["severity"] for r in rows)
    critical_high = severity.get("CRITICAL", 0) + severity.get("HIGH", 0)
    risk_text, risk_css = risk_label(severity)
    if not rows and aggregate['status'] != 'success':
        risk_text, risk_css = "CHƯA ĐỦ BẰNG CHỨNG", "medium-risk"
    total_services = sum(len(t["services"]) for t in present)
    unique_vids = len({r["vid"] for r in rows})

    severity_cards = "".join(
        f'<div class="severity-card {severity_class(level)}"><b>{severity.get(level, 0)}</b><span>{level}</span></div>'
        for level in SEVERITY_ORDER
    )

    warnings: list[str] = []
    for t in targets:
        if t["missing"]:
            warnings.append(
                f"<b>Thiếu dữ liệu {esc(t['role'])}:</b> không tìm thấy file <code>{esc(t['file'])}</code>. "
                "Báo cáo chỉ phản ánh các mục tiêu còn lại; kết quả quét node này cần được chạy bổ sung."
            )
        elif not t["nodes"] and not t["services"]:
            warnings.append(
                f"<b>{esc(t['role'])} ({esc(t['address'])}) không trả về node hay service nào.</b> "
                "Có thể IP không truy cập được từ máy quét hoặc không mở cổng Kubernetes; "
                'kết quả "không có lỗ hổng" ở mục tiêu này <b>không</b> có nghĩa là an toàn.'
            )
    run_ids = {(t.get("scan") or {}).get("run_id") for t in present if (t.get("scan") or {}).get("run_id")}
    if len(run_ids) > 1:
        warnings.append("<b>Các mục tiêu không cùng run ID.</b> Không coi đây là một lượt quét đồng nhất.")
    for target in targets:
        scan = target.get("scan") or {}
        if target.get("stale"):
            warnings.append("<b>Đã loại JSON cũ sau lần quét lỗi:</b> " + esc(target['file']))
        elif scan.get("verification") != "matched":
            warnings.append("<b>Chưa xác minh metadata/hash:</b> " + esc(target['file']))
        elif scan.get("coverage", {}).get("status") != "observed":
            warnings.append("<b>Coverage chưa kết luận được:</b> " + esc(target['file']))
    warn_html = "".join(f'<div class="note warn">{w}</div>' for w in warnings)

    sources = ", ".join(f"<code>{esc(n)}</code>" for n in source_names) or "N/A"
    csv_note = (
        f"Danh sách đầy đủ nằm trong <code>{esc(csv_name)}</code>."
        if csv_name
        else "Dữ liệu đầy đủ nằm trong các file JSON gốc."
    )

    target_labels = ", ".join(f"{esc(t['role'])} ({esc(t['address'])})" for t in present) or "không có"

    detail_sections = []
    for i, t in enumerate(targets, start=1):
        if t["missing"]:
            body = '<div class="empty">Không có dữ liệu (thiếu file JSON).</div>'
        else:
            body = vuln_table(t["vulns"])
        detail_sections.append(f"<h3>4.{i} {esc(t['role'])} — <code>{esc(t['address'])}</code></h3>\n{body}")

    service_sections = []
    for i, t in enumerate(targets, start=1):
        if t["missing"]:
            body = '<div class="empty">Không có dữ liệu (thiếu file JSON).</div>'
        else:
            body = services_table(t)
        service_sections.append(f"<h3>3.{i} {esc(t['role'])} — <code>{esc(t['address'])}</code></h3>\n{body}")

    return f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Báo cáo kiểm tra bảo mật Kubernetes qua mạng (kube-hunter)</title>
<style>
{CSS}
</style>
</head>
<body>

<div class="header">
<h1>Báo cáo kiểm tra bảo mật Kubernetes qua mạng (kube-hunter)</h1>
<div class="meta">
Generated: {esc(generated)}<br>
Trạng thái thu thập: <b>{esc(aggregate['status'])}</b> · Coverage: <b>{esc(aggregate['coverage'])}</b><br>
Công cụ: <b>kube-hunter</b> (quét từ bên ngoài, chế độ --remote) &nbsp;|&nbsp; Mục tiêu: <b>{target_labels}</b>
</div>
</div>

<div class="grid">
<div class="metric"><b>{len(rows)}</b><span>VULNERABILITY</span></div>
<div class="metric"><b>{critical_high}</b><span>CRITICAL + HIGH</span></div>
<div class="metric"><b>{total_services}</b><span>SERVICE PHÁT HIỆN</span></div>
<div class="metric"><b>{len(present)}/{len(targets)}</b><span>MỤC TIÊU CÓ DỮ LIỆU</span></div>
</div>

<div class="risk-banner {risk_css}"><div><b>Mức cao nhất phát hiện</b><span>{esc(risk_text)}</span></div>
<div class="risk-count">{critical_high} Critical/High finding</div></div>

{warn_html}<div class="note">
<b>Cách đọc:</b> kube-hunter dò các cổng và giao diện Kubernetes mà một máy trong mạng nhìn thấy
(API Server, Kubelet, etcd...) rồi kiểm tra cấu hình lộ ra. Đây là góc nhìn của kẻ tấn công từ bên ngoài,
không phải kiểm tra cấu hình bên trong cluster. Nguồn dữ liệu: {sources}. {csv_note}
</div>

<h2>1. Mục tiêu quét</h2>
{targets_table(targets)}
{"".join(scan_status_html(t.get("scan"), t["role"]) for t in targets)}

<h2>2. Tổng quan kết quả</h2>
<div class="grid five">{severity_cards}</div>
<p class="section-note">{len(rows)} finding, {unique_vids} loại lỗ hổng (VID) khác nhau trên {len(present)} mục tiêu.</p>
{category_table(rows)}

<h2>3. Service phát hiện</h2>
{"".join(service_sections)}

<h2>4. Chi tiết lỗ hổng</h2>
<p class="section-note">Xếp theo severity. Mô tả được rút gọn; bản đầy đủ nằm trong file JSON/CSV.</p>
{"".join(detail_sections)}

<div class="appendix">
<h2>Phụ lục A — Tham chiếu lỗ hổng</h2>
<p class="section-note">Mỗi loại lỗ hổng (VID) một dòng, kèm link mô tả và hướng khắc phục của Aqua Vulnerability Database.</p>
{reference_table(rows)}

<h2>Phụ lục B — Truy vết lần quét</h2>
{"".join('<h3>' + esc(t['role']) + '</h3>' + provenance_html(t.get('scan')) for t in targets)}

<h2>Ghi chú</h2>
<ul>
<li>Script này chỉ làm reporting, không chạy lại kube-hunter và không sửa JSON gốc.</li>
<li>kube-hunter chỉ báo những gì nhìn thấy được qua mạng tại thời điểm quét; không thấy lỗ hổng chưa chắc là cấu hình an toàn.</li>
<li>Cột “Bằng chứng” là giá trị kube-hunter thu được (vd. phiên bản), được rút gọn nếu quá dài.</li>
<li>Báo cáo là lớp trình bày kết quả, không thay thế bước phân tích và đánh giá thủ công.</li>
</ul>
</div>

<div class="footer">Generated from {esc(", ".join(source_names))}</div>
</body>
</html>
"""


# -----------------------------------------------------------------------------
# CSV / PDF
# -----------------------------------------------------------------------------


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    fields = [
        ("role", "target_role"),
        ("address", "target_address"),
        ("vid", "vid"),
        ("severity", "severity"),
        ("name", "vulnerability"),
        ("category", "category"),
        ("location", "location"),
        ("evidence", "evidence"),
        ("description", "description"),
        ("hunter", "hunter"),
        ("avd", "avd_reference"),
        ("raw_references", "raw_references"),
        ('scan_run_id', 'scan_run_id'),
    ]
    ordered = sorted(rows, key=lambda r: (-SEVERITY_RANK[r["severity"]], r["role"], r["vid"], r["location"]))
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow([name for _key, name in fields])
        for row in ordered:
            writer.writerow([csv_safe(row.get(key)) for key, _name in fields])


def normalized_report(targets, source_paths):
    """Persist the same mapped targets/evidence used by HTML, CSV and PDF."""
    aggregate = hunter_report_state(targets)
    sources = []
    for path in source_paths:
        sidecar = path.with_suffix(".meta.json")
        sources.append({"path": str(path.resolve()), "available": path.is_file(),
                        "sha256": sha256(path) if path.is_file() else None,
                        "metadata_path": str(sidecar.resolve()),
                        "metadata_sha256": sha256(sidecar) if sidecar.is_file() else None})
    return {"schema": "kube-hunter-normalized/1", "session_id": os.environ.get("THESIS_SESSION_ID"),
            "processing_run_id": processing_run_id(), "generated_at": now_iso(),
            "source_files": sources, "targets": targets,
            "status": aggregate['status'],
            "coverage": {'status': aggregate['coverage'], 'scope': 'remote_observations'},
            "scan_run_ids": sorted({(t.get('scan') or {}).get('run_id') for t in targets if (t.get('scan') or {}).get('run_id')}),
            "summary": {"targets": len(targets), "missing_targets": sum(t["missing"] for t in targets),
                        "nodes": sum(len(t["nodes"]) for t in targets),
                        "services": sum(len(t["services"]) for t in targets),
                        "vulnerabilities": sum(len(t["vulns"]) for t in targets)},
            "coverage_note": "Remote observations only; a missing target or no reported findings does not prove safety."}


def make_pdf(html_text: str, pdf_path: Path, *, source_ids=None) -> bool:
    return render_pdf_atomic(html_text, pdf_path, source_ids=source_ids)


# -----------------------------------------------------------------------------
# CLI
# -----------------------------------------------------------------------------


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Sinh báo cáo HTML/PDF từ output `kube-hunter --report json`."
    )
    parser.add_argument(
        "--json",
        type=Path,
        nargs="+",
        metavar="FILE",
        help="Chỉ tạo báo cáo từ các file JSON này (đường dẫn đầy đủ hoặc tên file trong "
        "results/kube-hunter/<session>/raw/). Bỏ trống: dùng kube-hunter-master.json và kube-hunter-worker.json.",
    )
    parser.add_argument("--input-dir", type=Path, default=None, help="Thư mục chứa JSON (mặc định: <project>/results/kube-hunter/<session>/raw).")
    parser.add_argument("--output", type=Path, metavar="FILE", help="Đường dẫn file đầu ra cụ thể (.pdf hoặc .html); lưu tên file này trong thư mục timestamp.")
    parser.add_argument("--output-dir", type=Path, default=None, help="Thư mục lưu output (mặc định: <project>/reports/kube-hunter/<session>).")
    parser.add_argument("--save-normalized", type=Path, metavar="FILE",
                        help="JSON chuẩn hóa (mặc định: results/kube-hunter/<session>/normalized/kube-hunter.normalized.json).")
    parser.add_argument("--csv", type=Path, metavar="FILE", help="Xuất toàn bộ finding ra CSV.")
    parser.add_argument("--no-csv", action="store_true", help="Không xuất CSV ở chế độ mặc định.")
    parser.add_argument("--no-pdf", action="store_true", help="Chỉ sinh HTML, không sinh PDF.")
    args = parser.parse_args()

    if args.output is not None:
        if args.output_dir is not None:
            parser.error("--output không dùng cùng --output-dir.")
        suffix = args.output.suffix.lower()
        if suffix not in {".pdf", ".html", ".htm"}:
            parser.error("--output phải có đuôi .pdf hoặc .html.")
        if suffix == ".pdf" and args.no_pdf:
            parser.error("--no-pdf không dùng được cùng --output *.pdf.")
    if args.csv is not None and args.no_csv:
        parser.error("--csv không dùng cùng --no-csv.")
    return args


@session_entrypoint("report-kube-hunter")
def main() -> int:
    args = parse_args()
    input_dir = args.input_dir.expanduser().resolve() if args.input_dir else latest_result_dir("kube-hunter", "raw")

    targets: list[dict[str, Any]] = []
    errors = 0

    if args.json:
        for raw in args.json:
            path = resolve_json_arg(raw, input_dir)
            try:
                targets.append(build_target(path))
            except (FileNotFoundError, ValueError) as exc:
                print(f"[ERROR] {exc}", file=sys.stderr)
                errors += 1
                target = missing_target(detect_role(path, {}), path.name)
                target['error_type'] = type(exc).__name__
                targets.append(target)
        if not targets or all(t["missing"] for t in targets):
            return 1
        if errors:
            print(f"[WARN] {errors} file lỗi; giữ mục tiêu lỗi trong báo cáo partial.", file=sys.stderr)
        if len(targets) == 1:
            stem = f"kube_hunter_report_{safe_stem(Path(targets[0]['file']).stem)}"
        else:
            stem = "kube_hunter_report_" + safe_stem("_".join(Path(t["file"]).stem for t in targets))
    else:
        for role, filename in DEFAULT_FILES:
            path = input_dir / filename
            if not path.is_file():
                print(f"[WARN] Thiếu {role}: không thấy {path}", file=sys.stderr)
                target = missing_target(role, filename)
                target['scan'] = read_scan_metadata(path)
                targets.append(target)
                continue
            try:
                targets.append(build_target(path, role))
            except ValueError as exc:
                print(f"[ERROR] {exc}", file=sys.stderr)
                targets.append(missing_target(role, filename))
        if all(t["missing"] for t in targets):
            print(f"[ERROR] Không có file kube-hunter nào trong {input_dir}.", file=sys.stderr)
            return 1
        stem = "kube_hunter_report"

    result_code = hunter_report_state(targets)['exit_code']
    source_paths = ([resolve_json_arg(raw, input_dir) for raw in args.json] if args.json
                    else [input_dir / filename for _, filename in DEFAULT_FILES])
    record_inputs(*source_paths, *(path.with_suffix(".meta.json") for path in source_paths))
    source_names = [t["file"] for t in targets if not t["missing"]]
    normalized_path = (session_file(args.save_normalized) if args.save_normalized
                       else result_path("kube-hunter", "normalized", "kube-hunter.normalized.json"))
    ensure_new_files(normalized_path)
    normalized = normalized_report(targets, source_paths)
    atomic_json(normalized_path, normalized)
    print("Normalized JSON:", normalized_path)

    html_path: Path | None
    pdf_path: Path | None
    csv_path: Path | None = session_file(args.csv) if args.csv else None
    if args.output is not None:
        out = session_file(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        html_path, pdf_path = (None, out) if out.suffix.lower() == ".pdf" else (out, None)
    else:
        output_dir = session_dir(args.output_dir) if args.output_dir else report_path("kube-hunter")
        output_dir.mkdir(parents=True, exist_ok=True)
        html_path = output_dir / f"{stem}.html"
        pdf_path = output_dir / f"{stem}.pdf"
        if csv_path is None and not args.no_csv:
            csv_path = output_dir / f"{stem}.csv"
    if csv_path is not None:
        csv_path.parent.mkdir(parents=True, exist_ok=True)

    ensure_new_files(html_path, pdf_path, csv_path, pdf_path.with_suffix(".pdf.meta.json") if pdf_path else None)
    html_text = build_html(targets, source_names=source_names, csv_name=csv_path.name if csv_path else None)
    rows = [v for t in targets for v in t["vulns"]]
    if csv_path is not None:
        write_csv(csv_path, rows)
    html_text = enhance_report(html_text, family="kube-hunter", output_path=html_path or pdf_path,
                               input_paths=[*source_paths, normalized_path], artifact_paths=[csv_path])
    if html_path is not None:
        html_path.write_text(html_text, encoding="utf-8")

    severity = Counter(r["severity"] for r in rows)
    print("=" * 68)
    print(" Kubernetes Cluster Report (kube-hunter)")
    print("=" * 68)
    for t in targets:
        state = "THIẾU DỮ LIỆU" if t["missing"] else f"{len(t['vulns'])} vuln, {len(t['services'])} service"
        print(f"{t['role']:<8}: {t['address']:<16} {state}  [{t['file']}]")
    print(f"Findings : {len(rows)} ({', '.join(f'{k} {severity.get(k, 0)}' for k in SEVERITY_ORDER[:4])})")
    if html_path is not None:
        print(f"HTML output   : {html_path}")
    if csv_path is not None:
        print(f"CSV output    : {csv_path}")

    if pdf_path is None or args.no_pdf:
        if pdf_path is not None:
            print("PDF output    : SKIPPED (--no-pdf)")
        print("=" * 68)
        return result_code

    pdf_ok = make_pdf(html_text, pdf_path, source_ids={'scan_run_ids': normalized['scan_run_ids'],
                      'processing_run_id': normalized['processing_run_id']})
    print(f"PDF output    : {pdf_path if pdf_ok else 'FAILED'}")
    print("=" * 68)
    return result_code if pdf_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
