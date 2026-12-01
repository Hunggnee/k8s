#!/usr/bin/env python3
"""
report_image.py

Sinh báo cáo HTML/PDF từ kết quả quét `trivy image`, dựa trên dữ liệu ĐÃ CHUẨN HÓA
(report_module/normalize/normalize_image.py).

Đầu vào (--json) chấp nhận:
  * JSON thô của `trivy image --format json`  -> tự chuẩn hóa trong bộ nhớ
  * JSON đã chuẩn hóa (schema trivy-normalized/1) -> dùng trực tiếp

Điểm khác so với báo cáo cũ (đếm theo binary package, mọi CVE lẫn vào nhau):
  1. Gom theo target + source package + phiên bản + advisory ID; giữ phân biệt CVE và advisory khác.
  2. Tách kernel headers (linux-libc-dev) khỏi KPI chính; container dùng kernel của host.
  3. Đủ 5 mức severity (có UNKNOWN), kèm nguồn severity, CVSS và cờ "các nguồn đánh giá lệch nhau".
  4. Mục đánh giá base image: runtime/OS hết hỗ trợ, tuổi image, thư viện thừa của biến thể đầy đủ.

Cấu trúc báo cáo:
  1. Thông tin image
  2. Tổng quan (đếm trước/sau chuẩn hóa)
  3. Đánh giá base image
  4. Source package cần ưu tiên (có bản vá)
  5. Nhóm source chưa được Trivy ghi nhận FixedVersion
  6. Kernel headers (tách riêng)
  7. Chất lượng đánh giá severity
  8. Secret detection
  Phụ lục A: Đơn vị advisory từ mức --detail-severity trở lên (runtime)
  Phụ lục B: Đường dẫn package/file được scanner cung cấp
  CSV đầy đủ: mọi đơn vị advisory, scope, severity và đường dẫn được cung cấp

Ví dụ:
  python report_module/generators/report_image.py --json results/image/<session>/raw/trivy/node_18.json
  python report_module/generators/report_image.py --json results/image/<session>/normalized/node_18.normalized.json --no-pdf
  python report_module/generators/report_image.py --json results/image/<session>/raw/trivy/node_18.json \\
      --save-normalized results/image/<session>/normalized/node_18.normalized.json --detail-severity CRITICAL

Output mặc định (không có --output):
  reports/image/<session>/image_report_<image>.html / .pdf / .csv

Yêu cầu PDF: WeasyPrint (`pip install weasyprint`).
Yêu cầu: report_module/normalize/normalize_image.py (thư mục normalize/ nằm cạnh generators/).
"""

from __future__ import annotations

import argparse
import csv
import html
import json
import re
import shutil
import subprocess
import sys
from collections import Counter
from datetime import date, datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from report_module.sessions import (
    session_entrypoint,
    report_path,
    output_directory as session_dir,
    output_file as session_file,
    ensure_new_files,
    record_inputs,
)
from report_module.paths import PROJECT_ROOT
from report_module.presentation import enhance_report, scan_status_html
from report_module.provenance import object_array, raw_source, references_html, references_json, verify_references
from report_module.contracts import validate_image_normalized
from report_module.privacy import sanitized, redact_text, csv_safe
from report_module.common import report_exit_code
from report_module.common import render_pdf_atomic, provenance_html, read_scan_metadata, validate_hunter_payload

try:
    from report_module.normalize.normalize_image import SCHEMA, normalize, read_scan_metadata
except ImportError as exc:  # pragma: no cover
    raise SystemExit(
        "[ERROR] Không import được normalize_image.py. File phải nằm ở "
        f"report_module/normalize/normalize_image.py ({exc})."
    )

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
BIN_PREVIEW = 3  # số tên binary package hiển thị dưới tên source package


# -----------------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------------


def esc(value: Any) -> str:
    return html.escape(redact_text("" if value is None else str(value)))


def project_root() -> Path:
    """Thư mục gốc được quản lý bởi report_module.paths."""
    return PROJECT_ROOT


def severity_class(severity: Any) -> str:
    return {
        "CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "UNKNOWN": "unknown",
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


def human_size(value: Any) -> str:
    if not isinstance(value, (int, float)) or value <= 0:
        return "N/A"
    size = float(value)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1000 or unit == "GB":
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1000
    return "N/A"


def norm_severity(value: Any) -> str:
    sev = str(value or "UNKNOWN").upper()
    return sev if sev in SEVERITY_RANK else "UNKNOWN"


def safe_stem(value: str) -> str:
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("_")
    return stem[:80] or "image"


def fmt_counts(counts: Counter | dict[str, int]) -> str:
    """C / H / M / L / U"""
    return " / ".join(str(counts.get(level, 0)) for level in SEVERITY_ORDER)


def kind_label(kind: str) -> str:
    return "OS" if kind == "os" else kind


def parse_date(value: str | None) -> date | None:
    try:
        return date.fromisoformat(value) if value else None
    except ValueError:
        return None


# -----------------------------------------------------------------------------
# Nạp dữ liệu
# -----------------------------------------------------------------------------


def load_normalized(path: Path) -> dict[str, Any]:
    """Đọc JSON; nếu là JSON thô của Trivy thì chuẩn hóa ngay."""
    if not path.is_file():
        raise FileNotFoundError(f"Không tìm thấy file JSON: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"JSON không hợp lệ: {path} ({exc})") from exc
    if not isinstance(data, dict):
        raise ValueError(f"JSON phải có root là object: {path}")

    if data.get("schema") == SCHEMA:
        validate_image_normalized(data)
        data = sanitized(data)
        data['evidence_verification'] = verify_references(data)
        return data

    wrapped = isinstance(data.get("trivy_result"), dict)
    if wrapped:
        data = data["trivy_result"]
    if not ("SchemaVersion" in data or "Results" in data or "ArtifactName" in data):
        raise ValueError(
            f"Không phải output Trivy: {path} (khóa cấp ngoài cùng: {', '.join(list(data)[:10]) or 'rỗng'})."
        )
    artifact_type = data.get("ArtifactType")
    if artifact_type and artifact_type != "container_image":
        print(f"[WARN] ArtifactType = '{artifact_type}', không phải 'container_image'.", file=sys.stderr)
    scan = read_scan_metadata(path)
    source = raw_source(path, scan)
    if wrapped:
        source["prefix"] = ["trivy_result"]
    out = normalize(data, scan_metadata=scan, source=source)
    validate_image_normalized(out)
    out["evidence_verification"] = verify_references(out)
    return out


# -----------------------------------------------------------------------------
# Dữ liệu dẫn xuất từ nhóm source package
# -----------------------------------------------------------------------------


def runtime_groups(norm: dict[str, Any]) -> list[dict[str, Any]]:
    return [g for g in norm["groups"] if g["scope"] == "runtime"]


def kernel_groups(norm: dict[str, Any]) -> list[dict[str, Any]]:
    return [g for g in norm["groups"] if g["scope"] == "kernel_headers"]


def split_fix(group: dict[str, Any]) -> dict[str, Any]:
    fixable = [c for c in group["cves"] if c["fixed"]]
    unfixed = [c for c in group["cves"] if not c["fixed"]]
    return {
        "fix_counts": Counter(c["severity"] for c in fixable),
        "fix_total": len(fixable),
        "nofix_counts": Counter(c["severity"] for c in unfixed),
        "nofix_total": len(unfixed),
        "nofix_status": Counter(c["status"] for c in unfixed),
    }


def group_sort_key(counts: Counter, total: int, name: str) -> tuple:
    return (
        -SEVERITY_RANK[max_severity(counts)],
        -counts.get("CRITICAL", 0),
        -counts.get("HIGH", 0),
        -total,
        name.lower(),
    )


def flat_rows(groups: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Một dòng cho mỗi đơn vị (target, kind, source, version, advisory)."""
    rows = []
    for g in groups:
        for c in g["cves"]:
            rows.append({
                "scope": g["scope"], "kind": g["kind"], "src": g["source_package"],
                "binaries": g["binary_packages"], "installed": g["installed_source_version"],
                "cve": c["cve"], "severity": norm_severity(c["severity"]), "sev_source": c["severity_source"],
                "cvss3": c["cvss3"], "disputed": c["disputed"], "vendor": c["vendor"],
                "status": c["status"], "fixed": c["fixed"], "title": c["title"],
                "target": g.get("target", ""),
                "occurrences": c.get('raw_record_count', len(c['occurrences']) if 'occurrences' in c else None),
                "raw_refs": [e["raw_ref"] for e in c.get("occurrences") or [] if e.get("raw_ref")],
                "pkg_paths": sorted({e["pkg_path"] for e in c.get("occurrences") or [] if e.get("pkg_path")}),
                "file_paths": sorted({e["file_path"] for e in c.get("occurrences") or [] if e.get("file_path")}),
            })
    return rows


def vendor_text(vendor: dict[str, str]) -> str:
    return ", ".join(f"{k}: {v}" for k, v in sorted(vendor.items())) or "N/A"


# -----------------------------------------------------------------------------
# HTML sections
# -----------------------------------------------------------------------------


def fix_cell(value: str) -> str:
    return f"<code>{esc(value)}</code>" if value else "—"


def source_cell(g: dict[str, Any]) -> str:
    bins = g["binary_packages"]
    name = f"<b>{esc(g['source_package'])}</b>"
    if len(bins) == 1 and bins[0] == g["source_package"]:
        return name
    shown = ", ".join(bins[:BIN_PREVIEW]) + (f" +{len(bins) - BIN_PREVIEW}" if len(bins) > BIN_PREVIEW else "")
    return f"{name}<br><span class='small'>{len(bins)} binary: {esc(shown)}</span>"


def advisory_stats(groups: list[dict[str, Any]]) -> dict[str, int]:
    ids = {str(c["cve"]) for g in groups for c in g["cves"]}
    cves = {value for value in ids if re.fullmatch(r"CVE-\d{4}-\d{4,}", value)}
    return {"units": sum(len(g["cves"]) for g in groups),
            "advisories": len(ids), "cves": len(cves), "other": len(ids - cves),
            "groups": len(groups), "sources": len({g["source_package"] for g in groups})}


def scan_provenance_section(norm: dict[str, Any]) -> str:
    scan = norm.get("scan") or {}
    verification = scan.get("verification", "unavailable")
    verified = verification == "matched"
    labels = {"matched": "Khớp SHA-256 lúc chuẩn hóa",
              "mismatch": "SHA-256 không khớp — không xác nhận cùng lần scan",
              "invalid": "Metadata không hợp lệ", "unavailable": "Không có metadata"}
    declared = scan.get("status", "unknown")
    successful = (verified and declared == "success"
                  and scan.get("scanner_exit_code") == 0 and scan.get("wrapper_exit_code") == 0
                  and scan.get("raw_output_updated") is True and scan.get("payload_valid") is True)
    state = ("Scan thành công, payload hợp lệ" if successful else
             ("Lần chạy ghi nhận lỗi" if verified and declared == "error" else "Chưa đủ bằng chứng xác nhận scan thành công"))
    rows = [("Run ID lần quét", esc(norm.get("run_id") or "Chưa có bằng chứng")),
            ("Run ID xử lý dữ liệu", esc((norm.get("normalization") or {}).get("processing_run_id") or "N/A")),
            ("Xác minh metadata", esc(labels.get(verification, "Chưa xác minh"))),
            ("Trạng thái thực thi", esc(state)),
            ("SHA-256 JSON thô", f'<code>{esc(scan.get("output_sha256") or "N/A")}</code>')]
    if verified:
        rows.extend([
            ("Report ID", esc(scan.get("report_id") or "N/A")),
            ("Exit code scanner / wrapper", esc(f'{scan.get("scanner_exit_code", "N/A")} / {scan.get("wrapper_exit_code", "N/A")}')),
            ("Bắt đầu / kết thúc", esc(f'{scan.get("started_at") or "N/A"} / {scan.get("finished_at") or "N/A"}')),
            ("Thời gian wrapper / scanner", esc(f'{scan.get("duration_seconds", "N/A")} / {scan.get("scan_duration_seconds", "N/A")} giây')),
        ])
        options = scan.get("requested_options") or {}
        rows.append(("Scanner được yêu cầu", esc(", ".join(options.get("scanners") or []) or "N/A")))
        rows.append(("Bộ lọc severity được yêu cầu", esc(options.get("severity") or "Không truyền --severity")))
        command = scan.get("command") or []
        if isinstance(command, list) and all(isinstance(x, str) for x in command):
            rows.append(("Lệnh được ghi nhận", f'<code>{esc(" ".join(command))}</code>'))
        for key, label in (("tool_before", "DB quan sát trước scan"), ("tool_after", "DB quan sát sau scan")):
            snapshot = scan.get(key) or {}
            db = (snapshot.get("data") or {}).get("VulnerabilityDB") or {}
            rows.append((label, esc(f'UpdatedAt: {db.get("UpdatedAt") or "N/A"}; DownloadedAt: {db.get("DownloadedAt") or "N/A"}')))
        if scan.get("error_type") or scan.get("error_message"):
            rows.append(("Lỗi được ghi nhận", esc(f'{scan.get("error_type") or ""}: {scan.get("error_message") or ""}')))
    body = "".join(f"<tr><th>{label}</th><td>{value}</td></tr>" for label, value in rows)
    return ('<table class="info provenance"><tbody>' + body + "</tbody></table>"
            '<p class="section-note">Trạng thái và hash được ghi nhận lúc chuẩn hóa. Snapshot DB trước/sau không chứng minh DB bất biến khi quét. '
            'Scanner được yêu cầu không chứng minh mọi binary hay đường dẫn đã được kiểm tra. '
            'Không đưa stdout/stderr hoặc giá trị secret vào phần truy vết này.</p>')


def package_path_section(norm: dict[str, Any]) -> str:
    locations: dict[tuple, set[str]] = {}
    occurrence_count = 0
    path_records = 0
    for group in norm["groups"]:
        for advisory in group["cves"]:
            for evidence in advisory.get("occurrences") or []:
                occurrence_count += 1
                paths = [(field, evidence.get(field)) for field in ("pkg_path", "file_path") if evidence.get(field)]
                if paths:
                    path_records += 1
                for field, path in paths:
                    key = (str(evidence.get("target") or group.get("target") or ""),
                           str(group["source_package"]), str(evidence.get("installed") or group["installed_source_version"]),
                           str(evidence.get("package") or ""), field, str(path))
                    locations.setdefault(key, set()).add(advisory["cve"])
    if not locations:
        return ('<div class="empty">Không có đường dẫn package/file trong evidence chuẩn hóa. '
                'Có thể scanner không cung cấp hoặc JSON dùng định dạng chuẩn hóa cũ; không suy ra package không tồn tại.</div>')
    body = []
    for (target, source, version, package, field, path), ids in sorted(locations.items()):
        body.append(f"<tr><td>{esc(source)}<br><span class='small'>{esc(package)} @ {esc(version)}<br>Target: {esc(target)}</span></td>"
                    f"<td><span class='small'>{esc(field)}</span><br><code>{esc(path)}</code></td>"
                    f"<td>{esc(', '.join(sorted(ids)))}</td></tr>")
    return (f'<p class="section-note">{path_records}/{occurrence_count} bản ghi evidence có đường dẫn; '
            f'{len(locations)} vị trí package/file được liệt kê bên dưới, không lọc severity. '
            'Nhiều advisory tại cùng package/version/path được gộp vào một dòng. Bản ghi không có đường dẫn không được tự suy diễn vị trí.</p>'
            '<table class="package-paths"><thead><tr><th>Package / phiên bản / target</th><th>Đường dẫn scanner báo cáo</th><th>Advisory ID</th></tr></thead>'
            '<tbody>' + "".join(body) + "</tbody></table>")


def comparison_table(norm: dict[str, Any]) -> str:
    summary = norm["summary"]
    counts = advisory_stats(norm["groups"])
    raw = summary["raw_findings"]
    dd = summary["after_dedupe_by_source"]
    rt = summary["runtime_scope"]
    kn = summary["kernel_headers_scope"]
    rows = [
        ("Bản ghi advisory thô do Trivy báo cáo", raw["count"], raw["critical_high"], False),
        ("Sau khi gom theo target + source + phiên bản + advisory", dd["findings_or_units"], dd["critical_high"], False),
        ("<b>Phạm vi runtime</b> (không gồm kernel headers) — số liệu dùng trong báo cáo",
         rt["findings_or_units"], rt["critical_high"], True),
        ("Kernel headers (tách riêng, mục 6)", kn["findings_or_units"], kn["critical_high"], False),
    ]
    body = "".join(
        "<tr" + (' class="hl"' if hl else "") + ">"
        f"<td>{label if hl else esc(label)}</td><td class='num'>{n}</td><td class='num'>{ch}</td></tr>"
        for label, n, ch, hl in rows
    )
    return (
        '<table class="overview"><thead><tr><th>Cách đếm</th><th>Số mục</th><th>Critical + High</th></tr></thead>'
        f"<tbody>{body}</tbody></table>"
        f'<p class="section-note">Toàn image: {counts["advisories"]} advisory ID duy nhất, gồm '
        f'{counts["cves"]} CVE và {counts["other"]} mã khác CVE. '
        "Đơn vị xử lý là (target, loại package, source package, phiên bản source, advisory ID); "
        "một advisory có thể tạo nhiều đơn vị. CVE duy nhất được đếm theo ID trên toàn image.</p>"
    )


def overview_table(norm: dict[str, Any], os_label: str) -> str:
    kinds: dict[str, list[dict[str, Any]]] = {}
    for g in runtime_groups(norm):
        kinds.setdefault(g["kind"], []).append(g)
    body: list[str] = []
    for kind in sorted(kinds, key=lambda k: (k != "os", k.lower())):
        gs = kinds[kind]
        counts: Counter = Counter()
        for g in gs:
            counts.update(g["severity"])
        total = sum(g["unique_cves"] for g in gs)
        fixable = sum(g["fixable_cves"] for g in gs)
        label = f"OS packages ({os_label})" if kind == "os" else f"Ứng dụng ({kind})"
        body.append(
            "<tr>"
            f"<td><b>{esc(label)}</b></td><td class='num'>{total}</td><td class='num'>{len(gs)}</td>"
            f"<td class='num'>{fixable}/{total}</td><td>{sev_badge(max_severity(counts))}</td></tr>"
        )
    if not body:  # image sạch: vẫn hiển thị một dòng thay vì bảng rỗng
        body.append("<tr><td><b>Vulnerability</b></td><td class='num'>0</td><td class='num'>0</td>"
                    "<td class='num'>-</td><td>" + badge("NO FINDING", "ok") + "</td></tr>")
    return (
        '<table class="overview"><thead><tr><th>Nhóm (phạm vi runtime)</th><th>Đơn vị advisory</th><th>Nhóm source</th>'
        "<th>Có Fixed<wbr>Version</th><th>Mức cao nhất</th></tr></thead><tbody>" + "".join(body) + "</tbody></table>"
    )


def image_info_table(norm: dict[str, Any]) -> str:
    img = norm["image"]
    base = norm["summary"]["base_image"]
    tags, digests = img.get("tags") or [], img.get("digests") or []
    os_text = " ".join(x for x in (img.get("os_family"), img.get("os_name")) if x) or "Không xác định"
    os_cell = esc(os_text)
    if img.get("os_eosl"):
        os_cell += " &nbsp;" + badge("HẾT HỖ TRỢ (EOSL)", "danger")
    rows = [
        ("Image", f"<code>{esc(img.get('reference') or 'N/A')}</code>"),
        ("Tag", f"<code>{esc(', '.join(tags))}</code>" if tags else "N/A"),
        ("Digest", f"<code>{esc(digests[0])}</code>" if digests else "N/A"),
        ("Image ID", f"<code>{esc(img.get('image_id'))}</code>" if img.get("image_id") else "N/A"),
        ("Hệ điều hành", os_cell),
        ("Kích thước / Layer", f"{esc(human_size(img.get('size')))} / {img.get('layers') or 0} layer"),
        ("Kiến trúc", esc(img.get("architecture") or "N/A")),
        ("Build lúc", esc(img.get("created") or "N/A")
         + (f" ({base['image_age_days']} ngày trước lúc quét)" if base.get("image_age_days") is not None else "")),
        ("Quét lúc / Trivy", f"{esc(img.get('scanned_at') or 'N/A')} / {esc(norm.get('trivy') or 'N/A')}"),
    ]
    body = "".join(f"<tr><th>{k}</th><td>{v}</td></tr>" for k, v in rows)
    return f'<table class="info"><tbody>{body}</tbody></table>'


def base_image_section(norm: dict[str, Any]) -> str:
    base = norm["summary"]["base_image"]
    rows: list[tuple[str, str]] = []

    eol = base.get("runtime_eol")
    if eol:
        state = (badge(f"HẾT HỖ TRỢ {eol['days_past']} ngày", "danger") if eol["expired"] else badge("Còn hỗ trợ", "ok"))
        rows.append((f"Runtime {esc(eol['product'])}", f"EOL: <code>{esc(eol['eol_date'])}</code> &nbsp;{state}"))
    else:
        rows.append(("Runtime", "Không có mốc EOL trong bảng tra cứu — cần kiểm tra thủ công."))

    os_end = parse_date(base.get("os_security_support_ends"))
    if os_end:
        phase = (base.get("os_support") or {}).get("phase")
        labels = {"full_support": ("Còn hỗ trợ đầy đủ", "ok"), "lts": ("Đang trong giai đoạn LTS", "high"),
                  "ended": ("Đã hết hỗ trợ theo lịch", "danger"), "needs_verification": ("Cần xác minh hỗ trợ kiến trúc", "high")}
        label, color = labels.get(phase, ("Cần xác minh trạng thái hỗ trợ", "high"))
        state = badge(label, color)
        rows.append((f"Hệ điều hành {esc(base.get('os') or '')}",
                     f"Security team hỗ trợ tới: <code>{os_end.isoformat()}</code> &nbsp;{state}"))
    if base.get("os_lts_ends"):
        rows.append(("Kết thúc LTS theo lịch", f'<code>{esc(base["os_lts_ends"])}</code>'))
    if (base.get("os_support") or {}).get("note"):
        rows.append(("Giới hạn hỗ trợ OS", esc(base["os_support"]["note"])))
    assessed_at = (norm.get("normalization") or {}).get("assessed_at")
    if assessed_at:
        rows.append(("Ngày đánh giá vòng đời", esc(assessed_at)))
    if base.get("image_age_days") is not None:
        rows.append(("Tuổi image", f"{base['image_age_days']} ngày kể từ lúc build; tag mutable nên dùng digest để cố định."))

    foot = base.get("optional_footprint") or {}
    names = foot.get("source_packages") or []
    foot_html = ""
    if names:
        by_name = {}
        for group in runtime_groups(norm):
            if group["kind"] == "os":
                by_name.setdefault(group["source_package"], []).append(group)
        fr = []
        for n in names:
            gs = by_name.get(n) or []
            if gs:
                bins = {binary for g in gs for binary in g["binary_packages"]}
                count = sum(len(g["cves"]) for g in gs)
                critical = sum(g["severity"]["CRITICAL"] for g in gs)
                high = sum(g["severity"]["HIGH"] for g in gs)
                fr.append(
                    f"<tr><td><b>{esc(n)}</b></td><td class='num'>{len(bins)}</td>"
                    f"<td class='num'>{count}</td><td class='num'>{critical} / {high}</td></tr>"
                )
        foot_html = (
            "<h3>Thư viện có thể không cần trong runtime</h3>"
            '<p class="section-note">Biến thể đầy đủ của image (kiểu buildpack-deps) kéo theo thư viện -dev/đồ họa/CSDL. '
            f"Nhóm ứng viên này chứa <b>{foot.get('advisory_units', foot.get('unique_cves', 0))}</b> đơn vị advisory "
            f"(trong đó <b>{foot['critical_high']}</b> Critical/High). "
            "Cần kiểm tra dependency và chức năng ứng dụng trước khi cân nhắc biến thể "
            "<code>-slim</code>, alpine hoặc distroless. Chưa xác nhận package có thể gỡ bỏ "
            "hoặc số phát hiện sẽ giảm; cần quét lại image sau thay đổi.</p>"
            '<table><thead><tr><th>Source package</th><th>Binary</th><th>Đơn vị advisory</th><th>Critical / High</th></tr></thead>'
            f"<tbody>{''.join(fr)}</tbody></table>"
        )
    body = "".join(f"<tr><th>{k}</th><td>{v}</td></tr>" for k, v in rows)
    notes = "".join(f"<li>{esc(n)}</li>" for n in base.get("notes") or [])
    return (
        f'<table class="info"><tbody>{body}</tbody></table>'
        + (f"<ul>{notes}</ul>" if notes else "")
        + foot_html
        + '<p class="section-note">Mốc vòng đời lấy từ report_module/config/image_normalization.json; nguồn chính thức được lưu trong JSON chuẩn hóa.</p>'
    )


def fixable_table(groups: list[dict[str, Any]], limit: int) -> str:
    items = [(g, split_fix(g)) for g in groups]
    items = [(g, f) for g, f in items if f["fix_total"]]
    if not items:
        return '<div class="empty">Không có nhóm source nào được Trivy ghi nhận FixedVersion.</div>'
    items.sort(key=lambda gf: group_sort_key(gf[1]["fix_counts"], gf[1]["fix_total"], gf[0]["source_package"]))
    shown = items[:limit]
    rows: list[str] = []
    for idx, (g, f) in enumerate(shown, start=1):
        rows.append(
            "<tr>"
            f"<td class='center'>{idx}</td><td>{source_cell(g)}</td><td>{esc(kind_label(g['kind']))}</td>"
            f"<td><code>{esc(g['installed_source_version'])}</code> → {fix_cell(g['fix_to_version'] or ('Cần chọn nhánh vá phù hợp' if g.get('fix_requires_review') else ''))}</td>"
            f"<td class='num'>{f['fix_total']}</td><td class='num'>{esc(fmt_counts(f['fix_counts']))}</td>"
            f"<td>{sev_badge(max_severity(f['fix_counts']))}</td></tr>"
        )
    caption = ""
    if len(items) > len(shown):
        caption = (
            f'<p class="section-note">Hiển thị top {len(shown)}/{len(items)} nhóm source có FixedVersion '
            "(xếp theo mức nghiêm trọng, rồi số đơn vị advisory). Phần còn lại có trong file CSV.</p>"
        )
    return (
        '<table class="pkg-fix"><thead><tr><th>#</th><th>Source package</th><th>Loại</th>'
        "<th>Hiện tại → Fixed<wbr>Version</th><th>Đơn vị có Fixed<wbr>Version</th><th>C / H / M / L / U</th><th>Mức cao nhất</th>"
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table>" + caption
    )


def unfixed_table(groups: list[dict[str, Any]], limit: int) -> str:
    items = [(g, split_fix(g)) for g in groups]
    items = [(g, f) for g, f in items if f["nofix_total"]]
    if not items:
        return '<div class="empty">Không có nhóm source nào thiếu FixedVersion.</div>'
    items.sort(key=lambda gf: group_sort_key(gf[1]["nofix_counts"], gf[1]["nofix_total"], gf[0]["source_package"]))
    shown = items[:limit]
    rows: list[str] = []
    for idx, (g, f) in enumerate(shown, start=1):
        status = ", ".join(f"{name} ×{n}" for name, n in f["nofix_status"].most_common())
        rows.append(
            "<tr>"
            f"<td class='center'>{idx}</td><td>{source_cell(g)}</td><td>{esc(kind_label(g['kind']))}</td>"
            f"<td><code>{esc(g['installed_source_version'])}</code></td>"
            f"<td class='num'>{f['nofix_total']}</td><td>{esc(status)}</td>"
            f"<td>{sev_badge(max_severity(f['nofix_counts']))}</td></tr>"
        )
    caption = ""
    if len(items) > len(shown):
        caption = (
            f'<p class="section-note">Hiển thị top {len(shown)}/{len(items)} nhóm source chưa được Trivy ghi nhận FixedVersion. '
            "Phần còn lại có trong file CSV.</p>"
        )
    return (
        '<table class="pkg-nofix"><thead><tr><th>#</th><th>Source package</th><th>Loại</th>'
        "<th>Version hiện tại</th><th>Đơn vị thiếu Fixed<wbr>Version</th><th>Trạng thái</th><th>Mức cao nhất</th>"
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table>" + caption
    )


def kernel_section(norm: dict[str, Any]) -> str:
    groups = kernel_groups(norm)
    if not groups:
        return '<div class="empty">Không có package kernel headers.</div>'
    rows = []
    for g in groups:
        f = split_fix(g)
        sev = Counter(g["severity"])
        status = ", ".join(f"{k} ×{v}" for k, v in f["nofix_status"].most_common()) or "—"
        rows.append(
            "<tr>"
            f"<td><b>{esc(g['source_package'])}</b><br><span class='small'>{esc(', '.join(g['binary_packages']))}</span></td>"
            f"<td><code>{esc(g['installed_source_version'])}</code></td>"
            f"<td class='num'>{g['unique_cves']}</td><td class='num'>{esc(fmt_counts(sev))}</td>"
            f"<td class='num'>{f['fix_total']} / {f['nofix_total']}</td><td>{esc(status)}</td></tr>"
        )
    kn = norm["summary"]["kernel_headers_scope"]
    return (
        '<div class="note">Các package được phân loại kernel headers theo cấu hình chuẩn hóa được tách khỏi KPI runtime. '
        f"Nhóm này có <b>{kn['findings_or_units']}</b> đơn vị advisory ({kn['critical_high']} Critical/High), "
        "vẫn được giữ trong JSON/CSV và bảng dưới đây. "
        "Việc tách nhóm không xác nhận phát hiện là False Positive hoặc không thể khai thác. "
        "Khả năng ảnh hưởng cần đối chiếu package, cách sử dụng và Kubernetes/Docker runtime. "
        "Trạng thái kernel của host cần được kiểm tra riêng.</div>"
        '<table><thead><tr><th>Source package</th><th>Version</th><th>Đơn vị advisory</th><th>C / H / M / L / U</th>'
        "<th>Có / thiếu Fixed<wbr>Version</th><th>Trạng thái thiếu Fixed<wbr>Version</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>"
    )


def severity_quality_section(norm: dict[str, Any], rows: list[dict[str, Any]], top_n: int = 10) -> str:
    rt = [r for r in rows if r["scope"] == "runtime"]
    ch = [r for r in rt if r["severity"] in ("CRITICAL", "HIGH")]
    crit = [r for r in rt if r["severity"] == "CRITICAL"]
    disputed = [r for r in ch if r["disputed"]]
    lower = [r for r in crit if any(r["vendor"].get(k) in ("LOW", "MEDIUM") for k in ("debian", "redhat", "ubuntu"))]
    src_counts = Counter(r["sev_source"] for r in crit)
    src_text = ", ".join(f"{k} {v}" for k, v in src_counts.most_common()) or "—"
    pct = f"{100 * len(disputed) / len(ch):.0f}%" if ch else "0%"

    intro = (
        '<p class="section-note">Trivy chọn một nhãn severity từ nhiều nguồn (distro, NVD, GHSA...). Các nguồn có thể đánh giá khác nhau, '
        "nên Critical/High không đồng nghĩa với khả năng khai thác cao. Số liệu dưới đây thuộc phạm vi runtime. "
        "Trivy không kèm EPSS/KEV; muốn xếp ưu tiên theo khả năng khai thác cần đối chiếu nguồn ngoài.</p>"
    )
    metrics = (
        '<table class="info"><tbody>'
        f"<tr><th>Critical/High có nguồn lệch ≥ 2 bậc</th><td><b>{len(disputed)}</b>/{len(ch)} ({pct})</td></tr>"
        f"<tr><th>Critical mà distro đánh giá ≤ Medium</th><td><b>{len(lower)}</b>/{len(crit)}</td></tr>"
        f"<tr><th>Nguồn quyết định nhãn Critical</th><td>{esc(src_text)}</td></tr>"
        "</tbody></table>"
    )
    sample = sorted((r for r in crit if r["disputed"]), key=lambda r: (-(r["cvss3"] or 0), r["cve"]))[:top_n]
    if not sample:
        return intro + metrics
    body = "".join(
        "<tr>"
        f"<td><b>{esc(r['cve'])}</b></td><td>{esc(r['src'])}</td>"
        f"<td>{sev_badge(r['severity'])}<br><span class='small'>nguồn: {esc(r['sev_source'])}</span></td>"
        f"<td class='num'>{esc(r['cvss3'] if r['cvss3'] is not None else 'N/A')}</td>"
        f"<td class='small'>{esc(vendor_text(r['vendor']))}</td></tr>"
        for r in sample
    )
    return (
        intro + metrics
        + f"<h3>Critical có nguồn đánh giá bất đồng (top {len(sample)} theo CVSS v3)</h3>"
        '<table><thead><tr><th>Advisory ID</th><th>Source package</th><th>Trivy chọn</th><th>CVSS v3</th>'
        "<th>Đánh giá của từng nguồn</th></tr></thead><tbody>" + body + "</tbody></table>"
    )


def detail_table(rows: list[dict[str, Any]], min_rank: int, limit: int, source_hint: str) -> tuple[str, int]:
    selected = [r for r in rows if r["scope"] == "runtime" and SEVERITY_RANK[r["severity"]] >= min_rank]
    if not selected:
        return '<div class="empty">Không có finding nào ở mức yêu cầu.</div>', 0
    selected.sort(key=lambda r: (-SEVERITY_RANK[r["severity"]], 0 if r["fixed"] else 1, r["src"].lower(), r["cve"]))
    shown = selected[:limit]
    body: list[str] = []
    for idx, r in enumerate(shown, start=1):
        cvss = f"<br><span class='small'>CVSS {esc(r['cvss3'])}</span>" if r["cvss3"] is not None else ""
        mark = "*" if r["disputed"] else ""
        extra = f" (+{len(r['binaries']) - 1})" if len(r["binaries"]) > 1 else ""
        reference_rows = []
        # One reference per full-width row: long evidence lists can paginate
        # without shrinking a column or putting an oversized cell off-page.
        for ref in r.get("raw_refs") or [None]:
            reference = references_html([ref]) if ref is not None else references_html([])
            reference_rows.append(
                '<tr class="raw-reference-row"><td class="raw-reference" colspan="7">'
                + '<span class="small">Tham chiếu raw · ' + esc(r["cve"]) + ':</span> '
                + reference + "</td></tr>")
        body.append(
            '<tbody class="finding"><tr class="finding-summary">'
            f"<td class='center'>{idx}</td><td><b>{esc(r['cve'])}</b></td>"
            f"<td>{esc(r['src'])}<span class='small'>{extra}</span></td>"
            f"<td><code>{esc(r['installed'])}</code></td>"
            f"<td><code>{esc(r['fixed']) if r['fixed'] else '—'}</code></td>"
            f"<td>{sev_badge(r['severity'])}{mark}{cvss}</td>"
            f"<td>{esc(short_text(r['title'], 90))}</td></tr>"
            + "".join(reference_rows) + "</tbody>"
        )
    caption = f'<p class="section-note">Hiển thị {len(shown)}/{len(selected)} đơn vị advisory (mỗi target × source × phiên bản × advisory một mục).'
    if len(selected) > len(shown):
        caption += f" Phần còn lại ({len(selected) - len(shown)}) có trong {esc(source_hint)}."
    caption += " Dấu <b>*</b>: các nguồn đánh giá lệch nhau từ 2 bậc trở lên (xem mục 7).</p>"
    table = (
        '<table class="vuln-list"><colgroup>'
        + "".join('<col style="width:' + str(width) + '%">' for width in (4, 18, 15, 12, 12, 11, 28))
        + '</colgroup><thead><tr><th>#</th><th>Advisory ID</th><th>Source</th>'
        "<th>Installed</th><th>Fixed</th><th>Severity</th><th>Tiêu đề</th>"
        "</tr></thead>" + "".join(body) + "</table>" + caption
    )
    return table, len(selected)


def secret_line_info(finding: dict[str, Any]) -> str:
    start, end = finding.get("start"), finding.get("end")
    if start is None:
        return "N/A"
    if end is None or end == start:
        return str(start)
    return f"{start}–{end}"


def secret_table(secrets: list[dict[str, Any]], limit: int) -> str:
    if not secrets:
        return '<div class="empty">Trivy không báo phát hiện secret trong JSON; không chứng minh mọi file đã được kiểm tra.</div>'
    ordered = sorted(secrets, key=lambda s: -SEVERITY_RANK[norm_severity(s.get("severity"))])
    rows = [
        "<tr>"
        f"<td><code>{esc(s.get('target'))}</code></td><td><b>{esc(s.get('rule_id'))}</b></td>"
        f"<td>{sev_badge(norm_severity(s.get('severity')))}</td><td>{esc(s.get('title'))}</td>"
        f"<td>{esc(s.get('category'))}</td><td>{esc(secret_line_info(s))}</td>"
        f"<td>{references_html(s.get('raw_refs'))}</td></tr>"
        for s in ordered[:limit]
    ]
    caption = f'<p class="section-note">Hiển thị {limit}/{len(ordered)} secret.</p>' if len(ordered) > limit else ""
    return (
        "<table><thead><tr><th>File trong image</th><th>Rule ID</th><th>Severity</th>"
        "<th>Secret type</th><th>Category</th><th>Line</th><th>Tham chiếu raw</th></tr></thead><tbody>"
        + "".join(rows) + "</tbody></table>" + caption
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
table { width: 100%; max-width: 100%; table-layout: fixed; border-collapse: collapse; margin: 6px 0 11px; page-break-inside: auto; }
thead { display: table-header-group; }
th, td { border: 1px solid #d0d0d0; padding: 4px 5px; vertical-align: top; white-space: normal; overflow-wrap: break-word; overflow-wrap: anywhere; }
th { background: #f1f1f1; text-align: left; font-size: 9px; overflow-wrap: normal; }
td { font-size: 9.5px; }
.center { text-align: center; }
.num { text-align: center; font-weight: 600; }
.small { font-size: 8px; color: #666; font-weight: 400; }
tr.hl td { background: #eef5ff; }
code { font-family: "DejaVu Sans Mono", Consolas, monospace; font-size: 8.5px; white-space: normal; overflow-wrap: break-word; overflow-wrap: anywhere; }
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
table.info { table-layout: fixed; }
table.info th { width: 24%; }
table.overview td:nth-child(n+2) { white-space: nowrap; overflow-wrap: normal; }
/* Keep column widths at 100%; headers, advisory IDs and versions must wrap. */
table.pkg-fix, table.pkg-nofix, table.vuln-list { table-layout: fixed; }
table.pkg-fix th:nth-child(1), table.pkg-fix td:nth-child(1) { width: 4%; }
table.pkg-fix th:nth-child(2), table.pkg-fix td:nth-child(2) { width: 18%; }
table.pkg-fix th:nth-child(3), table.pkg-fix td:nth-child(3) { width: 10%; }
table.pkg-fix th:nth-child(4), table.pkg-fix td:nth-child(4) { width: 25%; }
table.pkg-fix th:nth-child(5), table.pkg-fix td:nth-child(5) { width: 11%; }
table.pkg-fix th:nth-child(6), table.pkg-fix td:nth-child(6) { width: 19%; }
table.pkg-fix th:nth-child(7), table.pkg-fix td:nth-child(7) { width: 13%; }
table.pkg-nofix th:nth-child(1), table.pkg-nofix td:nth-child(1) { width: 4%; }
table.pkg-nofix th:nth-child(2), table.pkg-nofix td:nth-child(2) { width: 20%; }
table.pkg-nofix th:nth-child(3), table.pkg-nofix td:nth-child(3) { width: 10%; }
table.pkg-nofix th:nth-child(4), table.pkg-nofix td:nth-child(4) { width: 19%; }
table.pkg-nofix th:nth-child(5), table.pkg-nofix td:nth-child(5) { width: 11%; }
table.pkg-nofix th:nth-child(6), table.pkg-nofix td:nth-child(6) { width: 23%; }
table.pkg-nofix th:nth-child(7), table.pkg-nofix td:nth-child(7) { width: 13%; }
table.pkg-fix td:nth-child(1), table.pkg-nofix td:nth-child(1), table.vuln-list .finding-summary td:first-child { white-space: nowrap; }
table.package-paths { table-layout: fixed; }
table.package-paths th:nth-child(1) { width: 23%; }
table.package-paths th:nth-child(2) { width: 47%; }
table.package-paths th:nth-child(3) { width: 30%; }
table.package-paths code, table.provenance code { white-space: normal; overflow-wrap: anywhere; word-break: break-all; }
table.vuln-list tbody.finding { page-break-inside: auto; break-inside: auto; }
table.vuln-list .finding-summary { page-break-after: avoid; break-after: avoid; }
table.vuln-list .raw-reference-row td {
    width: auto; white-space: normal; padding: 3px 6px; background: #f8fafc;
    border-top-style: dotted; overflow-wrap: anywhere; word-break: break-all;
}
table.vuln-list .raw-reference-row code { white-space: normal; overflow-wrap: anywhere; word-break: break-all; }
@media screen {
    body { max-width: 1120px; margin: 24px auto; padding: 0 18px; font-size: 13px; }
    th, td { font-size: 12px; }
    .small, .section-note, .meta { font-size: 11px; }
    code { font-size: 11px; }
    .badge { font-size: 10px; }
    .note { font-size: 12px; }
}
@media print {
    body { max-width: none; margin: 0; padding: 0; }
    a { color: #222; text-decoration: none; }
}
"""


def build_html(
    norm: dict[str, Any],
    rows: list[dict[str, Any]],
    *,
    source_name: str,
    csv_name: str | None,
    detail_severity: str,
    max_findings: int,
    top_packages: int,
) -> str:
    summary = norm["summary"]
    rt = summary["runtime_scope"]
    img = norm["image"]
    secrets = norm.get("secrets") or []
    os_label = " ".join(x for x in (img.get("os_family"), img.get("os_name")) if x) or "không xác định"
    image_ref = img.get("reference") or norm.get("artifact") or "N/A"
    generated = datetime.now().astimezone().strftime("%d/%m/%Y %H:%M:%S %z")

    severity = Counter(rt["severity"])
    risk_text, risk_css = risk_label(severity)
    rgroups = runtime_groups(norm)
    runtime_counts = advisory_stats(rgroups)
    base = summary["base_image"]

    full_hint = f"file {csv_name}" if csv_name else f"file JSON gốc {source_name}"
    detail_html, _ = detail_table(rows, SEVERITY_RANK[detail_severity], max_findings, full_hint)

    severity_cards = "".join(
        f'<div class="severity-card {severity_class(level)}"><b>{severity.get(level, 0)}</b><span>{level}</span></div>'
        for level in SEVERITY_ORDER
    )

    warnings: list[str] = []
    scan = norm.get('scan') or {}
    if scan.get('status') != 'success' or scan.get('verification') != 'matched' or (scan.get('coverage') or {}).get('status') == 'unknown':
        warnings.append('<b>Chưa xác minh lần quét thành công:</b> số finding hiện có không chứng minh scan sạch/đầy đủ.')
        if not rows:
            risk_text, risk_css = 'CHƯA ĐỦ BẰNG CHỨNG', 'medium-risk'
    if (norm.get('evidence_verification') or {}).get('status') != 'verified':
        warnings.append('<b>Evidence chưa được xác minh đầy đủ:</b> xem trạng thái tại từng raw reference; dữ liệu lịch sử có thể thiếu nguồn/hash.')
    eol = base.get("runtime_eol")
    if eol and eol.get("expired"):
        warnings.append(
            f"<b>Runtime {esc(eol['product'])} đã hết hỗ trợ</b> từ {esc(eol['eol_date'])} (quá {eol['days_past']} ngày): "
            "rebuild trên cùng tag không còn nhận bản vá mới. Hành động chính là chuyển sang phiên bản LTS còn hỗ trợ (mục 3)."
        )
    if img.get("os_eosl"):
        warnings.append(
            f"<b>Hệ điều hành đã hết hỗ trợ (EOSL):</b> {esc(os_label)} không còn nhận bản vá bảo mật từ nhà phát hành."
        )
    if secrets:
        warnings.append(f"<b>Phát hiện {len(secrets)} secret trong image.</b> Xem mục 8; giá trị secret không được đưa vào báo cáo.")
    if norm.get("misconfigurations"):
        warnings.append(f"File JSON có {norm['misconfigurations']} misconfiguration; báo cáo image này không trình bày nhóm đó.")
    warn_html = "".join(f'<div class="note warn">{w}</div>' for w in warnings)

    unfixed_units = rt["unfixed_units"]
    status_total: Counter = Counter()
    for g in rgroups:
        status_total.update(split_fix(g)["nofix_status"])
    nofix_line = ""
    if unfixed_units:
        nofix_line = (
            f'<p class="section-note">{unfixed_units}/{rt["findings_or_units"]} đơn vị advisory runtime chưa được Trivy ghi nhận FixedVersion — trạng thái: '
            + esc(", ".join(f"{k} ×{v}" for k, v in status_total.most_common())) + ".</p>"
        )

    csv_note = (
        f"Danh sách đầy đủ (mọi scope, mọi severity) nằm trong <code>{esc(csv_name)}</code>."
        if csv_name else f"Dữ liệu đầy đủ nằm trong file JSON gốc <code>{esc(source_name)}</code>."
    )

    return f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Báo cáo kiểm tra bảo mật Container Image</title>
<style>
{CSS}
</style>
</head>
<body>

<div class="header">
<h1>Báo cáo kiểm tra bảo mật Container Image</h1>
<div class="meta">
Generated: {esc(generated)}<br>
Image: <code>{esc(image_ref)}</code> &nbsp;|&nbsp; Trivy: <b>{esc(norm.get('trivy') or 'N/A')}</b> &nbsp;|&nbsp; OS: <b>{esc(os_label)}</b>
</div>
</div>

<div class="grid">
<div class="metric"><b>{rt['findings_or_units']}</b><span>ĐƠN VỊ ADVISORY (RUNTIME)</span></div>
<div class="metric"><b>{rt['critical_high']}</b><span>CRITICAL + HIGH</span></div>
<div class="metric"><b>{rt['fixable_units']}</b><span>CÓ FIXEDVERSION</span></div>
<div class="metric"><b>{len(secrets)}</b><span>SECRETS</span></div>
</div>

<div class="risk-banner {risk_css}"><div><b>Mức cao nhất phát hiện</b><span>{esc(risk_text)}</span></div>
<div class="risk-count">{rt['critical_high']} Critical/High (runtime)</div></div>

{warn_html}<div class="note">
<b>Cách đọc:</b> số liệu đã được <b>chuẩn hóa</b>: (1) gom theo <b>source package</b> và bỏ trùng giữa các binary package,
(2) tách riêng kernel headers khỏi KPI chính, (3) hiển thị đủ 5 mức severity kèm nguồn đánh giá.
Bảng chi tiết advisory chỉ liệt kê từ mức <b>{esc(detail_severity)}</b> trở lên và có giới hạn số dòng. {csv_note}
</div>

<h2>1. Thông tin image</h2>
{image_info_table(norm)}
{scan_status_html(norm.get("scan"))}

<h2>2. Tổng quan kết quả</h2>
<div class="grid five">{severity_cards}</div>
<p class="section-note">Phạm vi runtime: {runtime_counts['units']} đơn vị advisory thuộc {runtime_counts['groups']} nhóm source,
tương ứng {runtime_counts['sources']} tên source package; {runtime_counts['advisories']} advisory ID duy nhất,
gồm {runtime_counts['cves']} CVE và {runtime_counts['other']} mã khác CVE.
Mỗi đơn vị phân biệt target, loại package, source, phiên bản source và advisory ID.
Phạm vi runtime là cách phân nhóm KPI, không chứng minh mã đang chạy hoặc có thể khai thác.
Nếu Trivy dùng <code>--severity</code>, các mức bị lọc không xuất hiện.</p>
{comparison_table(norm)}
{overview_table(norm, os_label)}

<h2>3. Đánh giá base image</h2>
{base_image_section(norm)}

<h2>4. Nhóm source có FixedVersion được Trivy ghi nhận</h2>
<p class="section-note">Package OS: rebuild image trên base image đã cập nhật (hoặc <code>apt-get upgrade</code> trong Dockerfile). Package ứng dụng: nâng dependency tương ứng.
Mỗi dòng là một nhóm target/source/phiên bản. FixedVersion giữ thông tin phiên bản sửa do scanner cung cấp;
khi có nhiều nhánh, cần chọn nhánh phù hợp và kiểm tra tương thích. Không suy ra nâng một phiên bản sẽ xử lý toàn bộ advisory.</p>
{fixable_table(rgroups, top_packages)}

<h2>5. Nhóm source chưa được Trivy ghi nhận FixedVersion</h2>
<p class="section-note">Thiếu FixedVersion trong dữ liệu Trivy không chứng minh rằng không tồn tại bản sửa hoặc nâng package không thể xử lý. Cần đối chiếu advisory, repository và thời điểm cập nhật DB trước khi chọn biện pháp.</p>
{nofix_line}{unfixed_table(rgroups, top_packages)}

<h2>6. Kernel headers (tách riêng)</h2>
{kernel_section(norm)}

<h2>7. Chất lượng đánh giá severity</h2>
{severity_quality_section(norm, rows)}

<h2>8. Secret Detection</h2>
{secret_table(secrets, max_findings)}
<p class="section-note">Giá trị secret không được đưa vào báo cáo.</p>

<div class="appendix">
<h2>Phụ lục A — Advisory từ mức {esc(detail_severity)} trở lên (phạm vi runtime)</h2>
<p class="section-note">Mỗi (target, loại package, source, phiên bản source, advisory ID) một mục. Tham chiếu JSON gốc nằm ở hàng riêng dưới từng mục và được giữ đầy đủ. Một mã có thể xuất hiện ở nhiều phiên bản; đơn vị có FixedVersion được xếp trước trong cùng mức severity.</p>
{detail_html}

<h2>Phụ lục B — Đường dẫn package/file</h2>
{package_path_section(norm)}

<h2>Phụ lục C — Truy vết lần quét</h2>
{scan_provenance_section(norm)}

<h2>Ghi chú</h2>
<ul>
<li>Script này chỉ làm reporting, không chạy lại Trivy và không sửa JSON gốc; chuẩn hóa do <code>normalize_image.py</code> thực hiện.</li>
<li>Có <code>FixedVersion</code> nghĩa là scanner báo phiên bản sửa; cần xác minh nhánh, khả năng cài đặt và tính tương thích. Thiếu trường này chỉ phản ánh dữ liệu scanner tại thời điểm quét.</li>
<li>Báo cáo chỉ gồm package OS và package ứng dụng mà Trivy nhận diện; bản thân runtime (vd. binary Node.js) có thể không được quét, cần đối chiếu riêng với thông báo bảo mật của nhà phát hành.</li>
<li>Báo cáo là lớp trình bày kết quả, không thay thế bước phân tích và đánh giá thủ công.</li>
</ul>
</div>

<div class="footer">Generated from {esc(source_name)}</div>
</body>
</html>
"""


# -----------------------------------------------------------------------------
# CSV / PDF
# -----------------------------------------------------------------------------


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    ordered = sorted(
        rows,
        key=lambda r: (r["scope"] != "runtime", -SEVERITY_RANK[r["severity"]], 0 if r["fixed"] else 1, r["src"].lower(), r["cve"]),
    )
    header = ["scope", "vulnerability_id", "severity", "severity_source", "cvss_v3", "severity_disputed",
              "source_package", "binary_packages", "kind", "installed_source_version", "fixed_version",
              "status", "title", "vendor_ratings", "target", "pkg_paths", "file_paths", "raw_references", "occurrences", "scan_run_id", "processing_run_id"]
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(header)
        for r in ordered:
            writer.writerow([csv_safe(x) for x in (
                r["scope"], r["cve"], r["severity"], r["sev_source"],
                "" if r["cvss3"] is None else r["cvss3"], "yes" if r["disputed"] else "no",
                r["src"], " ".join(r["binaries"]), kind_label(r["kind"]), r["installed"], r["fixed"],
                r["status"], r["title"], vendor_text(r["vendor"]), r.get("target", ""),
                " | ".join(r.get("pkg_paths") or []), " | ".join(r.get("file_paths") or []),
                references_json(r.get("raw_refs")),
                r.get('occurrences'), r.get('scan_run_id'), r.get('processing_run_id'),
            )])


def make_pdf(html_text: str, pdf_path: Path, *, source_ids=None) -> bool:
    return render_pdf_atomic(html_text, pdf_path, source_ids=source_ids)


# -----------------------------------------------------------------------------
# CLI
# -----------------------------------------------------------------------------


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Sinh báo cáo HTML/PDF từ kết quả `trivy image` (đã chuẩn hóa).")
    parser.add_argument("--json", type=Path, required=True, metavar="FILE",
                        help="JSON thô của `trivy image` hoặc JSON đã chuẩn hóa (normalize_image.py).")
    parser.add_argument("--save-normalized", type=Path, metavar="FILE",
                        help="Ghi thêm JSON đã chuẩn hóa ra file này (khi đầu vào là JSON thô).")
    parser.add_argument("--output", type=Path, metavar="FILE", help="Đường dẫn file đầu ra cụ thể (.pdf hoặc .html).")
    parser.add_argument("--output-dir", type=Path, default=None, help="Thư mục lưu output (mặc định: <project>/reports/image).")
    parser.add_argument("--csv", type=Path, metavar="FILE", help="Xuất toàn bộ đơn vị advisory và đường dẫn được cung cấp ra CSV.")
    parser.add_argument("--no-csv", action="store_true", help="Không xuất CSV ở chế độ mặc định.")
    parser.add_argument("--no-pdf", action="store_true", help="Chỉ sinh HTML, không sinh PDF.")
    parser.add_argument("--detail-severity", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], default="HIGH",
                        help="Mức tối thiểu được liệt kê chi tiết ở Phụ lục A (mặc định: HIGH).")
    parser.add_argument("--max-findings", type=int, default=150, help="Số dòng tối đa ở Phụ lục A và bảng secret (mặc định: 150).")
    parser.add_argument("--top-packages", type=int, default=20, help="Số source package tối đa mỗi bảng ưu tiên (mặc định: 20).")
    args = parser.parse_args()

    if args.max_findings < 1 or args.top_packages < 1:
        parser.error("--max-findings và --top-packages phải >= 1.")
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


@session_entrypoint("report-image")
def main() -> int:
    args = parse_args()
    json_path = args.json.expanduser().resolve()
    record_inputs(json_path, json_path.with_suffix(".meta.json"))

    try:
        norm = load_normalized(json_path)
    except (FileNotFoundError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    if args.save_normalized is not None:
        target = session_file(args.save_normalized)
        ensure_new_files(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(norm, indent=2, ensure_ascii=False), encoding="utf-8")

    rows = flat_rows(norm["groups"])
    for row in rows:
        row['scan_run_id'] = norm.get('run_id')
        row['processing_run_id'] = (norm.get('normalization') or {}).get('processing_run_id')
    image_ref = str(norm["image"].get("reference") or norm.get("artifact") or json_path.stem)

    html_path: Path | None
    pdf_path: Path | None
    csv_path: Path | None = session_file(args.csv) if args.csv else None
    if args.output is not None:
        out = session_file(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        html_path, pdf_path = (None, out) if out.suffix.lower() == ".pdf" else (out, None)
    else:
        output_dir = session_dir(args.output_dir) if args.output_dir else report_path("image")
        output_dir.mkdir(parents=True, exist_ok=True)
        stem = f"image_report_{safe_stem(image_ref)}"
        html_path = output_dir / f"{stem}.html"
        pdf_path = output_dir / f"{stem}.pdf"
        if csv_path is None and not args.no_csv:
            csv_path = output_dir / f"{stem}.csv"
    if csv_path is not None:
        csv_path.parent.mkdir(parents=True, exist_ok=True)

    ensure_new_files(html_path, pdf_path, csv_path, pdf_path.with_suffix(".pdf.meta.json") if pdf_path else None)
    html_text = build_html(
        norm, rows,
        source_name=json_path.name,
        csv_name=csv_path.name if csv_path else None,
        detail_severity=args.detail_severity,
        max_findings=args.max_findings,
        top_packages=args.top_packages,
    )
    if csv_path is not None:
        write_csv(csv_path, rows)
    html_text = enhance_report(html_text, family="image", output_path=html_path or pdf_path,
                               input_paths=[json_path, target if args.save_normalized else None],
                               artifact_paths=[csv_path])
    if html_path is not None:
        html_path.write_text(html_text, encoding="utf-8")

    s = norm["summary"]
    rt, raw = s["runtime_scope"], s["raw_findings"]
    print("=" * 68)
    print(" Container Image Security Report")
    print("=" * 68)
    print(f"Input         : {json_path}")
    print(f"Image         : {image_ref}")
    print(f"Raw findings  : {raw['count']} (C/H {raw['critical_high']}) | unique CVE {raw['unique_cve_ids']}")
    sev_text = ", ".join("%s %d" % (k, rt["severity"].get(k, 0)) for k in SEVERITY_ORDER)
    print(
        f"Runtime scope : {rt['findings_or_units']} đơn vị advisory / {rt['source_packages']} nhóm source "
        f"({sev_text}) | secrets {len(norm.get('secrets') or [])}"
    )
    print(f"Kernel headers: {s['kernel_headers_scope']['findings_or_units']} đơn vị advisory (tách riêng)")
    if html_path is not None:
        print(f"HTML output   : {html_path}")
    if csv_path is not None:
        print(f"CSV output    : {csv_path}")

    if pdf_path is None or args.no_pdf:
        if pdf_path is not None:
            print("PDF output    : SKIPPED (--no-pdf)")
        print("=" * 68)
        return report_exit_code(norm.get("scan"))

    pdf_ok = make_pdf(html_text, pdf_path, source_ids={'scan_run_id': norm.get('run_id'),
                      'processing_run_id': (norm.get('normalization') or {}).get('processing_run_id')})
    print(f"PDF output    : {pdf_path if pdf_ok else 'FAILED'}")
    print("=" * 68)
    return report_exit_code(norm.get("scan")) if pdf_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
