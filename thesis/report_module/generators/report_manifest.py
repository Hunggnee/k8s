#!/usr/bin/env python3
"""
report_manifest.py

Đọc output JSON của scanner Manifest và sinh báo cáo HTML/PDF.

Input mặc định:
  results/manifest/<session>/raw/kubesec/manifest-kubesec.json
  results/manifest/<session>/raw/trivy/manifest-trivy.json
  results/manifest/<session>/raw/trivy/manifest-trivy-secret.json   (tùy chọn)

Output mặc định:
  reports/manifest/<session>/manifest_report.html
  reports/manifest/<session>/manifest_report.pdf

Chế độ chỉ định file cụ thể (logic báo cáo giữ nguyên):
  --json FILE     Dùng đúng file JSON chỉ định thay vì đọc cả thư mục kết quả.
                  Tự nhận diện kubesec / trivy config / trivy secret; có thể
                  lặp lại tối đa 3 lần (mỗi loại một file).
  --output FILE   Lưu tên file đầu ra (.pdf hoặc .html) trong thư mục timestamp.

Ví dụ:
  python3 report_module/generators/report_manifest.py --json results/manifest/<session>/raw/trivy/manifest-trivy.json --output out/trivy_only.pdf

Lưu ý:
- Script này CHỈ làm reporting, không chạy kubesec/trivy.
- Không sửa nội dung JSON scanner gốc.
- Kubesec score chỉ được trình bày theo từng Manifest và giá trị trung bình
  chỉ mang ý nghĩa thống kê, KHÔNG phải điểm an toàn tổng thể.
- Kubesec exit code 2 (có finding) vẫn được coi là scan thực thi thành công.
- PDF ưu tiên WeasyPrint để giữ nguyên bố cục HTML.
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
from datetime import datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from report_module.sessions import (
    session_entrypoint,
    report_path,
    output_directory as session_dir,
    output_file as session_file,
    latest_result_dir,
    ensure_new_files,
    record_inputs,
)
from report_module.paths import PROJECT_ROOT
from report_module.presentation import enhance_report
from report_module.common import render_pdf_atomic, provenance_html, read_scan_metadata, validate_hunter_payload
from report_module.provenance import (
    object_array, trivy_results as checked_trivy_results, references_html, references_json, raw_reference, raw_source,
)
from urllib.parse import urlparse


# kubesec: 0 = không finding; 2 = có finding (điểm thấp). Cả hai đều là
# scan thực thi thành công.
KUBESEC_OK_STATUSES = {"success", "success_with_findings"}
KUBESEC_OK_EXIT_CODES = {0, 2}


# -----------------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------------


from report_module.contracts import validate_manifest_documents, validate_manifest_normalized
from report_module.privacy import sanitized, secret_values, redact_text, csv_safe
from report_module.provenance import verify_references
from report_module.normalize.normalize_manifest import normalize as normalize_manifest


def esc(value: Any) -> str:
    """Escape dữ liệu trước khi chèn vào HTML."""
    return html.escape(redact_text("" if value is None else str(value)))


def project_root() -> Path:
    """Thư mục gốc được quản lý bởi report_module.paths."""
    return PROJECT_ROOT


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Sinh báo cáo HTML/PDF từ kết quả scan Kubernetes Manifest."
    )
    parser.add_argument("--normalized", type=Path, help="JSON manifest-normalized/1; dùng dữ liệu đã chuẩn hóa để tạo PDF")
    parser.add_argument("--csv-dir", type=Path, help="Thư mục chứa CSV Trivy config, secret và Kubesec (mặc định: cùng báo cáo).")
    parser.add_argument("--no-csv", action="store_true", help="Không xuất CSV.")
    parser.add_argument(
        "manifest",
        nargs="?",
        type=Path,
        help=(
            "Manifest YAML/YML đã quét. Khi chỉ định, report tự tìm 3 JSON "
            "theo tên <manifest>-kubesec/trivy/trivy-secret.json."
        ),
    )
    parser.add_argument(
        "--result-dir",
        type=Path,
        default=None,
        help="Thư mục chứa output kubesec/trivy (mặc định: <project>/results/manifest/<session>/raw).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Thư mục lưu HTML/PDF (mặc định: <project>/reports/manifest).",
    )
    parser.add_argument(
        "--json",
        dest="json_files",
        type=Path,
        action="append",
        metavar="FILE",
        help=(
            "Chỉ định file JSON scanner cụ thể (kubesec / trivy config / trivy secret, "
            "tự nhận diện). Lặp lại tối đa 3 lần. Khi dùng, không đọc --result-dir."
        ),
    )
    parser.add_argument(
        "--output",
        type=Path,
        metavar="FILE",
        help="Đường dẫn file đầu ra cụ thể (.pdf hoặc .html); lưu tên file này trong thư mục timestamp.",
    )
    parser.add_argument(
        "--no-pdf",
        action="store_true",
        help="Chỉ sinh HTML, không sinh PDF.",
    )
    args = parser.parse_args()

    if args.normalized is not None and (args.manifest is not None or args.json_files or args.result_dir):
        parser.error("--normalized không dùng cùng manifest, --json hoặc --result-dir")
    if args.manifest is not None and args.json_files:
        parser.error("manifest không dùng cùng --json.")
    if args.manifest is not None and args.result_dir is not None:
        parser.error("manifest không dùng cùng --result-dir.")
    if args.manifest is not None and args.output is None and args.output_dir is None:
        pass

    if args.json_files and args.result_dir is not None:
        parser.error("--json không dùng cùng --result-dir.")
    if args.csv_dir is not None and args.no_csv:
        parser.error("--csv-dir không dùng cùng --no-csv.")
    if args.output is not None:
        if args.output_dir is not None:
            parser.error("--output không dùng cùng --output-dir.")
        suffix = args.output.suffix.lower()
        if suffix not in {".pdf", ".html", ".htm"}:
            parser.error("--output phải có đuôi .pdf hoặc .html.")
        if suffix == ".pdf" and args.no_pdf:
            parser.error("--no-pdf không dùng được cùng --output *.pdf.")
    return args


def load_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError(f"Không tìm thấy file: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"JSON không hợp lệ: {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"JSON root không phải object: {path}")
    return data


def load_optional_json(path: Path) -> dict[str, Any]:
    """File tùy chọn: thiếu file thì trả về {} (báo cáo ghi 'not scanned')."""
    if not path.is_file():
        return {}
    return load_json(path)


def detect_json_kinds(path: Path, data: dict[str, Any]) -> list[str]:
    """Nhận diện file JSON thuộc loại nào: 'kubesec', 'trivy' (config), 'secret'.

    Một file Trivy có cả Misconfigurations lẫn Secrets sẽ được dùng cho cả hai.
    Nếu Trivy không có finding nào thì dựa vào tên file (chứa 'secret' hay không).
    """
    name = path.name.lower()

    if "trivy_result" in data:
        results = trivy_results(data)
        kinds: list[str] = []
        if any(r.get("Misconfigurations") for r in results):
            kinds.append("trivy")
        if any(r.get("Secrets") for r in results):
            kinds.append("secret")
        return kinds or (["secret"] if "secret" in name else ["trivy"])

    if isinstance(data.get("results"), list) and (
        any(("target_object" in r or "scan" in r) for r in kubesec_records(data))
        or "kubesec" in name
    ):
        return ["kubesec"]

    raise ValueError(
        f"Không nhận diện được loại scanner của file: {path} "
        f"(khóa cấp ngoài cùng: {', '.join(list(data)[:10]) or 'rỗng'}). "
        "Cần output kubesec, hoặc Trivy (dạng wrapper 'trivy_result' hay JSON thô có 'Results')."
    )


def normalize_trivy(data: dict[str, Any]) -> dict[str, Any]:
    """JSON thô của Trivy (`-f json`, có `Results` ở cấp ngoài cùng) -> dạng wrapper.

    Phần còn lại của script đọc dạng wrapper {"trivy_result": {...}, "exit_code": ...}.
    File thô không có bằng chứng exit code; trạng thái thực thi là UNKNOWN.
    """
    if "trivy_result" in data:
        return data
    if isinstance(data.get("Results"), list) or "SchemaVersion" in data or "ArtifactName" in data:
        return {"target_path": data.get("ArtifactName"), "exit_code": None, "execution_unknown": True, "trivy_result": data}
    return data


def load_explicit_inputs(paths: list[Path]) -> dict[str, tuple[Path, dict[str, Any]]]:
    """Đọc các file JSON được chỉ định; trả về {loại: (đường dẫn, dữ liệu)}."""
    slots: dict[str, tuple[Path, dict[str, Any]]] = {}
    for path in paths:
        data = normalize_trivy(load_json(path))
        for kind in detect_json_kinds(path, data):
            if kind in slots:
                raise ValueError(
                    f"Có hơn một file JSON loại '{kind}': {slots[kind][0]} và {path}"
                )
            slots[kind] = (path, data)
    return slots


def kubesec_records(data: dict[str, Any]) -> list[dict[str, Any]]:
    records = data.get("results")
    return object_array(records, "kubesec.results")


def kubesec_scans(record: dict[str, Any]) -> list[dict[str, Any]]:
    values = record.get("scan")
    return object_array(values, "kubesec.scan")


def kubesec_resource_records(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Một dòng/resource, giữ trạng thái thực thi của cả file nguồn."""
    records = []
    for record in kubesec_records(data):
        scans = kubesec_scans(record)
        for scan in scans or [{}]:
            records.append(dict(record, scan=[scan], file_execution_ok=kubesec_execution_ok(record)))
    return records


def kubesec_scan(record: dict[str, Any]) -> dict[str, Any]:
    scans = kubesec_scans(record)
    if len(scans) != 1:
        raise ValueError("Cần tách bản ghi Kubesec theo resource trước khi trình bày.")
    return scans[0]


def kubesec_execution_ok(record: dict[str, Any]) -> bool:
    scans = record.get("scan")
    return (
        record.get("status") in KUBESEC_OK_STATUSES
        and record.get("exit_code") in KUBESEC_OK_EXIT_CODES
        and record.get("execution_status", "success") == "success"
        and not record.get("error_type") and record.get("payload_valid") is not False
        and record.get("file_execution_ok", True)
        and isinstance(scans, list) and bool(scans)
        and all(isinstance(x, dict) and x.get("valid") is True
                and isinstance(x.get("scoring"), dict) for x in scans)
    )


def trivy_execution_state(data: dict[str, Any]) -> str:
    if not data:
        return "NO INPUT"
    if data.get("execution_unknown"):
        return "UNKNOWN"
    if data.get('execution_status') == 'partial' or data.get('status') == 'partial':
        return 'PARTIAL' if data.get('payload_valid') is True and not data.get('error_type') else 'ERROR'
    if (data.get("exit_code") != 0 or data.get("error_type")
            or data.get("status", "success") != "success"
            or data.get("execution_status", "success") != "success"
            or data.get("payload_valid") is False):
        return "ERROR"
    result = data.get("trivy_result")
    if not isinstance(result, dict) or type(result.get("SchemaVersion")) is not int:
        return "ERROR"
    entries = result.get("Results")
    if entries is not None and (not isinstance(entries, list) or not all(
        isinstance(x, dict) and isinstance(x.get("Target"), str)
        and all(x.get(field) is None or (isinstance(x[field], list)
                and all(isinstance(f, dict) for f in x[field]))
                for field in ("Misconfigurations", "Secrets")) for x in entries
    )):
        return "ERROR"
    return "SUCCESS"


def trivy_execution_ok(data: dict[str, Any]) -> bool:
    return trivy_execution_state(data) == "SUCCESS"


def target_key(value: Any, data: dict[str, Any]) -> str:
    """Giữ đường dẫn tương đối để không gộp nhầm hai file cùng basename."""
    path = Path(str(value))
    base = data.get("target_directory") or data.get("target_path")
    if path.is_absolute() and base:
        root = Path(str(base))
        if root.suffix.lower() in {".yaml", ".yml"}:
            root = root.parent
        try:
            return path.relative_to(root).as_posix()
        except ValueError:
            pass
    return path.as_posix()


def expected_targets(data: dict[str, Any]) -> set[str]:
    return {target_key(x.get("relative_path") or x.get("path"), data)
            for x in data.get("expected_files", []) if isinstance(x, dict)
            and (x.get("relative_path") or x.get("path"))}


def trivy_results(data: dict[str, Any]) -> list[dict[str, Any]]:
    result = data.get('trivy_result')
    if result is None:
        if data.get('status') in ('success', 'success_with_findings'):
            raise ValueError('Trivy success nhưng thiếu payload')
        return []
    return checked_trivy_results(result)


def trivy_findings(data: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for result in trivy_results(data):
        target = result.get("Target", "")
        misconfigs = result.get("Misconfigurations") or []
        if not isinstance(misconfigs, list):
            continue
        for item in misconfigs:
            if not isinstance(item, dict):
                continue
            if str(item.get('Status') or 'FAIL').upper() != 'FAIL':
                continue
            finding = dict(item)
            finding["_target"] = target
            findings.append(finding)
    return findings


def secret_findings(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Gom các secret từ output `trivy fs --scanners secret`."""
    findings: list[dict[str, Any]] = []
    for result in trivy_results(data):
        target = result.get("Target", "")
        secrets = result.get("Secrets") or []
        if not isinstance(secrets, list):
            continue
        for item in secrets:
            if not isinstance(item, dict):
                continue
            finding = dict(item)
            finding["_target"] = target
            findings.append(finding)
    return findings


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


def safe_url(value: Any) -> str | None:
    """Chỉ tạo hyperlink cho http/https URL."""
    if not isinstance(value, str):
        return None
    parsed = urlparse(value)
    if parsed.scheme in {"http", "https"} and parsed.netloc:
        return value
    return None


def fmt_datetime(value: Any) -> str:
    if not value:
        return "N/A"
    return str(value)


def no_input(tool: str) -> str:
    """Placeholder cho phần không có file JSON đầu vào (chế độ --json)."""
    return (
        f'<div class="empty">Không có input {esc(tool)} — chưa chỉ định file JSON '
        "tương ứng, nên không thể kết luận có hay không có finding.</div>"
    )


# -----------------------------------------------------------------------------
# Kubesec section
# -----------------------------------------------------------------------------


def kubesec_table(data: dict[str, Any]) -> str:
    rows: list[str] = []
    records = kubesec_resource_records(data)

    if not records:
        return '<div class="empty">Không có kết quả Kubesec để hiển thị.</div>'

    for record in records:
        scan = kubesec_scan(record)
        scoring = scan.get("scoring") if isinstance(scan.get("scoring"), dict) else {}
        passed = scoring.get("passed") if isinstance(scoring.get("passed"), list) else []
        advice = scoring.get("advise") if isinstance(scoring.get("advise"), list) else []
        critical = scoring.get("critical") if isinstance(scoring.get("critical"), list) else []
        valid = scan.get("valid") is True
        execution_ok = kubesec_execution_ok(record)

        rows.append(
            "<tr>"
            f"<td><code>{esc(record.get('target_object'))}</code></td>"
            f"<td>{esc(scan.get('object', 'N/A'))}</td>"
            f"<td><b>{esc(scan.get('score', 'N/A'))}</b></td>"
            f"<td>{badge('VALID' if valid else 'CHECK', 'ok' if valid else 'danger')}</td>"
            f"<td>{len(critical)}</td>"
            f"<td>{len(passed)}</td>"
            f"<td>{len(advice)}</td>"
            f"<td>{badge('SUCCESS' if execution_ok else 'ERROR', 'ok' if execution_ok else 'danger')}</td>"
            "</tr>"
        )

    return (
        '<table><thead><tr>'
        '<th>Manifest</th><th>Object</th><th>Score</th><th>Valid</th>'
        '<th>Kubesec critical</th><th>Passed checks</th><th>Advice</th><th>Execution</th>'
        '</tr></thead><tbody>'
        + "".join(rows)
        + "</tbody></table>"
    )


def camel_breaks(value: Any) -> str:
    """Escape ID Kubesec và cho phép xuống dòng tại ranh giới CamelCase (ReadOnly|Root|Filesystem)."""
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "<wbr>", esc(value))


def kubesec_item_rows(items: Any) -> str:
    if not isinstance(items, list) or not items:
        return '<tr><td colspan="5" class="muted">Không có dữ liệu.</td></tr>'

    rows: list[str] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        rows.append(
            "<tr>"
            f"<td>{camel_breaks(item.get('id'))}</td>"
            f"<td><code>{esc(item.get('selector'))}</code></td>"
            f"<td>{esc(item.get('reason'))}</td>"
            f"<td>{esc(item.get('points'))}</td>"
            f"<td>{references_html(item.get('_raw_refs'))}</td>"
            "</tr>"
        )
    return "".join(rows) or '<tr><td colspan="5" class="muted">Không có dữ liệu.</td></tr>'


def kubesec_details(data: dict[str, Any]) -> str:
    blocks: list[str] = []

    for record in kubesec_resource_records(data):
        scan = kubesec_scan(record)
        scoring = scan.get("scoring") if isinstance(scan.get("scoring"), dict) else {}
        passed = scoring.get("passed") if isinstance(scoring.get("passed"), list) else []
        advice = scoring.get("advise") if isinstance(scoring.get("advise"), list) else []
        critical = scoring.get("critical") if isinstance(scoring.get("critical"), list) else []

        blocks.append(
            f"""
<details>
<summary><b>{esc(record.get('target_object'))}</b> — score {esc(scan.get('score', 'N/A'))}</summary>
<div class="detail">
<p><b>Object:</b> {esc(scan.get('object', 'N/A'))} &nbsp; <b>Valid:</b> {badge('YES' if scan.get('valid') is True else 'NO', 'ok' if scan.get('valid') is True else 'danger')}</p>
<p><b>Execution:</b> {badge('SUCCESS' if kubesec_execution_ok(record) else 'ERROR', 'ok' if kubesec_execution_ok(record) else 'danger')}
&nbsp; <b>Error type:</b> {esc(record.get('error_type', '-'))}</p>
<h4>Kubesec critical ({len(critical)})</h4>
<table class="kubesec"><thead><tr><th>ID</th><th>Selector</th><th>Reason</th><th>Điểm</th><th>Tham chiếu raw</th></tr></thead>
<tbody>{kubesec_item_rows(critical)}</tbody></table>
<h4>Passed checks ({len(passed)})</h4>
<table class="kubesec"><thead><tr><th>ID</th><th>Selector</th><th>Reason</th><th>Điểm</th><th>Tham chiếu raw</th></tr></thead>
<tbody>{kubesec_item_rows(passed)}</tbody></table>
<h4>Advice ({len(advice)})</h4>
<table class="kubesec"><thead><tr><th>ID</th><th>Selector</th><th>Reason</th><th>Điểm</th><th>Tham chiếu raw</th></tr></thead>
<tbody>{kubesec_item_rows(advice)}</tbody></table>
</div>
</details>
"""
        )

    return "\n".join(blocks) if blocks else '<div class="empty">Không có chi tiết Kubesec.</div>'


# -----------------------------------------------------------------------------
# Trivy config section
# -----------------------------------------------------------------------------


def trivy_table(data: dict[str, Any]) -> str:
    findings = trivy_findings(data)
    if not findings:
        return '<div class="empty">Không phát hiện Misconfiguration finding trong output Trivy.</div>'

    rows: list[str] = []
    for finding in findings:
        severity = str(finding.get("Severity", "UNKNOWN")).upper()
        status = finding.get("Status", "N/A")
        rows.append(
            "<tr>"
            f"<td><code>{esc(finding.get('_target'))}</code></td>"
            f"<td><b>{esc(finding.get('ID'))}</b></td>"
            f"<td>{badge(severity, severity_class(severity))}</td>"
            f"<td>{esc(finding.get('Title'))}</td>"
            f"<td>{esc(status)}</td>"
            "</tr>"
        )

    return (
        '<table><thead><tr>'
        '<th>Manifest</th><th>ID</th><th>Severity</th><th>Title</th><th>Status</th>'
        '</tr></thead><tbody>'
        + "".join(rows)
        + "</tbody></table>"
    )


def trivy_references(refs: Any) -> str:
    if not isinstance(refs, list):
        return ""
    items: list[str] = []
    for ref in refs:
        url = safe_url(ref)
        if url:
            items.append(f'<li><a href="{esc(url)}">{esc(url)}</a></li>')
        elif isinstance(ref, str):
            items.append(f"<li>{esc(ref)}</li>")
    if not items:
        return ""
    return "<p><b>References:</b></p><ul>" + "".join(items) + "</ul>"


def trivy_details(data: dict[str, Any]) -> str:
    findings = trivy_findings(data)
    if not findings:
        return '<div class="empty">Không có finding để hiển thị.</div>'

    blocks: list[str] = []
    for index, finding in enumerate(findings, 1):
        severity = str(finding.get("Severity", "UNKNOWN")).upper()
        cause = finding.get("CauseMetadata") if isinstance(finding.get("CauseMetadata"), dict) else {}
        start = cause.get("StartLine")
        end = cause.get("EndLine")
        line_info = f"{start}–{end}" if start is not None and end is not None else "N/A"

        blocks.append(
            f"""
<details>
<summary><b>#{index} {esc(finding.get('_target'))}</b> — {esc(finding.get('ID'))} — {badge(severity, severity_class(severity))}</summary>
<div class="detail">
<table class="finding-meta">
<tr><th>Title</th><td>{esc(finding.get('Title'))}</td></tr>
<tr><th>Message</th><td>{esc(finding.get('Message'))}</td></tr>
<tr><th>Description</th><td>{esc(finding.get('Description'))}</td></tr>
<tr><th>Resolution</th><td>{esc(finding.get('Resolution'))}</td></tr>
<tr><th>Source lines</th><td>{esc(line_info)}</td></tr>
<tr><th>Tham chiếu raw</th><td>{references_html(finding.get('_raw_refs'))}</td></tr>
</table>
{trivy_references(finding.get('References'))}
</div>
</details>
"""
        )

    return "\n".join(blocks)


# -----------------------------------------------------------------------------
# Trivy secret section
# -----------------------------------------------------------------------------


def secret_line_info(finding: dict[str, Any]) -> str:
    start = finding.get("StartLine")
    end = finding.get("EndLine")
    if start is None:
        return "N/A"
    if end is None or end == start:
        return str(start)
    return f"{start}–{end}"


def secret_table(data: dict[str, Any]) -> str:
    if not data:
        return (
            '<div class="empty">Chưa có output Trivy Secret '
            '(manifest-trivy-secret.json) — bước quét secret chưa được chạy.</div>'
        )

    findings = secret_findings(data)
    if not findings:
        return '<div class="empty">Không phát hiện secret trong output Trivy.</div>'

    rows: list[str] = []
    for finding in findings:
        severity = str(finding.get("Severity", "UNKNOWN")).upper()
        rows.append(
            "<tr>"
            f"<td><code>{esc(finding.get('_target'))}</code></td>"
            f"<td><b>{esc(finding.get('RuleID'))}</b></td>"
            f"<td>{badge(severity, severity_class(severity))}</td>"
            f"<td>{esc(finding.get('Title'))}</td>"
            f"<td>{esc(finding.get('Category'))}</td>"
            f"<td>{esc(secret_line_info(finding))}</td>"
            f"<td>{references_html(finding.get('_raw_refs'))}</td>"
            "</tr>"
        )

    return (
        '<table><thead><tr>'
        '<th>File</th><th>Rule ID</th><th>Severity</th><th>Title</th>'
        '<th>Category</th><th>Line</th>'
        '</tr></thead><tbody>'
        + "".join(rows)
        + "</tbody></table>"
    )


def secret_code_block(finding: dict[str, Any]) -> str:
    return '<p class="section-note">Code context được lược bỏ để không đưa giá trị secret vào báo cáo.</p>'


def secret_details(data: dict[str, Any]) -> str:
    findings = secret_findings(data)
    if not findings:
        return ""

    blocks: list[str] = []
    for index, finding in enumerate(findings, 1):
        severity = str(finding.get("Severity", "UNKNOWN")).upper()
        blocks.append(
            f"""
<details>
<summary><b>#{index} {esc(finding.get('_target'))}</b> — {esc(finding.get('RuleID'))} — {badge(severity, severity_class(severity))}</summary>
<div class="detail">
<table class="finding-meta">
<tr><th>Title</th><td>{esc(finding.get('Title'))}</td></tr>
<tr><th>Category</th><td>{esc(finding.get('Category'))}</td></tr>
<tr><th>Line</th><td>{esc(secret_line_info(finding))}</td></tr>
<tr><th>Match</th><td>Đã lược bỏ giá trị secret.</td></tr>
<tr><th>Tham chiếu raw</th><td>{references_html(finding.get('_raw_refs'))}</td></tr>
</table>
{secret_code_block(finding)}
</div>
</details>
"""
        )

    return "\n".join(blocks)


# -----------------------------------------------------------------------------
# Report construction helpers - concise / visual main report
# -----------------------------------------------------------------------------


def short_text(value: Any, limit: int = 180) -> str:
    """Rút gọn text dài để bảng chính không bị tràn trang."""
    text = " ".join(str(value or "").split())
    if not text:
        return "N/A"
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def trivy_severity_counts(items: list[dict[str, Any]]) -> Counter:
    return Counter(str(x.get("Severity", "UNKNOWN")).upper() for x in items)


def risk_label(counts: Counter) -> tuple[str, str]:
    if counts.get("CRITICAL", 0):
        return "CRITICAL", "danger"
    if counts.get("HIGH", 0):
        return "HIGH", "high-risk"
    if counts.get("MEDIUM", 0):
        return "MEDIUM", "medium-risk"
    if counts.get("LOW", 0):
        return "LOW", "low-risk"
    if sum(counts.values()):
        return "UNKNOWN SEVERITY", "neutral"
    return "NO REPORTED FINDING", "ok"


def severity_matrix(
    kubesec: dict[str, Any], trivy: dict[str, Any], secret: dict[str, Any],
) -> str:
    k_by_target: dict[str, list[dict[str, Any]]] = {}
    for record in kubesec_records(kubesec):
        key = target_key(record.get("target_path") or record.get("target_object", ""), kubesec)
        k_by_target.setdefault(key, []).append(record)
    t_by_target: dict[str, list[dict[str, Any]]] = {}
    for finding in trivy_findings(trivy):
        t_by_target.setdefault(target_key(finding.get("_target", ""), trivy), []).append(finding)
    s_by_target: dict[str, list[dict[str, Any]]] = {}
    for finding in secret_findings(secret):
        s_by_target.setdefault(target_key(finding.get("_target", ""), secret), []).append(finding)
    t_targets = {target_key(r.get("Target", ""), trivy) for r in trivy_results(trivy)}
    s_targets = {target_key(r.get("Target", ""), secret) for r in trivy_results(secret)}
    targets = sorted(set(k_by_target) | t_targets | s_targets
                     | expected_targets(kubesec) | expected_targets(trivy) | expected_targets(secret))
    if not targets:
        return '<div class="empty">Không có target trong output; chưa đủ bằng chứng về phạm vi quét.</div>'
    t_ok, s_ok = trivy_execution_ok(trivy), trivy_execution_ok(secret)
    rows = []
    for target in targets:
        records = k_by_target.get(target, [])
        scans = [scan for record in records for scan in kubesec_scans(record)]
        config_findings, secrets = t_by_target.get(target, []), s_by_target.get(target, [])
        counts = trivy_severity_counts(config_findings + secrets)
        risk, css = risk_label(counts)
        incomplete = (bool(trivy) and (not t_ok or target not in t_targets)) or (bool(secret) and not s_ok)
        if not sum(counts.values()) and (incomplete or not (trivy or secret)):
            risk, css = "UNKNOWN", "neutral"
        elif incomplete:
            risk += " (PARTIAL)"
        scores = " / ".join(str(scan.get("score", "N/A")) for scan in scans) or "N/A"
        valid = bool(scans) and all(scan.get("valid") is True for scan in scans)
        valid_badge = badge("VALID" if valid else "CHECK", "ok" if valid else "danger") if records else "-"
        k_critical = sum(len(scan.get("scoring", {}).get("critical", [])) for scan in scans
                         if isinstance(scan.get("scoring"), dict))
        if k_critical:
            risk += f"; Kubesec critical: {k_critical}"
            css = "danger"
        def count(level: str) -> str:
            return str(counts.get(level, 0)) if (config_findings or secrets or (t_ok and target in t_targets) or (s_ok and not trivy)) else "-"
        config_count = str(len(config_findings)) if config_findings or (t_ok and target in t_targets) else "-"
        secret_count = str(len(secrets)) if secrets or s_ok else "-"
        rows.append(
            f"<tr><td><b>{esc(target)}</b></td><td>{esc(scores)}</td><td>{valid_badge}</td>"
            + "".join(f"<td class='num'>{count(level)}</td>" for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW"))
            + f"<td class='num'>{config_count}</td><td class='num'>{secret_count}</td>"
            + f"<td>{badge(risk, css)}</td></tr>"
        )
    return (
        '<table class="matrix"><thead><tr><th>Manifest</th><th>Scores</th><th>Valid</th>'
        '<th>Critical</th><th>High</th><th>Medium</th><th>Low</th>'
        '<th>Config</th><th>Secret</th><th>Mức cao nhất</th></tr></thead><tbody>'
        + "".join(rows) + '</tbody></table>'
    )


def top_findings_table(data: dict[str, Any], limit: int = 10, secret: dict[str, Any] | None = None) -> str:
    """Chỉ đưa các finding đáng chú ý lên phần chính; toàn bộ nằm ở phụ lục."""
    findings = trivy_findings(data)
    for item in secret_findings(secret or {}):
        finding = dict(item)
        finding.update(ID=item.get("RuleID"),
                       CauseMetadata={"StartLine": item.get("StartLine"), "EndLine": item.get("EndLine")},
                       Resolution="Xác minh credential; loại khỏi YAML và dùng cơ chế quản lý secret phù hợp.")
        findings.append(finding)
    if not findings:
        return '<div class="empty">Không có finding được báo cáo; xem trạng thái thực thi trước khi kết luận.</div>'

    rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
    ordered = sorted(
        findings,
        key=lambda x: (
            rank.get(str(x.get("Severity", "UNKNOWN")).upper(), 4),
            str(x.get("ID", "")),
        ),
    )[:limit]

    rows: list[str] = []
    for index, finding in enumerate(ordered, 1):
        severity = str(finding.get("Severity", "UNKNOWN")).upper()
        cause = finding.get("CauseMetadata") if isinstance(finding.get("CauseMetadata"), dict) else {}
        start = cause.get("StartLine")
        end = cause.get("EndLine")
        line_info = f"{start}–{end}" if start is not None and end is not None else "N/A"
        resolution = short_text(finding.get("Resolution"), 150)
        rows.append(
            "<tr>"
            f"<td class='center'><b>{index}</b></td>"
            f"<td><code>{esc(Path(str(finding.get('_target', ''))).name)}</code></td>"
            f"<td><b>{esc(finding.get('ID'))}</b></td>"
            f"<td>{badge(severity, severity_class(severity))}</td>"
            f"<td><b>{esc(finding.get('Title'))}</b></td>"
            f"<td>{esc(line_info)}</td>"
            f"<td>{esc(resolution)}</td>"
            "</tr>"
        )

    return (
        '<table class="top-findings"><thead><tr>'
        '<th>#</th><th>Manifest</th><th>ID</th><th>Severity</th>'
        '<th>Lỗ hổng / Misconfiguration</th><th>Dòng</th><th>Khuyến nghị ngắn</th>'
        '</tr></thead><tbody>'
        + "".join(rows)
        + "</tbody></table>"
        + f'<p class="section-note">Hiển thị {len(ordered)}/{len(findings)} finding quan trọng nhất. Chi tiết đầy đủ xem Phụ lục.</p>'
    )


def kubesec_summary_table(data: dict[str, Any]) -> str:
    records = kubesec_resource_records(data)
    if not records:
        return '<div class="empty">Không có kết quả Kubesec.</div>'
    rows = []
    for record in records:
        scan = kubesec_scan(record)
        scoring = scan.get("scoring") if isinstance(scan.get("scoring"), dict) else {}
        counts = {key: len(scoring.get(key, [])) if isinstance(scoring.get(key), list) else 0
                  for key in ("critical", "advise")}
        valid, ok = scan.get("valid") is True, kubesec_execution_ok(record)
        rows.append(
            f"<tr><td><code>{esc(record.get('target_object', ''))}</code></td>"
            f"<td>{esc(scan.get('object', 'N/A'))}</td><td>{esc(scan.get('score', 'N/A'))}</td>"
            f"<td>{badge('VALID' if valid else 'CHECK', 'ok' if valid else 'danger')}</td>"
            f"<td class='num'>{counts['critical']}</td><td class='num'>{counts['advise']}</td>"
            f"<td>{badge('SUCCESS' if ok else 'ERROR', 'ok' if ok else 'danger')}</td></tr>"
        )
    return ('<table><thead><tr><th>Manifest</th><th>Resource</th><th>Score</th><th>Valid</th>'
            '<th>Kubesec critical</th><th>Advice</th><th>Execution</th></tr></thead><tbody>'
            + "".join(rows) + '</tbody></table>')


def secret_summary_table(data: dict[str, Any]) -> str:
    findings = secret_findings(data)
    if not data:
        return '<div class="empty">Chưa có output Trivy Secret.</div>'
    if not findings:
        return '<div class="empty">Không có secret được báo cáo.</div>' if trivy_execution_ok(data) else '<div class="empty">Kết quả secret chưa xác minh được; không kết luận không có secret.</div>'

    rows: list[str] = []
    for finding in findings:
        severity = str(finding.get("Severity", "UNKNOWN")).upper()
        rows.append(
            "<tr>"
            f"<td><code>{esc(Path(str(finding.get('_target', ''))).name)}</code></td>"
            f"<td><b>{esc(finding.get('RuleID'))}</b></td>"
            f"<td>{badge(severity, severity_class(severity))}</td>"
            f"<td>{esc(finding.get('Title'))}</td>"
            f"<td>{esc(finding.get('Category'))}</td>"
            f"<td>{esc(secret_line_info(finding))}</td>"
            "</tr>"
        )
    return (
        '<table><thead><tr><th>Manifest</th><th>Rule ID</th><th>Severity</th>'
        '<th>Secret type</th><th>Category</th><th>Line</th></tr></thead><tbody>'
        + "".join(rows) + '</tbody></table>'
    )


# -----------------------------------------------------------------------------
# Report construction
# -----------------------------------------------------------------------------


def build_comparison_table(
    kubesec: dict[str, Any],
    trivy: dict[str, Any],
    secret: dict[str, Any],
) -> str:
    """Giữ tên hàm cũ nhưng chuyển sang ma trận severity trực quan."""
    return severity_matrix(kubesec, trivy, secret)


def metadata_section(kubesec: dict[str, Any], trivy: dict[str, Any], secret: dict[str, Any]) -> str:
    blocks = []
    for label, data in (("Kubesec", kubesec), ("Trivy Config", trivy), ("Trivy Secret", secret)):
        if not data:
            continue
        metadata = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
        tool = metadata.get("tool") if isinstance(metadata.get("tool"), dict) else {}
        rows = []
        values = {
            "Scan run ID được ghi trong raw": data.get('run_id') or 'Chưa có bằng chứng',
            "Scan timestamp (UTC)": data.get("detected_at", "N/A"),
            "Status / execution_status": f"{data.get('status', 'N/A')} / {data.get('execution_status', 'N/A')}",
            "Complete / completed / expected": f"{data.get('complete', 'N/A')} / {data.get('completed_count', 'N/A')} / {data.get('manifest_count', 'N/A')}",
            "Executable": tool.get("executable", "N/A"),
            "Tool version": tool.get("version", "N/A"),
            "Working directory": metadata.get("cwd", "N/A"),
            "Policy/cache": metadata.get("policy_note", "N/A"),
            "Configuration note": metadata.get("configuration_note", "N/A"),
            "Selected environment": json.dumps(metadata.get("environment", {}), ensure_ascii=False),
        }
        for key, value in values.items():
            rows.append(f"<tr><th>{esc(key)}</th><td><pre>{esc(value)}</pre></td></tr>")
        blocks.append(f"<h3>{esc(label)}</h3><table class='finding-meta'>" + "".join(rows) + '</table>')
        executions = kubesec_records(data) if label == "Kubesec" else [data]
        diagnostic_rows = []
        for record in executions:
            diagnostic_rows.append(
                f"<tr><td>{esc(record.get('target_object', label))}</td>"
                f"<td>{esc(record.get('started_at', 'N/A'))}<br>{esc(record.get('finished_at', 'N/A'))}</td>"
                f"<td>{esc(record.get('duration_seconds', 'N/A'))}</td>"
                f"<td>{esc(record.get('exit_code', 'N/A'))}</td>"
                f"<td>{esc(record.get('payload_valid', 'N/A'))}</td>"
                f"<td>{esc(record.get('error_type', '-'))}</td>"
                f"<td><code>{esc(json.dumps(record.get('command', []), ensure_ascii=False))}</code></td></tr>"
            )
        blocks.append('<table><thead><tr><th>Target</th><th>Start / End UTC</th><th>Seconds</th><th>Exit</th>'
                      '<th>Payload valid</th><th>Error type</th><th>Command</th></tr></thead><tbody>'
                      + "".join(diagnostic_rows) + '</tbody></table>')
        inventory = data.get("expected_files")
        if isinstance(inventory, list):
            rows = [f"<tr><td>{esc(x.get('relative_path') or x.get('path'))}</td>"
                    f"<td><code>{esc(x.get('sha256', 'N/A'))}</code></td>"
                    f"<td>{esc(x.get('read_error', '-'))}</td></tr>" for x in inventory if isinstance(x, dict)]
            blocks.append('<table><thead><tr><th>Expected input</th><th>SHA-256 trước scan</th><th>Read error</th>'
                          '</tr></thead><tbody>' + "".join(rows) + '</tbody></table>')
        coverage = data.get("coverage")
        if isinstance(coverage, dict):
            blocks.append('<h4>Coverage</h4><table class="finding-meta">' + "".join(
                f"<tr><th>{esc(key)}</th><td>{esc(', '.join(str(x) for x in value) if isinstance(value, list) else value)}</td></tr>"
                for key, value in coverage.items()) + '</table>')
        # Không đưa raw stdout/stderr, env tùy ý hoặc secret value vào báo cáo.
        configs = metadata.get("configuration_files")
        if isinstance(configs, list) and configs:
            blocks.append('<p>Configuration fingerprints:</p><ul>' + "".join(
                f"<li>{esc(x.get('path'))}: <code>{esc(x.get('sha256', 'N/A'))}</code></li>"
                for x in configs if isinstance(x, dict)) + '</ul>')
    return "".join(blocks)


def execution_warnings(kubesec: dict[str, Any], trivy: dict[str, Any], secret: dict[str, Any]) -> str:
    warnings = []
    if kubesec and (kubesec.get("complete") is False or kubesec.get("status") == "error"
                    or not kubesec_records(kubesec) or not all(kubesec_execution_ok(r) for r in kubesec_records(kubesec))):
        warnings.append("Kubesec có lỗi hoặc chưa hoàn tất; dữ liệu hiện có chỉ là kết quả một phần.")
    for label, data in (("Trivy Config", trivy), ("Trivy Secret", secret)):
        if data and not trivy_execution_ok(data):
            warnings.append(f"{label}: {trivy_execution_state(data)}; số finding hiện có không chứng minh đã quét thành công.")
    if not warnings:
        return ""
    return '<div class="note danger"><b>Kết quả chưa đầy đủ:</b><ul>' + "".join(f"<li>{esc(x)}</li>" for x in warnings) + '</ul></div>'


def build_html(
    kubesec: dict[str, Any],
    trivy: dict[str, Any],
    secret: dict[str, Any],
    source_names: list[str] | None = None,
) -> str:
    """Sinh báo cáo theo kiểu executive summary + appendix.

    Phần đầu ưu tiên thống kê và finding quan trọng; dữ liệu chi tiết scanner
    được giữ ở phụ lục để không làm PDF chính dài và khó đọc.
    """
    validate_manifest_documents(kubesec, trivy, secret)
    known = secret_values([kubesec, trivy, secret])
    kubesec, trivy, secret = [sanitized(doc, known) for doc in (kubesec, trivy, secret)]
    k_records = kubesec_records(kubesec)
    k_resources = kubesec_resource_records(kubesec)
    findings = trivy_findings(trivy)
    secrets = secret_findings(secret)
    secret_scanned = bool(secret)
    # Chế độ --json: công cụ không có file đầu vào được ghi rõ là "không có input"
    # thay vì hiển thị 0 finding / ERROR gây hiểu nhầm. Chế độ mặc định không đổi.
    kubesec_on = bool(kubesec)
    trivy_on = bool(trivy)

    numeric_scores = [
        kubesec_scan(record).get("score")
        for record in k_resources
        if isinstance(kubesec_scan(record).get("score"), (int, float))
    ]
    average_score = sum(numeric_scores) / len(numeric_scores) if numeric_scores else None
    average_score_text = f"{average_score:.1f}" if average_score is not None else "N/A"

    config_severity = trivy_severity_counts(findings)
    severity = trivy_severity_counts(findings + secrets)
    secret_severity = trivy_severity_counts(secrets)
    generated = datetime.now().astimezone().strftime("%d/%m/%Y %H:%M:%S %z")
    target = kubesec.get("target_directory") or trivy.get("target_path") or secret.get("target_path") or "N/A"
    manifest_count = kubesec.get("manifest_count", len(k_records))
    if not kubesec_on:
        names = expected_targets(trivy) | expected_targets(secret) | {
            target_key(r.get("Target", ""), data)
            for data in (trivy, secret) for r in trivy_results(data)
        }
        manifest_count = len(names) if names else "-"

    execution_ok = (bool(k_records) and all(kubesec_execution_ok(r) for r in k_records)
                    and kubesec.get("complete") is not False and kubesec.get("status") != "error")
    trivy_execution_ok_value = trivy_execution_ok(trivy)
    secret_execution_ok = trivy_execution_ok(secret)
    trivy_any = trivy_on or secret_scanned
    warnings_html = execution_warnings(kubesec, trivy, secret)
    metadata_html = metadata_section(kubesec, trivy, secret)

    critical_high = severity.get("CRITICAL", 0) + severity.get("HIGH", 0)
    risk_text, risk_css = risk_label(severity)

    severity_cards = "".join(
        f'<div class="severity-card {severity_class(level)}"><b>{severity.get(level, 0) if trivy_any else "-"}</b><span>{level}</span></div>'
        for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    )

    secret_cards = "".join(
        f'<div class="severity-card {severity_class(level)}"><b>{secret_severity.get(level, 0)}</b><span>{level}</span></div>'
        for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    )

    secret_exec_badge = (
        badge(trivy_execution_state(secret), "ok" if secret_execution_ok else "danger")
        if secret_scanned
        else badge("NOT SCANNED", "neutral")
    )

    if trivy_any:
        incomplete = ((trivy_on and not trivy_execution_ok_value)
                      or (secret_scanned and not secret_execution_ok))
        if incomplete:
            if not sum(severity.values()):
                risk_text, risk_css = "UNKNOWN", "neutral"
            else:
                risk_text += " (PARTIAL)"
        risk_banner = (
            f'<div class="risk-banner {risk_css}"><div><b>Mức cao nhất Trivy (Config + Secret)</b>'
            f'<span>{esc(risk_text)}</span></div>'
            f'<div class="risk-count">{critical_high} Critical/High finding</div></div>'
        )
    else:
        risk_banner = (
            '<div class="risk-banner"><div><b>Mức cao nhất Trivy (Config + Secret)</b>'
            '<span>N/A</span></div>'
            '<div class="risk-count">Không có input Trivy</div></div>'
        )

    # Dòng tổng quan + các section phụ thuộc từng công cụ
    valid_count = sum(1 for r in k_resources if kubesec_scan(r).get("valid") is True)
    if kubesec_on:
        kubesec_overview = f"{len(k_records)} file; {valid_count}/{len(k_resources)} resource valid; score trung bình/resource {esc(average_score_text)}"
        kubesec_exec_badge = badge("SUCCESS" if execution_ok else "CHECK", "ok" if execution_ok else "danger")
        kubesec_summary_html = kubesec_summary_table(kubesec)
        kubesec_details_html = kubesec_details(kubesec)
    else:
        kubesec_overview = "Không có input"
        kubesec_exec_badge = badge("NO INPUT", "neutral")
        kubesec_summary_html = kubesec_details_html = no_input("Kubesec")

    if trivy_on:
        trivy_overview = (
            f"{len(findings)} Misconfiguration finding; Critical {config_severity.get('CRITICAL', 0)}, "
            f"High {config_severity.get('HIGH', 0)}, Medium {config_severity.get('MEDIUM', 0)}, Low {config_severity.get('LOW', 0)}"
        )
        if not trivy_execution_ok_value:
            trivy_overview = f"Không xác nhận được kết quả scan; {len(findings)} bản ghi hiện có."
        trivy_exec_badge = badge(trivy_execution_state(trivy), "ok" if trivy_execution_ok_value else "danger")
        top_findings_html = top_findings_table(trivy, 10, secret)
        trivy_details_html = trivy_details(trivy)
    else:
        trivy_overview = "Không có input"
        trivy_exec_badge = badge("NO INPUT", "neutral")
        top_findings_html = top_findings_table({}, 10, secret) if secret else no_input("Trivy Config")
        trivy_details_html = no_input("Trivy Config")

    input_note = ""
    footer_sources = "manifest-kubesec.json + manifest-trivy.json + manifest-trivy-secret.json"
    if source_names is not None:
        footer_sources = " + ".join(source_names)
        input_note = (
            '<div class="note"><b>Nguồn dữ liệu:</b> báo cáo được tạo từ file JSON chỉ định: '
            f'<code>{esc(", ".join(source_names))}</code>. '
            'Công cụ không có file đầu vào hiển thị là "-" hoặc "Không có input" — '
            'điều đó không có nghĩa là không phát hiện lỗi.</div>'
        )

    return f"""<!doctype html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Báo cáo kiểm tra bảo mật Kubernetes Manifest</title>
<style>
@page {{ size: A4; margin: 13mm 13mm 15mm 13mm; }}
* {{ box-sizing: border-box; }}
body {{ font-family: Arial, "DejaVu Sans", sans-serif; color: #222; font-size: 11px; line-height: 1.4; margin: 0; }}
h1 {{ font-size: 23px; margin: 0 0 5px; }}
h2 {{ font-size: 17px; border-bottom: 1px solid #aaa; padding-bottom: 5px; margin: 20px 0 9px; page-break-after: avoid; }}
h3 {{ font-size: 14px; margin: 14px 0 6px; }}
h4 {{ margin: 10px 0 5px; }}
.header {{ border-bottom: 2px solid #222; padding-bottom: 9px; }}
.meta {{ font-size: 9px; color: #666; }}
.grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 7px; margin: 9px 0; }}
.metric {{ border: 1px solid #cfcfcf; padding: 7px; text-align: center; border-radius: 4px; }}
.metric b {{ display: block; font-size: 18px; }}
.metric span {{ font-size: 8px; color: #666; }}
.severity-card {{ border: 1px solid #ccc; padding: 6px; text-align: center; border-radius: 4px; }}
.severity-card b {{ display: block; font-size: 17px; }}
.severity-card span {{ font-size: 8px; font-weight: 700; }}
.risk-banner {{ display: flex; justify-content: space-between; align-items: center; border: 1px solid #bbb; border-left: 6px solid #777; padding: 8px 10px; margin: 9px 0; border-radius: 4px; }}
.risk-banner span {{ display: inline-block; margin-left: 8px; font-size: 15px; font-weight: 800; }}
.risk-count {{ font-weight: 700; }}
.risk-banner.danger {{ background: #fff0f0; border-left-color: #b00020; }}
.risk-banner.high-risk {{ background: #fff6e8; border-left-color: #d97706; }}
.risk-banner.medium-risk {{ background: #fffde7; border-left-color: #a67c00; }}
.risk-banner.low-risk, .risk-banner.ok {{ background: #eff9f0; border-left-color: #2e7d32; }}
table {{ width: 100%; border-collapse: collapse; margin: 6px 0 11px; page-break-inside: auto; }}
th, td {{ border: 1px solid #d0d0d0; padding: 4px 5px; vertical-align: top; overflow-wrap: anywhere; }}
th {{ background: #f1f1f1; text-align: left; font-size: 9px; }}
td {{ font-size: 9.5px; }}
.center {{ text-align: center; }}
.num {{ text-align: center; font-weight: 600; }}
.critical-cell {{ font-weight: 800; }}
.high-cell {{ font-weight: 800; }}
.score {{ font-size: 12px; }}
/* Bảng "Các lỗ hổng đáng chú ý": cố định độ rộng cột, cột ngắn không bị ngắt dòng */
table.top-findings {{ table-layout: fixed; }}
table.top-findings th:nth-child(1), table.top-findings td:nth-child(1) {{ width: 4%; }}
table.top-findings th:nth-child(2), table.top-findings td:nth-child(2) {{ width: 18%; overflow-wrap: break-word; }}
table.top-findings th:nth-child(3), table.top-findings td:nth-child(3) {{ width: 10%; }}
table.top-findings th:nth-child(4), table.top-findings td:nth-child(4) {{ width: 11%; }}
table.top-findings th:nth-child(5), table.top-findings td:nth-child(5) {{ width: 20%; overflow-wrap: break-word; }}
table.top-findings th:nth-child(6), table.top-findings td:nth-child(6) {{ width: 7%; }}
table.top-findings th:nth-child(7), table.top-findings td:nth-child(7) {{ width: 30%; overflow-wrap: break-word; }}
table.top-findings th, table.top-findings td:nth-child(1), table.top-findings td:nth-child(3),
table.top-findings td:nth-child(4), table.top-findings td:nth-child(6) {{ white-space: nowrap; overflow-wrap: normal; }}
/* Bảng ma trận: tiêu đề và cột số/badge không ngắt dòng */
table.matrix th, table.matrix td.num, table.matrix td.center {{ white-space: nowrap; overflow-wrap: normal; }}
pre {{ white-space: pre-wrap; overflow-wrap: anywhere; margin: 0; font-size: 8px; }}
code {{ font-family: "DejaVu Sans Mono", Consolas, monospace; font-size: 8.5px; }}
.badge {{ display: inline-block; padding: 2px 6px; border: 1px solid #999; border-radius: 9px; font-size: 8px; font-weight: 700; white-space: nowrap; }}
.ok {{ background: #e8f5e9; }}
.danger {{ background: #ffebee; }}
.neutral {{ background: #f5f5f5; }}
.critical {{ background: #ffebee; }}
.high {{ background: #fff3e0; }}
.medium {{ background: #fffde7; }}
.low {{ background: #f1f8e9; }}
.unknown {{ background: #f5f5f5; }}
.note {{ background: #f7f7f7; border-left: 4px solid #777; padding: 7px 9px; margin: 8px 0; font-size: 9.5px; }}
.empty {{ border: 1px dashed #aaa; padding: 9px; color: #666; margin: 6px 0 10px; }}
.muted {{ color: #777; }}
.section-note {{ font-size: 9px; color: #666; margin: 3px 0 6px; }}
.appendix {{ page-break-before: always; }}
details {{ border: 1px solid #d2d2d2; margin: 6px 0; border-radius: 4px; page-break-inside: avoid; }}
summary {{ padding: 6px 8px; background: #f7f7f7; cursor: pointer; }}
.detail {{ padding: 3px 8px 7px; }}
.finding-meta th {{ width: 18%; }}
table.kubesec {{ table-layout: fixed; }}
table.kubesec th {{ overflow-wrap: normal; }}
table.kubesec th:nth-child(1), table.kubesec td:nth-child(1) {{ width: 15%; overflow-wrap: normal; }}
table.kubesec th:nth-child(2), table.kubesec td:nth-child(2) {{ width: 22%; }}
table.kubesec th:nth-child(3), table.kubesec td:nth-child(3) {{ width: 33%; }}
table.kubesec th:nth-child(4), table.kubesec td:nth-child(4) {{ width: 6%; text-align: center; white-space: nowrap; }}
table.kubesec th:nth-child(5), table.kubesec td:nth-child(5) {{ width: 24%; }}
table.code td {{ border: none; padding: 1px 5px; }}
table.code td.ln {{ width: 34px; color: #888; text-align: right; }}
table.code tr.hit td {{ background: #ffebee; }}
a {{ word-break: break-all; color: #333; }}
ul {{ margin-top: 4px; }}
.footer {{ margin-top: 18px; border-top: 1px solid #ddd; padding-top: 6px; color: #777; font-size: 8px; }}
.page-break {{ page-break-before: always; }}
@media print {{
  a {{ color: #222; text-decoration: none; }}
  tr {{ page-break-inside: avoid; }}
}}
</style>
</head>
<body>

<div class="header">
<h1>Báo cáo kiểm tra bảo mật Kubernetes Manifest</h1>
<div class="meta">
Generated: {esc(generated)}<br>
Target directory: <code>{esc(target)}</code> &nbsp;|&nbsp; Manifest: <b>{esc(manifest_count)}</b>
</div>
</div>

<div class="grid">
<div class="metric"><b>{esc(manifest_count)}</b><span>MANIFEST</span></div>
<div class="metric"><b>{esc(len(findings) if trivy_on else '-')}</b><span>TRIVY MISCONFIG</span></div>
<div class="metric"><b>{esc(critical_high if trivy_any else '-')}</b><span>CRITICAL + HIGH</span></div>
<div class="metric"><b>{esc(len(secrets) if secret_scanned else '-')}</b><span>TRIVY SECRETS</span></div>
</div>

{risk_banner}
{warnings_html}

{input_note}<div class="note">
<b>Cách đọc:</b> phần đầu báo cáo chỉ giữ thống kê và finding quan trọng để nhìn nhanh tình trạng bảo mật.
Kubesec score được ghi nhận theo từng Manifest; điểm trung bình chỉ mang ý nghĩa thống kê, không phải điểm an toàn tổng thể.
Toàn bộ mô tả/khuyến nghị chi tiết và dữ liệu scanner được giữ ở <b>Phụ lục</b>.
</div>

<h2>1. Tổng quan kết quả</h2>
<p class="section-note">Severity cộng các bản ghi Trivy Config + Secret; không quy đổi Kubesec critical thành Trivy Critical.</p>
<div class="grid">{severity_cards}</div>
<table>
<thead><tr><th>Công cụ</th><th>Kết quả</th><th>Execution</th></tr></thead>
<tbody>
<tr><td><b>Kubesec</b></td><td>{kubesec_overview}</td><td>{kubesec_exec_badge}</td></tr>
<tr><td><b>Trivy Config</b></td><td>{trivy_overview}</td><td>{trivy_exec_badge}</td></tr>
<tr><td><b>Trivy Secret</b></td><td>{len(secrets) if secret_scanned else 'Chưa quét'}</td><td>{secret_exec_badge}</td></tr>
</tbody>
</table>

<h2>2. Finding theo Manifest — nhìn nhanh</h2>
<p class="section-note">Mỗi dòng là một Manifest; severity gồm Config + Secret. Config/Secret là số bản ghi từng loại. UNKNOWN/PARTIAL nghĩa là thiếu bằng chứng hoặc có lỗi; 0 secret chỉ nghĩa là không có secret được báo cáo. Scores theo thứ tự resource ở phần Kubesec.</p>
{severity_matrix(kubesec, trivy, secret)}

<h2>3. Các lỗ hổng đáng chú ý</h2>
<p class="section-note">Ưu tiên Critical → High → Medium → Low. Bảng chính không lặp lại toàn bộ Description/References để tránh dài dòng.</p>
{top_findings_html}

<h2>4. Kết quả Kubesec</h2>
{kubesec_summary_html}
<p class="section-note">Kubesec critical là nhóm rule riêng, không tương đương Trivy Critical. Mỗi resource có một score; score không phải xếp hạng an toàn tổng thể.</p>

<h2>5. Secret Detection</h2>
{secret_summary_table(secret)}
<p class="section-note">Giá trị secret không được đưa vào báo cáo. Chi tiết code context nếu có nằm trong phụ lục và phụ thuộc vào output Trivy.</p>

<div class="appendix">
<h2>Phụ lục A — Chi tiết Kubesec</h2>
<p class="section-note">Dữ liệu chi tiết được lấy trực tiếp từ manifest-kubesec.json; không thực hiện lại scan.</p>
{kubesec_details_html}

<h2>Phụ lục B — Toàn bộ Trivy Config Findings</h2>
<p class="section-note">Bao gồm Title, Message, Description, Resolution, source line và references khi output cung cấp.</p>
{trivy_details_html}

<h2>Phụ lục C — Chi tiết Trivy Secret</h2>
{secret_details(secret) if secret_scanned else '<div class="empty">Không có output Trivy Secret.</div>'}

<h2>Phụ lục D — Đối chiếu theo Manifest</h2>
{build_comparison_table(kubesec, trivy, secret)}

<h2>Phụ lục E — Metadata và bằng chứng thực thi</h2>
{metadata_html}

<h2>Ghi chú</h2>
<ul>
<li>Script này chỉ làm reporting, không chạy lại Kubesec/Trivy và không sửa JSON scanner gốc.</li>
<li>Trivy Config được trình bày từ trường <code>Misconfigurations</code>; không tự suy diễn thêm finding.</li>
<li>Trivy Secret được trình bày từ trường <code>Secrets</code>; secret value không được hiển thị.</li>
<li>Báo cáo là lớp trình bày kết quả, không thay thế bước phân tích và đánh giá thủ công.</li>
</ul>
</div>

<div class="footer">Generated from {esc(footer_sources)}</div>
</body>
</html>"""


# -----------------------------------------------------------------------------
# PDF
# -----------------------------------------------------------------------------


MANIFEST_CSV_FIELDS = (
    "scanner", "finding_type", "manifest", "resource", "scope", "container", "check_id",
    "severity", "status", "kubesec_group", "kubesec_score", "selector", "message", "resolution",
    "start_line", "end_line", "occurrences", "raw_references", "scan_run_id", "processing_run_id",
)


def manifest_csv_rows(kubesec, config, secret, *, normalized=None, sources=None):
    """Export checks separately from Trivy findings; never export secret values/code."""
    sources = sources or {}
    canonical = {}
    for row in (normalized or {}).get("misconfigs", []) + (normalized or {}).get("secrets", []):
        for ref in row.get("raw_refs", []):
            canonical[(ref.get("file"), ref.get("json_pointer"))] = row
    rows = {"kubesec": [], "trivy_config": [], "trivy_secret": []}
    for record_index, record in enumerate(object_array(kubesec.get("results"), "kubesec.results")):
        for scan_index, scan in enumerate(object_array(record.get("scan"), "kubesec.scan")):
            for group, checks in (scan.get("scoring") or {}).items():
                for check_index, check in enumerate(object_array(checks, "kubesec.scoring." + group)):
                    refs = check.get("_raw_refs") or []
                    if not refs and sources.get("kubesec"):
                        refs = [raw_reference(sources["kubesec"], "results", record_index,
                                              "scan", scan_index, "scoring", group, check_index)]
                    rows["kubesec"].append({
                        "scanner": "kubesec", "finding_type": "check", "manifest": record.get("target_object", ""),
                        "resource": scan.get("object", ""), "scope": "resource", "check_id": check.get("id", ""),
                        "kubesec_group": group, "kubesec_score": scan.get("score", ""),
                        "status": record.get("status", "unknown"), "selector": check.get("selector", ""),
                        "message": check.get("reason", ""), "occurrences": 1, "raw_references": references_json(refs)})
    for name, document, field in (("trivy_config", config, "Misconfigurations"), ("trivy_secret", secret, "Secrets")):
        for result_index, result in enumerate(trivy_results(document)):
            for finding_index, finding in enumerate(object_array(result.get(field), field)):
                if field == "Misconfigurations" and str(finding.get("Status") or "FAIL").upper() != "FAIL":
                    continue
                refs = finding.get("_raw_refs") or []
                if not refs and sources.get(name):
                    refs = [raw_reference(sources[name], "Results", result_index, field, finding_index)]
                context = canonical.get((refs[0].get("file"), refs[0].get("json_pointer")), {}) if refs else {}
                cause = finding.get("CauseMetadata") or {}
                rows[name].append({
                    "scanner": "trivy", "finding_type": "secret" if field == "Secrets" else "misconfiguration",
                    "manifest": result.get("Target", ""), "resource": context.get("resource") or cause.get("Resource", ""),
                    "scope": context.get("scope", ""), "container": context.get("container", ""),
                    "check_id": finding.get("ID") or finding.get("RuleID", ""),
                    "severity": finding.get("Severity", "UNKNOWN"), "status": finding.get("Status", "reported"),
                    "message": finding.get("Title", "") if field == "Secrets" else finding.get("Message", ""),
                    "resolution": finding.get("Resolution", "") if field == "Misconfigurations" else "",
                    "start_line": cause.get("StartLine", finding.get("StartLine", "")),
                    "end_line": cause.get("EndLine", finding.get("EndLine", "")),
                    "occurrences": len(refs) or 1, "raw_references": references_json(refs)})
    for group_rows in rows.values():
        for row in group_rows:
            row['scan_run_id'] = (normalized or {}).get('scan_run_id')
            row['processing_run_id'] = (normalized or {}).get('processing_run_id') or (normalized or {}).get('run_id')
    return rows


def write_manifest_csv(path, rows):
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=MANIFEST_CSV_FIELDS)
        writer.writeheader()
        for row in rows:
            writer.writerow({key: csv_safe(row.get(key, "")) for key in MANIFEST_CSV_FIELDS})


def make_pdf(html_text: str, pdf_path: Path, *, source_ids=None) -> bool:
    return render_pdf_atomic(html_text, pdf_path, source_ids=source_ids)


# -----------------------------------------------------------------------------
# Main
# -----------------------------------------------------------------------------


def input_label(path: Path | None, loaded: bool) -> str:
    if path is None:
        return "NOT PROVIDED"
    return str(path) if loaded else f"NOT FOUND ({path})"


def load_normalized(path: Path) -> dict[str, Any]:
    data = load_json(path)
    validate_manifest_normalized(data)
    data = sanitized(data)
    data['evidence_verification'] = verify_references(data)
    return data


@session_entrypoint("report-manifest")
def main() -> int:
    args = parse_args()
    explicit = bool(args.json_files)
    single_manifest = args.manifest is not None
    root = project_root()

    # ---- Đọc input -----------------------------------------------------------
    source_names: list[str] | None = None
    normalized = None
    try:
        if args.normalized is not None:
            normalized = load_normalized(args.normalized)
            inputs = normalized["report_inputs"]
            kubesec, trivy, secret = (inputs[name] for name in ("kubesec", "trivy", "secret"))
            kubesec_path = trivy_path = secret_path = args.normalized
            source_names = [str(normalized.get("report_stem") or args.normalized.name.replace(".normalized.json", ""))]
        elif single_manifest:
            manifest = args.manifest.expanduser().resolve()
            if not manifest.is_file():
                raise FileNotFoundError(f"Không tìm thấy Manifest: {manifest}")
            if manifest.suffix.lower() not in {".yaml", ".yml"}:
                raise ValueError(f"Manifest phải có đuôi .yaml hoặc .yml: {manifest}")
            result_dir = latest_result_dir("manifest", "raw")
            stem = manifest.stem
            kubesec_path = result_dir / "kubesec" / f"{stem}-kubesec.json"
            trivy_path = result_dir / "trivy" / f"{stem}-trivy.json"
            secret_path = result_dir / "trivy" / f"{stem}-trivy-secret.json"
            kubesec = load_json(kubesec_path)
            trivy = load_json(trivy_path)
            secret = load_optional_json(secret_path)
            source_names = [manifest.name]
        elif explicit:
            slots = load_explicit_inputs([p.expanduser().resolve() for p in args.json_files])
            kubesec_path, kubesec = slots.get("kubesec", (None, {}))
            trivy_path, trivy = slots.get("trivy", (None, {}))
            secret_path, secret = slots.get("secret", (None, {}))
            used = [p for p in (kubesec_path, trivy_path, secret_path) if p is not None]
            source_names = [p.name for p in dict.fromkeys(used)]
        else:
            result_dir = args.result_dir.expanduser().resolve() if args.result_dir else latest_result_dir("manifest", "raw")
            kubesec_path = result_dir / "kubesec" / "manifest-kubesec.json"
            trivy_path = result_dir / "trivy" / "manifest-trivy.json"
            secret_path = result_dir / "trivy" / "manifest-trivy-secret.json"
            kubesec = load_json(kubesec_path)
            trivy = load_json(trivy_path)
            secret = load_optional_json(secret_path)
    except (FileNotFoundError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    try:
        if normalized is None:
            sources = []
            for name, path in (('kubesec', kubesec_path), ('trivy', trivy_path), ('secret', secret_path)):
                if path is not None and path.is_file():
                    original = load_json(path)
                    sources.append({'path': str(path.resolve()), 'sha256': raw_source(path)['sha256'],
                                    'payload_prefix': ['trivy_result'] if 'trivy_result' in original else []})
                else:
                    sources.append({})
            normalized = normalize_manifest(kubesec, trivy, secret, source_files=sources)
            validate_manifest_normalized(normalized)
            normalized['evidence_verification'] = verify_references(normalized)
            kubesec, trivy, secret = [normalized['report_inputs'][key] for key in ('kubesec', 'trivy', 'secret')]
    except ValueError as exc:
        print('[ERROR] ' + redact_text(exc), file=sys.stderr)
        return 1
    result_code = 3 if (kubesec.get('status') in ('error', 'partial') or kubesec.get('complete') is False
                        or any(trivy_execution_state(d) in ('ERROR', 'PARTIAL') for d in (trivy, secret) if d)) else 0
    record_inputs(kubesec_path, trivy_path, secret_path)

    # ---- Xác định file đầu ra -----------------------------------------------
    # None = không sinh định dạng đó.
    html_path: Path | None
    pdf_path: Path | None
    csv_dir = session_dir(args.csv_dir) if args.csv_dir else None
    if args.output is not None:
        out = session_file(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        stem = out.stem
        if out.suffix.lower() == ".pdf":
            html_path, pdf_path = None, out
        else:
            html_path, pdf_path = out, None
    else:
        output_dir = session_dir(args.output_dir) if args.output_dir else report_path("manifest")
        output_dir.mkdir(parents=True, exist_ok=True)
        stem = f"{Path(source_names[0]).stem}_report" if source_names else "manifest_report"
        html_path = output_dir / f"{stem}.html"
        pdf_path = output_dir / f"{stem}.pdf"
        if csv_dir is None and not args.no_csv:
            csv_dir = output_dir

    csv_paths = {name: csv_dir / (stem + "_" + name + ".csv")
                 for name in ("trivy_config", "trivy_secret", "kubesec")} if csv_dir else {}
    ensure_new_files(html_path, pdf_path, *csv_paths.values(), pdf_path.with_suffix(".pdf.meta.json") if pdf_path else None)
    if csv_paths:
        csv_dir.mkdir(parents=True, exist_ok=True)
        sources = {}
        if normalized is None:
            for name, path in (("kubesec", kubesec_path), ("trivy_config", trivy_path), ("trivy_secret", secret_path)):
                if path is not None and path.is_file():
                    sources[name] = raw_source(path)
                    payload = load_json(path)
                    if name != "kubesec" and "trivy_result" in payload:
                        sources[name]["prefix"] = ["trivy_result"]
        csv_rows = manifest_csv_rows(kubesec, trivy, secret, normalized=normalized, sources=sources)
        for name, path in csv_paths.items():
            write_manifest_csv(path, csv_rows[name])
    html_text = build_html(kubesec, trivy, secret, source_names)
    if normalized is not None:
        summary = normalized["summary"]
        note = ('<div class="note"><b>Dữ liệu đã chuẩn hóa:</b> '
                + str(summary["raw_misconfig_fail"]) + ' → ' + str(summary["misconfig_after_dedupe"])
                + ' misconfiguration; run ID <code>' + esc(normalized.get("processing_run_id") or normalized.get("run_id") or "chưa có bằng chứng") + '</code>. '
                + 'Giữ scope Pod/Container; bỏ Code/Match của secret.</div>')
        html_text = html_text.replace('<h2>1. Tổng quan kết quả</h2>', note + '<h2>1. Tổng quan kết quả</h2>', 1)
    if (normalized.get('evidence_verification') or {}).get('status') != 'verified':
        html_text = html_text.replace('<body>', '<body><div class="note danger">Evidence chưa xác minh đầy đủ; xem trạng thái từng raw reference.</div>', 1)
    if csv_paths:
        csv_note = '<p class="section-note">CSV Trivy config/secret chứa finding; CSV Kubesec chứa các nhóm critical, advise và passed, giữ score riêng.</p>'
        html_text = html_text.replace("<h2>Ghi chú</h2>", csv_note + "<h2>Ghi chú</h2>", 1)
    html_text = enhance_report(html_text, family="manifest", output_path=html_path or pdf_path,
                               input_paths=[kubesec_path, trivy_path, secret_path],
                               artifact_paths=list(csv_paths.values()))
    if html_path is not None:
        html_path.write_text(html_text, encoding="utf-8")

    print("=" * 68)
    print(" Kubernetes Manifest Security Report")
    print("=" * 68)
    print(f"Kubesec input : {input_label(kubesec_path, bool(kubesec))}")
    print(f"Trivy input   : {input_label(trivy_path, bool(trivy))}")
    print(f"Secret input  : {input_label(secret_path, bool(secret))}")
    if html_path is not None:
        print(f"HTML output   : {html_path}")
    for path in csv_paths.values():
        print(f"CSV output    : {path}")

    if pdf_path is None or args.no_pdf:
        if pdf_path is not None:
            print("PDF output    : SKIPPED (--no-pdf)")
        print("=" * 68)
        return result_code

    pdf_ok = make_pdf(html_text, pdf_path, source_ids={'scan_run_id': normalized.get('scan_run_id'),
                      'processing_run_id': normalized.get('processing_run_id') or normalized.get('run_id')})
    print(f"PDF output    : {pdf_path if pdf_ok else 'FAILED'}")
    print("=" * 68)
    return result_code if pdf_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
