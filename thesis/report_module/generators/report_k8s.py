#!/usr/bin/env python3
"""
report_k8s.py

Sinh báo cáo HTML/PDF từ file JSON đã chuẩn hóa của `trivy k8s`
(do report_module/normalize/normalize_k8s.py tạo ra từ trivy-k8s.json).

Input DUY NHẤT của script là file chuẩn hóa:
  results/k8s/<session>/normalized/trivy-k8s.normalized.json
Script không đọc trivy-k8s.json gốc. Có thể chỉ định file khác bằng --json
(đường dẫn đầy đủ hoặc chỉ tên file trong results/k8s/<session>/normalized/).

Một cluster có thể cho ra hàng trăm misconfiguration và hàng nghìn CVE, nên báo cáo
được phân tầng, không dài theo số lượng finding:

  1. Thông tin cluster + thành phần Kubernetes có vulnerability
  2. Tổng quan (misconfiguration, vulnerability, secret) + 2.1 Phân loại xử lý (triage)
     Số liệu đầu báo cáo chỉ tính finding CẦN XỬ LÝ (nhãn ACTIONABLE/UPGRADE/REVIEW do normalize_k8s.py gắn)
  3. Misconfiguration theo loại kiểm tra (KSV-xxxx): một dòng/loại, kèm cách khắc phục
  4. Misconfiguration theo workload (Pod/Deployment/DaemonSet...)
  5. Misconfiguration RBAC (Role/ClusterRole/Binding...)
  6. Cấu hình node (CIS benchmark: quyền file, tham số kubelet...) - cần node-collector
  7. Vulnerability theo workload, package cần ưu tiên (có bản vá), package chưa có bản vá
  8. Secret detection
  Phụ lục A: misconfiguration từ mức --detail-severity trở lên, 1 dòng/finding
  Phụ lục B: vulnerability từ mức --detail-severity trở lên, 1 dòng/finding
  (Phụ lục A/B bỏ finding BY_DESIGN/NOT_APPLICABLE)
  Phụ lục C: căn cứ phân loại (luật, nhãn, lý do)
  CSV đầy đủ: toàn bộ misconfiguration và vulnerability mọi severity, mọi nhãn xử lý (kèm rule, reason, fingerprint)

Ví dụ:
  python report_module/generators/report_k8s.py
  python report_module/generators/report_k8s.py --json test.normalized.json --output out/k8s.pdf
  python report_module/generators/report_k8s.py --detail-severity CRITICAL --max-findings 100

Output mặc định (không có --output):
  reports/k8s/<session>/k8s_report_<cluster>.html / .pdf
  reports/k8s/<session>/k8s_report_<cluster>_misconfigurations.csv
  reports/k8s/<session>/k8s_report_<cluster>_vulnerabilities.csv
Khi có --output FILE: ghi tên file đó trong thư mục timestamp (.pdf hoặc .html); CSV chỉ ghi nếu có --csv-dir.

Yêu cầu PDF: WeasyPrint (`pip install weasyprint`).
"""

from __future__ import annotations

import argparse
import csv
import json
import re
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
from report_module.presentation import enhance_report, scan_status_html
from report_module.common import provenance_html
from report_module.provenance import object_array, references_html, references_json, verify_references
from report_module.contracts import validate_k8s_normalized
from report_module.privacy import sanitized, csv_safe
from report_module.common import report_exit_code
from report_module.html_helpers import (
    SEVERITY_ORDER, SEVERITY_RANK, esc, severity_class, badge, sev_badge, short_text,
    risk_label, max_severity, norm_severity, make_pdf, state_text,
)

DEFAULT_JSON_NAME = "trivy-k8s.normalized.json"

# Nhãn xử lý (disposition) do normalize_k8s.py gắn theo triage_rules.yaml.
# Thứ tự trong DISPOSITIONS cũng là thứ tự ưu tiên khi hiển thị.
DISPOSITIONS = ("ACTIONABLE", "UPGRADE", "REVIEW", "NO_FIX", "BY_DESIGN", "NOT_APPLICABLE")
DISPOSITION_RANK = {d: i for i, d in enumerate(DISPOSITIONS)}
# Tính vào số liệu đầu báo cáo (thẻ severity, mức rủi ro, "cần xử lý").
OPEN_DISPOSITIONS = frozenset({"ACTIONABLE", "UPGRADE", "REVIEW"})
# Đã phân loại là không cần sửa: ẩn khỏi mục 7 và các phụ lục A/B; vẫn có ở mục 2.1, Phụ lục C và CSV.
ACCEPTED_DISPOSITIONS = frozenset({"BY_DESIGN", "NOT_APPLICABLE"})
DISPOSITION_MEANING = {
    "ACTIONABLE": "Sửa được ngay (cấu hình workload của bạn, quyền file node...)",
    "UPGRADE": "Sửa bằng cách nâng component/image (control plane, CoreDNS, flannel...)",
    "REVIEW": "Chưa có luật khớp hoặc cần người xem: chưa biết là lỗi thật hay chấp nhận được",
    "NO_FIX": "Chưa có bản vá (affected / fix_deferred / will_not_fix)",
    "BY_DESIGN": "Khớp giả định thiết kế; cần xác minh cấu hình và chủ thể truy cập thực tế",
    "NOT_APPLICABLE": "Theo giả định luật là khác ngữ cảnh; cần xác minh, chưa kết luận false positive",
}


# -----------------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------------


def safe_stem(value: str) -> str:
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("_")
    return stem[:80] or "cluster"


def chml(counts: Counter) -> str:
    return " / ".join(str(counts.get(level, 0)) for level in SEVERITY_ORDER)


def group_sort_key(counts: Counter, total: int, name: str) -> tuple:
    return (
        -SEVERITY_RANK[max_severity(counts)],
        -counts.get("CRITICAL", 0),
        -counts.get("HIGH", 0),
        -total,
        name.lower(),
    )


def norm_disposition(value: Any) -> str:
    """Nhãn hợp lệ. Thiếu hoặc lạ thì coi là REVIEW để không giấu nhầm finding."""
    d = str(value or "").upper()
    return d if d in DISPOSITION_RANK else "REVIEW"


def disposition_badge(disposition: str) -> str:
    return badge(disposition, "d-" + disposition.lower())


def is_open(item: dict[str, Any]) -> bool:
    return item["disposition"] in OPEN_DISPOSITIONS


def open_items(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [i for i in items if is_open(i)]


def disposition_mix(items: list[dict[str, Any]]) -> str:
    """Các nhãn có trong nhóm finding, kèm số lượng. Nhãn cần xử lý in đậm."""
    counts = Counter(i["disposition"] for i in items)
    parts: list[str] = []
    for d in DISPOSITIONS:
        n = counts.get(d, 0)
        if n:
            text = esc(f"{d} ×{n}")
            parts.append(f"<b>{text}</b>" if d in OPEN_DISPOSITIONS else text)
    return "<br>".join(parts) or "—"


def level_badge(items: list[dict[str, Any]], todo: list[dict[str, Any]], counts: Counter) -> str:
    """Mức cao nhất tính trên finding cần xử lý; nhóm chỉ còn finding đã phân loại thì báo riêng."""
    if todo:
        return sev_badge(max_severity(counts))
    if items:
        return badge("ĐÃ PHÂN LOẠI", "neutral") + '<span class="badge-note">cần xác minh</span>'
    return badge("NO FINDING", "neutral")


_PKG_WARNING = re.compile(r"^(\S+) (\S+): (Cần đánh giá:.+)$")


def split_normalize_warnings(items: list[Any]) -> tuple[list[str], dict[str, dict[str, list[str]]]]:
    """Tách cảnh báo normalize: ghi chú chung và cảnh báo mốc vá (gom theo nội dung rồi package)."""
    plain: list[str] = []
    grouped: dict[str, dict[str, list[str]]] = {}
    for w in items:
        m = _PKG_WARNING.match(str(w))
        if m:
            reason = m.group(3).removeprefix("Cần đánh giá:").strip()
            grouped.setdefault(reason, {}).setdefault(m.group(1), []).append(m.group(2))
        else:
            plain.append(str(w))
    return plain, grouped


def normalize_notes_html(items: list[Any]) -> str:
    """Ghi chú chung của bước chuẩn hóa (không phải lỗi), hiển thị ở đầu báo cáo."""
    plain, grouped = split_normalize_warnings(items)
    lis = [f"<li>{esc(w)}</li>" for w in plain]
    fix_count = sum(len(v) for packages in grouped.values() for v in packages.values())
    if fix_count:
        lis.append(f"<li>{fix_count} mốc vá cần rà soát thủ công; danh sách và lý do ở chú thích mục 7.2.</li>")
    if not lis:
        return ""
    return ('<div class="note"><b>Ghi chú từ bước chuẩn hóa:</b>'
            f'<ul class="warn-list">{"".join(lis)}</ul></div>')


def fix_review_note_html(items: list[Any]) -> str:
    """Chú thích dưới bảng 7.2: package nào có mốc vá cần rà soát và vì sao."""
    _plain, grouped = split_normalize_warnings(items)
    if not grouped:
        return ""
    lis = "".join(
        f"<li>{esc(reason)}: " + "; ".join(
            f"<code>{esc(pkg)}</code> {esc(', '.join(versions))}" for pkg, versions in packages.items()
        ) + "</li>"
        for reason, packages in grouped.items()
    )
    return ('<div class="note caution"><b>* Mốc vá cần rà soát:</b> bước chuẩn hóa không tự chọn mốc vá cho các package dưới đây; '
            f'cần đối chiếu advisory trước khi nâng cấp.<ul class="warn-list">{lis}</ul></div>')


def advice_cell(m: dict[str, Any], limit: int = 150) -> str:
    """Cách khắc phục; nếu nhãn đến từ một luật cụ thể thì kèm lý do của luật đó."""
    text = esc(short_text(m["resolution"], limit))
    if m["reason"] and m["rule"] not in ("", "default"):
        text += f"<br><i>Phân loại: {esc(short_text(m['reason'], 170))}</i>"
    return text



# -----------------------------------------------------------------------------
# Đọc dữ liệu từ file đã chuẩn hóa (trivy-k8s.normalized.json)
#
# Cấu trúc (schema 1): cluster, generated_at, source, summary, nodes[], misconfigs[],
# vulnerabilities[], root_causes[], secrets[], warnings[]. File đã lọc FAIL và khử
# trùng lặp, nên ở đây chỉ đổi tên trường về dạng mà các bảng HTML bên dưới dùng.
# -----------------------------------------------------------------------------


def load_trivy_k8s(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError(f"Không tìm thấy file JSON: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"JSON không hợp lệ: {path} ({exc})") from exc
    if not isinstance(data, dict):
        raise ValueError(f"JSON phải có root là object: {path}")
    if "Resources" in data and "misconfigs" not in data:
        raise ValueError(
            f"{path.name} là output gốc của `trivy k8s`, không phải file đã chuẩn hóa. "
            "Chạy report_module/normalize/normalize_k8s.py trước để tạo trivy-k8s.normalized.json."
        )
    missing = [k for k in ("misconfigs", "vulnerabilities") if k not in data]
    if missing:
        raise ValueError(
            f"Không phải file trivy-k8s.normalized.json: {path} "
            f"(thiếu {', '.join(missing)}; khóa cấp ngoài cùng: {', '.join(list(data)[:10]) or 'rỗng'})."
        )
    validate_k8s_normalized(data)
    data = sanitized(data)
    data['evidence_verification'] = verify_references(data)
    if data['evidence_verification']['status'] != 'verified':
        data.setdefault('warnings', []).append('Evidence chưa được xác minh đầy đủ: xem trạng thái từng raw reference.')
    return data


def _dict_items(value: Any) -> list[dict[str, Any]]:
    return object_array(value, "Danh sách normalized")


def collect_misconfigurations(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Misconfiguration (chỉ FAIL, đã khử trùng lặp ở bước normalize)."""
    rows: list[dict[str, Any]] = []
    for item in _dict_items(report.get("misconfigs")):
        lines = item.get("lines")
        if isinstance(lines, (list, tuple)):
            lines_text = ", ".join(str(x) for x in lines if x not in (None, ""))
        else:
            lines_text = "" if lines in (None, "") else str(lines)
        messages = item.get("messages")
        if isinstance(messages, (list, tuple)):
            message = " ".join(str(m) for m in messages if m)
        else:
            message = str(messages or "")
        rows.append(
            {
                "id": str(item.get("check") or item.get("id") or ""),
                "title": str(item.get("title") or ""),
                "severity": norm_severity(item.get("severity")),
                "message": message or str(item.get("title") or ""),
                "resolution": str(item.get("resolution") or ""),
                "owner": str(item.get("owner") or ""),
                "kind": str(item.get("kind") or ""),
                "name": str(item.get("name") or ""),
                "namespace": str(item.get("namespace") or ""),
                "group": str(item.get("group") or "Khác"),
                "container": str(item.get("container") or ""),
                "occurrences": int(item.get("occurrences") or 1),
                "url": str(item.get("url") or ""),
                "lines": lines_text,
                "disposition": norm_disposition(item.get("disposition")),
                "rule": str(item.get("rule") or ""),
                "reason": str(item.get("reason") or ""),
                "fingerprint": str(item.get("fingerprint") or ""),
                "raw_refs": item.get("raw_refs") or [],
                "raw_references": references_json(item.get("raw_refs")),
                "classification_status": item.get('classification_status', 'needs_verification'),
                "scan_run_id": report.get('run_id') or (report.get('scan') or {}).get('run_id'),
                "processing_run_id": report.get('processing_run_id'),
                "labeled": "disposition" in item,
            }
        )
    return rows


def collect_vulnerabilities(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Vulnerability (đã khử trùng lặp ở bước normalize)."""
    rows: list[dict[str, Any]] = []
    for vuln in _dict_items(report.get("vulnerabilities")):
        fixed = str(vuln.get("fixed") or "").strip()
        if not fixed and isinstance(vuln.get("fixed_versions"), list):
            fixed = ", ".join(str(x) for x in vuln["fixed_versions"] if x)
        targets = vuln.get("targets")
        target = ", ".join(str(x) for x in targets) if isinstance(targets, list) else str(targets or "")
        rows.append(
            {
                "cve": str(vuln.get("cve") or ""),
                "severity": norm_severity(vuln.get("severity")),
                "pkg": str(vuln.get("pkg") or ""),
                "installed": str(vuln.get("installed") or ""),
                "fixed": fixed,
                "status": str(vuln.get("status") or "unknown"),
                "title": str(vuln.get("title") or ""),
                "target": target,
                "type": str(vuln.get("pkg_type") or ""),
                "kind": str(vuln.get("pkg_kind") or vuln.get("pkg_type") or "app"),
                "owner": str(vuln.get("owner") or ""),
                "resource_kind": str(vuln.get("resource_kind") or ""),
                "namespace": str(vuln.get("namespace") or ""),
                "name": str(vuln.get("name") or ""),
                "url": str(vuln.get("url") or ""),
                "disposition": norm_disposition(vuln.get("disposition")),
                "rule": str(vuln.get("rule") or ""),
                "reason": str(vuln.get("reason") or ""),
                "fingerprint": str(vuln.get("fingerprint") or ""),
                "raw_refs": vuln.get("raw_refs") or [],
                "raw_references": references_json(vuln.get("raw_refs")),
                "occurrences": vuln.get('occurrences', 1), "container": vuln.get('container', ''),
                "classification_status": vuln.get('classification_status', 'needs_verification'),
                "scan_run_id": report.get('run_id') or (report.get('scan') or {}).get('run_id'),
                "processing_run_id": report.get('processing_run_id'),
                "labeled": "disposition" in vuln,
            }
        )
    return rows


def collect_secrets(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Secret: map về các khóa _owner/_target/RuleID/Severity/Title mà secret_table dùng."""
    findings: list[dict[str, Any]] = []
    for item in _dict_items(report.get("secrets")):
        findings.append(
            {
                "_owner": str(item.get("owner") or item.get("_owner") or ""),
                "_target": str(item.get("target") or item.get("_target") or ""),
                "RuleID": item.get("rule_id") or item.get("RuleID") or item.get("rule") or "",
                "Severity": item.get("severity") or item.get("Severity"),
                "Title": item.get("title") or item.get("Title") or "",
                "raw_refs": item.get("raw_refs") or [],
            }
        )
    return findings


def collect_components(vulns: list[dict[str, Any]]) -> list[tuple[str, str, str]]:
    """
    (thành phần, phiên bản, phạm vi) của control plane / node / cluster.

    File chuẩn hóa không giữ danh sách package của thành phần, chỉ giữ thành phần có
    vulnerability, nên bảng này suy ra từ các vulnerability loại k8s-component.
    """
    found: set[tuple[str, str, str]] = set()
    for v in vulns:
        if v["kind"] != "k8s-component" or not v["pkg"]:
            continue
        rkind = v["resource_kind"]
        if rkind == "NodeComponents":
            scope = f"Node {v['name']}"
        elif rkind == "ControlPlaneComponents":
            scope = "Control plane"
        else:
            scope = "Cluster"
        found.add((v["pkg"], v["installed"] or "N/A", scope))
    return sorted(found, key=lambda x: (x[2] != "Cluster", x[2] != "Control plane", x[2], x[0].lower()))


def unique_severity_counts(items: list[dict[str, Any]]) -> Counter:
    """Đếm số mã advisory duy nhất theo severity."""
    highest = {}
    for row in items:
        advisory = row['cve']
        old = highest.get(advisory, 'UNKNOWN')
        if SEVERITY_RANK[row['severity']] >= SEVERITY_RANK[old]:
            highest[advisory] = row['severity']
    return Counter(highest.values())


def _natural_key(version: str) -> tuple:
    """Khóa so sánh version tổng quát (semver, alpine -rN...): số so theo giá trị."""
    return tuple((1, int(t)) if t.isdigit() else (0, t) for t in re.findall(r"\d+|[A-Za-z]+", version))


def fallback_fix_version(items: list[dict[str, Any]]) -> str:
    """Chỉ dùng khi package không có trong root_causes (file chuẩn hóa bị thiếu)."""
    versions = sorted({t.strip() for r in items for t in r["fixed"].split(",") if t.strip()})
    if not versions:
        return ""
    if len(versions) == 1:
        return versions[0]
    return f"{len(versions)} mốc, cao nhất {max(versions, key=_natural_key)}"


def build_package_groups(rows: list[dict[str, Any]], root_causes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """
    Gom theo package. Bản vá cần nâng tới lấy từ root_causes (normalize_k8s.py đã chọn mốc cao nhất);
    số CVE theo severity có/không bản vá tính lại từ danh sách vulnerability.
    """
    rc_map = {
        (str(r.get("pkg_kind")), str(r.get("pkg")), str(r.get("installed")), str(r.get("pkg_type"))): r
        for r in root_causes
        if isinstance(r, dict)
    }
    buckets: dict[tuple[str, str, str, str], list[dict[str, Any]]] = {}
    for row in rows:
        buckets.setdefault((row["kind"], row["pkg"], row["installed"], row["type"]), []).append(row)

    groups: list[dict[str, Any]] = []
    for key, items in buckets.items():
        kind, pkg, installed, _rtype = key
        fix_items = [x for x in items if x["fixed"]]
        nofix_items = [x for x in items if not x["fixed"]]
        fix_counts = unique_severity_counts(fix_items)
        nofix_counts = unique_severity_counts(nofix_items)
        rc = rc_map.get(key, {})
        fix_version = str(rc.get("fix_display") or rc.get("fix_to") or "") or fallback_fix_version(fix_items)
        groups.append(
            {
                "kind": kind,
                "pkg": pkg,
                "installed": installed,
                "fix_counts": fix_counts,
                "fix_total": sum(fix_counts.values()),
                "fix_version": fix_version if fix_items else "",
                "nofix_counts": nofix_counts,
                "nofix_total": sum(nofix_counts.values()),
                "nofix_status": Counter(st for _cve, st in {(x["cve"], x["status"]) for x in nofix_items}),
                "workloads": len({x["owner"] for x in items}),
            }
        )
    return groups


# -----------------------------------------------------------------------------
# HTML sections
# -----------------------------------------------------------------------------


def fix_cell(value: str) -> str:
    if value.startswith("Cần đánh giá"):
        return '<span class="review-tag">cần rà soát*</span>'
    return esc(value) if " mốc, cao nhất " in value else f"<code>{esc(value)}</code>"


def cluster_info_table(
    report: dict[str, Any],
    source_path: Path,
    components: list[tuple[str, str, str]],
    misconf: list[dict[str, Any]],
    vulns: list[dict[str, Any]],
    node_summary: dict[str, dict[str, Any]],
) -> str:
    # Chỉ biết các resource có finding (file chuẩn hóa không liệt kê resource sạch).
    owner_kind: dict[str, str] = {}
    namespaces: set[str] = set()
    for m in misconf:
        owner_kind[m["owner"]] = m["kind"] or "?"
        if m["namespace"]:
            namespaces.add(m["namespace"])
    for v in vulns:
        owner_kind.setdefault(v["owner"], v["resource_kind"] or "?")
        if v["namespace"]:
            namespaces.add(v["namespace"])
    kinds = Counter(owner_kind.values())
    kind_text = ", ".join(f"{k} {n}" for k, n in kinds.most_common())
    nodes = sorted(node_summary)

    k8s_ver = next((v for name, v, scope in components if name == "k8s.io/kubernetes" and scope == "Cluster"), None)
    if k8s_ver is None:
        alt = next(((name, v) for name, v, _scope in components if name.startswith("k8s.io/") and v != "N/A"), None)
        k8s_ver = f"{alt[1]} (suy từ {alt[0]})" if alt else None

    generated = str(report.get("generated_at") or "")
    try:
        when = datetime.fromisoformat(generated).strftime("%d/%m/%Y %H:%M:%S")
    except ValueError:
        when = datetime.fromtimestamp(source_path.stat().st_mtime).astimezone().strftime("%d/%m/%Y %H:%M:%S")
    origin = str(report.get("source") or "")
    origin_text = f", từ <code>{esc(origin)}</code>" if origin else ""

    rows = [
        ("Cluster (context)", f"<code>{esc(report.get('cluster') or 'N/A')}</code>"),
        ("Phiên bản Kubernetes", esc(k8s_ver or "N/A")),
        ("Node", esc(", ".join(nodes)) if nodes else "N/A"),
        ("Namespace / Resource", f"{len(namespaces)} namespace / {len(owner_kind)} resource có finding"),
        ("Phân bố resource có finding", esc(kind_text) or "N/A"),
        ("Dữ liệu từ file", f"<code>{esc(source_path.name)}</code> (chuẩn hóa lúc {esc(when)}{origin_text})"),
    ]
    body = "".join(f"<tr><th>{k}</th><td>{v}</td></tr>" for k, v in rows)
    return f'<table class="info"><tbody>{body}</tbody></table>'


def components_table(components: list[tuple[str, str, str]]) -> str:
    if not components:
        return '<div class="empty">Không có thành phần Kubernetes nào có vulnerability trong JSON chuẩn hóa.</div>'
    body = "".join(
        f"<tr><td><b>{esc(name)}</b></td><td><code>{esc(version)}</code></td><td>{esc(scope)}</td></tr>"
        for name, version, scope in components
    )
    return (
        '<table class="components"><thead><tr><th>Thành phần</th><th>Phiên bản</th><th>Phạm vi</th></tr></thead>'
        f"<tbody>{body}</tbody></table>"
    )


def collect_node_summary(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Số check đạt/lỗi CIS theo node (khóa `nodes` của file chuẩn hóa)."""
    nodes: dict[str, dict[str, Any]] = {}
    for item in _dict_items(report.get("nodes")):
        name = str(item.get("name") or "?")
        entry = nodes.setdefault(name, {"pass": 0, "fail": 0})
        entry["pass"] += int(item.get("passed") or 0)
        entry["fail"] += int(item.get("failed") or 0)
    return nodes


def node_table(misconf: list[dict[str, Any]], node_summary: dict[str, dict[str, Any]], limit: int) -> str:
    if not node_summary:
        return (
            '<div class="empty">Không có dữ liệu cấu hình node: node-collector không hoàn thành hoặc không trả kết quả. '
            "Kiểm tra <code>--tolerations</code> có khớp taint của node control-plane, các Job node-collector trong namespace "
            "<code>trivy-temp</code> (<code>kubectl get jobs,pods -n trivy-temp</code>) và log của Trivy.</div>"
        )
    items = [m for m in misconf if m["group"] == "Node"]

    sum_rows: list[str] = []
    for name in sorted(node_summary):
        mine = [m for m in items if m["name"] == name]
        todo = open_items(mine)
        counts = Counter(m["severity"] for m in todo)
        info = node_summary[name]
        sum_rows.append(
            "<tr>"
            f"<td><code>{esc(name)}</code></td>"
            f"<td class='num'>{info['pass']}</td>"
            f"<td class='num'>{info['fail']}</td>"
            f"<td class='num'>{len(todo)}</td>"
            f"<td class='num'>{esc(chml(counts))}</td>"
            f"<td>{level_badge(mine, todo, counts)}</td>"
            "</tr>"
        )
    summary_html = (
        '<table class="nodesum"><thead><tr><th>Node</th><th>Check đạt</th><th>Check lỗi</th>'
        "<th>Cần xử lý</th><th>C / H / M / L / U (cần xử lý)</th><th>Mức cao nhất</th></tr></thead><tbody>"
        + "".join(sum_rows)
        + "</tbody></table>"
    )
    if not items:
        return summary_html + '<div class="empty">Không có check CIS nào bị lỗi trên node.</div>'

    items.sort(key=lambda m: (0 if is_open(m) else 1, -SEVERITY_RANK[m["severity"]], m["id"], m["name"]))
    shown = items[:limit]
    rows = "".join(
        "<tr>"
        f"<td class='center'>{i}</td>"
        f"<td><code>{esc(m['name'])}</code></td>"
        f"<td><b>{esc(m['id'])}</b></td>"
        f"<td>{sev_badge(m['severity'])}</td>"
        f"<td>{disposition_badge(m['disposition'])}</td>"
        f"<td>{esc(short_text(m['title'], 110))}</td>"
        f"<td>{advice_cell(m)}</td>"
        "</tr>"
        for i, m in enumerate(shown, start=1)
    )
    caption = f'<p class="section-note">Hiển thị {len(shown)}/{len(items)} finding CIS của node (finding cần xử lý xếp trước).'
    if len(items) > len(shown):
        caption += " Phần còn lại có trong file CSV đầy đủ."
    caption += "</p>"
    return (
        summary_html
        + '<table class="nodelist"><thead><tr><th>#</th><th>Node</th><th>Check</th><th>Severity</th><th>Xử lý</th>'
        "<th>Nội dung</th><th>Cách khắc phục</th></tr></thead><tbody>" + rows + "</tbody></table>" + caption
    )



def overview_table(
    misconf: list[dict[str, Any]],
    vulns: list[dict[str, Any]],
    secrets: list[dict[str, Any]],
    node_summary: dict[str, dict[str, Any]] | None = None,
) -> str:
    body: list[str] = []

    def add(label: str, items: list[dict[str, Any]], *, triaged: bool = True, with_fix: bool = False) -> None:
        todo = open_items(items) if triaged else items
        counts = Counter(i["severity"] for i in todo)
        fixable = f"{sum(1 for v in todo if v['fixed'])}/{len(todo)}" if with_fix else "-"
        body.append(
            "<tr>"
            f"<td><b>{esc(label)}</b></td>"
            f"<td class='num'>{len(todo)}</td>"
            f"<td class='num'>{len(items)}</td>"
            f"<td class='num'>{len({i['owner'] for i in todo})}</td>"
            f"<td class='num'>{fixable}</td>"
            f"<td>{level_badge(items, todo, counts)}</td>"
            "</tr>"
        )

    for group, label in (
        ("Workload", "Misconfiguration — Workload"),
        ("RBAC", "Misconfiguration — RBAC"),
        ("Node", "Misconfiguration — Node (CIS)"),
        ("Khác", "Misconfiguration — Khác"),
    ):
        items = [m for m in misconf if m["group"] == group]
        if items or group in {"Workload", "RBAC"} or (group == "Node" and node_summary):
            add(label, items)
    for kind, label in (("OS", "Vulnerability — OS packages"), ("gobinary", "Vulnerability — Go binary"), ("k8s-component", "Vulnerability — Thành phần Kubernetes")):
        items = [v for v in vulns if v["kind"] == kind]
        if items:
            add(label, items, with_fix=True)
    other = [v for v in vulns if v["kind"] not in {"OS", "gobinary", "k8s-component"}]
    if other:
        add("Vulnerability — Khác", other, with_fix=True)
    if not vulns:
        add("Vulnerability", [])
    add(
        "Secret",
        [{"severity": norm_severity(s.get("Severity")), "owner": s["_owner"]} for s in secrets],
        triaged=False,
    )

    return (
        '<table class="overview"><thead><tr><th>Nhóm</th><th>Cần xử lý</th><th>Tổng</th><th>Resource</th>'
        "<th>Có bản vá</th><th>Mức cao nhất</th></tr></thead><tbody>" + "".join(body) + "</tbody></table>"
    )


def disposition_table(misconf: list[dict[str, Any]], vulns: list[dict[str, Any]]) -> str:
    def cell(items: list[dict[str, Any]]) -> str:
        if not items:
            return "0"
        return f"<b>{len(items)}</b> ({esc(chml(Counter(i['severity'] for i in items)))})"

    rows: list[str] = []
    for d in DISPOSITIONS:
        mis = [m for m in misconf if m["disposition"] == d]
        vul = [v for v in vulns if v["disposition"] == d]
        if d in OPEN_DISPOSITIONS:
            counted = "Có"
        elif d == "NO_FIX":
            counted = "Không (xem mục 7.3)"
        else:
            counted = "Không"
        rows.append(
            "<tr>"
            f"<td>{disposition_badge(d)}</td>"
            f"<td>{esc(DISPOSITION_MEANING[d])}</td>"
            f"<td class='num'>{cell(mis)}</td>"
            f"<td class='num'>{cell(vul)}</td>"
            f"<td class='center'>{esc(counted)}</td>"
            "</tr>"
        )
    return (
        '<table class="disp"><thead><tr><th>Nhãn</th><th>Ý nghĩa</th><th>Misconfig: tổng (C/H/M/L/U)</th>'
        "<th>Vulnerability: tổng (C/H/M/L/U)</th><th>Tính vào số liệu đầu báo cáo</th></tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table>"
    )



def check_table(misconf: list[dict[str, Any]], limit: int) -> str:
    if not misconf:
        return '<div class="empty">Không có misconfiguration.</div>'
    buckets: dict[str, list[dict[str, Any]]] = {}
    for m in misconf:
        buckets.setdefault(m["id"], []).append(m)
    entries = []
    for check_id, items in buckets.items():
        todo = open_items(items)
        severity = max((i["severity"] for i in items), key=lambda s: SEVERITY_RANK[s])
        sort_rank = max(SEVERITY_RANK[i["severity"]] for i in (todo or items))
        entries.append((check_id, items, items[0], severity, sort_rank, bool(todo)))
    # Loại có finding cần xử lý xếp trước, rồi theo severity, rồi số finding.
    entries.sort(key=lambda e: (0 if e[5] else 1, -e[4], -len(e[1]), e[0]))
    shown = entries[:limit]

    rows: list[str] = []
    for idx, (check_id, items, first, severity, _rank, _has_open) in enumerate(shown, start=1):
        rows.append(
            "<tr>"
            f"<td class='center'>{idx}</td>"
            f"<td><b>{esc(check_id)}</b></td>"
            f"<td>{sev_badge(severity)}</td>"
            f"<td>{esc(short_text(first['title'], 70))}</td>"
            f"<td class='num'>{len(items)}</td>"
            f"<td class='num'>{len({i['owner'] for i in items})}</td>"
            f"<td>{disposition_mix(items)}</td>"
            f"<td>{esc(short_text(first['resolution'], 120))}</td>"
            "</tr>"
        )
    caption = f'<p class="section-note">Hiển thị {len(shown)}/{len(entries)} loại kiểm tra.'
    if len(entries) > len(shown):
        caption += " Phần còn lại có trong file CSV/JSON đầy đủ."
    caption += "</p>"
    return (
        '<table class="checks"><thead><tr><th>#</th><th>Check</th><th>Severity</th><th>Nội dung</th>'
        "<th>Finding</th><th>Resource</th><th>Xử lý</th><th>Cách khắc phục</th></tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table>"
        + caption
    )


def resource_table(misconf: list[dict[str, Any]], groups: set[str], limit: int, empty_text: str) -> str:
    buckets: dict[str, list[dict[str, Any]]] = {}
    for m in misconf:
        if m["group"] in groups:
            buckets.setdefault(m["owner"], []).append(m)
    if not buckets:
        return f'<div class="empty">{esc(empty_text)}</div>'
    entries = []
    for owner, items in buckets.items():
        todo = open_items(items)
        counts = Counter(i["severity"] for i in (todo or items))
        entries.append((owner, items, todo, counts))
    # Resource còn finding cần xử lý xếp trước; trong mỗi nhóm xếp theo severity rồi số finding.
    entries.sort(key=lambda e: (0 if e[2] else 1,) + group_sort_key(e[3], len(e[1]), e[0]))
    shown = entries[:limit]

    rows: list[str] = []
    for idx, (owner, items, todo, counts) in enumerate(shown, start=1):
        todo_counts = Counter(i["severity"] for i in todo)
        rows.append(
            "<tr>"
            f"<td class='center'>{idx}</td>"
            f"<td><code>{esc(owner)}</code></td>"
            f"<td class='num'>{len(items)}</td>"
            f"<td class='num'>{len(todo)}</td>"
            f"<td class='num'>{esc(chml(todo_counts)) if todo else '-'}</td>"
            f"<td>{level_badge(items, todo, todo_counts)}</td>"
            f"<td>{disposition_mix(items)}</td>"
            "</tr>"
        )
    caption = (
        f'<p class="section-note">Hiển thị {len(shown)}/{len(entries)} resource có finding '
        "(resource còn finding cần xử lý xếp trước, rồi theo mức nghiêm trọng, rồi số finding). "
        "Cột C / H / M / L / U và Mức cao nhất chỉ tính finding cần xử lý."
    )
    if len(entries) > len(shown):
        caption += " Phần còn lại có trong file CSV đầy đủ."
    caption += "</p>"
    return (
        '<table class="res"><thead><tr><th>#</th><th>Resource (Kind/Namespace/Name)</th><th>Finding</th>'
        "<th>Cần xử lý</th><th>C / H / M / L / U (cần xử lý)</th><th>Mức cao nhất</th><th>Xử lý</th></tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table>"
        + caption
    )



def workload_vuln_table(vulns: list[dict[str, Any]], limit: int) -> str:
    if not vulns:
        return '<div class="empty">Không có vulnerability.</div>'
    buckets: dict[str, list[dict[str, Any]]] = {}
    for v in vulns:
        buckets.setdefault(v["owner"], []).append(v)
    entries = []
    for owner, items in buckets.items():
        counts = unique_severity_counts(items)
        entries.append((owner, items, counts))
    entries.sort(key=lambda e: group_sort_key(e[2], sum(e[2].values()), e[0]))
    shown = entries[:limit]

    rows: list[str] = []
    for idx, (owner, items, counts) in enumerate(shown, start=1):
        fixable = len({v["cve"] for v in items if v["fixed"]})
        rows.append(
            "<tr>"
            f"<td class='center'>{idx}</td>"
            f"<td><code>{esc(owner)}</code></td>"
            f"<td class='num'>{sum(counts.values())}</td>"
            f"<td class='num'>{esc(chml(counts))}</td>"
            f"<td class='num'>{fixable}</td>"
            f"<td>{sev_badge(max_severity(counts))}</td>"
            "</tr>"
        )
    caption = f'<p class="section-note">Hiển thị {len(shown)}/{len(entries)} resource có vulnerability. Số advisory đếm duy nhất trong từng resource.'
    caption += "</p>"
    return (
        '<table class="wl"><thead><tr><th>#</th><th>Resource (Kind/Namespace/Name)</th><th>Advisory ID</th>'
        "<th>C / H / M / L / U</th><th>Có bản vá</th><th>Mức cao nhất</th></tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table>"
        + caption
    )


def fixable_table(groups: list[dict[str, Any]], limit: int) -> str:
    items = [g for g in groups if g["fix_total"]]
    if not items:
        return '<div class="empty">Không có package nào có bản vá.</div>'
    items.sort(key=lambda g: group_sort_key(g["fix_counts"], g["fix_total"], g["pkg"]))
    shown = items[:limit]

    rows: list[str] = []
    for idx, g in enumerate(shown, start=1):
        rows.append(
            "<tr>"
            f"<td class='center'>{idx}</td>"
            f"<td><b>{esc(g['pkg'])}</b></td>"
            f"<td>{esc(g['kind'])}</td>"
            f"<td><code>{esc(g['installed'])}</code> → {fix_cell(g['fix_version'])}</td>"
            f"<td class='num'>{g['fix_total']}</td>"
            f"<td class='num'>{esc(chml(g['fix_counts']))}</td>"
            f"<td>{sev_badge(max_severity(g['fix_counts']))}</td>"
            "</tr>"
        )
    caption = ""
    if len(items) > len(shown):
        caption = (
            f'<p class="section-note">Hiển thị top {len(shown)}/{len(items)} package có bản vá '
            "(xếp theo mức nghiêm trọng, rồi số CVE). Phần còn lại có trong file CSV đầy đủ.</p>"
        )
    return (
        '<table class="pkg-fix"><thead><tr><th>#</th><th>Package</th><th>Loại</th>'
        "<th>Hiện tại → Bản vá</th><th>Số advisory</th><th>C / H / M / L / U</th><th>Mức cao nhất</th>"
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table>" + caption
    )


def unfixed_table(groups: list[dict[str, Any]], limit: int) -> str:
    items = [g for g in groups if g["nofix_total"]]
    if not items:
        return '<div class="empty">Không có package nào thiếu bản vá.</div>'
    items.sort(key=lambda g: group_sort_key(g["nofix_counts"], g["nofix_total"], g["pkg"]))
    shown = items[:limit]

    rows: list[str] = []
    for idx, g in enumerate(shown, start=1):
        status = ", ".join(f"{name} ×{n}" for name, n in sorted(g["nofix_status"].items(), key=lambda kv: (-kv[1], kv[0])))
        rows.append(
            "<tr>"
            f"<td class='center'>{idx}</td>"
            f"<td><b>{esc(g['pkg'])}</b></td>"
            f"<td>{esc(g['kind'])}</td>"
            f"<td><code>{esc(g['installed'])}</code></td>"
            f"<td class='num'>{g['nofix_total']}</td>"
            f"<td>{esc(status)}</td>"
            f"<td>{sev_badge(max_severity(g['nofix_counts']))}</td>"
            "</tr>"
        )
    caption = ""
    if len(items) > len(shown):
        caption = (
            f'<p class="section-note">Hiển thị top {len(shown)}/{len(items)} package chưa có bản vá. '
            "Phần còn lại có trong file CSV đầy đủ.</p>"
        )
    return (
        '<table class="pkg-nofix"><thead><tr><th>#</th><th>Package</th><th>Loại</th>'
        "<th>Version hiện tại</th><th>Số advisory</th><th>Trạng thái</th><th>Mức cao nhất</th>"
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table>" + caption
    )


def secret_table(secrets: list[dict[str, Any]], limit: int) -> str:
    if not secrets:
        return '<div class="empty">Không phát hiện secret.</div>'
    ordered = sorted(secrets, key=lambda s: -SEVERITY_RANK[norm_severity(s.get("Severity"))])
    rows: list[str] = []
    for finding in ordered[:limit]:
        sev = norm_severity(finding.get("Severity"))
        rows.append(
            "<tr>"
            f"<td><code>{esc(finding.get('_owner'))}</code></td>"
            f"<td><code>{esc(finding.get('_target'))}</code></td>"
            f"<td><b>{esc(finding.get('RuleID'))}</b></td>"
            f"<td>{sev_badge(sev)}</td>"
            f"<td>{esc(finding.get('Title'))}</td>"
            f"<td>{references_html(finding.get('raw_refs'))}</td>"
            "</tr>"
        )
    caption = f'<p class="section-note">Hiển thị {min(limit, len(ordered))}/{len(ordered)} secret.</p>' if len(ordered) > limit else ""
    return (
        "<table><thead><tr><th>Resource</th><th>Target</th><th>Rule ID</th><th>Severity</th>"
        "<th>Secret type</th><th>Tham chiếu raw</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>" + caption
    )


def misconf_detail_table(misconf: list[dict[str, Any]], min_rank: int, limit: int, source_hint: str) -> str:
    selected = [m for m in misconf if SEVERITY_RANK[m["severity"]] >= min_rank]
    if not selected:
        return '<div class="empty">Không có finding nào ở mức yêu cầu.</div>'
    selected.sort(key=lambda m: (-SEVERITY_RANK[m["severity"]], DISPOSITION_RANK[m["disposition"]], m["id"], m["owner"]))
    shown = selected[:limit]
    body = "".join(
        "<tr>"
        f"<td class='center'>{i}</td>"
        f"<td><code>{esc(m['owner'])}</code>{('<br>container: <code>' + esc(m['container']) + '</code>') if m['container'] else ''}</td>"
        f"<td><b>{esc(m['id'])}</b></td>"
        f"<td>{sev_badge(m['severity'])}</td>"
        f"<td>{disposition_badge(m['disposition'])}</td>"
        f"<td>{esc(short_text(m['message'], 150))}{esc(' [dòng ' + m['lines'] + ']') if m['lines'] else ''}</td>"
        f"<td>{references_html(m.get('raw_refs'))}</td>"
        "</tr>"
        for i, m in enumerate(shown, start=1)
    )
    caption = f'<p class="section-note">Hiển thị {len(shown)}/{len(selected)} finding.'
    if len(selected) > len(shown):
        caption += f" Phần còn lại ({len(selected) - len(shown)}) có trong {esc(source_hint)}."
    caption += "</p>"
    return (
        '<table class="md-list"><thead><tr><th>#</th><th>Resource</th><th>Check</th><th>Severity</th><th>Xử lý</th>'
        "<th>Mô tả finding [dòng trong manifest]</th><th>Tham chiếu raw</th></tr></thead><tbody>" + body + "</tbody></table>" + caption
    )



def location_lines(v: dict[str, Any]) -> str:
    """Target/Container chỉ hiện khi có giá trị, tránh nhãn trống lặp ở mọi dòng."""
    return "".join(f"<br>{label}: {esc(v.get(key))}" for label, key in (("Target", "target"), ("Container", "container")) if v.get(key))


def vuln_detail_table(vulns: list[dict[str, Any]], min_rank: int, limit: int, source_hint: str) -> str:
    selected = [v for v in vulns if SEVERITY_RANK[v["severity"]] >= min_rank]
    if not selected:
        return '<div class="empty">Không có finding nào ở mức yêu cầu.</div>'
    selected.sort(key=lambda v: (-SEVERITY_RANK[v["severity"]], 0 if v["fixed"] else 1, v["pkg"].lower(), v["cve"], v["owner"]))
    shown = selected[:limit]
    body = "".join(
        "<tr>"
        f"<td class='center'>{i}</td>"
        f"<td><b>{esc(v['cve'])}</b></td>"
        f"<td>{esc(v['pkg'])}</td>"
        f"<td><code>{esc(v['installed'])}</code></td>"
        f"<td><code>{esc(v['fixed']) if v['fixed'] else '—'}</code></td>"
        f"<td>{sev_badge(v['severity'])}</td>"
        f"<td><code>{esc(v['owner'])}</code>{location_lines(v)}</td>"
        f"<td>{references_html(v.get('raw_refs'))}</td>"
        "</tr>"
        for i, v in enumerate(shown, start=1)
    )
    caption = f'<p class="section-note">Hiển thị {len(shown)}/{len(selected)} finding.'
    if len(selected) > len(shown):
        caption += f" Phần còn lại ({len(selected) - len(shown)}) có trong {esc(source_hint)}."
    caption += "</p>"
    return (
        '<table class="vuln-list"><thead><tr><th>#</th><th>Advisory ID</th><th>Package</th><th>Installed</th>'
        "<th>Fixed</th><th>Severity</th><th>Resource</th><th>Tham chiếu raw</th></tr></thead><tbody>" + body + "</tbody></table>" + caption
    )


def triage_basis_table(misconf: list[dict[str, Any]], vulns: list[dict[str, Any]], limit: int) -> str:
    """Căn cứ phân loại: gộp theo (nhãn, luật, lý do). Bỏ các dòng mặc định ACTIONABLE/UPGRADE (không có gì để giải thích)."""
    groups: dict[tuple[str, str, str, str], list[dict[str, Any]]] = {}
    for kind_label, rows in (("Misconfig", misconf), ("Vuln", vulns)):
        for r in rows:
            rule = r["rule"] or "default"
            if rule == "default" and r["disposition"] in {"ACTIONABLE", "UPGRADE"}:
                continue
            groups.setdefault((r["disposition"], rule, kind_label, r["reason"]), []).append(r)
    if not groups:
        return '<div class="empty">Không có finding nào cần giải thích căn cứ phân loại.</div>'

    entries = []
    for (disposition, rule, kind_label, reason), items in groups.items():
        severity = max((i["severity"] for i in items), key=lambda s: SEVERITY_RANK[s])
        entries.append((disposition, rule, kind_label, reason, items, severity))
    entries.sort(key=lambda e: (DISPOSITION_RANK[e[0]], -SEVERITY_RANK[e[5]], -len(e[4]), e[1]))
    shown = entries[:limit]
    rows = "".join(
        "<tr>"
        f"<td class='center'>{i}</td>"
        f"<td>{disposition_badge(disposition)}</td>"
        f"<td><code>{esc(rule)}</code></td>"
        f"<td>{esc(kind_label)}</td>"
        f"<td class='num'>{len(items)}</td>"
        f"<td>{sev_badge(severity)}</td>"
        f"<td>{esc(short_text(reason, 400))}</td>"
        "</tr>"
        for i, (disposition, rule, kind_label, reason, items, severity) in enumerate(shown, start=1)
    )
    caption = ""
    if len(entries) > len(shown):
        caption = f'<p class="section-note">Hiển thị {len(shown)}/{len(entries)} nhóm.</p>'
    return (
        '<table class="basis"><thead><tr><th>#</th><th>Nhãn</th><th>Luật</th><th>Loại</th><th>Finding</th>'
        "<th>Mức cao nhất</th><th>Lý do</th></tr></thead><tbody>" + rows + "</tbody></table>" + caption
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
.badge-note { display: block; margin-top: 2px; font-size: 7.5px; color: #666; }
ul.warn-list { margin: 4px 0 0; padding-left: 16px; }
ul.warn-list li { margin: 2px 0; }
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
.note.caution { background: #fff8e6; border-left-color: #c77700; }
.review-tag { color: #8a5300; font-style: italic; }
.empty { border: 1px dashed #aaa; padding: 9px; color: #666; margin: 6px 0 10px; }
.section-note { font-size: 9px; color: #666; margin: 3px 0 6px; }
.appendix { page-break-before: always; }
ul { margin-top: 4px; }
.footer { margin-top: 18px; border-top: 1px solid #ddd; padding-top: 6px; color: #777; font-size: 8px; }
tr { page-break-inside: avoid; }
table.info th { width: 22%; }
table.overview th:nth-child(n+2), table.overview td:nth-child(n+2) { white-space: nowrap; overflow-wrap: normal; }
table.components { table-layout: fixed; }
table.components th:nth-child(1), table.components td:nth-child(1) { width: 40%; }
table.components th:nth-child(2), table.components td:nth-child(2) { width: 25%; }
table.checks, table.res, table.wl, table.pkg-fix, table.pkg-nofix, table.md-list, table.vuln-list, table.nodesum, table.nodelist { table-layout: fixed; }
table.checks th, table.checks td, table.res th, table.res td, table.wl th, table.wl td,
table.pkg-fix th, table.pkg-fix td, table.pkg-nofix th, table.pkg-nofix td,
table.md-list th, table.md-list td, table.vuln-list th, table.vuln-list td,
table.nodesum th, table.nodesum td, table.nodelist th, table.nodelist td { overflow-wrap: break-word; }
table.nodesum { margin-bottom: 10px; }
/* Node: Node | Check đạt | Check lỗi | Cần xử lý | C/H/M/L/U | Mức cao nhất */
table.nodesum th:nth-child(1), table.nodesum td:nth-child(1) { width: 22%; }
table.nodesum th:nth-child(2), table.nodesum td:nth-child(2),
table.nodesum th:nth-child(3), table.nodesum td:nth-child(3) { width: 12%; }
table.nodesum th:nth-child(4), table.nodesum td:nth-child(4) { width: 14%; }
table.nodesum th:nth-child(5), table.nodesum td:nth-child(5),
table.nodesum th:nth-child(6), table.nodesum td:nth-child(6) { width: 20%; }
table.nodesum td:nth-child(n+2) { white-space: nowrap; overflow-wrap: normal; }
/* Node CIS: # | Node | Check | Severity | Xử lý | Nội dung | Khắc phục */
table.nodelist th:nth-child(1), table.nodelist td:nth-child(1) { width: 4%; }
table.nodelist th:nth-child(2), table.nodelist td:nth-child(2) { width: 11%; }
table.nodelist th:nth-child(3), table.nodelist td:nth-child(3) { width: 9%; }
table.nodelist th:nth-child(4), table.nodelist td:nth-child(4) { width: 11%; }
table.nodelist th:nth-child(5), table.nodelist td:nth-child(5) { width: 15%; }
table.nodelist th:nth-child(6), table.nodelist td:nth-child(6) { width: 25%; }
table.nodelist th:nth-child(7), table.nodelist td:nth-child(7) { width: 25%; }
table.nodelist td:nth-child(-n+5) { white-space: nowrap; overflow-wrap: normal; }
/* Check: # | ID | Severity | Nội dung | Finding | Resource | Xử lý | Khắc phục */
table.checks th:nth-child(1), table.checks td:nth-child(1) { width: 4%; }
table.checks th:nth-child(2), table.checks td:nth-child(2) { width: 9%; }
table.checks th:nth-child(3), table.checks td:nth-child(3) { width: 11%; }
table.checks th:nth-child(4), table.checks td:nth-child(4) { width: 18%; }
table.checks th:nth-child(5), table.checks td:nth-child(5),
table.checks th:nth-child(6), table.checks td:nth-child(6) { width: 8%; }
table.checks th:nth-child(7), table.checks td:nth-child(7) { width: 18%; }
table.checks th:nth-child(8), table.checks td:nth-child(8) { width: 24%; }
table.checks th:nth-child(-n+3), table.checks td:nth-child(-n+3),
table.checks th:nth-child(5), table.checks td:nth-child(5), table.checks th:nth-child(6), table.checks td:nth-child(6) { white-space: nowrap; overflow-wrap: normal; }
table.checks td:nth-child(7) { font-size: 8.5px; }
/* Resource: # | Resource | Finding | Cần xử lý | C/H/M/L/U | Mức | Xử lý */
table.res th:nth-child(1), table.res td:nth-child(1) { width: 4%; }
table.res th:nth-child(2), table.res td:nth-child(2) { width: 33%; }
table.res th:nth-child(3), table.res td:nth-child(3) { width: 8%; }
table.res th:nth-child(4), table.res td:nth-child(4) { width: 10%; }
table.res th:nth-child(5), table.res td:nth-child(5) { width: 16%; }
table.res th:nth-child(6), table.res td:nth-child(6) { width: 14%; }
table.res th:nth-child(7), table.res td:nth-child(7) { width: 15%; }
table.res td:nth-child(n+3):nth-child(-n+6) { white-space: nowrap; overflow-wrap: normal; }
table.res td:nth-child(7) { font-size: 8.5px; }
/* Workload vuln: # | Resource | CVE | C/H/M/L/U | Có bản vá | Mức */
table.wl th:nth-child(1), table.wl td:nth-child(1) { width: 4%; }
table.wl th:nth-child(2), table.wl td:nth-child(2) { width: 40%; }
table.wl th:nth-child(3), table.wl td:nth-child(3) { width: 9%; }
table.wl th:nth-child(4), table.wl td:nth-child(4) { width: 21%; }
table.wl th:nth-child(5), table.wl td:nth-child(5) { width: 11%; }
table.wl th:nth-child(6), table.wl td:nth-child(6) { width: 15%; }
table.wl th:nth-child(n+3), table.wl td:nth-child(n+3) { white-space: nowrap; overflow-wrap: normal; }
/* Package */
table.pkg-fix th:nth-child(1), table.pkg-fix td:nth-child(1), table.pkg-nofix th:nth-child(1), table.pkg-nofix td:nth-child(1) { width: 4%; }
table.pkg-fix th:nth-child(2), table.pkg-fix td:nth-child(2), table.pkg-nofix th:nth-child(2), table.pkg-nofix td:nth-child(2) { width: 22%; }
table.pkg-fix th:nth-child(3), table.pkg-fix td:nth-child(3), table.pkg-nofix th:nth-child(3), table.pkg-nofix td:nth-child(3) { width: 12%; }
table.pkg-fix th:nth-child(4), table.pkg-fix td:nth-child(4) { width: 28%; }
table.pkg-fix th:nth-child(5), table.pkg-fix td:nth-child(5), table.pkg-nofix th:nth-child(5), table.pkg-nofix td:nth-child(5) { width: 8%; }
table.pkg-fix th:nth-child(6), table.pkg-fix td:nth-child(6) { width: 14%; }
table.pkg-fix th:nth-child(7), table.pkg-fix td:nth-child(7), table.pkg-nofix th:nth-child(7), table.pkg-nofix td:nth-child(7) { width: 12%; }
table.pkg-nofix th:nth-child(4), table.pkg-nofix td:nth-child(4) { width: 20%; }
table.pkg-nofix th:nth-child(6), table.pkg-nofix td:nth-child(6) { width: 22%; }
table.pkg-fix td:nth-child(1), table.pkg-fix td:nth-child(5), table.pkg-fix td:nth-child(6), table.pkg-fix td:nth-child(7),
table.pkg-nofix td:nth-child(1), table.pkg-nofix td:nth-child(5), table.pkg-nofix td:nth-child(7) { white-space: nowrap; overflow-wrap: normal; }
table.pkg-fix th, table.pkg-nofix th { white-space: normal; overflow-wrap: normal; }
/* Phụ lục A: # | Resource | Check | Severity | Xử lý | Mô tả */
table.md-list th:nth-child(1), table.md-list td:nth-child(1) { width: 4%; }
table.md-list th:nth-child(2), table.md-list td:nth-child(2) { width: 28%; }
table.md-list th:nth-child(3), table.md-list td:nth-child(3) { width: 9%; }
table.md-list th:nth-child(4), table.md-list td:nth-child(4) { width: 11%; }
table.md-list th:nth-child(5), table.md-list td:nth-child(5) { width: 15%; }
table.md-list td:nth-child(1), table.md-list td:nth-child(3), table.md-list td:nth-child(4), table.md-list td:nth-child(5) { white-space: nowrap; overflow-wrap: normal; }
/* Phụ lục B: # | CVE | Package | Installed | Fixed | Severity | Resource */
table.vuln-list th:nth-child(1), table.vuln-list td:nth-child(1) { width: 4%; }
table.vuln-list th:nth-child(2), table.vuln-list td:nth-child(2) { width: 14%; }
table.vuln-list th:nth-child(3), table.vuln-list td:nth-child(3) { width: 14%; }
table.vuln-list th:nth-child(4), table.vuln-list td:nth-child(4), table.vuln-list th:nth-child(5), table.vuln-list td:nth-child(5) { width: 13%; }
table.vuln-list th:nth-child(6), table.vuln-list td:nth-child(6) { width: 11%; }
table.vuln-list th, table.vuln-list td:nth-child(1), table.vuln-list td:nth-child(2), table.vuln-list td:nth-child(6) { white-space: nowrap; overflow-wrap: normal; }
/* Nhãn xử lý */
.d-actionable { background: #ffebee; }
.d-upgrade { background: #fff3e0; }
.d-review { background: #fffde7; }
.d-no_fix { background: #ede7f6; }
.d-by_design { background: #e8f5e9; }
.d-not_applicable { background: #f5f5f5; }
table.disp, table.basis { table-layout: fixed; }
/* 2.1 Phân loại: Nhãn | Ý nghĩa | Misconfig | Vulnerability | Tính vào số liệu */
table.disp th:nth-child(1), table.disp td:nth-child(1) { width: 14%; white-space: nowrap; overflow-wrap: normal; }
table.disp th:nth-child(2), table.disp td:nth-child(2) { width: 36%; }
table.disp th:nth-child(3), table.disp td:nth-child(3), table.disp th:nth-child(4), table.disp td:nth-child(4) { width: 18%; }
table.disp th:nth-child(5), table.disp td:nth-child(5) { width: 14%; }
/* Phụ lục C: # | Nhãn | Luật | Loại | Finding | Mức | Lý do */
table.basis th:nth-child(1), table.basis td:nth-child(1) { width: 4%; }
table.basis th:nth-child(2), table.basis td:nth-child(2) { width: 15%; white-space: nowrap; overflow-wrap: normal; }
table.basis th:nth-child(3), table.basis td:nth-child(3) { width: 19%; }
table.basis th:nth-child(4), table.basis td:nth-child(4) { width: 9%; }
table.basis th:nth-child(5), table.basis td:nth-child(5) { width: 8%; }
table.basis th:nth-child(6), table.basis td:nth-child(6) { width: 11%; white-space: nowrap; overflow-wrap: normal; }
table.basis th:nth-child(7), table.basis td:nth-child(7) { width: 34%; }
@media print { a { color: #222; text-decoration: none; } }
"""


def build_html(
    report: dict[str, Any],
    misconf: list[dict[str, Any]],
    vulns: list[dict[str, Any]],
    secrets: list[dict[str, Any]],
    components: list[tuple[str, str, str]],
    node_summary: dict[str, dict[str, Any]],
    *,
    source_path: Path,
    csv_names: list[str],
    detail_severity: str,
    max_findings: int,
    top_items: int,
) -> str:
    cluster = str(report.get("cluster") or "N/A")
    generated = datetime.now().astimezone().strftime("%d/%m/%Y %H:%M:%S %z")

    # Số liệu đầu báo cáo chỉ tính finding CẦN XỬ LÝ (ACTIONABLE/UPGRADE/REVIEW).
    open_mis = open_items(misconf)
    open_vul = open_items(vulns)
    # Mục 7 và phụ lục: bỏ finding đã phân loại BY_DESIGN/NOT_APPLICABLE (vẫn có ở mục 2.1, Phụ lục C, CSV).
    shown_mis = [m for m in misconf if m["disposition"] not in ACCEPTED_DISPOSITIONS]
    shown_vul = [v for v in vulns if v["disposition"] not in ACCEPTED_DISPOSITIONS]
    accepted_count = (len(misconf) - len(shown_mis)) + (len(vulns) - len(shown_vul))
    nofix_vul = [v for v in vulns if v["disposition"] == "NO_FIX"]

    mis_sev = Counter(m["severity"] for m in open_mis)
    vul_sev = Counter(v["severity"] for v in open_vul)
    total_sev = mis_sev + vul_sev
    critical_high = total_sev.get("CRITICAL", 0) + total_sev.get("HIGH", 0)
    fixable = sum(1 for v in open_vul if v["fixed"])
    all_sev = Counter(m["severity"] for m in misconf) + Counter(v["severity"] for v in vulns)
    nofix_sev = Counter(v["severity"] for v in nofix_vul)
    all_high_critical = all_sev.get("CRITICAL", 0) + all_sev.get("HIGH", 0)
    risk_text, risk_css = risk_label(all_sev)
    # Bản vá cần nâng tới lấy từ root_causes của bước normalize (tính trên mọi finding của package, kể cả finding đã loại).
    groups = build_package_groups(shown_vul, _dict_items(report.get("root_causes")))

    min_rank = SEVERITY_RANK[detail_severity]
    if csv_names:
        full_hint = "file " + ", ".join(csv_names)
        csv_note = "Danh sách đầy đủ (mọi severity, mọi nhãn xử lý) nằm trong " + ", ".join(f"<code>{esc(n)}</code>" for n in csv_names) + "."
    else:
        full_hint = f"file JSON chuẩn hóa {source_path.name}"
        csv_note = f"Dữ liệu đầy đủ nằm trong file JSON chuẩn hóa <code>{esc(source_path.name)}</code>."

    def cards(counter: Counter) -> str:
        return "".join(
            f'<div class="severity-card {severity_class(level)}"><b>{counter.get(level, 0)}</b><span>{level}</span></div>'
            for level in SEVERITY_ORDER
        )

    warnings: list[str] = []
    scan = report.get('scan') or {}
    if scan.get('status') != 'success' or scan.get('verification') != 'matched' or (scan.get('coverage') or {}).get('status') != 'complete':
        warnings.append('<b>Kết quả chưa đầy đủ hoặc chưa xác minh:</b> đọc trạng thái thực thi, coverage và NodeInfo; không suy ra 0 lỗi node.')
        if not misconf and not vulns:
            risk_text, risk_css = 'CHƯA ĐỦ BẰNG CHỨNG', 'medium-risk'
    if secrets:
        warnings.append(f"<b>Phát hiện {len(secrets)} secret.</b> Xem mục 8; giá trị secret không được đưa vào báo cáo.")
    if any(not r["labeled"] for r in misconf + vulns):
        warnings.append(
            "<b>File chuẩn hóa thiếu nhãn xử lý (disposition) ở một số finding.</b> Các finding này được coi là REVIEW. "
            "Chạy lại <code>normalize_k8s.py</code> để có nhãn đầy đủ."
        )
    nofix = [v for v in shown_vul if not v["fixed"]]
    incomplete = bool(warnings) and warnings[0].startswith('<b>Kết quả chưa đầy đủ')
    if nofix_vul:
        warnings.append(
            f"<b>{len(nofix_vul)}/{len(vulns)} vulnerability chưa có bản vá (NO_FIX)</b>, "
            f"{esc(chml(nofix_sev))} theo C / H / M / L / U: không xử lý được bằng cách nâng package; "
            "chưa có FixedVersion không có nghĩa là đã an toàn. Xem mục 7.3."
        )
    warn_html = ""
    if warnings:
        items = "".join(f"<li>{w}</li>" for w in warnings)
        warn_html = (f'<div class="note {"warn" if incomplete else "caution"}"><b>Cần lưu ý:</b>'
                     f'<ul class="warn-list">{items}</ul></div>')
    normalize_notes = normalize_notes_html(report.get("warnings") or [])

    triage_note = (
        '<div class="note">'
        "<b>Số liệu ở trên chỉ tính finding cần xử lý</b> (nhãn ACTIONABLE, UPGRADE, REVIEW theo <code>triage_rules.yaml</code>): "
        f"{len(open_mis)}/{len(misconf)} misconfiguration và {len(open_vul)}/{len(vulns)} vulnerability. "
        f"Không tính: {accepted_count} finding BY_DESIGN/NOT_APPLICABLE (giả định theo luật, chưa xác minh an toàn) và "
        f"{len(nofix_vul)} vulnerability NO_FIX ({esc(chml(Counter(v['severity'] for v in nofix_vul)))} theo C / H / M / L / U, xem mục 7.3). "
        "Chi tiết ở mục 2.1 và Phụ lục C."
        "</div>"
    )

    rbac_count = sum(1 for m in misconf if m["group"] == "RBAC")
    rbac_note = ""
    if rbac_count:
        rbac_note = (
            "<p class=\"section-note\">Role/ClusterRole mặc định của Kubernetes (admin, edit, cluster-admin, system:*) "
            "cố ý cấp quyền rộng nên bị gắn cờ; các luật trong <code>triage_rules.yaml</code> gắn nhãn BY_DESIGN cho chúng "
            "(cột Xử lý, lý do ở Phụ lục C). Cần ưu tiên xem xét các role/binding do người dùng tạo "
            "và các binding gán quyền cao cho subject không cần thiết.</p>"
        )

    if node_summary:
        node_note = (
            f"Kiểm tra cấu hình node (CIS) của <b>{len(node_summary)} node</b> được trình bày ở mục 6."
        )
    else:
        node_note = (
            "Node-collector không hoàn thành hoặc không trả kết quả nên không có "
            "kiểm tra cấu hình node (CIS); các thành phần node chỉ được liệt kê phiên bản."
        )
    node_hint = ""
    if node_summary:
        node_hint = (
            '<p class="section-note">Kiểm tra theo CIS Kubernetes Benchmark do node-collector thu thập: quyền/chủ sở hữu file cấu hình, '
            "tham số kubelet, thư mục etcd... Một số check giả định cách cài đặt khác kubeadm (ví dụ user <code>etcd</code> riêng, "
            "<code>ca.crt</code> là chứng chỉ công khai); các check đó được gắn nhãn NOT_APPLICABLE hoặc REVIEW kèm lý do ở cột Cách khắc phục. "
            "Kết quả không ghi quyền thực tế hiện tại, cần kiểm tra trực tiếp trên node (<code>stat</code>).</p>"
        )

    nofix_status = Counter(v["status"] for v in nofix)
    nofix_line = ""
    if nofix:
        nofix_line = (
            f'<p class="section-note">{len(nofix)}/{len(shown_vul)} finding chưa có bản vá — trạng thái: '
            + esc(", ".join(f"{k} ×{v}" for k, v in nofix_status.most_common()))
            + ".</p>"
        )

    unused = [str(x) for x in (report.get("unused_rules") or [])]
    unused_note = ""
    if unused:
        unused_note = (
            '<p class="section-note">Luật chưa khớp finding nào trong lần quét này (có thể đã lỗi thời hoặc sai ID check): '
            + ", ".join(f"<code>{esc(x)}</code>" for x in unused)
            + ".</p>"
        )

    return f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Báo cáo kiểm tra bảo mật Kubernetes Cluster (Trivy)</title>
<style>
{CSS}
</style>
</head>
<body>

<div class="header">
<h1>Báo cáo kiểm tra bảo mật Kubernetes Cluster</h1>
<div class="meta">
Tạo lúc: {esc(generated)}<br>
Công cụ: <b>Trivy k8s</b> (--report all, đã chuẩn hóa và phân loại) &nbsp;|&nbsp; Cluster: <code>{esc(cluster)}</code>
</div>
</div>

<div class="grid">
<div class="metric"><b>{len(open_mis)}</b><span>MISCONFIG CẦN XỬ LÝ (tổng {len(misconf)})</span></div>
<div class="metric"><b>{len(open_vul)}</b><span>VULN CẦN XỬ LÝ (tổng {len(vulns)})</span></div>
<div class="metric"><b>{critical_high}</b><span>CRITICAL + HIGH CẦN XỬ LÝ</span></div>
<div class="metric"><b>{len(secrets)}</b><span>SECRET</span></div>
</div>

<div class="risk-banner {risk_css}"><div><b>Mức cao nhất trên toàn bộ finding</b><span>{esc(state_text(risk_text))}</span></div>
<div class="risk-count">{all_high_critical} Critical/High tổng; {critical_high} cần xử lý</div></div>
{warn_html}
{scan_status_html(report.get('scan'))}

{triage_note}
<div class="note">
<b>Cách đọc:</b> cluster thường có rất nhiều finding, nên báo cáo gom theo <b>loại kiểm tra</b>, theo <b>resource</b> và theo
<b>package</b> thay vì liệt kê từng dòng. Mỗi finding có một <b>nhãn xử lý</b> (cột Xử lý): ACTIONABLE, UPGRADE, REVIEW là việc cần làm;
NO_FIX, BY_DESIGN, NOT_APPLICABLE đã được phân loại. Bảng chi tiết chỉ liệt kê finding từ mức <b>{esc(detail_severity)}</b> trở lên và có giới hạn số dòng.
{csv_note}
{node_note}
</div>
{normalize_notes}

<h2>1. Thông tin cluster</h2>
{cluster_info_table(report, source_path, components, misconf, vulns, node_summary)}
<h3>Thành phần Kubernetes có vulnerability</h3>
<p class="section-note">File chuẩn hóa chỉ giữ thành phần có vulnerability; phiên bản kubelet, containerd... không có trong dữ liệu này.</p>
{components_table(components)}

<h2>2. Tổng quan kết quả</h2>
<p class="section-note">Misconfiguration cần xử lý: {len(open_mis)}/{len(misconf)} finding, {len({m['id'] for m in open_mis})} loại kiểm tra, {len({m['owner'] for m in open_mis})} resource.</p>
<div class="grid five">{cards(mis_sev)}</div>
<p class="section-note">Vulnerability cần xử lý: {len(open_vul)}/{len(vulns)} finding, {len({v['cve'] for v in open_vul})} mã advisory duy nhất, {fixable} có bản vá. Finding lặp nguyên xi trong cùng một resource đã được loại.</p>
<div class="grid five">{cards(vul_sev)}</div>
<p class="section-note">Cột Cần xử lý, Resource, Có bản vá và Mức cao nhất chỉ tính finding cần xử lý; cột Tổng gồm cả finding đã phân loại.</p>
{overview_table(misconf, vulns, secrets, node_summary)}

<h3>2.1 Phân loại xử lý (triage)</h3>
<p class="section-note">Vulnerability được đếm theo resource × package/version × advisory.</p>
<p class="section-note">Nhãn do bước normalize gắn theo <code>triage_rules.yaml</code>: luật khớp đầu tiên từ trên xuống thắng, finding không khớp luật nào rơi vào nhãn mặc định
(REVIEW trong namespace hệ thống, ACTIONABLE với workload của người dùng). Finding REVIEW chưa có luật nên cần người xem trước khi quyết định sửa hay chấp nhận.</p>
{disposition_table(misconf, vulns)}

<h2>3. Misconfiguration theo loại kiểm tra</h2>
<p class="section-note">Mỗi loại kiểm tra (Trivy/KSV) một dòng: số finding, số resource bị ảnh hưởng, nhãn xử lý (in đậm = cần xử lý) và cách khắc phục. Loại có finding cần xử lý xếp trước, rồi theo severity, rồi số finding.</p>
{check_table(misconf, top_items)}

<h2>4. Misconfiguration theo workload</h2>
<p class="section-note">Pod, Deployment, DaemonSet... và các tài nguyên khác (ConfigMap, Service).</p>
{resource_table(misconf, {"Workload", "Khác"}, top_items, "Không có misconfiguration ở workload.")}

<h2>5. Misconfiguration RBAC</h2>
{rbac_note}{resource_table(misconf, {"RBAC"}, top_items, "Không có misconfiguration RBAC.")}

<h2>6. Cấu hình node (CIS)</h2>
{node_hint}{node_table(misconf, node_summary, max_findings)}

<h2>7. Vulnerability</h2>
<p class="section-note">Mục này không liệt kê finding đã phân loại BY_DESIGN/NOT_APPLICABLE (nếu có, xem Phụ lục C). Finding NO_FIX vẫn được liệt kê ở mục 7.3.</p>
<h3>7.1 Theo workload (image và binary bên trong)</h3>
{workload_vuln_table(shown_vul, top_items)}
<h3>7.2 Package cần ưu tiên (có bản vá)</h3>
<p class="section-note">Package OS: rebuild image trên base image đã cập nhật hoặc nâng version image. Package Go/ứng dụng: nâng dependency, hoặc nâng version thành phần chứa nó.
Cột “Bản vá” là mốc tham khảo từ FixedVersion, cần đối chiếu advisory và image phát hành. Chỉ giữ nhánh major.minor đang cài khi mọi finding có mốc vá ổn định trên nhánh đó; nếu không thì lấy mốc ổn định cao nhất. Mốc này không bảo đảm xử lý finding NO_FIX hoặc tương thích khi nâng cấp.</p>
{fixable_table(groups, top_items)}
{fix_review_note_html(report.get("warnings") or [])}
<h3>7.3 Package chưa có bản vá (NO_FIX)</h3>
<p class="section-note">Scanner chưa ghi nhận FixedVersion: cần đối chiếu advisory, khả năng đổi base/image hoặc giảm phạm vi; không tự kết luận không có cách khắc phục.</p>
{nofix_line}{unfixed_table(groups, top_items)}

<h2>8. Phát hiện secret</h2>
{secret_table(secrets, max_findings)}
<p class="section-note">Giá trị secret không được đưa vào báo cáo.</p>

<div class="appendix">
<h2>Phụ lục A — Misconfiguration từ mức {esc(detail_severity)} trở lên</h2>
<p class="section-note">Mỗi finding một dòng, chỉ gồm finding chưa bị loại bởi nhãn BY_DESIGN/NOT_APPLICABLE ({len(shown_mis)}/{len(misconf)} misconfiguration). Xếp theo severity, rồi nhãn xử lý, rồi mã kiểm tra.</p>
{misconf_detail_table(shown_mis, min_rank, max_findings, full_hint)}

<h2>Phụ lục B — Vulnerability từ mức {esc(detail_severity)} trở lên</h2>
<p class="section-note">Mỗi finding một dòng, chỉ gồm finding chưa bị loại bởi nhãn BY_DESIGN/NOT_APPLICABLE ({len(shown_vul)}/{len(vulns)} vulnerability). Xếp theo severity, finding có bản vá lên trước.</p>
{vuln_detail_table(shown_vul, min_rank, max_findings, full_hint)}

<h2>Phụ lục C — Căn cứ phân loại (luật triage)</h2>
<p class="section-note">Mỗi dòng là một nhóm finding cùng nhãn, cùng luật và cùng lý do. Dòng có luật <code>default</code> nghĩa là không luật nào khớp: nhóm REVIEW mặc định là ứng viên để viết thêm luật
(hoặc để sửa), còn NO_FIX mặc định là finding không có FixedVersion.</p>
{unused_note}{triage_basis_table(misconf, vulns, max_findings)}

<h2>Phụ lục D — Truy vết lần quét</h2>
{provenance_html(report.get('scan'))}
<p class="section-note">Ngoài đơn vị đếm chính (resource × package/version × advisory), JSON chuẩn hóa có lớp comparison_units gồm
{len(report.get('comparison_units') or [])} đơn vị theo digest image × target × source/version × advisory, phục vụ đối chiếu với quét image;
hai đơn vị đếm không được so trực tiếp.</p>

<h2>Ghi chú</h2>
<ul>
<li>Script này chỉ làm reporting, đọc duy nhất file đã chuẩn hóa (<code>trivy-k8s.normalized.json</code>), không chạy lại Trivy và không sửa JSON.</li>
<li>Một CVE có thể ảnh hưởng nhiều package/resource nên số finding có thể lớn hơn số mã advisory duy nhất.</li>
<li>“Có bản vá” nghĩa là Trivy ghi nhận <code>FixedVersion</code>; “chưa có bản vá” gồm các trạng thái như affected, will_not_fix, fix_deferred.</li>
<li>Chỉ các misconfiguration có trạng thái FAIL được tính (lọc và khử trùng lặp ở bước normalize). Nhãn xử lý là quyết định của luật trong <code>triage_rules.yaml</code>, không phải kết luận của Trivy: nên rà lại luật khi nâng cấp cluster hoặc Trivy.</li>
<li>Báo cáo là lớp trình bày kết quả, không thay thế bước phân tích và đánh giá thủ công.</li>
</ul>
</div>

<div class="footer">Tạo từ {esc(source_path.name)}</div>
</body>
</html>
"""




# -----------------------------------------------------------------------------
# CSV / PDF
# -----------------------------------------------------------------------------


def write_csv(path: Path, rows: list[dict[str, Any]], fields: list[tuple[str, str]], sort_key) -> None:
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow([name for _key, name in fields])
        for row in sorted(rows, key=sort_key):
            writer.writerow([csv_safe(row.get(key)) for key, _name in fields])


def write_misconf_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    fields = [
        ("id", "check_id"), ("severity", "severity"), ("disposition", "disposition"), ("title", "title"),
        ("kind", "kind"), ("namespace", "namespace"), ("name", "name"), ("group", "group"), ("message", "message"),
        ("container", "container"), ("occurrences", "occurrences"),
        ("lines", "manifest_lines"), ("resolution", "resolution"), ("url", "primary_url"),
        ("rule", "rule"), ("reason", "reason"), ("fingerprint", "fingerprint"),
        ("raw_references", "raw_references"),
        ("scan_run_id", "scan_run_id"), ("processing_run_id", "processing_run_id"),
        ("classification_status", "classification_status"),
    ]
    write_csv(
        path, rows, fields,
        lambda r: (0 if is_open(r) else 1, -SEVERITY_RANK[r["severity"]], r["id"], r["owner"]),
    )


def write_vuln_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    fields = [
        ("cve", "vulnerability_id"), ("severity", "severity"), ("disposition", "disposition"), ("pkg", "package"),
        ("kind", "kind"), ("installed", "installed_version"), ("fixed", "fixed_version"), ("status", "status"),
        ("title", "title"), ("owner", "resource"), ("target", "target"), ("url", "primary_url"),
        ("container", "container"), ("occurrences", "occurrences"),
        ("rule", "rule"), ("reason", "reason"), ("fingerprint", "fingerprint"),
        ("raw_references", "raw_references"),
        ("scan_run_id", "scan_run_id"), ("processing_run_id", "processing_run_id"),
        ("classification_status", "classification_status"),
    ]
    write_csv(
        path, rows, fields,
        lambda r: (0 if is_open(r) else 1, -SEVERITY_RANK[r["severity"]], 0 if r["fixed"] else 1, r["pkg"].lower(), r["cve"], r["owner"]),
    )


# -----------------------------------------------------------------------------
# CLI
# -----------------------------------------------------------------------------


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Sinh báo cáo HTML/PDF từ file đã chuẩn hóa trivy-k8s.normalized.json."
    )
    parser.add_argument(
        "--json",
        type=Path,
        default=None,
        metavar="FILE",
        help=f"File JSON đã chuẩn hóa (đường dẫn đầy đủ hoặc tên file trong results/k8s/<session>/normalized/). Mặc định: {DEFAULT_JSON_NAME}.",
    )
    parser.add_argument("--output", type=Path, metavar="FILE", help="Đường dẫn file đầu ra cụ thể (.pdf hoặc .html); lưu tên file này trong thư mục timestamp.")
    parser.add_argument("--output-dir", type=Path, default=None, help="Thư mục lưu output (mặc định: <project>/reports/k8s/<session>).")
    parser.add_argument("--csv-dir", type=Path, default=None, help="Thư mục xuất 2 file CSV đầy đủ (misconfigurations, vulnerabilities).")
    parser.add_argument("--no-csv", action="store_true", help="Không xuất CSV ở chế độ mặc định.")
    parser.add_argument("--no-pdf", action="store_true", help="Chỉ sinh HTML, không sinh PDF.")
    parser.add_argument(
        "--detail-severity",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        default="HIGH",
        help="Mức tối thiểu được liệt kê chi tiết ở Phụ lục A/B (mặc định: HIGH).",
    )
    parser.add_argument("--max-findings", type=int, default=150, help="Số dòng tối đa mỗi bảng phụ lục và bảng secret (mặc định: 150).")
    parser.add_argument("--top-items", type=int, default=25, help="Số dòng tối đa mỗi bảng tổng hợp (mặc định: 25).")
    args = parser.parse_args()

    if args.max_findings < 1 or args.top_items < 1:
        parser.error("--max-findings và --top-items phải >= 1.")
    if args.output is not None:
        if args.output_dir is not None:
            parser.error("--output không dùng cùng --output-dir.")
        suffix = args.output.suffix.lower()
        if suffix not in {".pdf", ".html", ".htm"}:
            parser.error("--output phải có đuôi .pdf hoặc .html.")
        if suffix == ".pdf" and args.no_pdf:
            parser.error("--no-pdf không dùng được cùng --output *.pdf.")
    if args.csv_dir is not None and args.no_csv:
        parser.error("--csv-dir không dùng cùng --no-csv.")
    return args


@session_entrypoint("report-trivy-k8s")
def main() -> int:
    args = parse_args()
    default_dir = latest_result_dir("k8s", "normalized")

    if args.json is None:
        json_path = default_dir / DEFAULT_JSON_NAME
    else:
        direct = args.json.expanduser()
        json_path = direct.resolve() if direct.is_file() or direct.is_absolute() or len(direct.parts) > 1 else (
            (default_dir / direct.name).resolve() if (default_dir / direct.name).is_file() else direct.resolve()
        )

    try:
        report = load_trivy_k8s(json_path)
    except (FileNotFoundError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    record_inputs(json_path)
    misconf = collect_misconfigurations(report)
    vulns = collect_vulnerabilities(report)
    secrets = collect_secrets(report)
    components = collect_components(vulns)
    node_summary = collect_node_summary(report)
    cluster = str(report.get("cluster") or json_path.stem)

    html_path: Path | None
    pdf_path: Path | None
    csv_dir: Path | None = session_dir(args.csv_dir) if args.csv_dir else None
    stem = f"k8s_report_{safe_stem(cluster)}"
    if args.output is not None:
        out = session_file(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        html_path, pdf_path = (None, out) if out.suffix.lower() == ".pdf" else (out, None)
        stem = out.stem
    else:
        output_dir = session_dir(args.output_dir) if args.output_dir else report_path("k8s")
        output_dir.mkdir(parents=True, exist_ok=True)
        html_path = output_dir / f"{stem}.html"
        pdf_path = output_dir / f"{stem}.pdf"
        if csv_dir is None and not args.no_csv:
            csv_dir = output_dir

    csv_paths: list[Path] = []
    if csv_dir is not None:
        csv_dir.mkdir(parents=True, exist_ok=True)
        csv_paths = [csv_dir / f"{stem}_misconfigurations.csv", csv_dir / f"{stem}_vulnerabilities.csv"]

    ensure_new_files(html_path, pdf_path, *csv_paths, pdf_path.with_suffix(".pdf.meta.json") if pdf_path else None)
    html_text = build_html(
        report, misconf, vulns, secrets, components, node_summary,
        source_path=json_path,
        csv_names=[p.name for p in csv_paths],
        detail_severity=args.detail_severity,
        max_findings=args.max_findings,
        top_items=args.top_items,
    )
    if csv_paths:
        write_misconf_csv(csv_paths[0], misconf)
        write_vuln_csv(csv_paths[1], vulns)
    html_text = enhance_report(html_text, family="k8s", output_path=html_path or pdf_path,
                               input_paths=[json_path], artifact_paths=csv_paths)
    if html_path is not None:
        html_path.write_text(html_text, encoding="utf-8")

    mis_sev = Counter(m["severity"] for m in misconf)
    vul_sev = Counter(v["severity"] for v in vulns)
    disp_mis = Counter(m["disposition"] for m in misconf)
    disp_vul = Counter(v["disposition"] for v in vulns)
    print("=" * 68)
    print(" Kubernetes Cluster Security Report (Trivy)")
    print("=" * 68)
    print(f"Input         : {json_path}")
    print(f"Cluster       : {cluster}")
    print(f"Misconfig     : {len(misconf)} ({', '.join(f'{k} {mis_sev.get(k, 0)}' for k in SEVERITY_ORDER)})")
    if node_summary:
        print(f"Node (CIS)    : {len(node_summary)} node, {sum(1 for m in misconf if m['group'] == 'Node')} finding")
    else:
        print("Node (CIS)    : không có dữ liệu (node-collector không chạy xong)")
    print(f"Vulnerability : {len(vulns)} ({', '.join(f'{k} {vul_sev.get(k, 0)}' for k in SEVERITY_ORDER)}) | secrets {len(secrets)}")
    print(
        f"Cần xử lý     : misconfig {len(open_items(misconf))}/{len(misconf)}, vulnerability {len(open_items(vulns))}/{len(vulns)} "
        "(ACTIONABLE + UPGRADE + REVIEW)"
    )
    for label, counter in (("Nhãn misconfig", disp_mis), ("Nhãn vuln     ", disp_vul)):
        print(f"{label} : " + ", ".join(f"{d} {counter.get(d, 0)}" for d in DISPOSITIONS))
    if html_path is not None:
        print(f"HTML output   : {html_path}")
    for p in csv_paths:
        print(f"CSV output    : {p}")

    if pdf_path is None or args.no_pdf:
        if pdf_path is not None:
            print("PDF output    : SKIPPED (--no-pdf)")
        print("=" * 68)
        return report_exit_code(report.get("scan"))

    pdf_ok = make_pdf(html_text, pdf_path, source_ids={'scan_run_id': report.get('run_id') or (report.get('scan') or {}).get('run_id'),
                      'processing_run_id': report.get('processing_run_id')})
    print(f"PDF output    : {pdf_path if pdf_ok else 'FAILED'}")
    print("=" * 68)
    return report_exit_code(report.get("scan")) if pdf_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
