#!/usr/bin/env python3
"""
normalize_image.py

Chuẩn hóa JSON thô của `trivy image` TRƯỚC khi đưa vào báo cáo.
Không sửa JSON gốc; chỉ đọc và sinh cấu trúc mới.

Bốn bước (theo thứ tự):
    1. Gom theo target + SOURCE package + version + advisory; giữ từng occurrence.
    2. Tách nhóm kernel headers (linux-libc-dev) khỏi KPI chính.
    3. Đủ 5 mức severity (có UNKNOWN) + nguồn severity, CVSS, cờ bất đồng,
       và làm sạch Title lỗi (advisory của hệ sinh thái khác).
    4. Đánh giá base image theo ngày scan và config/image_normalization.json.

Config riêng: --config <file.json>. Sidecar <input>.meta.json được kiểm tra SHA-256.
Giữ schema trivy-normalized/1 cho generator hiện tại; normalization_version=4
bổ sung raw JSON Pointer và run ID lần quét/lần xử lý; giữ advisory IDs,
evidence, coverage và provenance. Khóa legacy *_cves
trong group là số đơn vị advisory, được giữ để tương thích báo cáo.

Cách dùng:
    python3 report_module/normalize/normalize_image.py results/image/<session>/raw/trivy/node_18.json
    python3 report_module/normalize/normalize_image.py results/image/<session>/raw/trivy/node_18.json \
        -o results/image/<session>/normalized/node_18.normalized.json

Dùng như thư viện:
    from report_module.normalize.normalize_image import normalize
    summary = normalize(json.load(open(path)))
"""

from __future__ import annotations

import argparse
import hashlib
import copy
import json
import re
import sys
import time
import os
from collections import Counter
from datetime import date, datetime, timezone
from functools import cmp_to_key
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from report_module.sessions import (
    session_entrypoint,
    output_file as session_file,
    ensure_new_files,
    record_inputs,
)
from report_module.image_cluster_comparison import image_units
from report_module.paths import CONFIG_DIR
from report_module.common import new_run_id, processing_run_id
from report_module.contracts import validate_image_payload, scan_metadata as validate_scan_metadata
from report_module.privacy import sanitized, secret_values
from report_module.provenance import raw_reference, raw_source, verified_run_id, trivy_results

SCHEMA = "trivy-normalized/1"
SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
SEV_RANK = {s: i for i, s in enumerate(SEV_ORDER)}          # nhỏ = nặng hơn
VENDOR_SEV = {0: "UNKNOWN", 1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}

DEFAULT_CONFIG = CONFIG_DIR / "image_normalization.json"
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}$")


def load_config(path: Path | None = None) -> dict[str, Any]:
    return validate_config(json.loads((path or DEFAULT_CONFIG).read_text(encoding="utf-8")))


def validate_config(config):
    if not isinstance(config, dict) or type(config.get('version')) is not int or config.get("version") != 1:
        raise ValueError("Config image phải là object có version=1.")
    for key in ("runtime_lifecycle", "os_lifecycle", "kernel_header_packages"):
        if not isinstance(config.get(key), dict):
            raise ValueError(f"Config image thiếu object {key}.")
    for source, packages in config["kernel_header_packages"].items():
        if not isinstance(packages, list) or not all(isinstance(x, str) for x in packages):
            raise ValueError(f"kernel_header_packages.{source} phải là danh sách tên binary.")
    if not isinstance(config.get("footprint_hints"), list) or not all(
            isinstance(x, str) for x in config["footprint_hints"]):
        raise ValueError("footprint_hints phải là danh sách tên source.")
    for table in ("runtime_lifecycle", "os_lifecycle"):
        for product, versions in config[table].items():
            if not isinstance(versions, dict):
                raise ValueError(f"{table}.{product} phải là object.")
            for version, record in versions.items():
                if not isinstance(record, dict) or not isinstance(record.get("source"), str):
                    raise ValueError(f"Lifecycle {product} {version} thiếu nguồn.")
                for field in ("end", "security_end", "lts_end"):
                    if field in record:
                        if not isinstance(record[field], str):
                            raise ValueError('Lifecycle date phải là string ISO')
                        try:
                            date.fromisoformat(record[field])
                        except ValueError:
                            raise ValueError('Lifecycle date không hợp lệ') from None
                if table == 'os_lifecycle':
                    if not all(isinstance(record.get(f), str) for f in ('security_end', 'lts_end')):
                        raise ValueError('OS lifecycle thiếu security_end/lts_end')
                    if record['security_end'] > record['lts_end']:
                        raise ValueError('OS security_end phải trước hoặc bằng lts_end')
                    if 'lts_architectures' in record and (not isinstance(record['lts_architectures'], list) or not all(isinstance(x, str) for x in record['lts_architectures'])):
                        raise ValueError('lts_architectures phải là array string')
    return config


def read_scan_metadata(path: Path) -> dict[str, Any]:
    """Chỉ tin sidecar khi hash trùng byte JSON hiện tại; không chuyển stdout/stderr vào báo cáo."""
    sidecar = path.with_suffix(".meta.json")
    if not sidecar.is_file():
        return {"verification": "unavailable", "status": "unknown",
                "note": "Không có sidecar; số phát hiện không chứng minh scan thành công."}
    try:
        meta = json.loads(sidecar.read_text(encoding="utf-8"))
        if not isinstance(meta, dict):
            raise ValueError("Metadata root không phải object")
        matched = hashlib.sha256(path.read_bytes()).hexdigest() == meta.get("output_sha256")
        keys = ("schema", "run_id", "output_path", "requested_image", "status", "scanner_exit_code", "wrapper_exit_code",
                "raw_output_updated", "payload_valid", "started_at", "finished_at",
                "duration_seconds", "scan_duration_seconds", "requested_options",
                "configuration", "command", "tool_before", "tool_after",
                "output_sha256", "report_id", "finding_state", "database_note",
                "error_type", "error_message", "cleanup_error", "compression", "coverage")
        out = {k: meta[k] for k in keys if k in meta}
        out["verification"] = "matched" if matched else "mismatch"
        out.setdefault("run_id", None)
        out["run_id_verification"] = "verified" if verified_run_id(out) else "unavailable"
        if not matched:
            out["status"] = "unknown"
            out["note"] = "Hash sidecar không khớp: không dùng trạng thái của lần chạy khác."
        return sanitized(out)
    except (OSError, ValueError, TypeError) as exc:
        return {"verification": "invalid", "status": "unknown", "note": str(exc)}


# --------------------------------------------------------------------------- #
# Debian version compare (không cần dpkg trên máy chạy)
# --------------------------------------------------------------------------- #
def _order(c: str) -> int:
    if c == "~":
        return -1
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _cmp_part(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        # phần không phải số
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ca = _order(a[i]) if i < len(a) and not a[i].isdigit() else 0
            cb = _order(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if ca != cb:
                return -1 if ca < cb else 1
            if i < len(a) and not a[i].isdigit():
                i += 1
            if j < len(b) and not b[j].isdigit():
                j += 1
        # phần số
        si = i
        while i < len(a) and a[i].isdigit():
            i += 1
        sj = j
        while j < len(b) and b[j].isdigit():
            j += 1
        na, nb = int(a[si:i] or 0), int(b[sj:j] or 0)
        if na != nb:
            return -1 if na < nb else 1
    return 0


def deb_cmp(a: str, b: str) -> int:
    def split(v: str):
        epoch = 0
        if ":" in v:
            e, v = v.split(":", 1)
            epoch = int(e) if e.isdigit() else 0
        rev = ""
        if "-" in v:
            v, rev = v.rsplit("-", 1)
        return epoch, v, rev

    ea, va, ra = split(a)
    eb, vb, rb = split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _cmp_part(va, vb) or _cmp_part(ra, rb)


def max_deb(versions: list[str]) -> str:
    return max(versions, key=cmp_to_key(deb_cmp)) if versions else ""


# --------------------------------------------------------------------------- #
# Tiện ích
# --------------------------------------------------------------------------- #
def clean_title(title: str, description: str = "") -> tuple[str, bool]:
    """
    Một số advisory (GHSA/NuGet) gắn Title là danh sách hàng chục tên package,
    vd. 'Magick.NET-Q16-AnyCPU: Magick.NET-Q16-HDRI-AnyCPU: ... ImageMagick: <tiêu đề thật>'.
    Bỏ các đoạn đầu chỉ là tên package (không có khoảng trắng).
    """
    segs = [s.strip() for s in (title or "").split(": ")]
    lead = 0
    while lead < len(segs) - 1 and " " not in segs[lead]:
        lead += 1
    if len(title or "") > 200 and lead >= 1:
        text = ": ".join(segs[lead:]).strip()
        if not text:
            text = (description or "").split(". ")[0][:160]
        return text, True
    return title or "", False


def vendor_spread(vendor: dict[str, int] | None) -> tuple[int, str | None, str | None]:
    """(độ lệch, nguồn thấp nhất, nguồn cao nhất) giữa các nguồn đánh giá."""
    if not vendor:
        return 0, None, None
    lo = min(vendor.items(), key=lambda kv: kv[1])
    hi = max(vendor.items(), key=lambda kv: kv[1])
    return hi[1] - lo[1], lo[0], hi[0]


def best_cvss(cvss: dict[str, Any] | None) -> float | None:
    scores = [v.get("V3Score") for v in (cvss or {}).values()
              if isinstance(v, dict) and v.get("V3Score") is not None]
    return max(scores) if scores else None


def sev_counts(sevs: list[str]) -> dict[str, int]:
    c = Counter(sevs)
    return {s: c.get(s, 0) for s in SEV_ORDER}


def worst(sevs: list[str]) -> str:
    return min(sevs, key=lambda s: SEV_RANK.get(s, 99)) if sevs else "NONE"


# --------------------------------------------------------------------------- #
# Chuẩn hóa
# --------------------------------------------------------------------------- #
def normalize(data: dict[str, Any], now: datetime | None = None, *,
              config: dict[str, Any] | None = None,
              scan_metadata: dict[str, Any] | None = None,
              source: dict[str, Any] | None = None) -> dict[str, Any]:
    started = time.monotonic()
    if scan_metadata is not None:
        validate_scan_metadata(scan_metadata)
    validate_image_payload(data)
    results = trivy_results(data)
    source = {**(source or {}), "run_id": verified_run_id(scan_metadata)}
    config = load_config() if config is None else validate_config(config)
    # Cố định ngày đánh giá theo lần scan; caller vẫn có thể truyền now.
    now = now or parse_ts(data.get("CreatedAt")) or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    raw = []
    targets = []
    for index, r in enumerate(results):
        if not isinstance(r, dict):
            raise ValueError("Mỗi Results entry phải là object.")
        target = r.get("Target", "")
        kind = "os" if r.get("Class") == "os-pkgs" else (r.get("Type") or r.get("Class") or "?")
        src_of = {}
        packages = r.get("Packages")
        packages = [] if packages is None else packages
        vulnerabilities = r.get("Vulnerabilities")
        vulnerabilities = [] if vulnerabilities is None else vulnerabilities
        if not all(isinstance(items, list) and all(isinstance(x, dict) for x in items)
                   for items in (packages, vulnerabilities)):
            raise ValueError("Packages/Vulnerabilities phải là array object hoặc null.")
        for package in packages:
            if package.get("SrcName"):
                ver = package.get("SrcVersion") or ""
                if package.get("SrcVersion") and package.get("SrcRelease"):
                    ver += "-" + str(package["SrcRelease"])
                if package.get("SrcVersion") and package.get("SrcEpoch"):
                    ver = f"{package['SrcEpoch']}:{ver}"
                pkg_id = package.get("ID")
                if pkg_id:
                    identity = (package["SrcName"], ver)
                    if pkg_id in src_of and src_of[pkg_id] != identity:
                        raise ValueError("Packages có ID trùng nhưng source/version khác nhau")
                    src_of[pkg_id] = identity
        targets.append({"index": index, "target": target, "class": r.get("Class"),
                        "type": r.get("Type"), "package_records": len(packages),
                        "vulnerability_records": len(vulnerabilities),
                        "secret_records": len(r.get("Secrets") or [])})
        for vulnerability_index, v in enumerate(vulnerabilities):
            advisory = v.get("VulnerabilityID")
            if not isinstance(advisory, str) or not advisory or not v.get("PkgName"):
                raise ValueError("Phát hiện thiếu VulnerabilityID/PkgName.")
            src, version = src_of.get(v.get("PkgID", ""), (
                v["PkgName"], v.get("InstalledVersion") or "")) if kind == "os" else (
                v["PkgName"], v.get("InstalledVersion") or "")
            source_version_missing = kind == 'os' and v.get('PkgID') in src_of and not version
            if not source_version_missing:
                version = version or v.get("InstalledVersion") or ""
            fallback = (json.dumps([v['PkgName'], v.get('InstalledVersion'), vulnerability_index if not v.get('InstalledVersion') else None], separators=(',', ':'))
                        if source_version_missing else str(vulnerability_index) if not version else '')
            severity = (v.get("Severity") or "UNKNOWN").upper()
            if severity not in SEV_RANK:
                raise ValueError(f"Severity không hợp lệ: {severity}")
            title, cleaned = clean_title(v.get("Title", ""), v.get("Description", ""))
            spread, _, _ = vendor_spread(v.get("VendorSeverity"))
            raw.append({
                "cve": advisory, "pkg": v["PkgName"], "src": src, "src_ver": version,
                "kind": kind, "target_index": index, "target": target,
                "package_type": r.get("Type"),
                "identity_fallback": fallback,
                "installed": v.get("InstalledVersion", ""), "fixed": v.get("FixedVersion") or "",
                "status": v.get("Status") or "", "severity": severity,
                "sev_source": v.get("SeveritySource") or "(không có)",
                "cvss3": best_cvss(v.get("CVSS")), "cvss": v.get("CVSS") or {},
                "vendor": {k: VENDOR_SEV.get(n, str(n)) for k, n in (v.get("VendorSeverity") or {}).items()},
                "spread": spread, "title": title, "title_cleaned": cleaned,
                "evidence": {"raw_ref": raw_reference(source, "Results", index, "Vulnerabilities", vulnerability_index),
                             "target_index": index, "target": target, "package": v["PkgName"],
                             "pkg_id": v.get("PkgID"), "pkg_path": v.get("PkgPath"),
                             "file_path": v.get("FilePath"), "installed": v.get("InstalledVersion"),
                             "fixed": v.get("FixedVersion") or "", "status": v.get("Status"),
                             "severity": severity, "severity_source": v.get("SeveritySource"),
                             "source_package": src, "source_version": version, "package_type": r.get("Type"),
                             "source_version_basis": 'unknown' if source_version_missing else 'source_inventory' if v.get('PkgID') in src_of else 'binary_fallback',
                             "data_source": v.get("DataSource"), "cvss": v.get("CVSS") or {},
                             "vendor_severity": v.get("VendorSeverity") or {},
                             "layer": v.get("Layer"), "primary_url": v.get("PrimaryURL"),
                             "title": v.get("Title"), "description": v.get("Description"),
                             "fingerprint": v.get("Fingerprint")},
            })

    units = {}
    for f in raw:
        key = (f["target_index"], f["kind"], f["src"], f["src_ver"], f["cve"], f["identity_fallback"])
        u = units.get(key)
        if u is None:
            u = units[key] = {**f, "binaries": set(), "fixed_all": set(), "occurrences": [],
                              "severity_sources": set(), "severity_values": set(), "statuses": set(), "record_count": 0}
        elif SEV_RANK[f["severity"]] < SEV_RANK[u["severity"]]:
            # Severity, nguồn, CVSS và title luôn đến từ cùng bản ghi đại diện.
            for field in ("severity", "sev_source", "cvss3", "cvss", "vendor", "title", "title_cleaned", "status"):
                u[field] = f[field]
        u["spread"] = max(u["spread"], f["spread"])
        u["binaries"].add(f["pkg"])
        u["severity_sources"].add(f["sev_source"])
        u['severity_values'].add(f['severity'])
        u["statuses"].add(f["status"])
        u["record_count"] += 1
        u["occurrences"].append(f["evidence"])
        if f["fixed"]:
            u["fixed_all"].add(f["fixed"])

    def is_kernel(u):
        allowed = config["kernel_header_packages"].get(u["src"], [])
        return u["kind"] == "os" and bool(u["binaries"]) and all(
            binary in allowed for binary in u["binaries"])

    def fixed_text(u):
        comparable = (u["kind"] == "os" and results[u["target_index"]].get("Type") in ("debian", "ubuntu")
                      and not any("," in v for v in u["fixed_all"]))
        # Mỗi chuỗi là các nhánh sửa do scanner cung cấp; không ép chọn major lớn nhất.
        return max_deb(list(u["fixed_all"])) if comparable else " | ".join(sorted(u["fixed_all"]))

    by_src = {}
    for u in units.values():
        scope = "kernel_headers" if is_kernel(u) else "runtime"
        key = (u["target_index"], u["kind"], u["src"], u["src_ver"], scope, u["identity_fallback"])
        by_src.setdefault(key, []).append(u)
    groups = []
    for (_, kind, src, version, scope, _), rows in by_src.items():
        binaries = set().union(*(u["binaries"] for u in rows))
        fixes = sorted(set().union(*(u["fixed_all"] for u in rows)))
        # OS khác Debian không dùng bộ so sánh phiên bản Debian.
        comparable = (kind == "os" and results[rows[0]["target_index"]].get("Type") in ("debian", "ubuntu")
                      and not any("," in f for f in fixes))
        fix_to = max_deb(fixes) if comparable else (fixes[0] if len(fixes) == 1 and "," not in fixes[0] else "")
        if not version:
            fix_to = ''
        cves = []
        for u in rows:
            cves.append({"cve": u["cve"], "advisory_id": u["cve"],
                         "is_cve": bool(CVE_ID.fullmatch(u["cve"])),
                         "severity": u["severity"], "severity_source": u["sev_source"],
                         "severity_sources": sorted(u["severity_sources"]),
                         "severity_values": sorted(u['severity_values']),
                         "severity_disagreement": len(u['severity_values']) > 1,
                         "cvss3": u["cvss3"], "vendor": u["vendor"], "disputed": u["spread"] >= 2,
                         "status": u["status"], "statuses": sorted(u["statuses"]),
                         "fixed": fixed_text(u), "fixed_versions": sorted(u["fixed_all"]),
                         "fix_requires_review": len(u["fixed_all"]) > 1 or any("," in f for f in u["fixed_all"]),
                         "partially_fixable": bool(u["fixed_all"]) and any(not e["fixed"] for e in u["occurrences"]),
                         "title": u["title"], "title_cleaned": u["title_cleaned"],
                         "raw_record_count": u["record_count"], "occurrences": u["occurrences"]})
        groups.append({
            "scope": scope, "kind": kind, "package_type": rows[0]["package_type"],
            "source_package": src, "installed_source_version": version,
            "target": rows[0]["target"], "target_index": rows[0]["target_index"],
            "binary_packages": sorted(binaries), "unique_cves": len(rows),
            "advisory_units": len(rows), "unique_cve_ids": len({u["cve"] for u in rows if CVE_ID.fullmatch(u["cve"])}),
            "severity": sev_counts([u["severity"] for u in rows]), "worst": worst([u["severity"] for u in rows]),
            "fixable_cves": sum(bool(u["fixed_all"]) for u in rows),
            "unfixed_cves": sum(not u["fixed_all"] for u in rows),
            "unfixed_status": dict(Counter(u["status"] for u in rows if not u["fixed_all"])),
            "fix_to_version": fix_to, "fixed_version_candidates": fixes,
            "fix_requires_review": not version or (not comparable and (len(fixes) > 1 or any("," in f for f in fixes))),
            "disputed_critical_high": sum(u["severity"] in ("CRITICAL", "HIGH") and u["spread"] >= 2 for u in rows),
            "cves": sorted(cves, key=lambda c: (SEV_RANK[c["severity"]], not c["fixed"], c["cve"])),
        })
    groups.sort(key=lambda g: (g["scope"] != "runtime", [-g["severity"][s] for s in SEV_ORDER[:2]],
                               -g["fixable_cves"], g["source_package"], g["target_index"]))

    def ids(rows):
        names = {r["cve"] for r in rows}
        cves = {x for x in names if CVE_ID.fullmatch(x)}
        return {"unique_advisory_ids": len(names), "unique_cve_ids": len(cves),
                "unique_non_cve_ids": len(names - cves)}

    def kpi(rows):
        return {"findings_or_units": len(rows), "severity": sev_counts([r["severity"] for r in rows]),
                "critical_high": sum(r["severity"] in ("CRITICAL", "HIGH") for r in rows), **ids(rows)}

    runtime = [u for u in units.values() if not is_kernel(u)]
    kernel = [u for u in units.values() if is_kernel(u)]
    runtime_groups = [g for g in groups if g["scope"] == "runtime"]
    summary = {
        "raw_findings": {"count": len(raw), **kpi(raw)},
        "after_dedupe_by_source": kpi(list(units.values())),
        "runtime_scope": {**kpi(runtime), "source_packages": len(runtime_groups),
                          "source_package_groups": len(runtime_groups),
                          "distinct_source_packages": len({(g["kind"], g["source_package"]) for g in runtime_groups}),
                          "fixable_units": sum(bool(u["fixed_all"]) for u in runtime),
                          "unfixed_units": sum(not u["fixed_all"] for u in runtime)},
        "kernel_headers_scope": kpi(kernel), "severity_quality": severity_quality(units.values()),
        "raw_missing_severity_source_records": sum(f["sev_source"] == "(không có)" for f in raw),
    }
    summary["base_image"] = assess_base_image(data, groups, now, config)
    metadata = scan_metadata or {"verification": "unavailable", "status": "unknown"}
    if metadata.get("verification") != "matched":
        metadata = {**metadata, "status": "unknown"}
    warnings = [
        "Các khóa legacy cves/unique_cves/fixable_cves là đơn vị advisory theo source+version+target, không phải số CVE độc lập.",
        "runtime là phạm vi KPI; không chứng minh mã có thể khai thác hoặc đang được thực thi.",
        "kernel_headers chỉ là phân loại package; không kết luận host kernel an toàn hoặc phát hiện là false positive.",
        "Có FixedVersion chỉ chứng minh scanner báo bản sửa; cần xác minh nhánh, khả năng cài đặt và tương thích.",
        "Không có phát hiện secret không chứng minh đã kiểm tra mọi file.",
    ]
    out = {"comparison_schema": "image-advisory-units/1", "comparison_units": image_units(data, source=source),
            "schema": SCHEMA, "normalization_version": 4,
            "run_id": verified_run_id(metadata), "source_file": source.get("file"),
            "source_sha256": source.get("sha256"), "artifact": data.get("ArtifactName"),
            "trivy": (data.get("Trivy") or {}).get("Version"), "image": image_info(data),
            "secrets": collect_secrets(data, source=source),
            "package_inventory": [{"target": r.get("Target"), "class": r.get("Class"), "type": r.get("Type"),
                                   "packages": copy.deepcopy(r.get("Packages") or [])} for r in results],
            "misconfigurations": sum(len(r.get("Misconfigurations") or []) for r in results),
            "summary": summary, "groups": groups, "scan": metadata,
            "coverage": {"reported_targets": targets,
                         "requested_scanners": (metadata.get("requested_options") or {}).get("scanners") if metadata.get("verification") == "matched" else None,
                         "note": "Target được báo cáo không chứng minh bao phủ mọi binary hay đường dẫn."},
            "normalization": {"assessed_at": now.isoformat(), "processing_run_id": processing_run_id(),
                              "session_run_id": os.environ.get('THESIS_RUN_ID'),
                              "duration_seconds": round(time.monotonic() - started, 6),
                              "config": copy.deepcopy(config),
                              "dedupe_key": ["target_index", "kind", "source", "source_version", "advisory_id", "ambiguous_identity_fallback"],
                              "warnings": warnings}}
    if any(not f['src_ver'] for f in raw):
        warnings.append('Thiếu phiên bản: giữ từng bản ghi riêng, không tự chứng minh trùng lặp.')
    return sanitized(out, secret_values(data))


def image_info(data: dict[str, Any]) -> dict[str, Any]:
    """Metadata cần cho mục 'Thông tin image' của báo cáo."""
    md = data.get("Metadata") or {}
    cfg = md.get("ImageConfig") or {}
    os_ = md.get("OS") or {}
    return {
        "reference": md.get("Reference") or data.get("ArtifactName"),
        "tags": md.get("RepoTags") or [],
        "digests": md.get("RepoDigests") or [],
        "image_id": md.get("ImageID"),
        "os_family": os_.get("Family"), "os_name": os_.get("Name"), "os_eosl": os_.get("EOSL"),
        "size": md.get("Size"), "layers": len(md.get("DiffIDs") or []),
        "architecture": cfg.get("architecture"), "created": cfg.get("created"),
        "scanned_at": data.get("CreatedAt"),
    }


def collect_secrets(data: dict[str, Any], *, source=None) -> list[dict[str, Any]]:
    """Chỉ giữ metadata của secret; KHÔNG giữ Match/Code để không lộ giá trị."""
    out = []
    for result_index, r in enumerate(trivy_results(data)):
        for secret_index, sct in enumerate(r.get("Secrets") or []):
            out.append({"raw_refs": [raw_reference(source, "Results", result_index, "Secrets", secret_index)],
                        "target": r.get("Target", ""), "rule_id": sct.get("RuleID"),
                        "severity": (sct.get("Severity") or "UNKNOWN").upper(), "title": sct.get("Title"),
                        "category": sct.get("Category"), "start": sct.get("StartLine"), "end": sct.get("EndLine")})
    return out


def severity_quality(units) -> dict[str, Any]:
    units = list(units)
    ch = [u for u in units if u["severity"] in ("CRITICAL", "HIGH")]
    crit = [u for u in units if u["severity"] == "CRITICAL"]
    return {
        "severity_source_counts": dict(Counter(u["sev_source"] for u in units)),
        "critical_by_source": dict(Counter(u["sev_source"] for u in crit)),
        "critical_high_disputed": sum(1 for u in ch if u["spread"] >= 2),
        "critical_high_total": len(ch),
        "critical_with_cvss3_below_9": sum(1 for u in crit if u["cvss3"] is not None and u["cvss3"] < 9.0),
        # CRITICAL nhưng ít nhất một distro (debian/redhat/ubuntu) đánh giá <= MEDIUM
        "critical_distro_rates_lower": sum(
            1 for u in crit
            if any(u["vendor"].get(k) in ("LOW", "MEDIUM") for k in ("debian", "redhat", "ubuntu"))),
        "titles_cleaned": sum(1 for u in units if u["title_cleaned"]),
    }


def parse_ts(value: str | None) -> datetime | None:
    """
    Đọc timestamp RFC 3339 của Trivy/Docker, vd '2026-09-17T20:37:20.889221879+00:00' hoặc '...08Z'.
    Python < 3.11 chỉ nhận phần thập phân 3 hoặc 6 chữ số (Docker ghi tới 9 chữ số, nano giây),
    nên chuẩn hóa về đúng 6 chữ số trước khi parse. Trả None nếu không đọc được.
    """
    if not value:
        return None
    v = value.strip()
    if v.endswith(("Z", "z")):
        v = v[:-1] + "+00:00"
    m = re.match(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})(?:\.(\d+))?(.*)$", v)
    if not m:
        return None
    frac = f".{m.group(2)[:6].ljust(6, '0')}" if m.group(2) else ""
    try:
        dt = datetime.fromisoformat(m.group(1) + frac + m.group(3))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def assess_base_image(data: dict[str, Any], groups, now: datetime,
                      config: dict[str, Any] | None = None) -> dict[str, Any]:
    config = load_config() if config is None else config
    md = data.get("Metadata") or {}
    cfg = md.get("ImageConfig") or {}
    out: dict[str, Any] = {"artifact": data.get("ArtifactName"), "notes": []}
    env = (cfg.get("config") or {}).get("Env") or []
    node_versions = {e.split("=", 1)[1] for e in env if isinstance(e, str) and e.startswith("NODE_VERSION=")}
    # Tag mutable/alias có thể khác runtime thực; ưu tiên metadata, không đoán từ tên tag.
    if len(node_versions) == 1:
        version = next(iter(node_versions))
        match = re.fullmatch(r"(\d+)(?:\.\d+){1,2}", version)
        lifecycle = config["runtime_lifecycle"].get("node", {}).get(match[1] if match else "")
        out["runtime_identity"] = {"product": "node", "version": version, "evidence": "ImageConfig.config.Env.NODE_VERSION"}
        if lifecycle and lifecycle.get("end"):
            end = date.fromisoformat(lifecycle["end"])
            out["runtime_eol"] = {"product": f"node {match[1]}", "version": version,
                                  "eol_date": lifecycle["end"], "expired": now.date() > end,
                                  "days_past": (now.date() - end).days, "source": lifecycle["source"]}
    os_ = md.get("OS") or {}
    family, version = os_.get("Family"), str(os_.get("Name") or "").split(".")[0]
    out["os"] = f"{family} {os_.get('Name')}" if family else None
    lifecycle = config["os_lifecycle"].get(family, {}).get(version)
    if lifecycle:
        out["os_security_support_ends"] = lifecycle.get("security_end")
        out["os_lts_ends"] = lifecycle.get("lts_end")
        full = date.fromisoformat(lifecycle["security_end"])
        lts = date.fromisoformat(lifecycle["lts_end"])
        phase = "full_support" if now.date() <= full else ("lts" if now.date() <= lts else "ended")
        arch = cfg.get("architecture")
        if phase == "lts" and (arch is None or arch not in lifecycle.get("lts_architectures", [])):
            phase = "needs_verification"
        out["os_support"] = {**lifecycle, "phase": phase, "scanner_eosl": os_.get("EOSL"),
                             "note": "LTS có giới hạn package/kiến trúc; không suy ra mọi package đều được vá."}
    created = cfg.get("created")
    parsed = parse_ts(created)
    if parsed:
        out.update(image_age_days=(now - parsed).days, created=created)
    extras = [g for g in groups if g["scope"] == "runtime" and g["kind"] == "os"
              and any(h in g["source_package"] for h in config["footprint_hints"])]
    out["optional_footprint"] = {
        "source_packages": sorted({g["source_package"] for g in extras}),
        "unique_cves": sum(g["unique_cves"] for g in extras),
        "advisory_units": sum(g["advisory_units"] for g in extras),
        "critical_high": sum(g["severity"]["CRITICAL"] + g["severity"]["HIGH"] for g in extras),
        "assessment": "needs_application_context",
    }
    if out.get("runtime_eol", {}).get("expired"):
        out["notes"].append("Runtime trong metadata đã hết hỗ trợ theo lịch cấu hình.")
    if extras:
        out["notes"].append("Các package ứng viên giảm footprint cần đối chiếu ứng dụng; chưa xác nhận có thể gỡ bỏ.")
    return out


# --------------------------------------------------------------------------- #
@session_entrypoint("normalize-image")
def main() -> int:
    ap = argparse.ArgumentParser(description="Chuẩn hóa JSON Trivy (gom source, tách kernel, severity, base image).")
    ap.add_argument("json_file", type=Path, help="JSON Trivy gốc, thường nằm trong results/image/<session>/raw/trivy/.")
    ap.add_argument("-o", "--output", type=Path, help="Ghi JSON chuẩn hóa, ví dụ results/image/<session>/normalized/<tên-input>.normalized.json; bỏ qua để chỉ in tóm tắt.")
    ap.add_argument("--top", type=int, default=15, help="Số source package in ra (mặc định 15).")
    ap.add_argument("--config", type=Path, default=DEFAULT_CONFIG, help="Config chuẩn hóa image riêng (JSON).")
    args = ap.parse_args()
    if args.output:
        record_inputs(args.json_file, args.config, args.json_file.with_suffix(".meta.json"))

    data = json.loads(args.json_file.read_text(encoding="utf-8"))
    scan = read_scan_metadata(args.json_file)
    res = normalize(data, config=load_config(args.config), scan_metadata=scan,
                    source=raw_source(args.json_file, scan))
    s = res["summary"]

    print(json.dumps(s, indent=2, ensure_ascii=False))
    print("\nTop source package (scope runtime):")
    for g in [g for g in res["groups"] if g["scope"] == "runtime"][: args.top]:
        sv = g["severity"]
        print(f"  {g['source_package']:<22} bin={len(g['binary_packages']):<3} advisory_units={g['advisory_units']:<4} "
              f"C/H/M/L/U={sv['CRITICAL']}/{sv['HIGH']}/{sv['MEDIUM']}/{sv['LOW']}/{sv['UNKNOWN']}  "
              f"fix->{g['fix_to_version'] or '-'}")
    if args.output:
        args.output = session_file(args.output)
        ensure_new_files(args.output)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nĐã ghi: {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
