#!/usr/bin/env python3
"""
normalize_k8s.py - Chuẩn hóa output `trivy k8s --format json`.

Đầu vào : results/k8s/<session>/raw/trivy-k8s.json (JSON gốc, KHÔNG bị sửa)
          + report_module/config/triage_rules.yaml
Đầu ra mặc định: results/k8s/<session>/normalized/trivy-k8s.normalized.json, gồm
  - misconfigs       : owner/check/container/scope/target/message, giữ evidence từng dòng
  - vulnerabilities  : owner/target/container/class/type/advisory/package/version;
                       thiếu container thì giữ ranh giới Results, không đoán phạm vi
  - root_causes      : gộp theo (package, version) -> "nâng cái gì lên bao nhiêu" + resource bị ảnh hưởng
  - secrets          : chỉ metadata, KHÔNG có giá trị secret
  - nodes            : số check CIS đạt/lỗi từ NodeInfo, không cộng policy manifest Node
  - summary          : số liệu trước/sau khi gộp và theo nhãn xử lý (disposition)

Mỗi finding có `key` (đọc được) và `fingerprint` (hash ngắn) ổn định giữa các lần quét
để dùng cho diff/lịch sử. Mỗi finding có `disposition`, `rule`, `reason` lấy từ triage_rules.yaml.

Cách chạy:
  python3 report_module/normalize/normalize_k8s.py                                  # tự tìm results/k8s/<session>/raw/trivy-k8s.json
  python3 report_module/normalize/normalize_k8s.py --json trivy-k8s.json --output normalized.json
  python3 report_module/normalize/normalize_k8s.py --validate                       # chỉ kiểm tra file luật

Dùng như thư viện:
  from report_module.normalize import normalize_k8s as nk
  data = nk.normalize(nk.load_trivy_k8s(path), nk.load_rules(rules_path))
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from collections import Counter, defaultdict
from datetime import date, datetime
from functools import cmp_to_key
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from report_module.sessions import (
    session_entrypoint,
    result_path,
    output_file as session_file,
    latest_result_dir,
    ensure_new_files,
    record_inputs,
)
from report_module.common import read_scan_metadata, processing_run_id
from report_module.provenance import raw_reference, raw_source, validate_k8s_payload
from report_module.contracts import mapping, strings, misconfiguration_id
from report_module.privacy import sanitized, secret_values
from report_module.image_cluster_comparison import cluster_units
from report_module.paths import CONFIG_DIR
from packaging.version import Version, InvalidVersion

SCHEMA_VERSION = 1
RULES_NAME = "triage_rules.yaml"
DEFAULT_RULES = CONFIG_DIR / RULES_NAME

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}

DISPOSITIONS = ("ACTIONABLE", "UPGRADE", "BY_DESIGN", "NO_FIX", "NOT_APPLICABLE", "REVIEW")
# Khi gộp nhiều finding thành một nguyên nhân gốc, lấy nhãn "đáng chú ý" nhất.
DISPOSITION_PRIORITY = ("ACTIONABLE", "UPGRADE", "REVIEW", "NO_FIX", "BY_DESIGN", "NOT_APPLICABLE")

WORKLOAD_KINDS = {
    "Pod", "Deployment", "DaemonSet", "StatefulSet", "ReplicaSet",
    "ReplicationController", "Job", "CronJob",
}
RBAC_KINDS = {"ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding", "ServiceAccount"}
NODE_KINDS = {"Node", "NodeInfo"}

# Trường được phép dùng trong `match` của luật.
MISCONF_MATCH_KEYS = {
    "check", "kind", "namespace", "name", "name_regex", "group", "severity",
    "container", "message_regex", "system_namespace",
}
VULN_MATCH_KEYS = {
    "cve", "pkg", "pkg_regex", "pkg_type", "resource_kind", "namespace", "name",
    "name_regex", "severity", "status", "fixable", "system_namespace",
}
REGEX_FIELD = {"name_regex": "name", "pkg_regex": "pkg", "message_regex": "message"}
BOOL_KEYS = {"fixable", "system_namespace"}
UPPER_KEYS = {"severity"}
LOWER_KEYS = {"status"}


class RulesError(ValueError):
    """File luật sai định dạng."""


# -----------------------------------------------------------------------------
# Tiện ích
# -----------------------------------------------------------------------------


def norm_severity(value: Any) -> str:
    sev = str(value or "UNKNOWN").upper()
    return sev if sev in SEVERITY_RANK else "UNKNOWN"


def max_sev(values) -> str:
    best = "UNKNOWN"
    for v in values:
        if SEVERITY_RANK[v] > SEVERITY_RANK[best]:
            best = v
    return best


def fingerprint(key: str) -> str:
    return hashlib.sha1(key.encode("utf-8")).hexdigest()[:12]


def kind_group(kind: str) -> str:
    if kind in WORKLOAD_KINDS:
        return "Workload"
    if kind in RBAC_KINDS:
        return "RBAC"
    if kind in NODE_KINDS:
        return "Node"
    return "Khác"


def resource_owner(resource: dict[str, Any]) -> str:
    kind = str(resource.get("Kind") or "?")
    name = str(resource.get("Name") or "?")
    ns = str(resource.get("Namespace") or "")
    return f"{kind}/{ns}/{name}" if ns else f"{kind}/{name}"


def iter_results(report: dict[str, Any], *, with_indexes=False):
    for resource_index, resource in enumerate(report.get("Resources") or []):
        for result_index, result in enumerate(resource.get("Results") or []):
            yield (resource, result, resource_index, result_index) if with_indexes else (resource, result)


def load_trivy_k8s(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError(f"Không tìm thấy file JSON: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"JSON không hợp lệ: {path} ({exc})") from exc
    if not isinstance(data, dict) or "Resources" not in data:
        raise ValueError(f"Không phải output `trivy k8s` (thiếu 'Resources'): {path}")
    return validate_k8s_payload(data)


# -----------------------------------------------------------------------------
# So sánh version (chọn "bản vá cần nâng tới")
# -----------------------------------------------------------------------------


def _dpkg_order(c: str) -> int:
    if c == "":
        return 0
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _dpkg_verrevcmp(a: str, b: str) -> int:
    i = j = 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        while (i < la and not a[i].isdigit()) or (j < lb and not b[j].isdigit()):
            ac = _dpkg_order(a[i] if i < la else "")
            bc = _dpkg_order(b[j] if j < lb else "")
            if ac != bc:
                return -1 if ac < bc else 1
            i += 1
            j += 1
        while i < la and a[i] == "0":
            i += 1
        while j < lb and b[j] == "0":
            j += 1
        first_diff = 0
        while i < la and j < lb and a[i].isdigit() and b[j].isdigit():
            if not first_diff:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < la and a[i].isdigit():
            return 1
        if j < lb and b[j].isdigit():
            return -1
        if first_diff:
            return -1 if first_diff < 0 else 1
    return 0


def _dpkg_split(version: str) -> tuple[int, str, str]:
    epoch = 0
    if ":" in version:
        head, rest = version.split(":", 1)
        if head.isdigit():
            epoch, version = int(head), rest
    if "-" in version:
        upstream, revision = version.rsplit("-", 1)
    else:
        upstream, revision = version, ""
    return epoch, upstream, revision


def dpkg_compare(a: str, b: str) -> int:
    ea, ua, ra = _dpkg_split(a)
    eb, ub, rb = _dpkg_split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _dpkg_verrevcmp(ua, ub) or _dpkg_verrevcmp(ra, rb)


def _natural_key(version: str) -> tuple:
    version = re.sub(r"^v(?=\d)", "", version).split("+", 1)[0]
    return tuple((1, int(t)) if t.isdigit() else (0, t) for t in re.findall(r"\d+|[A-Za-z]+", version))


def _branch(version: str) -> tuple[str, ...]:
    return tuple(re.findall(r"\d+", version)[:2])


def summarize_fix(fixed_values: list[str], pkg_kind: str, os_type: str, installed: str) -> dict[str, Any]:
    """Tổng hợp mốc vá tham khảo; không suy ra affected ranges từ FixedVersion.

    Mỗi chuỗi FixedVersion là một ràng buộc; các mốc phân cách bằng dấu phẩy
    là lựa chọn thay thế. Chỉ giữ nhánh đang cài khi MỌI ràng buộc có mốc ổn
    định trên nhánh đó. Nếu không, chọn mốc ổn định cao nhất của tất cả nhánh.
    Không tự đề xuất prerelease, downgrade hoặc so sánh định dạng không biết.
    """
    versions = sorted({v.strip() for v in fixed_values if v and v.strip()})
    base = {"versions": versions, "to": "", "display": "", "review": False}
    if not versions:
        return base

    def review(reason: str) -> dict[str, Any]:
        return {**base, "display": f"Cần đánh giá: {reason}", "review": True}

    clauses = [sorted({t.strip() for t in value.split(",") if t.strip()}) for value in versions]
    if any(not clause for clause in clauses):
        return review("FixedVersion không có mốc phiên bản hợp lệ")
    if pkg_kind == "python-pkg":
        try:
            parsed = [[(Version(t), t) for t in c] for c in clauses]
            stable = [[(v, t) for v, t in c if not v.is_prerelease and not v.is_devrelease] for c in parsed]
            if any(not c for c in stable):
                return review("có finding chỉ ghi phiên bản Python thử nghiệm")
            current = Version(installed)
            branch = current.release[:2]
            same = [[(v, t) for v, t in c if v.release[:2] == branch and v.epoch == current.epoch] for c in stable]
            chosen = max((min(c) for c in same)) if all(same) else max(pair for c in stable for pair in c)
            if chosen[0] <= current:
                return review("bản đang cài không thấp hơn mốc vá; kiểm tra advisory")
            best = chosen[1]
        except InvalidVersion:
            return review("định dạng phiên bản Python chưa được nhận diện")
    elif pkg_kind == "OS" and os_type in {"debian", "ubuntu"}:
        # Debian epoch/revision/~ phải so bằng quy tắc dpkg, không dùng semver.
        best = max((min(c, key=cmp_to_key(dpkg_compare)) for c in clauses), key=cmp_to_key(dpkg_compare))
        if installed and dpkg_compare(best, installed) <= 0:
            return review("bản đang cài không thấp hơn mốc vá; kiểm tra advisory")
    else:
        # Chỉ so các mốc ổn định có dạng đã biết. Giữ nguyên mọi chuỗi gốc
        # trong versions để người đọc kiểm tra các mốc prerelease/pseudo-version.
        pattern = r"v?\d+\.\d+\.\d+(?:-r\d+)?(?:\+[0-9A-Za-z.-]+)?"
        stable_clauses = [[t for t in c if re.fullmatch(pattern, t)] for c in clauses]
        if any(not c for c in stable_clauses):
            return review("có finding chỉ ghi mốc prerelease hoặc định dạng chưa hỗ trợ")
        branch_clauses = [[t for t in c if installed and _branch(t) == _branch(installed)] for c in stable_clauses]
        if all(branch_clauses):
            # Chọn mức vá cao nhất cần thiết trên nhánh đang cài.
            best = max((min(c, key=_natural_key) for c in branch_clauses), key=_natural_key)
        else:
            best = max((t for c in stable_clauses for t in c), key=_natural_key)
        if re.fullmatch(pattern, installed) and _natural_key(best) <= _natural_key(installed):
            return review("bản đang cài không thấp hơn mốc vá; kiểm tra advisory")
    display = best if len(versions) == 1 else f"{len(versions)} mốc, cao nhất {best}"
    return {**base, "to": best, "display": display}


# -----------------------------------------------------------------------------
# Luật triage
# -----------------------------------------------------------------------------


def _as_list(value: Any) -> list[Any]:
    return list(value) if isinstance(value, (list, tuple, set)) else [value]


def _compile_match(rule_id: str, match: Any, allowed: set[str], section: str) -> dict[str, Any]:
    if not isinstance(match, dict) or not match:
        raise RulesError(f"[{section}] luật '{rule_id}': `match` phải là object không rỗng")
    compiled: dict[str, Any] = {}
    for key, raw in match.items():
        if key not in allowed:
            raise RulesError(
                f"[{section}] luật '{rule_id}': điều kiện '{key}' không hợp lệ. Cho phép: {', '.join(sorted(allowed))}"
            )
        if key in REGEX_FIELD:
            if not isinstance(raw, str) or not raw:
                raise RulesError('Điều kiện regex phải là string không rỗng')
            try:
                compiled[key] = re.compile(str(raw))
            except re.error as exc:
                raise RulesError(f"[{section}] luật '{rule_id}': regex '{key}' sai ({exc})") from exc
        elif key in BOOL_KEYS:
            if not isinstance(raw, bool):
                raise RulesError(f"[{section}] luật '{rule_id}': '{key}' phải là true/false")
            compiled[key] = raw
        else:
            if not _as_list(raw) or not all(isinstance(value, str) for value in _as_list(raw)):
                raise RulesError('Điều kiện match phải là string hoặc array string không rỗng')
            values = [str(v) for v in _as_list(raw)]
            if key in UPPER_KEYS:
                values = [v.upper() for v in values]
            if key in LOWER_KEYS:
                values = [v.lower() for v in values]
            compiled[key] = values
    return compiled


def _compile_rules(raw_rules: Any, allowed: set[str], section: str, seen_ids: set[str]) -> list[dict[str, Any]]:
    if raw_rules is None:
        return []
    if not isinstance(raw_rules, list):
        raise RulesError(f"`{section}` phải là danh sách")
    out: list[dict[str, Any]] = []
    for index, raw in enumerate(raw_rules, start=1):
        if not isinstance(raw, dict):
            raise RulesError(f"[{section}] phần tử #{index} phải là object")
        rule_id = str(raw.get("id") or "").strip()
        if not isinstance(raw.get('id'), str) or not rule_id:
            raise RulesError(f"[{section}] phần tử #{index} thiếu `id`")
        if rule_id in seen_ids:
            raise RulesError(f"id luật bị trùng: '{rule_id}'")
        seen_ids.add(rule_id)
        disposition = str(raw.get("disposition") or "").upper()
        if not isinstance(raw.get('reason'), str) or not raw['reason'].strip():
            raise RulesError('Luật cần reason string không rỗng')
        if disposition not in DISPOSITIONS:
            raise RulesError(f"[{section}] luật '{rule_id}': disposition '{disposition}' không hợp lệ ({', '.join(DISPOSITIONS)})")
        expires = raw.get("expires")
        if expires is not None and not isinstance(expires, date):
            try:
                expires = datetime.strptime(str(expires), "%Y-%m-%d").date()
            except ValueError as exc:
                raise RulesError(f"[{section}] luật '{rule_id}': expires phải dạng YYYY-MM-DD") from exc
        if isinstance(expires, datetime):
            expires = expires.date()
        out.append(
            {
                "id": rule_id,
                "match": _compile_match(rule_id, raw.get("match"), allowed, section),
                "disposition": disposition,
                "reason": " ".join(str(raw.get("reason") or "").split()),
                "expires": expires,
            }
        )
    return out


def load_rules(path: Path) -> dict[str, Any]:
    try:
        import yaml  # type: ignore
    except ImportError as exc:  # pragma: no cover
        raise SystemExit("Thiếu PyYAML. Cài bằng: pip install pyyaml") from exc
    if not path.is_file():
        raise FileNotFoundError(f"Không tìm thấy file luật: {path}")
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise RulesError(f"YAML không hợp lệ: {path} ({exc})") from exc
    if not isinstance(doc, dict):
        raise RulesError("File luật phải có root là object")

    if type(doc.get('version')) is not int or doc['version'] != 1:
        raise RulesError('File luật cần version integer=1')
    for key in ('settings', 'defaults'):
        if key in doc and not isinstance(doc[key], dict):
            raise RulesError(key + ' phải là object')

    settings = doc.get("settings") or {}
    system_ns = settings.get('system_namespaces', ['kube-system'])
    if not isinstance(system_ns, list) or not all(isinstance(x, str) and x for x in system_ns):
        raise RulesError('settings.system_namespaces phải là array string')

    defaults = {
        "misconfig": {
            "system_namespace": "REVIEW", "cluster_scoped": "REVIEW",
            "user_namespace": "ACTIONABLE", "node": "ACTIONABLE",
        },
        "vulnerability": {"no_fix": "NO_FIX", "fixable_system": "UPGRADE", "fixable_user": "ACTIONABLE"},
    }
    for section, values in (doc.get("defaults") or {}).items():
        if section not in defaults:
            raise RulesError(f"defaults.{section} không hợp lệ (misconfig|vulnerability)")
        if not isinstance(values, dict):
            raise RulesError('defaults.' + section + ' phải là object')
        for key, value in (values or {}).items():
            if key not in defaults[section]:
                raise RulesError(f"defaults.{section}.{key} không hợp lệ")
            if str(value).upper() not in DISPOSITIONS:
                raise RulesError(f"defaults.{section}.{key}: '{value}' không phải disposition hợp lệ")
            defaults[section][key] = str(value).upper()

    seen: set[str] = set()
    return {
        "path": str(path),
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "snapshot": path.read_text(encoding='utf-8'),
        "system_namespaces": system_ns,
        "defaults": defaults,
        "misconfig": _compile_rules(doc.get("misconfig_rules"), MISCONF_MATCH_KEYS, "misconfig_rules", seen),
        "vulnerability": _compile_rules(doc.get("vulnerability_rules"), VULN_MATCH_KEYS, "vulnerability_rules", seen),
    }


def _rule_matches(match: dict[str, Any], ctx: dict[str, Any]) -> bool:
    for key, want in match.items():
        if key in REGEX_FIELD:
            if not want.search(str(ctx.get(REGEX_FIELD[key]) or "")):
                return False
        elif key in BOOL_KEYS:
            if bool(ctx.get(key)) != want:
                return False
        else:
            have = str(ctx.get(key) if ctx.get(key) is not None else "")
            if key in UPPER_KEYS:
                have = have.upper()
            if key in LOWER_KEYS:
                have = have.lower()
            if have not in want:
                return False
    return True


def _apply_rules(rules: list[dict[str, Any]], ctx: dict[str, Any], today: date, hits: Counter) -> dict[str, Any] | None:
    matched = [rule for rule in rules if not (rule['expires'] is not None and rule['expires'] < today)
               and _rule_matches(rule['match'], ctx)]
    if matched:
        hits[matched[0]['id']] += 1
        return {**matched[0], 'matched_rule_ids': [rule['id'] for rule in matched]}
    return None


def classification_evidence(row, rule):
    """A name/namespace match establishes a rule decision, never actual safety."""
    row['classification_status'] = ('needs_verification' if row['disposition'] in ('BY_DESIGN', 'NOT_APPLICABLE')
                                    else 'rule_based')
    row['matched_rules'] = rule.get('matched_rule_ids', []) if rule else []
    row['rule_expires'] = rule['expires'].isoformat() if rule and rule.get('expires') else None


# -----------------------------------------------------------------------------
# Chuẩn hóa
# -----------------------------------------------------------------------------

_CONTAINER_RES = (
    re.compile(r"[Cc]ontainer ['\"]([^'\"]+)['\"]"),
    re.compile(r"^container (\S+) (?:of|in) ", re.I),
)


def _container_of(message: str) -> str:
    for pattern in _CONTAINER_RES:
        found = pattern.search(message)
        if found:
            return found.group(1)
    return ""


def _line_range(cause: dict[str, Any]) -> str:
    start, end = cause.get("StartLine"), cause.get("EndLine")
    if start is None:
        return ""
    return str(start) if end in (None, start) else f"{start}-{end}"


def normalize_misconfigs(report: dict[str, Any], rules: dict[str, Any], today: date, hits: Counter, *, source=None) -> tuple[list[dict[str, Any]], int]:
    raw_count = 0
    buckets: dict[tuple[str, str, str], dict[str, Any]] = {}
    system_ns = set(rules["system_namespaces"])
    for resource, result, resource_index, result_index in iter_results(report, with_indexes=True):
        for finding_index, item in enumerate(result.get("Misconfigurations") or []):
            if not isinstance(item, dict) or str(item.get("Status") or "FAIL").upper() != "FAIL":
                continue
            raw_count += 1
            owner = resource_owner(resource)
            check = misconfiguration_id(item)
            message = str(item.get("Message") or "")
            container = _container_of(message)
            cause = item.get("CauseMetadata") if isinstance(item.get("CauseMetadata"), dict) else {}
            lines = _line_range(cause)
            container = (result.get('ContainerName') or result.get('Container')
                         or cause.get('Container') or container)
            scope = 'container' if container or re.search(r'\bcontainer\b', message, re.I) else 'pod' if re.search(r'\bpod\b', message, re.I) else 'resource'
            target = str(result.get('Target') or '')
            bucket_key = (owner, check, container, scope, target, ' '.join(message.split()))
            bucket = buckets.get(bucket_key)
            if bucket is None:
                kind = str(resource.get("Kind") or "")
                bucket = {
                    "check": check,
                    "title": str(item.get("Title") or ""),
                    "severity": norm_severity(item.get("Severity")),
                    "resolution": str(item.get("Resolution") or ""),
                    "url": str(item.get("PrimaryURL") or ""),
                    "owner": owner,
                    "kind": kind,
                    "namespace": str(resource.get("Namespace") or ""),
                    "name": str(resource.get("Name") or ""),
                    "group": kind_group(kind),
                    "container": container,
                    "scope": scope, "target": target,
                    "messages": [],
                    "lines": [],
                    "occurrences": 0, "raw_refs": [], "evidence": [], "severity_sources": [],
                }
                buckets[bucket_key] = bucket
            bucket["occurrences"] += 1
            bucket["raw_refs"].append(raw_reference(source, "Resources", resource_index, "Results", result_index,
                                                    "Misconfigurations", finding_index))
            bucket['evidence'].append({'raw_ref': bucket['raw_refs'][-1], 'target': target, 'container': container,
                                       'message': message, 'severity': norm_severity(item.get('Severity')),
                                       'severity_source': item.get('SeveritySource'), 'cause': cause})
            severity_source = item.get('SeveritySource')
            if severity_source and severity_source not in bucket['severity_sources']:
                bucket['severity_sources'].append(severity_source)
            if message and message not in bucket["messages"]:
                bucket["messages"].append(message)
            if lines and lines not in bucket["lines"]:
                bucket["lines"].append(lines)
            bucket["severity"] = max_sev([bucket["severity"], norm_severity(item.get("Severity"))])

    rows: list[dict[str, Any]] = []
    for bucket_key, row in buckets.items():
        owner, check, container = bucket_key[:3]
        key = 'misconf|' + json.dumps(bucket_key, ensure_ascii=False, separators=(',', ':'))
        row["key"] = key
        row["fingerprint"] = fingerprint(key)
        row["lines"].sort(key=lambda s: [int(x) for x in re.findall(r"\d+", s)])
        is_system = row["namespace"] in system_ns
        # Resource cấp cluster (ClusterRole, ClusterRoleBinding...) không có namespace nên không thể là "của người dùng"
        # chỉ vì thiếu namespace: nhiều cái do addon tạo (flannel...). Node (NodeInfo) có nhánh mặc định riêng.
        is_cluster_scoped = not row["namespace"] and row["group"] != "Node"
        ctx = {
            "check": check, "kind": row["kind"], "namespace": row["namespace"], "name": row["name"],
            "group": row["group"], "severity": row["severity"], "container": container,
            "message": " | ".join(row["messages"]), "system_namespace": is_system,
        }
        rule = _apply_rules(rules["misconfig"], ctx, today, hits)
        if rule is not None:
            row.update(disposition=rule["disposition"], rule=rule["id"], reason=rule["reason"])
        else:
            d = rules["defaults"]["misconfig"]
            if row["group"] == "Node":
                disp, why = d["node"], "Mặc định: check CIS của node."
            elif is_system:
                disp, why = d["system_namespace"], "Mặc định: thành phần trong namespace hệ thống, chưa có luật."
            elif is_cluster_scoped:
                disp, why = d["cluster_scoped"], "Mặc định: resource cấp cluster (không thuộc namespace), chưa có luật."
            else:
                disp, why = d["user_namespace"], "Mặc định: tài nguyên của người dùng."
            row.update(disposition=disp, rule="default", reason=why)
        classification_evidence(row, rule)
        rows.append(row)
    rows.sort(key=lambda r: (-SEVERITY_RANK[r["severity"]], r["check"], r["owner"], r["container"]))
    return rows, raw_count


def normalize_vulnerabilities(report: dict[str, Any], rules: dict[str, Any], today: date, hits: Counter, *, source=None) -> tuple[list[dict[str, Any]], int]:
    raw_count = 0
    buckets: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    system_ns = set(rules["system_namespaces"])
    for resource, result, resource_index, result_index in iter_results(report, with_indexes=True):
        cls = str(result.get("Class") or "")
        rtype = str(result.get("Type") or "")
        if cls == "os-pkgs":
            pkg_kind = "OS"
        elif rtype == "kubernetes":
            pkg_kind = "k8s-component"
        else:
            pkg_kind = rtype or cls or "app"
        owner = resource_owner(resource)
        target = str(result.get("Target") or "")
        container = str(result.get('ContainerName') or result.get('Container') or resource.get('ContainerName') or resource.get('Container') or '')
        for finding_index, vuln in enumerate(result.get("Vulnerabilities") or []):
            if not isinstance(vuln, dict) or not vuln.get("VulnerabilityID"):
                continue
            raw_count += 1
            cve = str(vuln["VulnerabilityID"])
            pkg = str(vuln.get("PkgName") or "")
            installed = str(vuln.get("InstalledVersion") or "")
            # Different targets/containers/package ecosystems are independent
            # affected locations. If target/container is absent, do not invent it.
            unknown_scope = f'{resource_index}:{result_index}' if not container else ''
            unknown_version = str(finding_index) if not installed else ''
            bucket_key = (owner, target, container, cls, rtype, cve, pkg, installed, unknown_scope, unknown_version)
            bucket = buckets.get(bucket_key)
            fixed = str(vuln.get("FixedVersion") or "").strip()
            if bucket is None:
                bucket = {
                    "cve": cve,
                    "severity": norm_severity(vuln.get("Severity")),
                    "pkg": pkg,
                    "installed": installed,
                    "fixed_versions": [],
                    "status": str(vuln.get("Status") or "unknown"),
                    "title": str(vuln.get("Title") or vuln.get("Description") or "")[:300],
                    "url": str(vuln.get("PrimaryURL") or ""),
                    "owner": owner,
                    "resource_kind": str(resource.get("Kind") or ""),
                    "namespace": str(resource.get("Namespace") or ""),
                    "name": str(resource.get("Name") or ""),
                    "pkg_kind": pkg_kind,
                    "pkg_type": rtype,
                    "targets": [],
                    "container": container, "target": target,
                    "result_scope": unknown_scope,
                    "occurrences": 0, "raw_refs": [], "evidence": [], "severity_sources": [], "statuses": [],
                }
                buckets[bucket_key] = bucket
            bucket["occurrences"] += 1
            bucket["raw_refs"].append(raw_reference(source, "Resources", resource_index, "Results", result_index,
                                                    "Vulnerabilities", finding_index))
            bucket['evidence'].append({'raw_ref': bucket['raw_refs'][-1], 'owner': owner, 'target': target,
                'container': container, 'package': pkg, 'installed': installed, 'fixed': fixed,
                'pkg_path': vuln.get('PkgPath'), 'file_path': vuln.get('FilePath'),
                'severity': norm_severity(vuln.get('Severity')), 'severity_source': vuln.get('SeveritySource'),
                'status': vuln.get('Status'), 'cvss': vuln.get('CVSS'), 'data_source': vuln.get('DataSource')})
            for field, value in (('severity_sources', vuln.get('SeveritySource')), ('statuses', vuln.get('Status'))):
                if value and value not in bucket[field]:
                    bucket[field].append(value)
            if fixed and fixed not in bucket["fixed_versions"]:
                bucket["fixed_versions"].append(fixed)
            if target and target not in bucket["targets"]:
                bucket["targets"].append(target)
            bucket["severity"] = max_sev([bucket["severity"], norm_severity(vuln.get("Severity"))])

    rows: list[dict[str, Any]] = []
    for bucket_key, row in buckets.items():
        owner, cve, pkg, installed = row['owner'], row['cve'], row['pkg'], row['installed']
        if len(row['statuses']) > 1:
            row['status'] = 'mixed'
        row["fixed_versions"].sort()
        row["fixed"] = ", ".join(row["fixed_versions"])
        row["fixable"] = bool(row["fixed_versions"])
        row['partially_fixable'] = row['fixable'] and any(not item['fixed'] for item in row['evidence'])
        row["targets"].sort()
        row["binaries"] = len(row["targets"])
        key = 'vuln|' + json.dumps(bucket_key, ensure_ascii=False, separators=(',', ':'))
        row["key"] = key
        row["fingerprint"] = fingerprint(key)
        is_system = row["namespace"] in system_ns or row["resource_kind"] in {"ControlPlaneComponents", "NodeComponents"}
        ctx = {
            "cve": cve, "pkg": pkg, "pkg_type": row["pkg_kind"], "resource_kind": row["resource_kind"],
            "namespace": row["namespace"], "name": row["name"], "severity": row["severity"],
            "status": row["status"], "fixable": row["fixable"], "system_namespace": is_system,
        }
        rule = _apply_rules(rules["vulnerability"], ctx, today, hits)
        if rule is not None:
            row.update(disposition=rule["disposition"], rule=rule["id"], reason=rule["reason"])
        else:
            d = rules["defaults"]["vulnerability"]
            if not row["fixable"]:
                disp, why = d["no_fix"], f"Mặc định: chưa có bản vá (trạng thái: {row['status']})."
            elif is_system:
                disp, why = d["fixable_system"], "Mặc định: có bản vá, thuộc thành phần hệ thống; xử lý bằng nâng version."
            else:
                disp, why = d["fixable_user"], "Mặc định: có bản vá, thuộc workload người dùng."
            row.update(disposition=disp, rule="default", reason=why)
        classification_evidence(row, rule)
        rows.append(row)
    rows.sort(key=lambda r: (-SEVERITY_RANK[r["severity"]], r["pkg"], r["cve"], r["owner"]))
    return rows, raw_count


def build_root_causes(vulns: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Gộp theo (loại, package, version cài đặt, type): mỗi dòng là MỘT thứ cần nâng."""
    buckets: dict[tuple[str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in vulns:
        buckets[(row["pkg_kind"], row["pkg"], row["installed"], row["pkg_type"])].append(row)

    out: list[dict[str, Any]] = []
    for (pkg_kind, pkg, installed, pkg_type), items in buckets.items():
        cve_sev: dict[str, str] = {}
        for row in items:
            cve_sev[row["cve"]] = max_sev([cve_sev.get(row["cve"], "UNKNOWN"), row["severity"]])
        sev_counts = Counter(cve_sev.values())
        fixable_cves = {r["cve"] for r in items if r["fixable"]}
        fix = summarize_fix([v for r in items for v in r["fixed_versions"]], pkg_kind, pkg_type, installed)
        present = {r["disposition"] for r in items}
        disposition = next((d for d in DISPOSITION_PRIORITY if d in present), "REVIEW")
        key = f"rc|{pkg_kind}|{pkg}|{installed}|{pkg_type}"
        out.append(
            {
                "key": key,
                "fingerprint": fingerprint(key),
                "pkg": pkg,
                "installed": installed,
                "pkg_kind": pkg_kind,
                "pkg_type": pkg_type,
                "cve_count": len(cve_sev),
                "severity_counts": {s: sev_counts.get(s, 0) for s in SEVERITY_ORDER},
                "max_severity": max_sev(cve_sev.values()),
                "fixable_cve_count": len(fixable_cves),
                "fix_to": fix["to"],
                "fix_versions": fix["versions"],
                "fix_display": fix["display"],
                "fix_requires_review": fix["review"],
                "owners": sorted({r["owner"] for r in items}),
                "raw_refs": [ref for row in items for ref in row.get("raw_refs", [])],
                "disposition": disposition,
                "disposition_counts": dict(Counter(r["disposition"] for r in items)),
            }
        )
    out.sort(key=lambda r: (-SEVERITY_RANK[r["max_severity"]], -r["cve_count"], r["pkg"], r["installed"]))
    return out


def normalize_secrets(report: dict[str, Any], *, source=None) -> list[dict[str, Any]]:
    """Chỉ giữ metadata. Giá trị/đoạn khớp của secret KHÔNG được đưa vào."""
    rows: dict[str, dict[str, Any]] = {}
    for resource, result, resource_index, result_index in iter_results(report, with_indexes=True):
        owner = resource_owner(resource)
        target = str(result.get("Target") or "")
        for finding_index, item in enumerate(result.get("Secrets") or []):
            if not isinstance(item, dict):
                continue
            rule_id = str(item.get("RuleID") or "")
            key = 'secret|' + json.dumps([owner, target, rule_id, item.get('StartLine'), item.get('EndLine')], separators=(',', ':'))
            row = rows.setdefault(
                key,
                {
                    "key": key, "fingerprint": fingerprint(key), "owner": owner, "target": target,
                    "rule_id": rule_id, "category": str(item.get("Category") or ""),
                    "title": str(item.get("Title") or ""), "severity": norm_severity(item.get("Severity")),
                    "start": item.get('StartLine'), "end": item.get('EndLine'),
                    "occurrences": 0, "raw_refs": [],
                },
            )
            row["occurrences"] += 1
            row['severity'] = max_sev([row['severity'], norm_severity(item.get('Severity'))])
            row["raw_refs"].append(raw_reference(source, "Resources", resource_index, "Results", result_index,
                                                 "Secrets", finding_index))
    return sorted(rows.values(), key=lambda r: (-SEVERITY_RANK[r["severity"]], r["owner"], r["rule_id"]))


def collect_nodes(report: dict[str, Any]) -> list[dict[str, Any]]:
    nodes: dict[str, dict[str, int]] = {}
    for resource, result in iter_results(report):
        # Node là manifest API, NodeInfo mới là cấu hình host từ collector.
        # Không cộng các policy manifest đạt trên Node vào số check CIS host.
        if str(resource.get("Kind") or "") != "NodeInfo":
            continue
        summary = result.get("MisconfSummary")
        if not isinstance(summary, dict) or not {"Successes", "Failures"}.issubset(summary):
            continue  # Có NodeInfo nhưng thiếu số liệu không được tính là collector thành công.
        if summary['Successes'] + summary['Failures'] == 0:
            continue
        name = str(resource.get("Name") or "?")
        entry = nodes.setdefault(name, {"passed": 0, "failed": 0})
        entry["passed"] += int(summary.get("Successes") or 0)
        entry["failed"] += int(summary.get("Failures") or 0)
    return [{"name": n, **v} for n, v in sorted(nodes.items())]


def _disposition_table(rows: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    table = {d: {s: 0 for s in SEVERITY_ORDER} for d in DISPOSITIONS}
    for row in rows:
        table[row["disposition"]][row["severity"]] += 1
    return {d: {**v, "TOTAL": sum(v.values())} for d, v in table.items()}


def normalize(report: dict[str, Any], rules: dict[str, Any], today: date | None = None, source: str = "", *, raw_source_info=None) -> dict[str, Any]:
    started = time.monotonic()
    validate_k8s_payload(report)
    today = today or date.today()
    hits: Counter = Counter()
    misconfigs, raw_misconf = normalize_misconfigs(report, rules, today, hits, source=raw_source_info)
    vulns, raw_vuln = normalize_vulnerabilities(report, rules, today, hits, source=raw_source_info)
    root_causes = build_root_causes(vulns)
    secrets = normalize_secrets(report, source=raw_source_info)
    nodes = collect_nodes(report)

    warnings: list[str] = []
    expected_nodes = sorted({str(r.get("Name")) for r in report.get("Resources") or []
                             if r.get("Kind") == "Node" and r.get("Name")})
    collected_nodes = sorted({n["name"] for n in nodes})
    missing_nodes = sorted(set(expected_nodes) - set(collected_nodes))
    if missing_nodes:
        warnings.append("Thiếu dữ liệu CIS NodeInfo từ collector: " + ", ".join(missing_nodes))
    for root in root_causes:
        if root["fix_requires_review"]:
            warnings.append(f"{root['pkg']} {root['installed']}: {root['fix_display']}")
    all_rules = rules["misconfig"] + rules["vulnerability"]
    for rule in all_rules:
        if rule["expires"] is not None and rule["expires"] < today:
            warnings.append(f"Luật '{rule['id']}' đã hết hạn ({rule['expires']}), không còn được áp dụng.")
    unused = [r["id"] for r in all_rules if hits[r["id"]] == 0 and not (r["expires"] and r["expires"] < today)]

    unique_cves = {v["cve"] for v in vulns}
    summary = {
        "raw_misconfig_fail": raw_misconf,
        "misconfig_after_dedupe": len(misconfigs),
        "raw_vulnerability_entries": raw_vuln,
        "vulnerability_after_dedupe": len(vulns),
        "unique_advisory_ids": len(unique_cves),
        "unique_cve_ids": sum(bool(re.fullmatch(r"CVE-\d{4}-\d+", value)) for value in unique_cves),
        "unique_non_cve_ids": sum(not bool(re.fullmatch(r"CVE-\d{4}-\d+", value)) for value in unique_cves),
        "unique_cves": len(unique_cves),  # legacy advisory count; kept for schema-1 consumers

        "root_causes": len(root_causes),
        "root_causes_fixable_high_critical": sum(
            1 for r in root_causes
            if r["fixable_cve_count"] and (r["severity_counts"]["CRITICAL"] or r["severity_counts"]["HIGH"])
        ),
        "secrets": len(secrets),
        "node_coverage": {"status": 'partial' if missing_nodes else 'reported' if collected_nodes else 'unknown',
                          "expected": expected_nodes, "collected": collected_nodes, "missing": missing_nodes},
        "misconfig_by_disposition": _disposition_table(misconfigs),
        "vulnerability_by_disposition": _disposition_table(vulns),
        "root_cause_by_disposition": dict(Counter(r["disposition"] for r in root_causes)),
    }
    if not collected_nodes:
        warnings.append('Không có NodeInfo hợp lệ: chưa kiểm chứng cấu hình host, không coi là 0 lỗi node.')
    if any(row['classification_status'] == 'needs_verification' for row in misconfigs + vulns):
        warnings.append('BY_DESIGN/NOT_APPLICABLE là nhãn theo giả định luật, chưa xác minh cấu hình/RBAC thực tế; không xác nhận an toàn/false positive.')
    return sanitized({
        "comparison_schema": "image-advisory-units/1",
        "comparison_units": cluster_units(report, source=raw_source_info),
        "schema": SCHEMA_VERSION,
        "normalization_version": 2,
        "run_id": (raw_source_info or {}).get('run_id'),
        "processing_run_id": processing_run_id(),
        "processing_duration_seconds": round(time.monotonic() - started, 6),
        "source_file": (raw_source_info or {}).get('file'),
        "resource_inventory": [{'kind': r.get('Kind'), 'namespace': r.get('Namespace'), 'name': r.get('Name'),
                                'targets': sorted({str(x.get('Target') or '') for x in r.get('Results') or []})}
                               for r in report.get('Resources') or []],
        "dedupe_contract": {'vulnerability': ['owner', 'target', 'container', 'class', 'type', 'advisory', 'package', 'version'],
                            'misconfiguration': ['owner', 'check', 'container', 'scope', 'target', 'message']},
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "cluster": str(report.get("ClusterName") or ""),
        "source": source,
        "rules_file": rules["path"],
        "rules_sha256": rules.get('sha256'), "rules_snapshot": rules.get('snapshot'), "triage_assessed_on": today.isoformat(),
        "summary": summary,
        "nodes": nodes,
        "misconfigs": misconfigs,
        "vulnerabilities": vulns,
        "root_causes": root_causes,
        "secrets": secrets,
        "rule_hits": dict(hits),
        "unused_rules": unused,
        "warnings": warnings,
    }, secret_values(report))


# -----------------------------------------------------------------------------
# CLI
# -----------------------------------------------------------------------------


def _find_default_json() -> Path | None:
    path = latest_result_dir("k8s", "raw") / "trivy-k8s.json"
    return path if path.is_file() else None


def _print_summary(data: dict[str, Any]) -> None:
    s = data["summary"]
    print(f"Cluster        : {data['cluster']}")
    print(f"Misconfig      : {s['raw_misconfig_fail']} -> {s['misconfig_after_dedupe']} sau gộp trùng")
    print(
        f"Vulnerability  : {s['raw_vulnerability_entries']} -> {s['vulnerability_after_dedupe']} sau gộp trùng "
        f"({s['unique_advisory_ids']} advisory ID; {s['unique_cve_ids']} CVE)"
    )
    print(
        f"Nguyên nhân gốc: {s['root_causes']} (package, version), "
        f"{s['root_causes_fixable_high_critical']} có bản vá ở mức HIGH/CRITICAL"
    )
    print(f"Secrets        : {s['secrets']}")
    for title, table in (("Misconfig", s["misconfig_by_disposition"]), ("Vulnerability", s["vulnerability_by_disposition"])):
        print(f"\n{title} theo nhãn xử lý:")
        print(f"  {'Nhãn':<15}{'CRIT':>6}{'HIGH':>6}{'MED':>6}{'LOW':>6}{'UNK':>6}{'Tổng':>7}")
        for disp in DISPOSITIONS:
            v = table[disp]
            print(
                f"  {disp:<15}{v['CRITICAL']:>6}{v['HIGH']:>6}{v['MEDIUM']:>6}{v['LOW']:>6}{v['UNKNOWN']:>6}{v['TOTAL']:>7}"
            )
    if data["unused_rules"]:
        print(f"\nLuật chưa khớp finding nào: {', '.join(data['unused_rules'])}")
    for warning in data["warnings"]:
        print(f"CẢNH BÁO: {warning}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Chuẩn hóa output trivy k8s (gộp trùng, khóa ổn định, gắn nhãn xử lý).")
    parser.add_argument("--json", type=Path, help="Đường dẫn trivy-k8s.json (mặc định: results/k8s/<session>/raw/trivy-k8s.json)")
    parser.add_argument("--rules", type=Path, default=DEFAULT_RULES, help="File luật YAML (mặc định: report_module/config/triage_rules.yaml)")
    parser.add_argument("--output", type=Path, help="File JSON chuẩn hóa (mặc định: <project>/results/k8s/<session>/normalized/<tên-input>.normalized.json)")
    parser.add_argument("--today", help="Ngày giả định YYYY-MM-DD (để thử luật hết hạn)")
    parser.add_argument("--validate", action="store_true", help="Chỉ kiểm tra file luật rồi thoát")
    parser.add_argument("--quiet", action="store_true", help="Không in bảng tóm tắt")
    return parser.parse_args()


@session_entrypoint("normalize-trivy-k8s")
def main() -> int:
    args = parse_args()
    try:
        rules = load_rules(args.rules)
    except (FileNotFoundError, RulesError) as exc:
        print(f"Lỗi file luật: {exc}", file=sys.stderr)
        return 2
    if args.validate:
        count = len(rules["misconfig"]) + len(rules["vulnerability"])
        print(f"File luật hợp lệ: {args.rules} ({count} luật)")
        return 0

    json_path = args.json or _find_default_json()
    if json_path is None:
        print("Không tìm thấy trivy-k8s.json; chỉ định bằng --json.", file=sys.stderr)
        return 2
    try:
        report = load_trivy_k8s(json_path)
        today = datetime.strptime(args.today, "%Y-%m-%d").date() if args.today else None
    except (FileNotFoundError, ValueError) as exc:
        print(f"Lỗi: {exc}", file=sys.stderr)
        return 2

    scan = read_scan_metadata(json_path)
    data = normalize(report, rules, today=today, source=json_path.name,
                     raw_source_info=raw_source(json_path, scan))
    data["scan"] = scan
    coverage = data["scan"].get("coverage") or {}
    if data["scan"].get("verification") == "matched" and coverage.get("status") != "complete":
        data["warnings"].append("Scanner báo coverage " + str(coverage.get("status", "unknown")) + ": " + ", ".join(coverage.get("missing_nodes") or []))
    data["source_sha256"] = hashlib.sha256(json_path.read_bytes()).hexdigest()
    data["rules_sha256"] = hashlib.sha256(args.rules.read_bytes()).hexdigest()
    record_inputs(json_path, args.rules, json_path.with_suffix(".meta.json"))
    output = session_file(args.output) if args.output else result_path("k8s", "normalized", json_path.stem + ".normalized.json")
    ensure_new_files(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    tmp = output.with_suffix(output.suffix + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    tmp.replace(output)  # ghi nguyên tử: cron/đọc đồng thời không thấy file dở dang
    if not args.quiet:
        _print_summary(data)
        print(f"\nĐã ghi: {output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
