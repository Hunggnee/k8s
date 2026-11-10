#!/usr/bin/env python3
"""
normalize_k8s.py - Chuẩn hóa output `trivy k8s --format json`.

Đầu vào : results/cluster/raw/trivy/trivy-k8s.json (JSON gốc, KHÔNG bị sửa)
          + report_module/config/triage_rules.yaml
Đầu ra mặc định: results/cluster/normalized/trivy-k8s.normalized.json, gồm
  - misconfigs       : gộp theo (resource, check, container); số dòng manifest KHÔNG nằm trong khóa
  - vulnerabilities  : gộp theo (resource, CVE, package, version); bỏ Target/đường dẫn binary
  - root_causes      : gộp theo (package, version) -> "nâng cái gì lên bao nhiêu" + resource bị ảnh hưởng
  - secrets          : chỉ metadata, KHÔNG có giá trị secret
  - nodes            : số check CIS đạt/lỗi từ NodeInfo, không cộng policy manifest Node
  - summary          : số liệu trước/sau khi gộp và theo nhãn xử lý (disposition)

Mỗi finding có `key` (đọc được) và `fingerprint` (hash ngắn) ổn định giữa các lần quét
để dùng cho diff/lịch sử. Mỗi finding có `disposition`, `rule`, `reason` lấy từ triage_rules.yaml.

Cách chạy:
  python3 report_module/normalize/normalize_k8s.py                                  # tự tìm results/cluster/raw/trivy/trivy-k8s.json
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
from collections import Counter, defaultdict
from datetime import date, datetime
from functools import cmp_to_key
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from report_module.common import read_scan_metadata
from report_module.image_cluster_comparison import cluster_units
from report_module.paths import CONFIG_DIR, RESULTS_DIR
from packaging.version import Version, InvalidVersion

SCHEMA_VERSION = 1
RULES_NAME = "triage_rules.yaml"
DEFAULT_RULES = CONFIG_DIR / RULES_NAME
DEFAULT_OUTPUT_DIR = RESULTS_DIR / "cluster" / "normalized"
DEFAULT_JSON_PATH = RESULTS_DIR / "cluster" / "raw" / "trivy" / "trivy-k8s.json"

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


def iter_results(report: dict[str, Any]):
    for resource in report.get("Resources") or []:
        if not isinstance(resource, dict):
            continue
        for result in resource.get("Results") or []:
            if isinstance(result, dict):
                yield resource, result


def load_trivy_k8s(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError(f"Không tìm thấy file JSON: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"JSON không hợp lệ: {path} ({exc})") from exc
    if not isinstance(data, dict) or "Resources" not in data:
        raise ValueError(f"Không phải output `trivy k8s` (thiếu 'Resources'): {path}")
    return data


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
            try:
                compiled[key] = re.compile(str(raw))
            except re.error as exc:
                raise RulesError(f"[{section}] luật '{rule_id}': regex '{key}' sai ({exc})") from exc
        elif key in BOOL_KEYS:
            if not isinstance(raw, bool):
                raise RulesError(f"[{section}] luật '{rule_id}': '{key}' phải là true/false")
            compiled[key] = raw
        else:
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
        if not rule_id:
            raise RulesError(f"[{section}] phần tử #{index} thiếu `id`")
        if rule_id in seen_ids:
            raise RulesError(f"id luật bị trùng: '{rule_id}'")
        seen_ids.add(rule_id)
        disposition = str(raw.get("disposition") or "").upper()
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

    settings = doc.get("settings") or {}
    system_ns = [str(x) for x in (settings.get("system_namespaces") or ["kube-system"])]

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
        for key, value in (values or {}).items():
            if key not in defaults[section]:
                raise RulesError(f"defaults.{section}.{key} không hợp lệ")
            if str(value).upper() not in DISPOSITIONS:
                raise RulesError(f"defaults.{section}.{key}: '{value}' không phải disposition hợp lệ")
            defaults[section][key] = str(value).upper()

    seen: set[str] = set()
    return {
        "path": str(path),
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
    for rule in rules:
        if rule["expires"] is not None and rule["expires"] < today:
            continue
        if _rule_matches(rule["match"], ctx):
            hits[rule["id"]] += 1
            return rule
    return None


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


def normalize_misconfigs(report: dict[str, Any], rules: dict[str, Any], today: date, hits: Counter) -> tuple[list[dict[str, Any]], int]:
    raw_count = 0
    buckets: dict[tuple[str, str, str], dict[str, Any]] = {}
    system_ns = set(rules["system_namespaces"])
    for resource, result in iter_results(report):
        for item in result.get("Misconfigurations") or []:
            if not isinstance(item, dict) or str(item.get("Status") or "FAIL").upper() != "FAIL":
                continue
            raw_count += 1
            owner = resource_owner(resource)
            check = str(item.get("ID") or item.get("AVDID") or "")
            message = str(item.get("Message") or "")
            container = _container_of(message)
            cause = item.get("CauseMetadata") if isinstance(item.get("CauseMetadata"), dict) else {}
            lines = _line_range(cause)
            bucket = buckets.get((owner, check, container))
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
                    "messages": [],
                    "lines": [],
                    "occurrences": 0,
                }
                buckets[(owner, check, container)] = bucket
            bucket["occurrences"] += 1
            if message and message not in bucket["messages"] and len(bucket["messages"]) < 5:
                bucket["messages"].append(message)
            if lines and lines not in bucket["lines"]:
                bucket["lines"].append(lines)
            bucket["severity"] = max_sev([bucket["severity"], norm_severity(item.get("Severity"))])

    rows: list[dict[str, Any]] = []
    for (owner, check, container), row in buckets.items():
        key = f"misconf|{owner}|{check}|{container}"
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
        rows.append(row)
    rows.sort(key=lambda r: (-SEVERITY_RANK[r["severity"]], r["check"], r["owner"], r["container"]))
    return rows, raw_count


def normalize_vulnerabilities(report: dict[str, Any], rules: dict[str, Any], today: date, hits: Counter) -> tuple[list[dict[str, Any]], int]:
    raw_count = 0
    buckets: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    system_ns = set(rules["system_namespaces"])
    for resource, result in iter_results(report):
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
        for vuln in result.get("Vulnerabilities") or []:
            if not isinstance(vuln, dict) or not vuln.get("VulnerabilityID"):
                continue
            raw_count += 1
            cve = str(vuln["VulnerabilityID"])
            pkg = str(vuln.get("PkgName") or "")
            installed = str(vuln.get("InstalledVersion") or "")
            bucket_key = (owner, cve, pkg, installed)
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
                    "occurrences": 0,
                }
                buckets[bucket_key] = bucket
            bucket["occurrences"] += 1
            if fixed and fixed not in bucket["fixed_versions"]:
                bucket["fixed_versions"].append(fixed)
            if target and target not in bucket["targets"]:
                bucket["targets"].append(target)
            bucket["severity"] = max_sev([bucket["severity"], norm_severity(vuln.get("Severity"))])

    rows: list[dict[str, Any]] = []
    for (owner, cve, pkg, installed), row in buckets.items():
        row["fixed_versions"].sort()
        row["fixed"] = ", ".join(row["fixed_versions"])
        row["fixable"] = bool(row["fixed_versions"])
        row["targets"].sort()
        row["binaries"] = len(row["targets"])
        key = f"vuln|{owner}|{cve}|{pkg}|{installed}"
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
                "disposition": disposition,
                "disposition_counts": dict(Counter(r["disposition"] for r in items)),
            }
        )
    out.sort(key=lambda r: (-SEVERITY_RANK[r["max_severity"]], -r["cve_count"], r["pkg"], r["installed"]))
    return out


def normalize_secrets(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Chỉ giữ metadata. Giá trị/đoạn khớp của secret KHÔNG được đưa vào."""
    rows: dict[str, dict[str, Any]] = {}
    for resource, result in iter_results(report):
        owner = resource_owner(resource)
        target = str(result.get("Target") or "")
        for item in result.get("Secrets") or []:
            if not isinstance(item, dict):
                continue
            rule_id = str(item.get("RuleID") or "")
            key = f"secret|{owner}|{target}|{rule_id}"
            row = rows.setdefault(
                key,
                {
                    "key": key, "fingerprint": fingerprint(key), "owner": owner, "target": target,
                    "rule_id": rule_id, "category": str(item.get("Category") or ""),
                    "title": str(item.get("Title") or ""), "severity": norm_severity(item.get("Severity")),
                    "occurrences": 0,
                },
            )
            row["occurrences"] += 1
    return sorted(rows.values(), key=lambda r: (-SEVERITY_RANK[r["severity"]], r["owner"], r["rule_id"]))


def collect_nodes(report: dict[str, Any]) -> list[dict[str, Any]]:
    nodes: dict[str, dict[str, int]] = {}
    for resource, result in iter_results(report):
        # Node là manifest API, NodeInfo mới là cấu hình host từ collector.
        # Không cộng các policy manifest đạt trên Node vào số check CIS host.
        if str(resource.get("Kind") or "") != "NodeInfo":
            continue
        summary = result.get("MisconfSummary")
        if not isinstance(summary, dict) or not {"Successes", "Failures"}.intersection(summary):
            continue  # Có NodeInfo nhưng thiếu số liệu không được tính là collector thành công.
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


def normalize(report: dict[str, Any], rules: dict[str, Any], today: date | None = None, source: str = "") -> dict[str, Any]:
    today = today or date.today()
    hits: Counter = Counter()
    misconfigs, raw_misconf = normalize_misconfigs(report, rules, today, hits)
    vulns, raw_vuln = normalize_vulnerabilities(report, rules, today, hits)
    root_causes = build_root_causes(vulns)
    secrets = normalize_secrets(report)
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
        "node_coverage": {"expected": expected_nodes, "collected": collected_nodes, "missing": missing_nodes},
        "misconfig_by_disposition": _disposition_table(misconfigs),
        "vulnerability_by_disposition": _disposition_table(vulns),
        "root_cause_by_disposition": dict(Counter(r["disposition"] for r in root_causes)),
    }
    return {
        "comparison_schema": "image-advisory-units/1",
        "comparison_units": cluster_units(report),
        "schema": SCHEMA_VERSION,
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "cluster": str(report.get("ClusterName") or ""),
        "source": source,
        "rules_file": rules["path"],
        "summary": summary,
        "nodes": nodes,
        "misconfigs": misconfigs,
        "vulnerabilities": vulns,
        "root_causes": root_causes,
        "secrets": secrets,
        "rule_hits": dict(hits),
        "unused_rules": unused,
        "warnings": warnings,
    }


# -----------------------------------------------------------------------------
# CLI
# -----------------------------------------------------------------------------


def _find_default_json() -> Path | None:
    return DEFAULT_JSON_PATH if DEFAULT_JSON_PATH.is_file() else None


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
    parser.add_argument("--json", type=Path, help="Đường dẫn trivy-k8s.json (mặc định: results/cluster/raw/trivy/trivy-k8s.json)")
    parser.add_argument("--rules", type=Path, default=DEFAULT_RULES, help="File luật YAML (mặc định: report_module/config/triage_rules.yaml)")
    parser.add_argument("--output", type=Path, help="File JSON chuẩn hóa (mặc định: <project>/results/cluster/normalized/<tên-input>.normalized.json)")
    parser.add_argument("--today", help="Ngày giả định YYYY-MM-DD (để thử luật hết hạn)")
    parser.add_argument("--validate", action="store_true", help="Chỉ kiểm tra file luật rồi thoát")
    parser.add_argument("--quiet", action="store_true", help="Không in bảng tóm tắt")
    return parser.parse_args()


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

    data = normalize(report, rules, today=today, source=json_path.name)
    data["scan"] = read_scan_metadata(json_path)
    coverage = data["scan"].get("coverage") or {}
    if data["scan"].get("verification") == "matched" and coverage.get("status") != "complete":
        data["warnings"].append("Scanner báo coverage " + str(coverage.get("status", "unknown")) + ": " + ", ".join(coverage.get("missing_nodes") or []))
    data["source_sha256"] = hashlib.sha256(json_path.read_bytes()).hexdigest()
    data["rules_sha256"] = hashlib.sha256(args.rules.read_bytes()).hexdigest()
    output = args.output or DEFAULT_OUTPUT_DIR / (json_path.stem + ".normalized.json")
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
