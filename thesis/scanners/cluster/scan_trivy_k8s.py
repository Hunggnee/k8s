#!/usr/bin/env python3
"""
scan_trivy_k8s.py

Quét toàn bộ Kubernetes cluster (context kubectl hiện tại) bằng `trivy k8s` và
lưu JSON thô vào results/cluster/raw/trivy/.

Cách dùng (không cần tham số):
    python3 scanners/cluster/scan_trivy_k8s.py
        -> results/cluster/raw/trivy/trivy-k8s.json

Tương đương lệnh:
    trivy k8s --report all --tolerations node-role.kubernetes.io/control-plane=:NoSchedule \
        --timeout 10m --format json --output results/cluster/raw/trivy/trivy-k8s.json \
        "$(kubectl config current-context)"

File JSON là output NGUYÊN BẢN của Trivy, là input của bước chuẩn hóa:
    python3 report_module/normalize/normalize_k8s.py
        -> results/cluster/normalized/trivy-k8s.normalized.json
rồi file đã chuẩn hóa mới là input của:
    python3 report_module/generators/report_k8s.py
(scripts/run_k8s.sh chạy lần lượt cả ba bước)

Thiết kế:
    - Quét có finding bảo mật KHÔNG phải là lỗi (exit 0). Exit 1 chỉ khi việc quét
      thất bại (thiếu trivy/kubectl, không có context, timeout, output không hợp lệ).
    - Ghi file an toàn: Trivy ghi ra file tạm rồi mới đổi tên; quét lỗi thì file
      JSON cũ (nếu có) không bị đụng tới.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from report_module.paths import PROJECT_ROOT
from report_module.common import atomic_json, atomic_text, new_run_id, now_iso, sha256, version_snapshot

OUTPUT_NAME = "trivy-k8s.json"
TRIVY_TIMEOUT = "10m"      # --timeout truyền cho Trivy
DEFAULT_TIMEOUT = 1500     # giây; chặn treo ở mức tiến trình (lớn hơn TRIVY_TIMEOUT)


def find_project_root() -> Path:
    """Thư mục gốc được quản lý bởi report_module.paths."""
    return PROJECT_ROOT


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Quét Kubernetes cluster (context hiện tại) bằng Trivy, lưu JSON vào results/cluster/raw/trivy/."
    )
    parser.add_argument(
        "--result-dir",
        type=Path,
        default=None,
        help="Thư mục lưu JSON (mặc định: <project>/results/cluster/raw/trivy).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        metavar="FILE",
        help=f"Đường dẫn file JSON cụ thể (mặc định: <result-dir>/{OUTPUT_NAME}).",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help=f"Thời gian tối đa cho cả lần quét, tính bằng giây (mặc định: {DEFAULT_TIMEOUT}).",
    )
    args = parser.parse_args()

    if args.output is not None and args.result_dir is not None:
        parser.error("--output không dùng cùng --result-dir.")
    if args.timeout < 1:
        parser.error("--timeout phải >= 1.")
    return args


def tail(text: str, lines: int = 15) -> str:
    return "\n".join(text.strip().splitlines()[-lines:])


def diagnostic_tail(text: str) -> str:
    lines = text.splitlines()
    warnings = [line for line in lines if re.search(r"\b(?:WARN|ERROR|FATAL)\b", line)]
    informative = [line for line in lines if re.search(r"\bINFO\b", line)]
    chosen = warnings[-15:] or informative[-5:] or lines[-5:]
    return "\n".join(line[:2000] for line in chosen)


def fail(message: str, detail: str = "") -> int:
    print(f"[ERROR] {message}", file=sys.stderr)
    if detail:
        print(detail, file=sys.stderr)
    return 1


def current_context() -> tuple[str | None, str]:
    """Trả về (context, thông báo lỗi). Context None nghĩa là không lấy được."""
    try:
        proc = subprocess.run(
            ["kubectl", "config", "current-context"],
            text=True,
            capture_output=True,
            check=False,
            timeout=30,
        )
    except subprocess.TimeoutExpired:
        return None, "`kubectl config current-context` quá thời gian 30s."
    context = proc.stdout.strip()
    if proc.returncode != 0 or not context:
        return None, tail(proc.stderr) or "kubectl chưa có current-context."
    return context, ""


def summarize(data: dict[str, Any]) -> tuple[Counter, Counter, int]:
    """Đếm (misconfiguration theo severity, vulnerability theo severity, số secret)."""
    misconf: Counter = Counter()
    vulns: Counter = Counter()
    secrets = 0
    for resource in data.get("Resources") or []:
        if not isinstance(resource, dict):
            continue
        for result in resource.get("Results") or []:
            if not isinstance(result, dict):
                continue
            for item in result.get("Misconfigurations") or []:
                if isinstance(item, dict) and str(item.get("Status") or "FAIL").upper() == "FAIL":
                    misconf[str(item.get("Severity") or "UNKNOWN").upper()] += 1
            for item in result.get("Vulnerabilities") or []:
                if isinstance(item, dict):
                    vulns[str(item.get("Severity") or "UNKNOWN").upper()] += 1
            secrets += len(result.get("Secrets") or [])
    return misconf, vulns, secrets


class ScanFailure(RuntimeError):
    pass


def validate_payload(data):
    if not isinstance(data, dict) or not isinstance(data.get("Resources"), list):
        raise ValueError("Resources phải là array")
    for resource in data["Resources"]:
        if not isinstance(resource, dict) or not isinstance(resource.get("Results", []), list):
            raise ValueError("Resource/Results không đúng cấu trúc")
        for result in resource.get("Results") or []:
            if not isinstance(result, dict):
                raise ValueError("Result phải là object")
            for key in ("Packages", "Vulnerabilities", "Misconfigurations", "Secrets"):
                value = result.get(key)
                if value is not None and (not isinstance(value, list) or not all(isinstance(v, dict) for v in value)):
                    raise ValueError(key + " phải là array object")
    return data


def collector_nodes(data):
    return sorted({r["Name"] for r in data["Resources"] if r.get("Kind") == "NodeInfo" and isinstance(r.get("Name"), str)
                   and any(isinstance(x.get("MisconfSummary"), dict)
                           and {"Successes", "Failures"}.intersection(x["MisconfSummary"])
                           for x in r.get("Results") or [])})


def main() -> int:
    args = parse_args()
    output = args.output or (args.result_dir or find_project_root() / "results/cluster/raw/trivy") / OUTPUT_NAME
    output = output.expanduser().resolve()
    run_id = new_run_id()
    temporary = output.with_name(output.name + "." + run_id + ".tmp")
    meta_path = output.with_suffix(".meta.json")
    log_path = output.with_suffix(".scan.log")
    meta = {"schema": "cluster-scan-metadata/1", "run_id": run_id, "started_at": now_iso(),
            "status": "error", "raw_output_updated": False, "output_path": str(output),
            "log_path": str(log_path), "scanner_exit_code": None, "wrapper_exit_code": 1,
            "coverage": {"status": "unknown"}, "stdout": "", "stderr": ""}
    code = 1
    try:
        output.parent.mkdir(parents=True, exist_ok=True)
        for tool in ("trivy", "kubectl"):
            if shutil.which(tool) is None:
                raise ScanFailure("Không tìm thấy " + tool + " trong PATH")
        context, error = current_context()
        if context is None:
            raise ScanFailure("Không lấy được context: " + error)
        meta.update(context=context, executable=shutil.which("trivy"),
                    tool_before=version_snapshot(["trivy", "version", "--format", "json"]))
        expected = None
        snapshot = subprocess.run(["kubectl", "--context", context, "get", "nodes", "-o", "json", "--request-timeout=15s"],
                                  text=True, capture_output=True, timeout=30, check=False)
        try:
            if snapshot.returncode == 0:
                expected = sorted(n["metadata"]["name"] for n in json.loads(snapshot.stdout)["items"])
        except (ValueError, KeyError, TypeError):
            pass
        meta["node_inventory"] = {"expected": expected, "exit_code": snapshot.returncode,
                                  "diagnostics": snapshot.stderr}
        command = ["trivy", "k8s", "--report", "all", "--tolerations",
                   "node-role.kubernetes.io/control-plane=:NoSchedule", "--timeout", TRIVY_TIMEOUT,
                   "--format", "json", "--output", str(temporary), context]
        meta["command"] = command
        print(f"[trivy k8s] Context={context}; run_id={run_id}; output={output}", flush=True)
        proc = subprocess.Popen(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            stdout, stderr = proc.communicate(timeout=args.timeout)
        except subprocess.TimeoutExpired:
            proc.send_signal(signal.SIGINT)
            try:
                stdout, stderr = proc.communicate(timeout=60)
            except subprocess.TimeoutExpired:
                proc.kill()
                stdout, stderr = proc.communicate()
            meta.update(stdout=stdout, stderr=stderr, scanner_exit_code=proc.returncode, error_type="timeout")
            raise ScanFailure(f"Quá thời gian {args.timeout}s; kiểm tra Job/Pod trong trivy-temp nếu còn sót")
        meta.update(stdout=stdout, stderr=stderr, scanner_exit_code=proc.returncode)
        if proc.returncode != 0:
            raise ScanFailure("Trivy trả exit code " + str(proc.returncode))
        data = validate_payload(json.loads(temporary.read_text(encoding="utf-8")))
        collected = collector_nodes(data)
        missing = sorted(set(expected or []) - set(collected))
        meta["coverage"] = {"status": "unknown" if not expected else "partial" if missing else "complete",
                            "expected_nodes": expected, "collected_nodes": collected, "missing_nodes": missing}
        meta["payload_valid"] = True
        meta["output_sha256"] = sha256(temporary)
        os.replace(temporary, output)
        mis, vuln, secrets = summarize(data)
        meta.update(status="success", raw_output_updated=True,
                    summary={"resources": len(data["Resources"]), "misconfig": dict(mis),
                             "vulnerabilities": dict(vuln), "secrets": secrets})
        code = 0
        print(f"Misconfig={sum(mis.values())}; vulnerability={sum(vuln.values())}; secret={secrets}")
        print("Coverage=" + meta["coverage"]["status"] + "; metadata=" + str(meta_path))
    except (OSError, ValueError, subprocess.SubprocessError, ScanFailure) as exc:
        meta.update(error_type=meta.get("error_type") or type(exc).__name__, error_message=str(exc))
        fail(str(exc))
    finally:
        if meta.get("executable"):
            meta["tool_after"] = version_snapshot(["trivy", "version", "--format", "json"])
        meta.update(finished_at=now_iso(), wrapper_exit_code=code)
        try:
            temporary.unlink(missing_ok=True)
            atomic_text(log_path, "STDOUT\n" + meta["stdout"] + "\nSTDERR\n" + meta["stderr"])
            atomic_json(meta_path, meta)
        except OSError as exc:
            fail("Không ghi được diagnostics: " + str(exc))
            code = 1
    if meta["stderr"]:
        print("[Trivy diagnostics] " + diagnostic_tail(meta["stderr"]) + "\nLog đầy đủ: " + str(log_path), file=sys.stderr)
    if meta["coverage"]["status"] != "complete":
        print("[WARN] Coverage chưa đầy đủ/xác minh; xem metadata.", file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
