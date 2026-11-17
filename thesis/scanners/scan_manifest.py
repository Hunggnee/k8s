#!/usr/bin/env python3
"""
scan_manifest.py

Quét Kubernetes Manifest bằng:
  1. kubesec        - công cụ chính theo thiết kế Chương 2
  2. Trivy config   - kiểm tra misconfiguration/IaC
  3. Trivy fs       - quét secret (--scanners secret)

Đầu vào mặc định:
    ~/thesis/manifests/

Đầu ra:
    ~/thesis/results/manifest/<session>/raw/kubesec/manifest-kubesec.json
    ~/thesis/results/manifest/<session>/raw/trivy/manifest-trivy.json
    ~/thesis/results/manifest/<session>/raw/trivy/manifest-trivy-secret.json

Thiết kế:
    - Không deploy manifest lên Kubernetes.
    - Không sinh HTML/PDF.
    - Chỉ thực hiện scan và lưu output JSON nguyên bản/có cấu trúc.
    - "Có finding bảo mật" KHÔNG phải lỗi của scanner:
        * kubesec trả exit code 2 khi điểm thấp -> vẫn là scan thành công.
    - Có thể được gọi độc lập hoặc được điều phối bởi scripts/run_manifest.sh.
"""

from __future__ import annotations

import argparse
import json
import hashlib
import math
import os
import tempfile
import time
from functools import lru_cache
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from report_module.sessions import (
    session_entrypoint,
    result_path,
    output_directory as session_dir,
    ensure_new_files,
    record_inputs,
)
from report_module.paths import PROJECT_ROOT
from report_module.provenance import trivy_results
from report_module.common import new_run_id, version_snapshot, diagnostics_incomplete
from report_module.contracts import validate_manifest_documents

# kubesec trả exit code này khi manifest bị chấm điểm dưới ngưỡng
# (tức là có finding), không phải khi scanner bị lỗi.
KUBESEC_FINDING_EXIT_CODE = 2


def utc_now() -> str:
    """Thời điểm quét theo UTC, ISO-8601."""
    return datetime.now(timezone.utc).isoformat()


def find_project_root() -> Path:
    """Thư mục gốc được quản lý bởi report_module.paths."""
    return PROJECT_ROOT


def parse_args() -> argparse.Namespace:
    root = find_project_root()

    parser = argparse.ArgumentParser(
        description="Scan Kubernetes Manifest bằng kubesec và Trivy."
    )

    parser.add_argument(
        "manifest",
        nargs="?",
        type=Path,
        help="Manifest YAML/YML cụ thể cần quét. Bỏ qua để quét toàn bộ thư mục manifests/.",
    )

    parser.add_argument(
        "--manifest-dir",
        type=Path,
        default=root / "manifests",
        help="Thư mục chứa file .yaml/.yml khi không chỉ định manifest cụ thể.",
    )

    parser.add_argument(
        "--result-dir",
        type=Path,
        default=None,
        help="Thư mục JSON thô, chứa kubesec/ và trivy/ (mặc định: <project>/results/manifest/<session>/raw).",
    )

    parser.add_argument(
        "--kubesec-only",
        action="store_true",
        help="Chỉ chạy kubesec.",
    )

    parser.add_argument(
        "--trivy-only",
        action="store_true",
        help="Chỉ chạy Trivy (config + secret).",
    )

    parser.add_argument(
        "--no-secret",
        action="store_true",
        help="Bỏ qua bước trivy fs --scanners secret.",
    )

    parser.add_argument(
        "--timeout", type=positive_timeout, default=300.0,
        help="Timeout mỗi tiến trình scanner, tính bằng giây (mặc định: 300).",
    )
    return parser.parse_args()


def check_tool(tool: str) -> bool:
    return shutil.which(tool) is not None


def positive_timeout(value: str) -> float:
    try:
        seconds = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Timeout phải là số dương hữu hạn.") from exc
    if not math.isfinite(seconds) or seconds <= 0:
        raise argparse.ArgumentTypeError("Timeout phải là số dương hữu hạn.")
    return seconds


def discover_manifests(manifest_dir: Path) -> list[Path]:
    # Giữ phạm vi cũ: chỉ YAML/YML trực tiếp, không đệ quy.
    files = list(manifest_dir.glob("*.yaml"))
    files.extend(manifest_dir.glob("*.yml"))
    return sorted({p for p in files if p.is_file()})


def run_command(
    command: list[str], *, cwd: Path | None = None, timeout: float = 300.0,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command, cwd=cwd, text=True, encoding="utf-8", errors="replace",
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=timeout,
    )


def execute(command: list[str], timeout: float) -> dict[str, Any]:
    """Lưu cả lỗi khởi chạy/timeout; không làm mất kết quả các tác vụ khác."""
    started_at = utc_now()
    started = time.monotonic()
    result: dict[str, Any] = {"command": command, "cwd": str(Path.cwd()),
                              "started_at": started_at, "timeout_seconds": timeout}
    try:
        proc = run_command(command, timeout=timeout)
        result.update(exit_code=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)
    except subprocess.TimeoutExpired as exc:
        def as_text(value: Any) -> str:
            return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else (value or "")
        result.update(exit_code=None, stdout=as_text(exc.stdout), stderr=as_text(exc.stderr),
                      error_type="timeout", error_message=f"Vượt timeout {timeout:g} giây.")
    except OSError as exc:
        result.update(exit_code=None, stdout="", stderr="",
                      error_type="execution_error", error_message=str(exc))
    result.update(finished_at=utc_now(), duration_seconds=round(time.monotonic() - started, 6))
    return result


@lru_cache(maxsize=None)
def tool_metadata(tool: str) -> dict[str, Any]:
    executable = shutil.which(tool)
    info: dict[str, Any] = {"name": tool, "executable": executable}
    if executable:
        command = [tool, "version"] if tool == "kubesec" else [tool, "--version"]
        proc = execute(command, 10.0)
        info["version"] = (proc["stdout"] or proc["stderr"]).strip()
        info["version_exit_code"] = proc["exit_code"]
        if proc.get("error_type"):
            info["version_error"] = proc["error_type"]
    return info


def input_inventory(files: list[Path], base: Path) -> list[dict[str, Any]]:
    inventory = []
    for path in files:
        try:
            relative = str(path.relative_to(base))
        except ValueError:
            relative = str(path)
        item: dict[str, Any] = {"path": str(path), "relative_path": relative}
        try:
            item["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError as exc:
            item["read_error"] = str(exc)
        inventory.append(item)
    return inventory


def reproducibility(tool: str, target: Path) -> dict[str, Any]:
    """Chỉ lưu cấu hình chọn lọc; không dump môi trường hoặc secret."""
    metadata: dict[str, Any] = {
        "tool": tool_metadata(tool), "cwd": str(Path.cwd()),
        "input_snapshot": "before_scan",
        "policy_note": "Không cố định policy/cache; kết quả có thể khác khi policy thay đổi.",
    }
    if tool == "trivy":
        metadata['database_snapshot'] = version_snapshot(['trivy', 'version', '--format', 'json'])
        safe_names = ("TRIVY_SEVERITY", "TRIVY_EXIT_CODE", "TRIVY_SKIP_FILES",
                      "TRIVY_SKIP_DIRS", "TRIVY_SCANNERS")
        metadata["environment"] = {key: os.environ[key] for key in safe_names if key in os.environ}
        configs = [Path.cwd() / "trivy.yaml", Path.cwd() / ".trivyignore",
                   Path.cwd() / ".trivyignore.yaml"]
        for key in ("TRIVY_CONFIG", "TRIVY_IGNOREFILE", "TRIVY_SECRET_CONFIG"):
            if os.environ.get(key):
                configs.append(Path(os.environ[key]).expanduser().resolve())
        metadata["configuration_files"] = input_inventory(
            sorted({p for p in configs if p.is_file()}), Path.cwd(),
        )
        metadata["configuration_note"] = (
            "Danh sách cấu hình tham khảo, không phải toàn bộ cấu hình hiệu lực; "
            "không suy ra policy version từ phiên bản executable."
        )
    return metadata


def write_json_atomic(output_file: Path, document: dict[str, Any]) -> None:
    """Chỉ thay output sau khi JSON mới đã ghi xong; không xóa output cũ trước."""
    content = json.dumps(document, indent=2, ensure_ascii=False)
    output_file.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=output_file.parent,
            prefix=f".{output_file.name}.", suffix=".tmp", delete=False,
        ) as handle:
            temporary = Path(handle.name)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, output_file)
    except OSError as exc:
        # Giữ file tạm để điều tra; không tự xóa dữ liệu khi gặp lỗi.
        raise OSError(f"Không ghi được {output_file}; file tạm: {temporary}: {exc}") from exc


def kubesec_scan_is_valid(scan: Any) -> bool:
    valid = isinstance(scan, list) and bool(scan) and all(
        isinstance(item, dict) and item.get("valid") is True
        and isinstance(item.get("object"), str) and bool(item["object"])
        and isinstance(item.get("scoring"), dict)
        and all(isinstance(group, list) and all(isinstance(x, dict) for x in group)
                for group in item["scoring"].values())
        for item in scan
    )
    if valid:
        try:
            validate_manifest_documents({'results': [{'scan': scan}]}, {}, {})
        except ValueError:
            return False
    return valid


def trivy_result_is_valid(result: Any) -> bool:
    # Missing/null Results are valid; malformed collections are never a clean scan.
    if not isinstance(result, dict) or type(result.get("SchemaVersion")) is not int:
        return False
    try:
        return all(isinstance(item.get("Target"), str) for item in trivy_results(result))
    except ValueError:
        return False


def attach_payload(record: dict[str, Any], execution: dict[str, Any], field: str) -> None:
    record.update({k: v for k, v in execution.items() if k != "stdout"})
    stdout = execution["stdout"]
    if stdout.strip():
        try:
            record[field] = json.loads(stdout)
        except json.JSONDecodeError:
            record[field + "_raw"] = stdout
    record["detected_at"] = execution["finished_at"]


def classify(record: dict[str, Any], tool: str) -> bool:
    """status tương thích reporter; error_type giải thích nguyên nhân cụ thể."""
    valid = (kubesec_scan_is_valid(record.get("scan")) if tool == "kubesec"
             else trivy_result_is_valid(record.get("trivy_result")))
    accepted = (0, KUBESEC_FINDING_EXIT_CODE) if tool == "kubesec" else (0,)
    if not record.get("error_type"):
        if tool == "kubesec" and isinstance(record.get("scan"), list) and any(
            isinstance(x, dict) and x.get("valid") is False for x in record["scan"]
        ):
            record["error_type"] = "invalid_manifest"
        elif record.get("exit_code") not in accepted:
            record["error_type"] = "execution_error"
        elif not valid:
            record["error_type"] = "invalid_output"
    ok = not record.get("error_type")
    partial = ok and diagnostics_incomplete(record.get('stderr'))
    record['diagnostics_incomplete'] = partial
    record["execution_status"] = 'partial' if partial else "success" if ok else "error"
    record["status"] = ('partial' if partial else "success_with_findings" if ok and tool == "kubesec"
                        and record["exit_code"] == KUBESEC_FINDING_EXIT_CODE
                        else "success" if ok else "error")
    record["payload_valid"] = valid
    return ok and not partial


def scan_with_kubesec(
    manifest_files: list[Path], output_file: Path, *, timeout: float = 300.0,
) -> bool:
    print("\n[1/3] Quét Kubernetes Manifest bằng kubesec")
    base = manifest_files[0].parent if manifest_files else Path.cwd()
    document: dict[str, Any] = {
        "source_tool": "kubesec", "scan_type": "kubernetes_manifest", "run_id": new_run_id(),
        "target_directory": str(base), "manifest_count": len(manifest_files),
        "expected_files": input_inventory(manifest_files, base),
        "metadata": reproducibility("kubesec", base), "results": [],
    }
    failed = False
    for manifest in manifest_files:
        print(f"  [kubesec] {manifest.name}")
        record: dict[str, Any] = {
            "source_tool": "kubesec", "target_object": manifest.name,
            "target_path": str(manifest),
        }
        attach_payload(record, execute(["kubesec", "scan", str(manifest)], timeout), "scan")
        ok = classify(record, "kubesec")
        failed = failed or not ok
        if ok:
            counts = {group: sum(len(item["scoring"].get(group, [])) for item in record["scan"])
                      for group in ("critical", "advise", "passed")}
            record["security_summary"] = counts
        else:
            print(f"    [WARN/ERROR] {record.get('error_type') or 'partial diagnostics'} (exit code: {record['exit_code']})")
        document["results"].append(record)
        document.update(detected_at=utc_now(), status="error" if failed else "success",
                        completed_count=len(document["results"]),
                        complete=len(document["results"]) == len(manifest_files))
        document['successful_count'] = sum(r['execution_status'] == 'success' for r in document['results'])
        document['partial_count'] = sum(r['execution_status'] == 'partial' for r in document['results'])
        document['failed_count'] = sum(r['execution_status'] == 'error' for r in document['results'])
        document['execution_status'] = ('partial' if document['partial_count'] or (document['failed_count'] and document['successful_count']) else 'error' if failed else 'success')
        document['status'] = document['execution_status']
        # Checkpoint sau từng file: lỗi file sau không làm mất bằng chứng file trước.
        write_json_atomic(output_file, document)
    print(f"  -> Output: {output_file}")
    return not failed


def trivy_coverage(
    target: Path, expected: list[Path], result: Any, *, secret: bool,
) -> dict[str, Any]:
    base = target.parent if target.is_file() else target
    expected_names = {str(p.relative_to(base)) for p in expected}
    entries = result.get("Results") or [] if isinstance(result, dict) else []
    reported = set()
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict) or not isinstance(entry.get("Target"), str):
            continue
        name = entry["Target"]
        path = Path(name)
        if path.is_absolute():
            try:
                name = str(path.relative_to(base))
            except ValueError:
                pass
        reported.add(name)
    return {
        "expected_manifest_files": sorted(expected_names),
        "reported_targets": sorted(reported),
        "expected_without_target_evidence": sorted(expected_names - reported),
        "additional_reported_targets": sorted(reported - expected_names),
        "note": ("Secret Results thường chỉ chứa file có finding; vắng target không chứng minh bỏ sót."
                 if secret else "Vắng target cần xác minh; không tự kết luận đã quét sạch hoặc bỏ sót."),
    }


def scan_trivy(
    target: Path, output_file: Path, *, secret: bool,
    timeout: float, manifest_files: list[Path] | None,
) -> bool:
    print("\n[3/3] Quét secret bằng Trivy" if secret else "\n[2/3] Quét Trivy config")
    files = manifest_files if manifest_files is not None else (
        [target] if target.is_file() else discover_manifests(target))
    base = target.parent if target.is_file() else target
    if target.is_dir():
        # Trivy traverses directories recursively; inventory must describe that
        # real scope, while Kubesec retains its direct YAML file list.
        files = sorted(p for p in target.rglob('*') if p.is_file() and not p.is_symlink()
                       and (secret or p.suffix.lower() in ('.yaml', '.yml')))
    document: dict[str, Any] = {
        "source_tool": "trivy", "run_id": new_run_id(),
        "scan_type": "kubernetes_manifest_secret" if secret else "kubernetes_manifest",
        "target_object": target.name, "target_path": str(target),
        "expected_files": input_inventory(files, base),
        "metadata": reproducibility("trivy", target),
    }
    # Giữ nguyên lệnh và target của cả chế độ single/all.
    command = (["trivy", "fs", "--scanners", "secret", "--format", "json", str(target)]
               if secret else ["trivy", "config", "--format", "json", str(target)])
    attach_payload(document, execute(command, timeout), "trivy_result")
    document['metadata']['database_after'] = version_snapshot(['trivy', 'version', '--format', 'json'])
    ok = classify(document, "trivy")
    if ok:
        field = "Secrets" if secret else "Misconfigurations"
        findings = [f for item in document["trivy_result"].get("Results") or []
                    for f in item.get(field) or []]
        counts: dict[str, int] = {}
        for finding in findings:
            severity = str(finding.get("Severity", "UNKNOWN")).upper()
            counts[severity] = counts.get(severity, 0) + 1
        document["security_summary"] = {"finding_count": len(findings), "severity_counts": counts}
    document["coverage"] = trivy_coverage(target, files, document.get("trivy_result"), secret=secret)
    write_json_atomic(output_file, document)
    if not ok:
        print(f"  [WARN/ERROR] {document.get('error_type') or 'partial diagnostics'} (exit code: {document['exit_code']})")
    print(f"  -> Output: {output_file}")
    return ok


def scan_with_trivy(
    target: Path, output_file: Path, *, timeout: float = 300.0,
    manifest_files: list[Path] | None = None,
) -> bool:
    return scan_trivy(target, output_file, secret=False, timeout=timeout, manifest_files=manifest_files)


def scan_secrets_with_trivy(
    target: Path, output_file: Path, *, timeout: float = 300.0,
    manifest_files: list[Path] | None = None,
) -> bool:
    return scan_trivy(target, output_file, secret=True, timeout=timeout, manifest_files=manifest_files)


@session_entrypoint("scan-manifest")
def main() -> int:
    args = parse_args()

    if args.kubesec_only and args.trivy_only:
        print("[ERROR] Không thể dùng đồng thời --kubesec-only và --trivy-only.")
        return 2

    result_dir = session_dir(args.result_dir) if args.result_dir else result_path("manifest", "raw")

    # Không có positional argument -> giữ nguyên chế độ quét toàn bộ thư mục.
    # Có positional argument -> chỉ quét đúng một YAML/YML.
    single_manifest = None
    if args.manifest is not None:
        single_manifest = args.manifest.expanduser().resolve()
        if not single_manifest.is_file():
            print(f"[ERROR] Không tìm thấy Manifest: {single_manifest}")
            return 1
        if single_manifest.suffix.lower() not in {".yaml", ".yml"}:
            print(f"[ERROR] Manifest phải có đuôi .yaml hoặc .yml: {single_manifest}")
            return 1
        manifest_files = [single_manifest]
        target = single_manifest
        stem = single_manifest.stem
        output_base = result_dir
    else:
        manifest_dir = args.manifest_dir.expanduser().resolve()
        if not manifest_dir.is_dir():
            print(f"[ERROR] Không tìm thấy thư mục Manifest: {manifest_dir}")
            return 1

        manifest_files = discover_manifests(manifest_dir)
        if not manifest_files:
            print(f"[ERROR] Không tìm thấy file .yaml/.yml trong: {manifest_dir}")
            return 1
        target = manifest_dir
        stem = "manifest"
        output_base = result_dir

    # Chế độ single manifest tạo JSON riêng theo object, giống pipeline image.
    # Chế độ toàn bộ giữ nguyên tên output cũ để không phá workflow hiện tại.
    if single_manifest is not None:
        kubesec_output = output_base / "kubesec" / f"{stem}-kubesec.json"
        trivy_output = output_base / "trivy" / f"{stem}-trivy.json"
        trivy_secret_output = output_base / "trivy" / f"{stem}-trivy-secret.json"
    else:
        kubesec_output = output_base / "kubesec" / "manifest-kubesec.json"
        trivy_output = output_base / "trivy" / "manifest-trivy.json"
        trivy_secret_output = output_base / "trivy" / "manifest-trivy-secret.json"

    ensure_new_files(kubesec_output, trivy_output, trivy_secret_output)
    record_inputs(*manifest_files)
    print("=" * 68)
    print(" Kubernetes Manifest Security Scanner")
    print("=" * 68)
    if single_manifest is not None:
        print(f"Manifest          : {single_manifest}")
    else:
        print(f"Manifest directory : {target}")
    print(f"Manifest files     : {len(manifest_files)}")
    print(f"Result directory   : {result_dir}")
    print()

    for manifest in manifest_files:
        print(f"  - {manifest.name}")

    run_kubesec = not args.trivy_only
    run_trivy = not args.kubesec_only
    run_secret = run_trivy and not args.no_secret

    kubesec_ok = True
    trivy_ok = True
    secret_ok = True

    def run_step(function: Any, *positional: Any, **kwargs: Any) -> bool:
        try:
            return function(*positional, **kwargs)
        except OSError as exc:
            print(f"[ERROR] Không hoàn tất/lưu kết quả: {exc}", file=sys.stderr)
            return False

    if run_kubesec:
        kubesec_ok = run_step(scan_with_kubesec, manifest_files, kubesec_output, timeout=args.timeout)

    if run_trivy:
        trivy_ok = run_step(scan_with_trivy, target, trivy_output,
                            timeout=args.timeout, manifest_files=manifest_files)

    if run_secret:
        secret_ok = run_step(scan_secrets_with_trivy, target, trivy_secret_output,
                             timeout=args.timeout, manifest_files=manifest_files)

    print("\n" + "=" * 68)
    print(" KẾT QUẢ")
    print("=" * 68)

    if run_kubesec:
        print(f"kubesec      : {'OK' if kubesec_ok else 'ERROR'} -> {kubesec_output}")
    if run_trivy:
        print(f"Trivy config : {'OK' if trivy_ok else 'ERROR'} -> {trivy_output}")
    if run_secret:
        print(f"Trivy secret : {'OK' if secret_ok else 'ERROR'} -> {trivy_secret_output}")

    print("=" * 68)
    states = [ok for enabled, ok in ((run_kubesec, kubesec_ok), (run_trivy, trivy_ok), (run_secret, secret_ok)) if enabled]
    for enabled, path in ((run_kubesec, kubesec_output), (run_trivy, trivy_output), (run_secret, trivy_secret_output)):
        if enabled and path.is_file() and json.loads(path.read_text()).get('execution_status') == 'partial':
            return 3
    return 0 if all(states) else 3 if any(states) else 1


if __name__ == "__main__":
    sys.exit(main())

