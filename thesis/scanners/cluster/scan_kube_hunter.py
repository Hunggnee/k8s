#!/usr/bin/env python3
"""
scan_kube_hunter.py

Quét Kubernetes node từ bên ngoài bằng kube-hunter (chế độ --remote) và lưu
JSON vào results/kube-hunter/<session>/raw/.

Cách dùng:
    # Không tham số: quét cả master và worker mặc định
    python3 scanners/cluster/scan_kube_hunter.py
        -> results/kube-hunter/<session>/raw/kube-hunter-master.json
        -> results/kube-hunter/<session>/raw/kube-hunter-worker.json

    # Quét thủ công 1 IP
    python3 scanners/cluster/scan_kube_hunter.py --ip 192.168.10.20
        -> results/kube-hunter/<session>/raw/kube-hunter-192.168.10.20.json
    python3 scanners/cluster/scan_kube_hunter.py --ip 192.168.10.20 --output /tmp/master.json

Tương đương lệnh:
    kube-hunter --remote <ip> --log WARNING --report json > <file>

IP mặc định (khi không có --ip) đổi ở hằng số DEFAULT_TARGETS bên dưới, hoặc
bằng biến môi trường KH_MASTER_IP / KH_WORKER_IP.

Mã thoát:
    0  mọi mục tiêu quét thành công
    3  quét được MỘT PHẦN (vd. master OK, worker lỗi) -> pipeline vẫn nên tạo PDF
    1  không quét được mục tiêu nào
    2  tham số dòng lệnh sai (do argparse)

Thiết kế:
    - Quét có lỗ hổng KHÔNG phải là lỗi. Lỗi chỉ khi kube-hunter không chạy được,
      timeout hoặc output không phải JSON hợp lệ.
    - Ghi file an toàn: ghi ra file tạm rồi mới đổi tên, nên lần quét lỗi sẽ không
      làm hỏng file JSON cũ.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import time
import hashlib
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from report_module.sessions import (
    session_entrypoint,
    result_path,
    output_directory as session_dir,
    output_file as session_file,
    ensure_new_files,
)
from report_module.paths import PROJECT_ROOT
from report_module.common import atomic_json, atomic_text, new_run_id, now_iso, sha256, version_snapshot, validate_hunter_payload
from report_module.common import diagnostics_incomplete

DEFAULT_TIMEOUT = 900  # giây cho mỗi mục tiêu
PARTIAL_EXIT = 3       # quét được một phần; khác 2 vì argparse dùng 2 cho lỗi tham số

# (nhãn, IP mặc định). Nhãn cũng là phần tên file: kube-hunter-<nhãn>.json
DEFAULT_TARGETS: list[tuple[str, str]] = [
    ("master", os.environ.get("KH_MASTER_IP", "192.168.10.20")),
    ("worker", os.environ.get("KH_WORKER_IP", "192.168.10.30")),
]


def find_project_root() -> Path:
    """Thư mục gốc được quản lý bởi report_module.paths."""
    return PROJECT_ROOT


def validate_ip(value: str) -> str | None:
    """Trả về thông báo lỗi nếu không phải IP hợp lệ, ngược lại None."""
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return f"'{value}' không phải địa chỉ IP hợp lệ."
    return None


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Quét node Kubernetes bằng kube-hunter (--remote), lưu JSON vào results/kube-hunter/<session>/raw/."
    )
    parser.add_argument(
        "--ip",
        metavar="IP",
        help="Quét thủ công đúng 1 IP. Bỏ trống: quét master và worker mặc định.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        metavar="FILE",
        help="Đường dẫn file JSON đầu ra (chỉ dùng cùng --ip).",
    )
    parser.add_argument(
        "--result-dir",
        type=Path,
        default=None,
        help="Thư mục lưu JSON (mặc định: <project>/results/kube-hunter/<session>/raw).",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help=f"Thời gian tối đa cho mỗi mục tiêu, tính bằng giây (mặc định: {DEFAULT_TIMEOUT}).",
    )
    args = parser.parse_args()

    if args.output is not None and not args.ip:
        parser.error("--output chỉ dùng được cùng --ip.")
    if args.output is not None and args.result_dir is not None:
        parser.error("--output không dùng cùng --result-dir.")
    if args.timeout < 1:
        parser.error("--timeout phải >= 1.")
    if args.ip:
        args.ip = args.ip.strip()
        error = validate_ip(args.ip)
        if error:
            parser.error(error)
    return args


def extract_json(text: str) -> dict[str, Any] | None:
    """
    Lấy object JSON từ stdout của kube-hunter.

    Phòng trường hợp kube-hunter in thêm dòng thừa quanh JSON: lấy từ '{' đầu
    tiên đến '}' cuối cùng.
    """
    text = text.strip()
    if not text:
        return None
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end <= start:
        return None
    try:
        data = json.loads(text[start : end + 1])
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def tail(text: str, lines: int = 15) -> str:
    return "\n".join(text.strip().splitlines()[-lines:])


def hunter_version():
    from importlib.metadata import version, PackageNotFoundError
    executable = shutil.which("kube-hunter")
    if executable and Path(executable).parent == Path(sys.prefix) / "bin":
        try:
            return {"version": version("kube-hunter"), "source": "python_distribution",
                    "python_executable": sys.executable, "observed_at": now_iso()}
        except PackageNotFoundError:
            pass
    return {"version": None, "source": "unavailable", "executable": executable,
            "note": "Không suy phiên bản từ một Python environment khác; CLI này không hỗ trợ --version."}


def scan_target(label: str, ip: str, output_file: Path, timeout: int, run_id: str | None = None) -> tuple[bool, str]:
    started = time.monotonic()
    command = ["kube-hunter", "--remote", ip, "--log", "WARNING", "--report", "json"]
    log_path = output_file.with_suffix(".scan.log")
    meta = {"schema": "hunter-scan-metadata/1", "run_id": run_id or new_run_id(),
            "started_at": now_iso(), "status": "error", "requested_ip": ip, "label": label,
            "command": command, "timeout_seconds": timeout, "executable": shutil.which("kube-hunter"),
            "scanner_exit_code": None, "raw_output_updated": False, "log_path": str(log_path),
            "coverage": {"status": "unknown"}, "stdout": "", "stderr": ""}
    ok, message = False, "Không hoàn tất mục tiêu"
    print(f"  [kube-hunter] {label}: {ip}", flush=True)
    try:
        meta["tool"] = hunter_version()
        proc = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              check=False, timeout=timeout)
        meta.update(scanner_exit_code=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)
        if proc.returncode != 0:
            raise ValueError(f"kube-hunter trả exit code {proc.returncode}")
        data = extract_json(proc.stdout)
        validate_hunter_payload(data)
        observed = bool(data["nodes"] or data["services"])
        incomplete = diagnostics_incomplete(proc.stderr)
        meta["coverage"] = {"status": 'partial' if incomplete else "observed" if observed else "inconclusive",
                            'diagnostics_incomplete': incomplete, 'scope': 'remote_observations',
                            "requested_ip": ip, "nodes": len(data["nodes"]), "services": len(data["services"]),
                            "note": "Kết quả remote, không xác minh mọi cổng hoặc cấu hình bên trong node."}
        atomic_json(output_file, data)
        meta.update(status="success", payload_valid=True, raw_output_updated=True,
                    output_sha256=sha256(output_file), vulnerability_count=len(data["vulnerabilities"]))
        ok = True
        message = f"{len(data['nodes'])} node, {len(data['services'])} service, {len(data['vulnerabilities'])} vulnerability -> {output_file}"
        if not observed:
            message += " (coverage inconclusive: không có bằng chứng quan sát mục tiêu)"
    except subprocess.TimeoutExpired as exc:
        meta.update(error_type="timeout", error_message=str(exc),
                    stdout=exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else exc.stdout or "",
                    stderr=exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else exc.stderr or "")
        message = f"Quá thời gian {timeout}s khi quét {ip}"
    except (OSError, ValueError) as exc:
        meta.update(error_type=type(exc).__name__, error_message=str(exc))
        message = str(exc)
    finally:
        meta["finished_at"] = now_iso()
        meta['duration_seconds'] = round(time.monotonic() - started, 6)
        meta['wrapper_exit_code'] = 0 if ok else 1
        try:
            atomic_text(log_path, json.dumps({'status': meta['status'], 'exit_code': meta['scanner_exit_code'],
                'error_type': meta.get('error_type'), 'stdout_sha256': hashlib.sha256(meta['stdout'].encode()).hexdigest(),
                'stderr_sha256': hashlib.sha256(meta['stderr'].encode()).hexdigest(),
                'diagnostics': 'Nội dung gốc chỉ lưu trong raw metadata có quyền hạn chế.'}, ensure_ascii=False))
            atomic_json(output_file.with_suffix(".meta.json"), meta)
        except OSError as exc:
            ok, message = False, "Không ghi được metadata: " + str(exc)
    return ok, message


@session_entrypoint("scan-kube-hunter")
def main() -> int:
    args = parse_args()

    # Missing executable is handled per target, so failed-attempt metadata
    # invalidates any previous raw result instead of silently retaining success.
    result_dir = session_dir(args.result_dir) if args.result_dir else result_path("kube-hunter", "raw")

    # Danh sách (nhãn, ip, file đầu ra)
    jobs: list[tuple[str, str, Path]] = []
    if args.ip:
        if args.output is not None:
            out = session_file(args.output)
        else:
            out = result_dir / f"kube-hunter-{re.sub(r'[^A-Za-z0-9._-]+', '_', args.ip)}.json"
        jobs.append(("manual", args.ip, out))
    else:
        for label, ip in DEFAULT_TARGETS:
            jobs.append((label, ip, result_dir / f"kube-hunter-{label}.json"))

    print("=" * 68)
    print(" Kubernetes Cluster Scanner (kube-hunter)")
    print("=" * 68)
    for label, ip, out in jobs:
        print(f"{label:<7}: {ip}  ->  {out}")
    print()

    for _label, target_ip, _out in jobs:
        error = validate_ip(target_ip)
        if error:
            print("[ERROR] " + error, file=sys.stderr)
            return 2
    ensure_new_files(*(path for _, _, out in jobs for path in (out, out.with_suffix(".meta.json"), out.with_suffix(".scan.log"))))
    run_id = new_run_id()
    ok_count = 0
    partial_count = 0
    results: list[tuple[str, str, bool]] = []
    for label, ip, out in jobs:
        ok, message = scan_target(label, ip, out, args.timeout, run_id=run_id)
        results.append((label, ip, ok))
        ok_count += ok
        if ok:
            coverage = json.loads(out.with_suffix('.meta.json').read_text()).get('coverage') or {}
            partial_count += coverage.get('status') != 'observed'
        lines = message.splitlines()
        print(f"    {'OK' if ok else 'FAILED'}: {lines[0]}")
        if not ok and len(lines) > 1:
            print("\n".join("        " + line for line in lines[1:]), file=sys.stderr)

    print()
    print("=" * 68)
    print(" KẾT QUẢ")
    print("=" * 68)
    for label, ip, ok in results:
        print(f"{label:<7}: {ip:<16} {'OK' if ok else 'FAILED'}")
    print("=" * 68)

    if ok_count == len(jobs) and not partial_count:
        return 0
    return PARTIAL_EXIT if ok_count else 1


if __name__ == "__main__":
    sys.exit(main())
