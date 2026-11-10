#!/usr/bin/env python3
"""
scan_image.py

Quét MỘT Container Image bằng Trivy và lưu JSON thô vào results/image/raw/trivy/.

Cách dùng:
    python3 scanners/scan_image.py nginx:1.25
    python3 scanners/scan_image.py vulnerables/web-dvwa:latest

    # Được gọi từ pipeline (tạo sau):
    scripts/run_image.sh vulnerables/web-dvwa:latest

Đầu ra mặc định:
    ~/thesis/results/image/raw/trivy/<tên-image-đã-làm-sạch>.json
    vd. vulnerables/web-dvwa:latest -> results/image/raw/trivy/vulnerables_web-dvwa_latest.json
    (ký tự không phải chữ/số/'.'/'_'/'-' được đổi thành '_', giống quy tắc đặt
     tên của report_module/generators/report_image.py)

Thiết kế:
    - Mỗi lần chạy chỉ quét đúng 1 image, truyền trực tiếp trên dòng lệnh;
      không đọc danh sách image từ file.
    - File JSON là output NGUYÊN BẢN của `trivy image --format json`, dùng
      trực tiếp được cho:
          python3 report_module/generators/report_image.py --json results/image/raw/trivy/<file>.json
    - Không build/pull image thủ công (Trivy tự lấy image); không sinh HTML/PDF.
    - Ghi file an toàn: Trivy ghi ra file tạm rồi mới đổi tên. Nếu quét lỗi thì
      file JSON cũ (nếu có) không bị đụng tới.
    - Quét có finding bảo mật KHÔNG phải là lỗi (exit 0). Exit 1 chỉ khi việc quét
      thất bại (không có trivy, image không quét được, timeout, output không hợp lệ).
    - Không dùng --severity mặc định để giữ dữ liệu đầy đủ; báo cáo tự lọc theo mức.
    - Metadata/diagnostics ghi vào <stem>.meta.json, tên cố định và ghi đè.
      JSON Trivy gốc không bị bọc hay cắt trường; phiên bản DB được quan sát trước/sau.
    - --timeout truyền vào Trivy; Python chờ thêm 30 giây. --gzip tạo thêm .json.gz.
    - Giữ tên file tạm <output>.tmp; không thay đổi cơ chế xử lý xung đột.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from collections import Counter
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from report_module.paths import PROJECT_ROOT

DEFAULT_TIMEOUT = 900  # giây, truyền trực tiếp cho Trivy
PROCESS_TIMEOUT_GRACE = 30  # cho Trivy thời gian kết thúc và ghi diagnostics
VALID_SEVERITIES = {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}


def find_project_root() -> Path:
    """Thư mục gốc được quản lý bởi report_module.paths."""
    return PROJECT_ROOT


def safe_stem(value: str) -> str:
    """Tên file an toàn từ image reference (cùng quy tắc với report_image.py)."""
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("_")
    return stem[:80] or "image"


def validate_image(image: str) -> str | None:
    """Trả về thông báo lỗi nếu image reference không hợp lệ, ngược lại None."""
    if not image:
        return "Image không được rỗng."
    if image.startswith("-"):
        return f"Image '{image}' bắt đầu bằng '-', sẽ bị Trivy hiểu là tùy chọn."
    if re.search(r"\s", image):
        return f"Image '{image}' chứa khoảng trắng; mỗi lần chỉ truyền đúng 1 image."
    return None


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Quét 1 Container Image bằng Trivy, lưu JSON thô vào results/image/raw/trivy/."
    )
    parser.add_argument(
        "image",
        help="Image reference cần quét, vd. nginx:1.25 hoặc myregistry/app:1.0.",
    )
    parser.add_argument(
        "--result-dir",
        type=Path,
        default=None,
        help="Thư mục lưu JSON (mặc định: <project>/results/image/raw/trivy).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        metavar="FILE",
        help="Đường dẫn file JSON cụ thể (thay cho tên tự đặt trong --result-dir).",
    )
    parser.add_argument(
        "--severity",
        default=None,
        metavar="LIST",
        help="Lọc severity ngay khi quét, vd. HIGH,CRITICAL (mặc định: không lọc).",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help=f"Timeout Trivy tính bằng giây (mặc định: {DEFAULT_TIMEOUT}); Python chờ thêm {PROCESS_TIMEOUT_GRACE}s.",
    )
    parser.add_argument(
        "--skip-db-update",
        action="store_true",
        help="Không cập nhật vulnerability DB (dùng khi chạy offline với DB đã có sẵn).",
    )
    parser.add_argument(
        "--gzip", action="store_true",
        help="Tạo thêm bản .json.gz không mất dữ liệu; giữ nguyên file JSON thường.",
    )
    args = parser.parse_args()

    if args.output is not None and args.result_dir is not None:
        parser.error("--output không dùng cùng --result-dir.")
    if args.timeout < 1:
        parser.error("--timeout phải >= 1.")
    if args.severity:
        levels = [x.strip().upper() for x in args.severity.split(",") if x.strip()]
        bad = [x for x in levels if x not in VALID_SEVERITIES]
        if not levels or bad:
            parser.error(
                f"--severity không hợp lệ ({', '.join(bad) or 'rỗng'}); "
                f"chọn trong: {', '.join(sorted(VALID_SEVERITIES))}."
            )
        args.severity = ",".join(levels)
    return args


def trivy_command(
    image: str, tmp_file: Path, severity: str | None, timeout: int, skip_db_update: bool,
) -> list[str]:
    command = [
        "trivy",
        "image",
        "--format",
        "json",
        "--scanners",
        "vuln,secret",
        "--timeout",
        f"{timeout}s",
        "--output",
        str(tmp_file),
    ]
    if severity:
        command += ["--severity", severity]
    if skip_db_update:
        command.append("--skip-db-update")
    command.append(image)  # đã kiểm tra không bắt đầu bằng '-'

    return command


def run_trivy(
    image: str,
    tmp_file: Path,
    severity: str | None,
    timeout: int,
    skip_db_update: bool,
) -> subprocess.CompletedProcess[str]:
    """
    Chạy `trivy image` và để Trivy tự ghi JSON ra file tạm.

    Không set --exit-code nên Trivy trả 0 kể cả khi có finding; exit code khác 0
    nghĩa là bản thân việc quét bị lỗi.
    """
    command = trivy_command(image, tmp_file, severity, timeout, skip_db_update)

    return subprocess.run(
        command,
        text=True, encoding="utf-8", errors="replace",
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=timeout + PROCESS_TIMEOUT_GRACE,
    )


def tail(text: str, lines: int = 15) -> str:
    return "\n".join(text.strip().splitlines()[-lines:])


def summarize(data: dict[str, Any]) -> tuple[Counter, int]:
    """Đếm vulnerability theo severity và số secret trong output Trivy."""
    vulns: Counter = Counter()
    secrets = 0
    for result in data.get("Results") or []:
        if not isinstance(result, dict):
            continue
        for vuln in result.get("Vulnerabilities") or []:
            if isinstance(vuln, dict):
                vulns[str(vuln.get("Severity") or "UNKNOWN").upper()] += 1
        secrets += len(result.get("Secrets") or [])
    return vulns, secrets


def fail(message: str, detail: str = "") -> int:
    print(f"[ERROR] {message}", file=sys.stderr)
    if detail:
        print(detail, file=sys.stderr)
    return 1


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def text_output(value: Any) -> str:
    return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else (value or "")


def version_snapshot() -> dict[str, Any]:
    """Đọc metadata DB hiện có, không tải/cập nhật DB riêng ở bước này."""
    try:
        proc = subprocess.run(
            ["trivy", "version", "--format", "json"], capture_output=True,
            text=True, encoding="utf-8", errors="replace", check=False, timeout=10,
        )
        if proc.returncode == 0:
            data = json.loads(proc.stdout)
            if isinstance(data, dict):
                return {"observed_at": utc_now(), "data": data}
        return {"error": "version_probe_failed", "exit_code": proc.returncode,
                "stderr": proc.stderr}
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        return {"error": type(exc).__name__, "message": str(exc)}


def configuration_snapshot() -> dict[str, Any]:
    # Chỉ ghi whitelist cấu hình; không đọc toàn bộ env hay lưu nội dung config.
    allowed = ("TRIVY_SEVERITY", "TRIVY_IGNORE_UNFIXED", "TRIVY_SKIP_FILES",
               "TRIVY_SKIP_DIRS", "TRIVY_DETECTION_PRIORITY", "TRIVY_VULN_TYPE",
               "TRIVY_PKG_TYPES", "TRIVY_SKIP_DB_UPDATE", "TRIVY_PLATFORM",
               "TRIVY_IMAGE_SRC", "TRIVY_EXIT_CODE")
    paths = [Path.cwd() / "trivy.yaml", Path.cwd() / ".trivyignore",
             Path.cwd() / ".trivyignore.yaml"]
    for name in ("TRIVY_CONFIG", "TRIVY_IGNOREFILE", "TRIVY_SECRET_CONFIG"):
        if os.environ.get(name):
            paths.append(Path(os.environ[name]).expanduser().resolve())
    files = []
    for path in sorted(set(paths)):
        try:
            if path.is_file():
                files.append({"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
        except OSError as exc:
            files.append({"path": str(path), "read_error": str(exc)})
    return {"environment": {name: os.environ[name] for name in allowed if name in os.environ},
            "configuration_fingerprints": files,
            "note": "Cấu hình chọn lọc; không phải bản dump toàn bộ cấu hình hiệu lực."}


def validate_payload(data: Any) -> str | None:
    """Chấp nhận image không có finding; không bắt buộc Results phải có phần tử."""
    if not isinstance(data, dict):
        return "JSON root phải là object."
    if type(data.get("SchemaVersion")) is not int or data["SchemaVersion"] < 1:
        return "SchemaVersion phải là số nguyên dương."
    if data.get("ArtifactType") != "container_image":
        return "ArtifactType phải là container_image."
    if not isinstance(data.get("ArtifactName"), str) or not data["ArtifactName"]:
        return "Thiếu ArtifactName hợp lệ."
    if not isinstance(data.get("Metadata"), dict):
        return "Metadata phải là object."
    results = data.get("Results")
    if results is None:
        return None
    if not isinstance(results, list):
        return "Results phải là array hoặc null."
    for index, result in enumerate(results):
        if not isinstance(result, dict) or not isinstance(result.get("Target"), str):
            return f"Results[{index}] thiếu Target hợp lệ."
        for field in ("Class", "Type"):
            if field in result and not isinstance(result[field], str):
                return f"Results[{index}].{field} phải là chuỗi."
        for field in ("Packages", "Vulnerabilities", "Secrets"):
            values = result.get(field)
            if values is None:
                continue
            if not isinstance(values, list) or not all(isinstance(x, dict) for x in values):
                return f"Results[{index}].{field} phải là array các object hoặc null."
            for item in values:
                if field == "Vulnerabilities":
                    # DLA/TEMP/GHSA cũng là ID hợp lệ, không ép mọi ID thành CVE.
                    for name in ("VulnerabilityID", "PkgName"):
                        if not isinstance(item.get(name), str) or not item[name]:
                            return f"Finding thiếu {name} hợp lệ."
                    if not isinstance(item.get("InstalledVersion"), str):
                        return "InstalledVersion phải là chuỗi."
                elif field == "Packages":
                    for name in ("ID", "Name", "Version", "SrcName", "SrcVersion"):
                        if name in item and not isinstance(item[name], str):
                            return f"Package.{name} phải là chuỗi."
                if field != "Packages":
                    severity = item.get("Severity")
                    if severity is not None and (not isinstance(severity, str)
                            or (severity and severity.upper() not in VALID_SEVERITIES)):
                        return "Finding có Severity không hợp lệ."
    return None


def result_summary(data: dict[str, Any]) -> dict[str, Any]:
    vulns, secrets = summarize(data)
    identifiers = set()
    targets = []
    missing_source = 0
    packages = 0
    for result in data.get("Results") or []:
        findings = result.get("Vulnerabilities") or []
        counts = Counter(str(v.get("Severity") or "UNKNOWN").upper() for v in findings)
        identifiers.update(v["VulnerabilityID"] for v in findings)
        missing_source += sum(not v.get("SeveritySource") for v in findings)
        package_count = len(result.get("Packages") or [])
        packages += package_count
        targets.append({"target": result["Target"], "class": result.get("Class"),
                        "type": result.get("Type"), "package_records": package_count,
                        "vulnerability_records": len(findings),
                        "severity_counts": {s: counts.get(s, 0) for s in sorted(VALID_SEVERITIES)},
                        "secret_records": len(result.get("Secrets") or [])})
    cves = {x for x in identifiers if re.fullmatch(r"CVE-\d{4}-\d+", x)}
    return {"vulnerability_records": sum(vulns.values()), "secret_records": secrets,
            "severity_counts": {s: vulns.get(s, 0) for s in sorted(VALID_SEVERITIES)},
            "unique_advisory_ids": len(identifiers), "unique_cve_ids": len(cves),
            "unique_non_cve_ids": len(identifiers - cves),
            "missing_severity_source_records": missing_source,
            "package_records": packages, "reported_targets": targets,
            "coverage_note": "Target/package được báo cáo không chứng minh đã bao phủ mọi binary hoặc mọi đường dẫn secret."}


class ScanFailure(Exception):
    def __init__(self, kind: str, message: str):
        self.kind = kind
        super().__init__(message)


def main() -> int:
    args = parse_args()
    image = args.image.strip()
    error = validate_image(image)
    if error:
        return fail(error)
    if args.output is not None:
        output_file = args.output.expanduser().resolve()
    else:
        result_dir = args.result_dir or find_project_root() / "results" / "image" / "raw" / "trivy"
        output_file = result_dir.expanduser().resolve() / f"{safe_stem(image)}.json"
    # Giữ nguyên tên file tạm và cơ chế ghi đè theo yêu cầu.
    tmp_file = output_file.with_name(output_file.name + ".tmp")
    meta_file = output_file.with_suffix(".meta.json")
    started = time.monotonic()
    metadata: dict[str, Any] = {
        "schema": "image-scan-metadata/1", "requested_image": image,
        "output_path": str(output_file), "started_at": utc_now(), "cwd": str(Path.cwd()),
        "status": "error", "scanner_exit_code": None, "wrapper_exit_code": 1,
        "raw_output_updated": False, "executable": shutil.which("trivy"),
        "configuration": configuration_snapshot(),
        "requested_options": {"scanners": ["vuln", "secret"], "severity": args.severity,
                              "skip_db_update": args.skip_db_update,
                              "trivy_timeout_seconds": args.timeout,
                              "process_timeout_seconds": args.timeout + PROCESS_TIMEOUT_GRACE},
        "database_note": "Snapshots trước/sau là quan sát metadata DB; không khẳng định DB bất biến trong lúc quét.",
    }
    cleanup_required = False
    exit_code = 1
    print("=" * 68)
    print(" Container Image Security Scanner (Trivy)")
    print("=" * 68)
    print(f"Image    : {image}")
    print(f"Output   : {output_file}")
    print(f"Metadata : {meta_file}")
    print(f"  [trivy] {image}", flush=True)
    try:
        output_file.parent.mkdir(parents=True, exist_ok=True)
        metadata["existing_output_present"] = output_file.is_file()
        if metadata["executable"] is None:
            raise ScanFailure("unavailable", "Không tìm thấy trivy trong PATH.")
        metadata["tool_before"] = version_snapshot()
        cleanup_required = True
        tmp_file.unlink(missing_ok=True)
        metadata["command"] = trivy_command(image, tmp_file, args.severity, args.timeout, args.skip_db_update)
        metadata["scan_started_at"] = utc_now()
        scan_started = time.monotonic()
        try:
            try:
                proc = run_trivy(image, tmp_file, args.severity, args.timeout, args.skip_db_update)
            except subprocess.TimeoutExpired as exc:
                metadata.update(command=exc.cmd, stdout=text_output(exc.stdout), stderr=text_output(exc.stderr))
                raise ScanFailure("process_timeout", f"Quá thời gian {args.timeout + PROCESS_TIMEOUT_GRACE}s khi quét {image}.") from exc
            except OSError as exc:
                raise ScanFailure("execution_error", str(exc)) from exc
            metadata.update(command=proc.args, scanner_exit_code=proc.returncode,
                            stdout=proc.stdout, stderr=proc.stderr)
        finally:
            metadata.update(scan_finished_at=utc_now(), scan_duration_seconds=round(time.monotonic() - scan_started, 6))
            metadata["tool_after"] = version_snapshot()
        if proc.returncode != 0:
            kind = "scanner_timeout" if "context deadline exceeded" in proc.stderr.lower() else "execution_error"
            raise ScanFailure(kind, f"Trivy trả exit code {proc.returncode} khi quét {image}.")
        if not tmp_file.is_file() or tmp_file.stat().st_size == 0:
            raise ScanFailure("missing_output", "Trivy không tạo ra output JSON.")
        try:
            data = json.loads(tmp_file.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ScanFailure("invalid_output", f"Output không phải JSON hợp lệ: {exc}") from exc
        error = validate_payload(data)
        metadata["payload_valid"] = error is None
        if error:
            raise ScanFailure("invalid_output", error)
        metadata["summary"] = result_summary(data)
        metadata["image_identity"] = {key: data["Metadata"].get(key) for key in ("ImageID", "RepoDigests", "RepoTags", "OS")}
        metadata["report_id"] = data.get("ReportID")
        metadata["report_created_at"] = data.get("CreatedAt")
        # Không serialize lại JSON raw: giữ nguyên byte do Trivy ghi.
        output_hash = hashlib.sha256(tmp_file.read_bytes()).hexdigest()
        os.replace(tmp_file, output_file)
        metadata.update(raw_output_updated=True, output_sha256=output_hash,
                        finding_state="has_findings" if metadata["summary"]["vulnerability_records"] or metadata["summary"]["secret_records"] else "no_reported_findings")
        if args.gzip:
            compressed = output_file.with_name(output_file.name + ".gz")
            metadata["compression"] = {"path": str(compressed), "status": "error"}
            try:
                with output_file.open("rb") as source, gzip.open(compressed, "wb", compresslevel=6) as target:
                    shutil.copyfileobj(source, target)
            except OSError as exc:
                raise ScanFailure("compression_error", str(exc)) from exc
            metadata["compression"].update(status="success", bytes=compressed.stat().st_size)
        metadata["status"] = "success"
        exit_code = 0
    except ScanFailure as exc:
        metadata.update(error_type=exc.kind, error_message=str(exc))
        fail(str(exc), tail(metadata.get("stderr", "")))
    except OSError as exc:
        metadata.update(error_type="io_error", error_message=str(exc))
        fail(f"Lỗi đọc/ghi kết quả: {exc}")
    finally:
        if cleanup_required:
            try:
                tmp_file.unlink(missing_ok=True)
            except OSError as exc:
                metadata["cleanup_error"] = str(exc)
                metadata["status"] = "error"
                exit_code = 1
                fail(f"Không dọn được file tạm: {exc}")
        metadata.update(finished_at=utc_now(), duration_seconds=round(time.monotonic() - started, 6), wrapper_exit_code=exit_code)
        try:
            meta_file.write_text(json.dumps(metadata, indent=2, ensure_ascii=False), encoding="utf-8")
        except OSError as exc:
            fail(f"Không lưu được metadata {meta_file}: {exc}")
            exit_code = 1
    if exit_code:
        return exit_code
    if metadata.get("stderr"):
        print("[INFO] Diagnostics Trivy đã lưu trong metadata:", file=sys.stderr)
        print(tail(metadata["stderr"]), file=sys.stderr)
    summary = metadata["summary"]
    breakdown = ", ".join(f"{level} {summary['severity_counts'][level]}" for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"))
    print(f"    Findings: {summary['vulnerability_records']} bản ghi ({breakdown}) | {summary['secret_records']} secret")
    print(f"    IDs: {summary['unique_advisory_ids']} advisory duy nhất; {summary['unique_cve_ids']} CVE; {summary['unique_non_cve_ids']} mã khác")
    print(f"    Coverage: {summary['package_records']} bản ghi package / {len(summary['reported_targets'])} target được báo cáo")
    if summary["missing_severity_source_records"]:
        print(f"[WARN] {summary['missing_severity_source_records']} finding thiếu SeveritySource; không suy nguồn từ DataSource.")
    if not summary["reported_targets"]:
        print("[WARN] Không có target được báo cáo; không kết luận image đã được bao phủ đầy đủ.")
    print(f"Trivy : OK -> {output_file}")
    print(f"Metadata : {meta_file}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
