#!/usr/bin/env python3
"""Dọn kết quả quét trong results/ và reports/.

Cách dùng (từ thư mục dự án):
    python3 tools/clear_scan_results.py --dry-run
    python3 tools/clear_scan_results.py

Chế độ mặc định yêu cầu gõ XOA trước khi xóa. Giữ nguyên toàn bộ logs/ và
history/, các thư mục, .gitkeep và .gitignore; không đi theo liên kết tượng trưng.
Dừng các phiên quét trước khi dọn để tránh phát sinh kết quả mới.
"""

import argparse
import os
from pathlib import Path
import sys


PROJECT_ROOT = Path(__file__).resolve().parents[1]
OUTPUT_DIRS = ("results", "reports")
KEEP_FILES = {".gitkeep", ".gitignore"}


def collect_files():
    """Chỉ thu thập file trong các thư mục đầu ra cố định của dự án."""
    files = []

    def walk_error(error):
        raise error

    for name in OUTPUT_DIRS:
        root = PROJECT_ROOT / name
        if root.is_symlink():
            raise OSError(f"Từ chối dọn thư mục là liên kết tượng trưng: {root}")
        if not root.exists():
            continue
        if not root.is_dir():
            raise OSError(f"Đường dẫn đầu ra không phải thư mục: {root}")
        for directory, subdirs, filenames in os.walk(
            root, followlinks=False, onerror=walk_error
        ):
            current = Path(directory)
            subdirs[:] = [
                name for name in subdirs if not (current / name).is_symlink()
            ]
            for filename in filenames:
                path = current / filename
                if filename not in KEEP_FILES and not path.is_symlink() and path.is_file():
                    files.append(path)
    return sorted(files)


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Xóa toàn bộ file kết quả trong results/ và reports/: "
            "JSON thô/chuẩn hóa, metadata, PDF, HTML, CSV và log. "
            "Giữ nguyên toàn bộ logs/, history/, các thư mục, .gitkeep, .gitignore; "
            "bỏ qua liên kết tượng trưng. "
            "Dừng các phiên quét trước khi dọn."
        )
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="Liệt kê file sẽ xóa, không thay đổi dữ liệu."
    )
    args = parser.parse_args()

    try:
        files = collect_files()
    except OSError as exc:
        print(f"[ERROR] Không thể lập danh sách file: {exc}", file=sys.stderr)
        return 1

    if not files:
        print("Không có file kết quả quét cần xóa.")
        return 0

    print(f"Dự án: {PROJECT_ROOT}")
    for path in files:
        print(f"  {path.relative_to(PROJECT_ROOT)}")
    print(f"Tổng cộng: {len(files)} file.")

    if args.dry_run:
        print("[DRY-RUN] Chỉ xem trước, chưa xóa file.")
        return 0

    try:
        answer = input("Gõ XOA để xóa các file trên: ")
    except EOFError:
        print("\nKhông có xác nhận. Đã hủy, chưa xóa file.")
        return 1
    except KeyboardInterrupt:
        print("\nĐã hủy, chưa xóa file.")
        return 130
    if answer.strip() != "XOA":
        print("Đã hủy, chưa xóa file.")
        return 0

    deleted = 0
    errors = 0
    for path in files:
        try:
            if path.is_symlink() or not path.parent.resolve().is_relative_to(PROJECT_ROOT):
                raise OSError("Đường dẫn đã thay đổi hoặc là liên kết tượng trưng")
            path.unlink()
            deleted += 1
        except FileNotFoundError:
            continue
        except OSError as exc:
            print(f"[ERROR] Không thể xóa {path}: {exc}", file=sys.stderr)
            errors += 1

    print(f"Đã xóa {deleted}/{len(files)} file; lỗi: {errors}. Giữ nguyên các thư mục.")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
