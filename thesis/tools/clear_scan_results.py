#!/usr/bin/env python3
"""Dọn kết quả quét và thư mục session trong results/ và reports/.

Cách dùng (từ thư mục dự án):
    python3 tools/clear_scan_results.py --dry-run
    python3 tools/clear_scan_results.py

Chế độ mặc định yêu cầu gõ XOA trước khi xóa. Giữ nguyên toàn bộ logs/ và
history/, thư mục gốc và phân loại, .gitkeep và .gitignore; không đi theo
liên kết tượng trưng. Xóa thư mục session và các thư mục con sau khi dọn file;
thư mục còn chứa file được giữ hoặc liên kết tượng trưng được giữ lại.
Dừng các phiên quét trước khi dọn để tránh phát sinh kết quả mới.
"""

import argparse
import errno
import os
from pathlib import Path
import re
import sys


PROJECT_ROOT = Path(__file__).resolve().parents[1]
OUTPUT_DIRS = ("results", "reports")
KEEP_FILES = {".gitkeep", ".gitignore"}
SESSION_PATTERN = re.compile(r"\d{8}-\d{6}-\d{6}Z-[0-9a-f]{8}\Z")


def collect_targets():
    """Thu thập file và thư mục thuộc session, xếp thư mục con trước cha."""
    files = []
    directories = []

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
            if any(SESSION_PATTERN.fullmatch(part)
                   for part in current.relative_to(root).parts):
                directories.append(current)
            for filename in filenames:
                path = current / filename
                if filename not in KEEP_FILES and not path.is_symlink() and path.is_file():
                    files.append(path)
    return sorted(files), sorted(directories, key=lambda path: (-len(path.parts), str(path)))


def check_target(path):
    """Kiểm tra lại phạm vi và các liên kết trước mỗi lần xóa."""
    for name in OUTPUT_DIRS:
        root = PROJECT_ROOT / name
        if path != root and path.is_relative_to(root):
            if (any(parent.is_symlink() for parent in (path, *path.parents)
                    if parent.is_relative_to(root))
                    or not path.parent.resolve().is_relative_to(root)):
                break
            return
    raise OSError("Đường dẫn đã thay đổi, ngoài phạm vi hoặc là liên kết tượng trưng")


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Xóa toàn bộ file kết quả trong results/ và reports/: "
            "JSON thô/chuẩn hóa, metadata, PDF, HTML, CSV và log; "
            "xóa cả thư mục session và thư mục con đã trống. "
            "Giữ nguyên logs/, history/, thư mục gốc và phân loại, .gitkeep, .gitignore; "
            "bỏ qua liên kết tượng trưng và giữ thư mục còn chứa dữ liệu được bỏ qua. "
            "Dừng các phiên quét trước khi dọn."
        )
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Liệt kê file và thư mục dự kiến xóa, không thay đổi dữ liệu."
    )
    args = parser.parse_args()

    try:
        files, directories = collect_targets()
    except OSError as exc:
        print(f"[ERROR] Không thể lập danh sách cần xóa: {exc}", file=sys.stderr)
        return 1

    if not files and not directories:
        print("Không có file kết quả hoặc thư mục session cần xóa.")
        return 0

    print(f"Dự án: {PROJECT_ROOT}")
    for path in files:
        print(f"  {path.relative_to(PROJECT_ROOT)}")
    for path in directories:
        print(f"  {path.relative_to(PROJECT_ROOT)}/")
    print(f"Tổng cộng: {len(files)} file, {len(directories)} thư mục session/thư mục con.")

    if args.dry_run:
        print("[DRY-RUN] Chỉ xem trước, chưa xóa file hoặc thư mục.")
        return 0

    try:
        answer = input("Gõ XOA để xóa các file và thư mục session trên: ")
    except EOFError:
        print("\nKhông có xác nhận. Đã hủy, chưa xóa dữ liệu.")
        return 1
    except KeyboardInterrupt:
        print("\nĐã hủy, chưa xóa dữ liệu.")
        return 130
    if answer.strip() != "XOA":
        print("Đã hủy, chưa xóa dữ liệu.")
        return 0

    deleted_files = 0
    deleted_directories = 0
    errors = 0
    for path, is_directory in (
        [(path, False) for path in files] + [(path, True) for path in directories]
    ):
        try:
            check_target(path)
            if is_directory:
                path.rmdir()
                deleted_directories += 1
            else:
                path.unlink()
                deleted_files += 1
        except FileNotFoundError:
            continue
        except OSError as exc:
            if is_directory and exc.errno in (errno.ENOTEMPTY, errno.EEXIST):
                print(f"[SKIP] Giữ thư mục không rỗng: {path.relative_to(PROJECT_ROOT)}")
                continue
            print(f"[ERROR] Không thể xóa {path}: {exc}", file=sys.stderr)
            errors += 1

    print(
        f"Đã xóa {deleted_files}/{len(files)} file và "
        f"{deleted_directories}/{len(directories)} thư mục; lỗi: {errors}. "
        "Giữ nguyên thư mục gốc và phân loại."
    )
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
