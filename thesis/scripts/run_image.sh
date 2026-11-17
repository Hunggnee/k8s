#!/usr/bin/env bash
set -u
SESSION_COMMAND=("$0" "$@")
 
# ================================================================
# Container Image Security Pipeline
# ================================================================
 
set -o pipefail
 
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
 
SCANNER="$PROJECT_ROOT/scanners/scan_image.py"
REPORTER="$PROJECT_ROOT/report_module/generators/report_image.py"
NORMALIZER="$PROJECT_ROOT/report_module/normalize/normalize_image.py"
 
usage() {
    echo "Usage: $0 <image>"
    echo
    echo "Example:"
    echo "  $0 webgoat/webgoat"
}
 
if [[ $# -ne 1 ]]; then
    echo "[ERROR] Phải truyền đúng 1 image cần quét."
    usage
    exit 1
fi

IMAGE="$1"
 
if [[ -z "$IMAGE" ]]; then
    echo "[ERROR] Image không được rỗng."
    exit 1
fi
 
if [[ "$IMAGE" == -* ]]; then
    echo "[ERROR] Image không được bắt đầu bằng '-'."
    exit 1
fi
 
if [[ "$IMAGE" =~ [[:space:]] ]]; then
    echo "[ERROR] Image không được chứa khoảng trắng."
    exit 1
fi
 
if ! command -v python3 >/dev/null 2>&1; then
    echo "[ERROR] Không tìm thấy python3."
    exit 1
fi
 
source "$PROJECT_ROOT/scripts/session.sh"
session_start "$PROJECT_ROOT" "image" || exit 1
RESULT_DIR="$THESIS_RESULTS_DIR/raw/trivy"
NORMALIZED_DIR="$THESIS_RESULTS_DIR/normalized"
OUTPUT_DIR="$THESIS_REPORTS_DIR"

if [[ ! -f "$SCANNER" ]]; then
    echo "[ERROR] Không tìm thấy scanner: $SCANNER"
    exit 1
fi
 
if [[ ! -f "$REPORTER" ]]; then
    echo "[ERROR] Không tìm thấy report module: $REPORTER"
    exit 1
fi

if [[ ! -f "$NORMALIZER" ]]; then
    echo "[ERROR] Không tìm thấy module chuẩn hóa: $NORMALIZER"
    exit 1
fi
 
mkdir -p "$RESULT_DIR" "$NORMALIZED_DIR" "$OUTPUT_DIR"
 
# Phải khớp với safe_stem() trong scan_image.py và report_image.py.
SAFE_STEM="$(IMAGE="$IMAGE" python3 - <<'PY'
import os
import re
 
value = os.environ["IMAGE"]
stem = re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("_")
print(stem[:80] or "image")
PY
)"
 
JSON_FILE="$RESULT_DIR/${SAFE_STEM}.json"
NORMALIZED_FILE="$NORMALIZED_DIR/${SAFE_STEM}.normalized.json"
 
printf '%s\n' '======================================================================'
printf '%s\n' ' Container Image Security Pipeline'
printf '%s\n' '======================================================================'
printf 'Image        : %s\n' "$IMAGE"
printf 'JSON thô     : %s\n' "$JSON_FILE"
printf 'JSON chuẩn   : %s\n' "$NORMALIZED_FILE"
printf '%s\n' '======================================================================'
 
# ----------------------------------------------------------------
# 1. Scan image bằng Trivy
# ----------------------------------------------------------------
echo
printf '%s\n' '>>> [1/2] SCAN IMAGE'
python3 "$SCANNER" "$IMAGE" --result-dir "$RESULT_DIR"
SCAN_EXIT=$?
 
if [[ $SCAN_EXIT -ne 0 && $SCAN_EXIT -ne 3 ]]; then
    echo "[ERROR] scan_image.py thất bại, exit code: $SCAN_EXIT"
    exit "$SCAN_EXIT"
fi
 
# Kiểm tra JSON sau khi scan.
if [[ ! -s "$JSON_FILE" ]]; then
    echo "[ERROR] Không tìm thấy JSON hoặc JSON rỗng: $JSON_FILE"
    exit 1
fi
 
if ! python3 - "$JSON_FILE" <<'PY'
import json
import sys
 
path = sys.argv[1]
try:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
except Exception as exc:
    print(f"[ERROR] JSON không hợp lệ: {path}")
    print(f"        {exc}")
    sys.exit(1)
 
if not isinstance(data, dict):
    print(f"[ERROR] JSON không có root object: {path}")
    sys.exit(1)
 
print(f"[ OK ] JSON hợp lệ: {path}")
PY
then
    exit 1
fi
 
# ----------------------------------------------------------------
# 2. Chuẩn hóa JSON rồi tạo báo cáo (HTML/PDF/CSV)
#    report_image.py tự gọi normalize_image.py trong bộ nhớ và ghi thêm
#    bản chuẩn hóa ra $NORMALIZED_FILE (JSON thô ở bước 1 không bị sửa).
# ----------------------------------------------------------------
echo
printf '%s\n' '>>> [2/2] NORMALIZE + GENERATE IMAGE REPORT'
python3 "$REPORTER" --json "$JSON_FILE" --save-normalized "$NORMALIZED_FILE" --output-dir "$OUTPUT_DIR"
REPORT_EXIT=$?
 
if [[ $REPORT_EXIT -ne 0 && $REPORT_EXIT -ne 3 ]]; then
    echo "[ERROR] report_image.py thất bại, exit code: $REPORT_EXIT"
    exit "$REPORT_EXIT"
fi
 
printf '%s\n' '======================================================================'
printf '%s\n' ' IMAGE PIPELINE HOÀN TẤT'
printf '%s\n' '======================================================================'
printf 'Image : %s\n' "$IMAGE"
printf 'JSON thô   : %s\n' "$JSON_FILE"
printf 'JSON chuẩn : %s\n' "$NORMALIZED_FILE"
printf 'Output     : %s\n' "$OUTPUT_DIR"
printf '%s\n' '======================================================================'
 
if [[ $REPORT_EXIT -eq 3 ]]; then
    echo "[WARN] Đã sinh báo cáo cho dữ liệu partial; phiên trả exit 3."
    exit 3
fi
exit "$SCAN_EXIT"
