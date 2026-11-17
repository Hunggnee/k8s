#!/usr/bin/env bash
set -u
SESSION_COMMAND=("$0" "$@")

# ================================================================
# Kubernetes Cluster Pipeline (kube-hunter)
#   1. Quét bằng kube-hunter   -> results/kube-hunter/<session>/raw/*.json
#   2. Tạo báo cáo PDF từ JSON -> reports/kube-hunter/<session>/
# Pipeline này độc lập với run_k8s.sh.
#
#   ./run_kube_hunter.sh                       quét master + worker mặc định, PDF gồm cả hai
#   ./run_kube_hunter.sh --ip 192.168.10.20    quét thủ công 1 IP
#   ./run_kube_hunter.sh --ip 192.168.10.20 --output master-test.json
# ================================================================

set -o pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

SCANNER="$PROJECT_ROOT/scanners/cluster/scan_kube_hunter.py"
REPORTER="$PROJECT_ROOT/report_module/generators/report_kube_hunter.py"

usage() {
    echo "Usage: $0 [--ip IP] [--output NAME]"
    echo
    echo "Options:"
    echo "  --ip IP         Quét thủ công đúng 1 địa chỉ IP."
    echo "                  Bỏ trống: quét master và worker mặc định (xem DEFAULT_TARGETS"
    echo "                  trong scan_kube_hunter.py) và tạo PDF từ cả hai kết quả."
    echo "  --output NAME   Tên file JSON kết quả (chỉ dùng cùng --ip)."
    echo "                  Chỉ có tên thì lưu trong results/kube-hunter/<session>/raw/;"
    echo "                  tự thêm đuôi .json nếu thiếu. Mặc định: kube-hunter-<ip>.json"
    echo
    echo "Examples:"
    echo "  $0"
    echo "  $0 --ip 192.168.10.20"
    echo "  $0 --ip 192.168.10.20 --output master-test.json"
}

IP=""
OUT_NAME=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --ip)
            [[ $# -ge 2 ]] || { echo "[ERROR] --ip cần một giá trị."; usage; exit 1; }
            IP="$2"; shift 2 ;;
        --output)
            [[ $# -ge 2 ]] || { echo "[ERROR] --output cần một giá trị."; usage; exit 1; }
            OUT_NAME="$2"; shift 2 ;;
        -h|--help)
            usage; exit 0 ;;
        *)
            echo "[ERROR] Tham số không hợp lệ: $1"
            usage; exit 1 ;;
    esac
done

if [[ -n "$OUT_NAME" && -z "$IP" ]]; then
    echo "[ERROR] --output chỉ dùng được cùng --ip."
    exit 1
fi

if [[ -n "$IP" && ( "$IP" == -* || "$IP" =~ [[:space:]] ) ]]; then
    echo "[ERROR] Địa chỉ IP không hợp lệ: '$IP'"
    exit 1
fi

if [[ -n "$OUT_NAME" && "$OUT_NAME" == -* ]]; then
    echo "[ERROR] Tên file output không hợp lệ: '$OUT_NAME'"
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "[ERROR] Không tìm thấy python3."
    exit 1
fi

source "$PROJECT_ROOT/scripts/session.sh"
session_start "$PROJECT_ROOT" "kube-hunter" || exit 1
RESULT_DIR="$THESIS_RESULTS_DIR/raw"
OUTPUT_DIR="$THESIS_REPORTS_DIR"

if [[ ! -f "$SCANNER" ]]; then
    echo "[ERROR] Không tìm thấy scanner: $SCANNER"
    exit 1
fi

if [[ ! -f "$REPORTER" ]]; then
    echo "[ERROR] Không tìm thấy report module: $REPORTER"
    exit 1
fi

mkdir -p "$RESULT_DIR" "$OUTPUT_DIR"

# ----------------------------------------------------------------
# Xác định file JSON (chế độ thủ công) và lệnh scan/report tương ứng
# ----------------------------------------------------------------
JSON_FILE=""
SCAN_ARGS=(--result-dir "$RESULT_DIR")
REPORT_ARGS=(--input-dir "$RESULT_DIR")

if [[ -n "$IP" ]]; then
    if [[ -z "$OUT_NAME" ]]; then
        SAFE_IP="$(printf '%s' "$IP" | sed -E 's/[^A-Za-z0-9._-]+/_/g')"
        OUT_NAME="kube-hunter-${SAFE_IP}.json"
    fi
    [[ "$OUT_NAME" == *.json ]] || OUT_NAME="${OUT_NAME}.json"

    if [[ "$OUT_NAME" == */* ]]; then
        JSON_FILE="$(python3 "$SESSION_HELPER" file "$OUT_NAME")" || exit 1
    else
        JSON_FILE="$RESULT_DIR/$OUT_NAME"
    fi
    SCAN_ARGS=(--ip "$IP" --output "$JSON_FILE")
    REPORT_ARGS=(--json "$JSON_FILE")
fi

printf '%s\n' '======================================================================'
printf '%s\n' ' Kubernetes Cluster Pipeline (kube-hunter)'
printf '%s\n' '======================================================================'
if [[ -n "$IP" ]]; then
    printf 'Chế độ       : thủ công\n'
    printf 'IP           : %s\n' "$IP"
    printf 'JSON         : %s\n' "$JSON_FILE"
else
    printf 'Chế độ       : mặc định (master + worker)\n'
    printf 'JSON dir     : %s\n' "$RESULT_DIR"
fi
printf '%s\n' '======================================================================'

# ----------------------------------------------------------------
# 1. Scan bằng kube-hunter
# ----------------------------------------------------------------
echo
printf '%s\n' '>>> [1/2] SCAN (kube-hunter)'
python3 "$SCANNER" "${SCAN_ARGS[@]}"
SCAN_EXIT=$?

case $SCAN_EXIT in
    0) ;;
    3)
        echo "[WARN] Chỉ quét được một phần mục tiêu; vẫn tạo PDF từ dữ liệu có sẵn."
        echo "[WARN] Mục tiêu quét lỗi được ghi thiếu dữ liệu mới; reporter loại JSON cũ nếu metadata cho biết lần thử thất bại."
        ;;
    *)
        echo "[ERROR] scan_kube_hunter.py thất bại, exit code: $SCAN_EXIT"
        exit "$SCAN_EXIT"
        ;;
esac

# Chế độ thủ công: kiểm tra JSON vừa tạo.
if [[ -n "$JSON_FILE" ]]; then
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
fi

# ----------------------------------------------------------------
# 2. Tạo PDF từ JSON
# ----------------------------------------------------------------
echo
printf '%s\n' '>>> [2/2] GENERATE KUBE-HUNTER REPORT'
python3 "$REPORTER" --output-dir "$OUTPUT_DIR" ${REPORT_ARGS[@]+"${REPORT_ARGS[@]}"}
REPORT_EXIT=$?

if [[ $REPORT_EXIT -ne 0 && $REPORT_EXIT -ne 3 ]]; then
    echo "[ERROR] report_kube_hunter.py thất bại, exit code: $REPORT_EXIT"
    exit "$REPORT_EXIT"
fi

printf '%s\n' '======================================================================'
printf '%s\n' ' HUNTER PIPELINE HOÀN TẤT'
printf '%s\n' '======================================================================'
if [[ -n "$JSON_FILE" ]]; then
    printf 'JSON  : %s\n' "$JSON_FILE"
else
    printf 'JSON  : %s\n' "$RESULT_DIR"
fi
printf 'Output: %s\n' "$OUTPUT_DIR"
printf '%s\n' '======================================================================'

if [[ $REPORT_EXIT -eq 3 ]]; then exit 3; fi
exit "$SCAN_EXIT"
