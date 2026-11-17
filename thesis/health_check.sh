#!/usr/bin/env bash
# health_check.sh
# Quét cụm đang chạy bằng Trivy Kubernetes (cluster + Node Collector) và kube-hunter,
# chuẩn hóa, sinh report và lưu lịch sử từng lần chạy. Không tự cài lịch cron.
#
# Luồng:
#   1. Khóa chống chạy chồng và kiểm tra dependency trước khi quét.
#   2. Trivy K8s -> results/k8s/<session>/raw/ -> normalized/.
#   3. report_module/generators/report_k8s.py -> reports/k8s/<session>/.
#   4. kube-hunter -> results/kube-hunter/<session>/raw/; report vào reports/.
#   5. Lưu snapshot cluster, log và metadata trong đúng thư mục lần chạy.
#   6. Giữ lại KEEP_RUNS lần chạy gần nhất
#
# LƯU Ý:
# - Chỉ quét cluster: không gọi pipeline image/manifest độc lập hoặc Kubesec.
# - Cron tự dùng ${HEALTH_CHECK_VENV:-$HOME/thesis-env}; có thể gọi rõ --cron.
# - Chạy thủ công không có --cron thì giữ môi trường shell hiện tại.
# - Chỉ kích hoạt venv có sẵn, không tự tạo venv hoặc cài dependency.
# - kube-hunter dùng KH_MASTER_IP/KH_WORKER_IP hoặc IP mặc định của scanner.
# - Node Collector phải được cấu hình trong scanners/cluster/scan_trivy_k8s.py.
#   Với cluster có control-plane taint, scan_trivy_k8s.py cần dùng:
#     --tolerations node-role.kubernetes.io/control-plane=:NoSchedule
#
# Exit code:
#   0 = thành công
#   1 = lỗi prerequisite/scan/normalize/report
#   3 = kube-hunter chỉ quét được một phần, báo cáo vẫn được lưu
#   0 = bỏ qua nếu lần chạy trước vẫn đang chạy

set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SESSION_COMMAND=("$0" "$@")
KEEP_RUNS="${KEEP_RUNS:-96}"

if [[ ! "$KEEP_RUNS" =~ ^(0|[1-9][0-9]*)$ ]]; then
    echo "[ERROR] KEEP_RUNS phải là số nguyên không âm (0 = giữ toàn bộ lịch sử)." >&2
    exit 1
fi

if [[ $# -gt 1 || ( $# -eq 1 && "${1:-}" != "--cron" ) ]]; then
    echo "Cách dùng: $0 [--cron]" >&2
    exit 1
fi

# Nhận diện cron qua chuỗi tiến trình cha trên Linux, kể cả khi có /bin/sh -c.
# Không dùng việc thiếu TTY để suy ra cron (chạy thủ công có thể redirect log).
called_by_cron() {
    local ancestor="$PPID" process_name parent key value rest
    while [[ "$ancestor" =~ ^[0-9]+$ && "$ancestor" -gt 1 ]]; do
        [[ -r "/proc/$ancestor/comm" && -r "/proc/$ancestor/status" ]] || return 1
        IFS= read -r process_name <"/proc/$ancestor/comm" || return 1
        case "$process_name" in
            cron|crond|CRON|CROND) return 0 ;;
        esac
        parent=0
        while read -r key value rest; do
            if [[ "$key" == "PPid:" ]]; then
                parent="$value"
                break
            fi
        done <"/proc/$ancestor/status"
        [[ "$parent" != "$ancestor" ]] || return 1
        ancestor="$parent"
    done
    return 1
}

# Bổ sung PATH cho môi trường chạy định kỳ, giữ ưu tiên của shell hiện tại.
export PATH="${PATH:-/usr/bin:/bin}:$HOME/.local/bin:/usr/local/bin:/usr/local/sbin:/usr/bin:/bin"

CRON_VENV_ACTIVE=0
if [[ "${1:-}" == "--cron" ]] || called_by_cron; then
    HEALTH_CHECK_VENV="${HEALTH_CHECK_VENV:-$HOME/thesis-env}"
    if [[ ! -r "$HEALTH_CHECK_VENV/bin/activate" || ! -x "$HEALTH_CHECK_VENV/bin/python3" ]]; then
        echo "[ERROR] Venv cho cron không hợp lệ: $HEALTH_CHECK_VENV (cần bin/activate và bin/python3)." >&2
        exit 1
    fi
    if ! source "$HEALTH_CHECK_VENV/bin/activate"; then
        echo "[ERROR] Không kích hoạt được venv cho cron: $HEALTH_CHECK_VENV" >&2
        exit 1
    fi
    CRON_VENV_ACTIVE=1
fi

export KUBECONFIG="${KUBECONFIG:-$HOME/.kube/config}"

SCANNER="$ROOT/scanners/cluster/scan_trivy_k8s.py"
NORMALIZER="$ROOT/report_module/normalize/normalize_k8s.py"
RULES_FILE="$ROOT/report_module/config/triage_rules.yaml"
REPORT_SCRIPT="$ROOT/report_module/generators/report_k8s.py"
HUNTER_SCANNER="$ROOT/scanners/cluster/scan_kube_hunter.py"
HUNTER_REPORT_SCRIPT="$ROOT/report_module/generators/report_kube_hunter.py"

HISTORY="$ROOT/history"
LOG_DIR="$ROOT/logs"
LOG_FILE="$LOG_DIR/run_all.log"
LOCK_FILE="$LOG_DIR/health-check.lock"

mkdir -p "$HISTORY" "$LOG_DIR"
cd "$ROOT"

log() {
    printf '%s [%s] %s\n' "$(date '+%F %T')" "$1" "${*:2}" | tee -a "$LOG_FILE"
}

# ---------------------------------------------------------------------------
# Chặn chạy chồng: cron 30 phút nhưng lần trước có thể chưa kết thúc.
# ---------------------------------------------------------------------------
exec 9>"$LOCK_FILE"
if ! flock -n 9; then
    log SKIP "Lần quét trước vẫn đang chạy, bỏ qua lượt này."
    exit 0
fi

source "$ROOT/scripts/session.sh"
session_start "$ROOT" "health-check" || exit 1
TS="$THESIS_SESSION_ID"
START_ISO="$(date --iso-8601=seconds)"
RUN_DIR="$HISTORY/$TS"
TRIVY_DIR="$THESIS_K8S_RESULTS_DIR/raw"
LATEST_JSON="$TRIVY_DIR/trivy-k8s.json"
NORM_FILE="$THESIS_K8S_RESULTS_DIR/normalized/trivy-k8s.normalized.json"
HUNTER_DIR="$THESIS_KUBE_HUNTER_RESULTS_DIR/raw"
TRIVY_REPORT_DIR="$THESIS_K8S_REPORTS_DIR"
HUNTER_REPORT_DIR="$THESIS_KUBE_HUNTER_REPORTS_DIR"


on_error() {
    log ERROR "Dừng ở dòng $LINENO (lệnh: $BASH_COMMAND)"
}
trap on_error ERR

START_EPOCH="$(date +%s)"
REPORT_OK=0
TRIVY_PIPELINE_PARTIAL=0
HUNTER_SCAN_EXIT=1
HUNTER_REPORT_OK=0

# Không dùng lại thư mục của một phiên khác nếu trùng timestamp.
mkdir "$RUN_DIR"
export THESIS_SESSION_HISTORY_DIR="$RUN_DIR"
AGGREGATE_LOG="$LOG_FILE"
LOG_FILE="$RUN_DIR/pipeline.log"
health_finish() {
    local code="$1"
    trap - EXIT
    if ! python3 -B -m report_module.history --keep "$KEEP_RUNS" --pending-session "$THESIS_SESSION_ID" --apply >>"$LOG_FILE" 2>&1; then
        log ERROR "Retention thất bại; dữ liệu phiên vẫn được giữ."
        code=1
    fi
    if ! python3 "$SESSION_HELPER" finish "$code"; then
        echo "[ERROR] Không hoàn tất metadata của phiên." >&2
        code=1
    fi
    exit "$code"
}
trap 'health_finish "$?"' EXIT
mkdir -p "$TRIVY_DIR" "$HUNTER_DIR" "$TRIVY_REPORT_DIR" "$HUNTER_REPORT_DIR"

log INFO "===== Bắt đầu Trivy K8s + kube-hunter: $TS ====="
if [[ "$CRON_VENV_ACTIVE" == 1 ]]; then
    log INFO "Venv cron: $VIRTUAL_ENV; python3=$(command -v python3)"
fi

# ---------------------------------------------------------------------------
# 1. Kiểm tra prerequisite (làm TRƯỚC khi quét vì một lần quét kéo dài tới 10 phút)
# ---------------------------------------------------------------------------
for cmd in kubectl python3 trivy kube-hunter weasyprint; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        log ERROR "Thiếu lệnh: $cmd (PATH=$PATH)"
        exit 1
    fi
done

[[ -f "$SCANNER" ]] || {
    log ERROR "Không thấy scanner: $SCANNER"
    exit 1
}

[[ -f "$NORMALIZER" ]] || {
    log ERROR "Không thấy normalizer: $NORMALIZER"
    exit 1
}

[[ -f "$RULES_FILE" ]] || {
    log ERROR "Không thấy file luật: $RULES_FILE"
    exit 1
}

[[ -f "$REPORT_SCRIPT" ]] || {
    log ERROR "Không thấy report script: $REPORT_SCRIPT"
    exit 1
}

for file in "$HUNTER_SCANNER" "$HUNTER_REPORT_SCRIPT"; do
    [[ -f "$file" ]] || {
        log ERROR "Không thấy module kube-hunter: $file"
        exit 1
    }
done


if ! python3 -c 'import yaml, packaging' >/dev/null 2>&1; then
    log ERROR "normalize_k8s.py cần PyYAML và packaging trong Python hiện tại."
    exit 1
fi

if ! python3 "$NORMALIZER" --rules "$RULES_FILE" --validate >>"$LOG_FILE" 2>&1; then
    log ERROR "File luật không hợp lệ: $RULES_FILE (dừng trước khi quét để khỏi mất thời gian)."
    exit 1
fi

CONTEXT="$(kubectl config current-context)"
log INFO "Cluster context: $CONTEXT"

if ! kubectl --context "$CONTEXT" --request-timeout=15s get nodes >/dev/null 2>&1; then
    log ERROR "Không kết nối được Kubernetes API server."
    exit 1
fi

log INFO "Node status:"
kubectl --context "$CONTEXT" get nodes -o wide | tee -a "$LOG_FILE"

# ---------------------------------------------------------------------------
# Chỉ quan sát namespace tạm; không xóa namespace không có bằng chứng sở hữu.
# ---------------------------------------------------------------------------
if kubectl --context "$CONTEXT" get namespace trivy-temp >/dev/null 2>&1; then
    log WARN "Có trivy-temp: kiểm tra Job/Pod và chủ sở hữu trước khi dọn thủ công."
fi

# ---------------------------------------------------------------------------
# 2. Scan cluster bằng scanner có sẵn.
#
# scan_trivy_k8s.py chịu trách nhiệm thực hiện Trivy K8s + Node Collector.
# Không gọi trực tiếp `trivy` ở đây để tránh nhân đôi logic với scanner.
# ---------------------------------------------------------------------------
SCANNER_LOG="$RUN_DIR/trivy-pipeline.log"

log INFO "[1/5] Gọi scanner: $SCANNER"

TRIVY_SCAN_EXIT=0
python3 "$SCANNER" --context "$CONTEXT" --result-dir "$TRIVY_DIR" >"$SCANNER_LOG" 2>&1 || TRIVY_SCAN_EXIT=$?
if [[ "$TRIVY_SCAN_EXIT" == 3 ]]; then
    TRIVY_PIPELINE_PARTIAL=1
    log WARN "Trivy trả dữ liệu hợp lệ nhưng coverage chưa đầy đủ; vẫn chuẩn hóa và báo cáo."
elif [[ "$TRIVY_SCAN_EXIT" != 0 ]]; then
    cat "$SCANNER_LOG" >>"$LOG_FILE"
    log ERROR "Scanner Trivy K8s thất bại (exit $TRIVY_SCAN_EXIT); xem log phiên."
    exit "$TRIVY_SCAN_EXIT"
fi

cat "$SCANNER_LOG" >>"$LOG_FILE"

# Scanner phải tạo JSON latest.
if [[ ! -s "$LATEST_JSON" ]]; then
    log ERROR "Scanner chạy xong nhưng không có JSON: $LATEST_JSON"
    log ERROR "Debug: kubectl --context "$CONTEXT" get jobs -A"
    log ERROR "Debug: kubectl --context "$CONTEXT" get pods -A -o wide"
    log ERROR "Debug: kubectl --context "$CONTEXT" get events -A --sort-by='.lastTimestamp'"
    exit 1
fi

# Kiểm tra JSON cơ bản nếu jq có sẵn.
if command -v jq >/dev/null 2>&1; then
    if ! jq empty "$LATEST_JSON" >/dev/null 2>&1; then
        log ERROR "JSON Trivy không hợp lệ: $LATEST_JSON"
        exit 1
    fi
fi

log INFO "Trivy K8s scan thành công: $LATEST_JSON"

# ---------------------------------------------------------------------------
# 3. Chuẩn hóa JSON (input của báo cáo)
# ---------------------------------------------------------------------------
log INFO "[2/5] Chuẩn hóa JSON: $NORMALIZER"

if ! python3 "$NORMALIZER" \
        --json "$LATEST_JSON" \
        --rules "$RULES_FILE" \
        --output "$NORM_FILE" >>"$LOG_FILE" 2>&1; then
    log ERROR "normalize_k8s.py thất bại."
    exit 1
fi

if [[ ! -s "$NORM_FILE" ]]; then
    log ERROR "Không thấy JSON chuẩn hóa hoặc file rỗng: $NORM_FILE"
    exit 1
fi

log INFO "Chuẩn hóa thành công: $NORM_FILE"

# ---------------------------------------------------------------------------
# 4. Tạo history theo timestamp (JSON gốc + JSON chuẩn hóa + snapshot cluster).
#    Làm trước bước report để report lỗi vẫn còn dữ liệu của lần quét.
# ---------------------------------------------------------------------------
# Snapshot cluster tại thời điểm scan, phục vụ debug/audit.
kubectl --context "$CONTEXT" get nodes -o wide >"$RUN_DIR/nodes.txt" 2>&1 || true
kubectl --context "$CONTEXT" get pods -A -o wide >"$RUN_DIR/pods.txt" 2>&1 || true
kubectl --context "$CONTEXT" get jobs -A >"$RUN_DIR/jobs.txt" 2>&1 || true
kubectl --context "$CONTEXT" get events -A --sort-by='.lastTimestamp' >"$RUN_DIR/events.txt" 2>&1 || true

cat >"$RUN_DIR/metadata.txt" <<EOF
timestamp=$TS
run_id=$THESIS_RUN_ID
started_at=$START_ISO
context=$CONTEXT
scanner=$SCANNER
normalizer=$NORMALIZER
rules=$RULES_FILE
hunter_scanner=$HUNTER_SCANNER
hunter_reporter=$HUNTER_REPORT_SCRIPT
hunter_result_dir=$HUNTER_DIR
k8s_results_dir=$THESIS_K8S_RESULTS_DIR
k8s_reports_dir=$THESIS_K8S_REPORTS_DIR
hunter_results_dir=$THESIS_KUBE_HUNTER_RESULTS_DIR
hunter_reports_dir=$THESIS_KUBE_HUNTER_REPORTS_DIR
EOF

# ---------------------------------------------------------------------------
# 5. Sinh report từ JSON đã chuẩn hóa (ghi vào history của lần chạy này).
# ---------------------------------------------------------------------------
log INFO "[3/5] Gọi report script: $REPORT_SCRIPT"

if python3 "$REPORT_SCRIPT" \
        --json "$NORM_FILE" \
        --output-dir "$TRIVY_REPORT_DIR" \
        >>"$LOG_FILE" 2>&1; then

    REPORT_OK=1

    log INFO "Sinh report thành công."
else
    REPORT_EXIT=$?
    if [[ "$REPORT_EXIT" == 3 ]]; then
        REPORT_OK=1
        TRIVY_PIPELINE_PARTIAL=1
        log WARN "Đã sinh report Trivy cho dữ liệu partial."
    else
        log ERROR "Report script thất bại (exit $REPORT_EXIT)."
    fi
fi

echo "report_ok=$REPORT_OK" >>"$RUN_DIR/metadata.txt"

# ---------------------------------------------------------------------------
# 6. Quét kube-hunter và chỉ đọc kết quả trong đúng phiên hiện tại khi báo cáo.
# ---------------------------------------------------------------------------
HUNTER_LOG="$HUNTER_DIR/hunter-pipeline.log"
log INFO "[4/5] Gọi kube-hunter: $HUNTER_SCANNER"
if python3 "$HUNTER_SCANNER" --result-dir "$HUNTER_DIR" >"$HUNTER_LOG" 2>&1; then
    HUNTER_SCAN_EXIT=0
else
    HUNTER_SCAN_EXIT=$?
fi
case "$HUNTER_SCAN_EXIT" in
    0) log INFO "kube-hunter quét thành công mọi mục tiêu." ;;
    3) log WARN "kube-hunter chỉ quét được một phần; vẫn sinh báo cáo, phiên trả mã 3." ;;
    *) log ERROR "kube-hunter thất bại (exit $HUNTER_SCAN_EXIT); xem $HUNTER_LOG." ;;
esac

if [[ "$HUNTER_SCAN_EXIT" == 0 || "$HUNTER_SCAN_EXIT" == 3 ]]; then
    log INFO "[5/5] Gọi report kube-hunter: $HUNTER_REPORT_SCRIPT"
    if python3 "$HUNTER_REPORT_SCRIPT" \
            --input-dir "$HUNTER_DIR" \
            --output-dir "$HUNTER_REPORT_DIR" >>"$HUNTER_LOG" 2>&1; then
        HUNTER_REPORT_OK=1
        log INFO "Sinh report kube-hunter thành công: $HUNTER_DIR"
    else
        REPORT_EXIT=$?
        if [[ "$REPORT_EXIT" == 3 ]]; then
            HUNTER_REPORT_OK=1
            HUNTER_SCAN_EXIT=3
            log WARN "Đã sinh report kube-hunter cho dữ liệu partial."
        else
            log ERROR "Report kube-hunter thất bại; xem $HUNTER_LOG."
        fi
    fi
fi
cat "$HUNTER_LOG" >>"$LOG_FILE"

{
    echo "hunter_scan_exit=$HUNTER_SCAN_EXIT"
    echo "hunter_report_ok=$HUNTER_REPORT_OK"
    echo "finished_at=$(date --iso-8601=seconds)"
} >>"$RUN_DIR/metadata.txt"

# ---------------------------------------------------------------------------
# 7. Retention chạy trong EXIT trap, trước khi kết sổ trạng thái/checksum.
# Chỉ xóa history đã được đánh dấu thuộc chương trình; giữ raw/reports ở phiên gốc.
# ---------------------------------------------------------------------------
ELAPSED=$(( $(date +%s) - START_EPOCH ))

if [[ "$REPORT_OK" == "1" && "$HUNTER_REPORT_OK" == "1" ]]; then
    if [[ "$HUNTER_SCAN_EXIT" == "3" || "$TRIVY_PIPELINE_PARTIAL" == "1" ]]; then
        log WARN "===== Hoàn tất một phần sau ${ELAPSED}s ====="
        log INFO "History: $RUN_DIR"
        exit 3
    fi
    log INFO "===== Hoàn tất sau ${ELAPSED}s ====="
    log INFO "History: $RUN_DIR"
    exit 0
else
    log ERROR "===== Có bước scan/report thất bại sau ${ELAPSED}s ====="
    log ERROR "History: $RUN_DIR"
    exit 1
fi
