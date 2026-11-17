#!/usr/bin/env bash
# Sourced by pipeline wrappers; shares one session across all stages.
session_start() {
    umask 077
    local project_root="$1" kind="$2" session_env
    session_env="$(python3 "$project_root/report_module/sessions.py" begin "$kind" "${SESSION_COMMAND[@]}")" || return 1
    eval "$session_env"
    SESSION_HELPER="$project_root/report_module/sessions.py"
    trap 'session_finish "$?"' EXIT
    printf 'Session      : %s (UTC)\n' "$THESIS_SESSION_ID"
    printf 'Results      : %s\n' "$THESIS_RESULTS_DIR"
    printf 'Reports      : %s\n' "$THESIS_REPORTS_DIR"
}

session_finish() {
    local code="$1"
    trap - EXIT
    if ! python3 "$SESSION_HELPER" finish "$code"; then
        echo "[ERROR] Không hoàn tất được metadata/checksum của phiên." >&2
        exit 1
    fi
    return "$code"
}
