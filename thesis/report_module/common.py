"""Shared provenance, validation and atomic output helpers (no third-party dependencies)."""
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import html
import json
import os
import re
import shutil
import subprocess
import tempfile
import uuid
from report_module.privacy import sanitized
from report_module.contracts import scan_metadata, text_fields


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def new_run_id():
    return os.environ.get('THESIS_RUN_ID') or uuid.uuid4().hex


def processing_run_id():
    """Identity of a transformation/render, independent of the scan/session."""
    return uuid.uuid4().hex


def diagnostics_incomplete(stderr):
    """Conservative execution signal, independent of finding severity/counts.

    Keep full diagnostics in restricted raw metadata, never copy log lines into
    reports. Ordinary informational warnings do not constitute this signal.
    """
    return bool(re.search(r'\b(?:ERROR|FATAL)\b|\bWARN(?:ING)?\b[^\n]*\b(?:failed|unable|forbidden|denied|incomplete|timeout)\b',
                          stderr or '', re.I))


def report_exit_code(scan):
    """Rendering success cannot erase a known collection/coverage failure."""
    scan = scan or {}
    if (scan.get('status') in ('error', 'partial') or scan.get('attempt_status') == 'error'
            or scan.get('verification') in ('mismatch', 'invalid')
            or (scan.get('coverage') or {}).get('status') in ('partial', 'inconclusive')):
        return 3
    if scan.get('verification') == 'matched' and (scan.get('coverage') or {}).get('status') == 'unknown':
        return 3
    return 0


def hunter_report_state(targets):
    """One collection status for Hunter JSON, HTML, exit code and catalog.

    Legacy observations without metadata remain readable as unknown. Their
    report-only exit code stays zero; this does not establish scan success.
    """
    states, coverages = [], []
    for target in targets:
        scan = target.get('scan') or {}
        coverage = (scan.get('coverage') or {}).get('status', 'unknown')
        native_exit = scan.get('scanner_exit_code')
        wrapper_exit = scan.get('wrapper_exit_code')
        failed = (target.get('missing') or target.get('stale') or target.get('error_type')
                  or scan.get('status') in ('error', 'failed', 'timeout')
                  or scan.get('attempt_status') in ('error', 'failed', 'timeout')
                  or scan.get('verification') in ('mismatch', 'invalid')
                  or scan.get('payload_valid') is False
                  or (native_exit is not None and (type(native_exit) is not int or native_exit != 0))
                  or wrapper_exit not in (None, 0, 3))
        if failed:
            state = 'error'
        elif report_exit_code(scan) or wrapper_exit == 3:
            state = 'partial'
        elif (scan.get('status') == 'success' and scan.get('verification') == 'matched'
              and coverage == 'observed'):
            state = 'success'
        else:
            state = 'unknown'
        states.append(state)
        coverages.append(coverage)
    if not states:
        return {'status': 'unknown', 'coverage': 'unknown', 'exit_code': 1}
    if all(state == 'error' for state in states):
        return {'status': 'error', 'coverage': 'unknown', 'exit_code': 1}
    if all(state == 'success' for state in states):
        status = 'success'
    elif all(state == 'unknown' for state in states):
        status = 'unknown'
    else:
        status = 'partial'
    if all(value == 'inconclusive' for value in coverages) and 'error' not in states:
        coverage = 'inconclusive'
    elif status == 'partial':
        coverage = 'partial'
    elif all(value == 'observed' for value in coverages):
        coverage = 'observed'
    else:
        coverage = 'unknown'
    return {'status': status, 'coverage': coverage, 'exit_code': 3 if status == 'partial' else 0}


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def atomic_text(path, content):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent,
                                         prefix='.' + path.name + '.', suffix='.tmp', delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def atomic_json(path, data):
    atomic_text(path, json.dumps(data, ensure_ascii=False, indent=2) + '\n')


def version_snapshot(command):
    try:
        proc = subprocess.run(command, text=True, capture_output=True, timeout=15, check=False)
        text = proc.stdout.strip() or proc.stderr.strip()
        try:
            data = json.loads(text)
        except ValueError:
            data = text
        return {'observed_at': now_iso(), 'exit_code': proc.returncode, 'data': data}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {'observed_at': now_iso(), 'error': str(exc)}


def read_scan_metadata(path):
    """Never attach success from a different/failed scan to an old raw payload."""
    path = Path(path)
    sidecar = path.with_suffix('.meta.json')
    if not sidecar.is_file():
        return {'verification': 'unavailable', 'status': 'unknown',
                'note': 'Không có metadata xác minh lần quét.'}
    try:
        meta = json.loads(sidecar.read_text())
        if not isinstance(meta, dict):
            raise ValueError('Metadata root phải là object')
        matched = meta.get('output_sha256') == sha256(path)
        out = {k: v for k, v in meta.items() if k not in ('stdout', 'stderr')}
        out['attempt_status'] = meta.get('status')
        out['verification'] = 'matched' if matched else 'mismatch'
        if not matched or meta.get('status') != 'success':
            out['status'] = 'unknown'
            out['note'] = 'Không xác minh dữ liệu của lần quét thành công mới nhất; không dùng JSON cũ như kết quả mới.'
        scan_metadata(out)
        return sanitized(out)
    except (OSError, ValueError, TypeError) as exc:
        return {'verification': 'invalid', 'status': 'unknown', 'note': str(exc)}


def provenance_html(scan):
    scan = scan or {}
    esc = lambda value: html.escape(str(value if value is not None else 'N/A'))
    tool = scan.get('tool') or {}
    before = (scan.get('tool_before') or {}).get('data') or {}
    tool_version = tool.get('version') or (before.get('Version') if isinstance(before, dict) else None)
    rows = [('Công cụ quét', scan.get('executable')), ('Phiên bản công cụ', tool_version),
            ('Run ID', scan.get('run_id')), ('Metadata', scan.get('verification', 'unavailable')),
            ('Thực thi', scan.get('status', 'unknown')), ('SHA-256 JSON', scan.get('output_sha256')),
            ('Bắt đầu / kết thúc', str(scan.get('started_at', 'N/A')) + ' / ' + str(scan.get('finished_at', 'N/A'))),
            ('Log công cụ quét', scan.get('log_path')), ('Phạm vi', (scan.get('coverage') or {}).get('status', 'unknown'))]
    if scan.get('note'):
        rows.append(('Ghi chú', scan['note']))
    return '<h3>Truy vết lần quét</h3><table><tbody>' + ''.join(
        '<tr><th>' + esc(k) + '</th><td>' + esc(v) + '</td></tr>' for k, v in rows) + '</tbody></table>'


def validate_hunter_payload(data):
    if not isinstance(data, dict):
        raise ValueError('kube-hunter JSON root phải là object')
    for key in ('nodes', 'services', 'vulnerabilities'):
        rows = data.get(key)
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            raise ValueError(f'kube-hunter.{key} phải là array object')
        for row in rows:
            text_fields(row, 'description evidence hunter category avd_reference', 'kube-hunter.' + key)
            if not isinstance(row.get('location'), str) or not row['location']:
                raise ValueError(f'kube-hunter.{key} thiếu location')
            required = ('service',) if key == 'services' else ('vid', 'vulnerability', 'severity') if key == 'vulnerabilities' else ('type',)
            if any(not isinstance(row.get(field), str) or not row[field] for field in required):
                raise ValueError(f'kube-hunter.{key} thiếu trường bắt buộc')
            if key == 'vulnerabilities' and row['severity'].upper() not in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'):
                raise ValueError('Severity kube-hunter không hợp lệ')
    return data


def render_pdf_atomic(html_text, pdf_path, runner=None, *, source_ids=None):
    """Keep previous PDF on every failure; report sidecar identifies failed attempts."""
    pdf_path = Path(pdf_path)
    pdf_path.parent.mkdir(parents=True, exist_ok=True)
    metadata_path = pdf_path.with_suffix('.pdf.meta.json')
    render_id = processing_run_id()
    meta = {'schema': 'pdf-render/1', 'run_id': render_id, 'pdf_render_id': render_id,
            'session_run_id': os.environ.get('THESIS_RUN_ID'), 'started_at': now_iso(),
            'source_ids': source_ids or {},
            'status': 'error', 'session_id': os.environ.get('THESIS_SESSION_ID'),
            'html_sha256': hashlib.sha256(html_text.encode()).hexdigest()}
    source_path = temporary_pdf = None
    try:
        executable = shutil.which('weasyprint')
        meta['renderer_executable'] = executable
        if not executable:
            raise OSError('Không tìm thấy weasyprint trong PATH')
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=pdf_path.parent,
                                         prefix='.' + pdf_path.stem + '.', suffix='.html', delete=False) as handle:
            source_path = Path(handle.name)
            handle.write(html_text)
        temporary_pdf = source_path.with_suffix('.pdf')
        proc = (runner or subprocess.run)([executable, str(source_path), str(temporary_pdf)],
                                          capture_output=True, text=True, check=False, timeout=180)
        meta['renderer_exit_code'] = proc.returncode
        meta['diagnostics'] = sanitized((proc.stderr or '')[-12000:])
        if proc.returncode != 0:
            raise ValueError('WeasyPrint trả mã lỗi ' + str(proc.returncode))
        content = temporary_pdf.read_bytes()
        if not content.startswith(b'%PDF-') or not content.rstrip().endswith(b'%%EOF'):
            raise ValueError('Output PDF thiếu header/trailer hợp lệ')
        os.replace(temporary_pdf, pdf_path)
        meta.update(status='success', pdf_sha256=sha256(pdf_path), bytes=pdf_path.stat().st_size)
        return True
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        meta['error'] = sanitized(str(exc))
        meta['previous_pdf_retained'] = pdf_path.is_file()
        meta['retained_pdf_sha256'] = sha256(pdf_path) if pdf_path.is_file() else None
        print('[ERROR] PDF: ' + meta['error'])
        return False
    finally:
        for path in (source_path, temporary_pdf):
            if path is not None:
                path.unlink(missing_ok=True)
        meta['finished_at'] = now_iso()
        atomic_json(metadata_path, meta)
