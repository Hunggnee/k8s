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


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def new_run_id():
    return os.environ.get('THESIS_RUN_ID') or uuid.uuid4().hex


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
        return out
    except (OSError, ValueError, TypeError) as exc:
        return {'verification': 'invalid', 'status': 'unknown', 'note': str(exc)}


def provenance_html(scan):
    scan = scan or {}
    esc = lambda value: html.escape(str(value if value is not None else 'N/A'))
    tool = scan.get('tool') or {}
    before = (scan.get('tool_before') or {}).get('data') or {}
    tool_version = tool.get('version') or (before.get('Version') if isinstance(before, dict) else None)
    rows = [('Scanner', scan.get('executable')), ('Version scanner', tool_version),
            ('Run ID', scan.get('run_id')), ('Metadata', scan.get('verification', 'unavailable')),
            ('Thực thi', scan.get('status', 'unknown')), ('SHA-256 JSON', scan.get('output_sha256')),
            ('Bắt đầu / kết thúc', str(scan.get('started_at', 'N/A')) + ' / ' + str(scan.get('finished_at', 'N/A'))),
            ('Log scanner', scan.get('log_path')), ('Coverage', (scan.get('coverage') or {}).get('status', 'unknown'))]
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
            if not isinstance(row.get('location'), str) or not row['location']:
                raise ValueError(f'kube-hunter.{key} thiếu location')
            required = ('service',) if key == 'services' else ('vid', 'vulnerability', 'severity') if key == 'vulnerabilities' else ('type',)
            if any(not isinstance(row.get(field), str) or not row[field] for field in required):
                raise ValueError(f'kube-hunter.{key} thiếu trường bắt buộc')
            if key == 'vulnerabilities' and row['severity'].upper() not in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'):
                raise ValueError('Severity kube-hunter không hợp lệ')
    return data


def render_pdf_atomic(html_text, pdf_path, runner=None):
    """Keep previous PDF on every failure; report sidecar identifies failed attempts."""
    pdf_path = Path(pdf_path)
    pdf_path.parent.mkdir(parents=True, exist_ok=True)
    metadata_path = pdf_path.with_suffix('.pdf.meta.json')
    meta = {'schema': 'pdf-render/1', 'run_id': new_run_id(), 'started_at': now_iso(),
            'status': 'error', 'html_sha256': hashlib.sha256(html_text.encode()).hexdigest()}
    source_path = temporary_pdf = None
    try:
        executable = shutil.which('weasyprint')
        if not executable:
            raise OSError('Không tìm thấy weasyprint trong PATH')
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=pdf_path.parent,
                                         prefix='.' + pdf_path.stem + '.', suffix='.html', delete=False) as handle:
            source_path = Path(handle.name)
            handle.write(html_text)
        temporary_pdf = source_path.with_suffix('.pdf')
        proc = (runner or subprocess.run)([executable, str(source_path), str(temporary_pdf)],
                                          capture_output=True, text=True, check=False)
        meta['renderer_exit_code'] = proc.returncode
        meta['diagnostics'] = (proc.stderr or '')[-12000:]
        if proc.returncode != 0:
            raise ValueError('WeasyPrint trả mã lỗi ' + str(proc.returncode))
        content = temporary_pdf.read_bytes()
        if not content.startswith(b'%PDF-') or not content.rstrip().endswith(b'%%EOF'):
            raise ValueError('Output PDF thiếu header/trailer hợp lệ')
        os.replace(temporary_pdf, pdf_path)
        meta.update(status='success', pdf_sha256=sha256(pdf_path), bytes=pdf_path.stat().st_size)
        return True
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        meta['error'] = str(exc)
        print('[ERROR] PDF: ' + str(exc))
        return False
    finally:
        for path in (source_path, temporary_pdf):
            if path is not None:
                path.unlink(missing_ok=True)
        meta['finished_at'] = now_iso()
        atomic_json(metadata_path, meta)
