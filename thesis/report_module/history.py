"""Retention for completed, explicitly managed health-check history only.

Raw/normalized/report sessions live separately and are never removed here.
Unmanaged legacy directories, running sessions and symlinks are preserved.
"""
import argparse
import json
from pathlib import Path
import shutil
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from report_module.sessions import SESSION_PATTERN
from report_module.paths import HISTORY_DIR


def retention_candidates(root, keep, *, pending=None):
    root = Path(root)
    if type(keep) is not int or keep < 0:
        raise ValueError('keep phải là integer không âm')
    if root.is_symlink():
        raise ValueError('Không retention history qua symlink')
    if keep == 0 or not root.is_dir():
        return []
    if pending is not None and (not SESSION_PATTERN.fullmatch(pending) or not (root / pending).is_dir() or (root / pending).is_symlink()):
        raise ValueError('Pending history không thuộc phiên mới hợp lệ')
    completed = []
    for path in root.iterdir():
        if path.is_symlink() or not path.is_dir() or not SESSION_PATTERN.fullmatch(path.name):
            continue
        marker = path / 'session.meta.json'
        if marker.is_symlink():
            continue
        try:
            meta = json.loads(marker.read_text())
            owned = any(item.get('area') == 'history' and item.get('path') == str(path.resolve())
                        for item in meta.get('output_roots', []))
            if (meta.get('schema') == 'output-session/2' and meta.get('kind') == 'health-check'
                    and meta.get('session_id') == path.name and meta.get('finished_at')
                    and meta.get('status') in ('success', 'partial', 'error') and owned):
                completed.append(path)
        except (OSError, ValueError, TypeError, AttributeError):
            continue
    budget = max(0, keep - 1) if pending is not None else keep
    return sorted(completed, key=lambda p: p.name, reverse=True)[budget:]


def retain(root, keep, *, pending=None):
    candidates = retention_candidates(root, keep, pending=pending)
    for path in candidates:
        # Recheck ownership/path immediately before removal. Never follow a link.
        if path not in retention_candidates(root, keep, pending=pending) or path.is_symlink() or path.resolve().parent != Path(root).resolve():
            raise ValueError('History đã thay đổi trong khi retention')
        shutil.rmtree(path)
    return candidates


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--keep', type=int, default=96)
    parser.add_argument('--apply', action='store_true')
    parser.add_argument('--pending-session', help='Dành một vị trí cho phiên mới trước khi kết sổ metadata.')
    args = parser.parse_args()
    paths = retain(HISTORY_DIR, args.keep, pending=args.pending_session) if args.apply else retention_candidates(HISTORY_DIR, args.keep, pending=args.pending_session)
    print('Retention:', len(paths), 'managed history directories;', 'applied' if args.apply else 'dry-run')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
