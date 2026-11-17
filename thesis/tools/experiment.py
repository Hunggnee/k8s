#!/usr/bin/env python3
"""Collect local experiment facts or compare existing evidence; never runs scanners."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from report_module.common import atomic_json, now_iso, processing_run_id, sha256, version_snapshot
from report_module.paths import PROJECT_ROOT
from report_module.privacy import sanitized
from report_module.experiments import compare_images, compare_k8s
from scanners.scan_image import configuration_snapshot


def snapshot(args):
    files = []
    for kind in ('raw', 'manifest', 'lockfile', 'db_file'):
        for path in getattr(args, kind):
            path = path.expanduser().resolve()
            if not path.is_file():
                raise ValueError('Không tìm thấy đầu vào snapshot: ' + str(path))
            files.append({'kind': kind, 'path': str(path), 'sha256': sha256(path), 'bytes': path.stat().st_size})
    source = [p for folder in ('scripts', 'scanners', 'report_module') for p in (PROJECT_ROOT / folder).rglob('*')
              if p.is_file() and p.suffix in ('.py', '.sh', '.yaml', '.json') and '__pycache__' not in p.parts]
    tools = {} if args.offline else {name: version_snapshot(command) for name, command in {
        'trivy': ['trivy', 'version', '--format', 'json'], 'kubesec': ['kubesec', 'version'],
        'kubectl_client': ['kubectl', 'version', '--client', '-o', 'json'], 'docker_client': ['docker', '--version'],
        'weasyprint': ['weasyprint', '--version'],
    }.items()}
    return sanitized({'schema': 'experiment-snapshot/1', 'processing_run_id': processing_run_id(),
        'generated_at': now_iso(), 'python': sys.version, 'python_executable': sys.executable,
        'scope': args.scope, 'cache_condition': args.cache_condition,
        'files': files, 'tools': tools, 'configuration': configuration_snapshot(),
        'code': [{'path': str(p.relative_to(PROJECT_ROOT)), 'sha256': sha256(p)} for p in sorted(source)],
        'note': 'Chỉ local version probes, không gọi API cluster hoặc scanner. Chụp trước và sau; cung cấp --db-file để băm DB cụ thể. Raw/metadata có thể chứa secret.'})


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='operation', required=True)
    snap = sub.add_parser('snapshot')
    for name in ('raw', 'manifest', 'lockfile', 'db-file'):
        snap.add_argument('--' + name, type=Path, action='append', default=[])
    snap.add_argument('--scope', required=True)
    snap.add_argument('--cache-condition', choices=('warm', 'cold', 'unknown'), default='unknown')
    snap.add_argument('--offline', action='store_true', help='Không chạy cả local version probes.')
    for name in ('compare-image', 'compare-k8s'):
        compare = sub.add_parser(name)
        compare.add_argument('--before', type=Path, required=True)
        compare.add_argument('--after', type=Path, required=True)
    for child in sub.choices.values():
        child.add_argument('--output', type=Path, required=True, help='File mới, từ chối ghi đè.')
    args = parser.parse_args(argv)
    try:
        if args.output.exists():
            raise ValueError('Từ chối ghi đè output đã tồn tại')
        if args.operation == 'snapshot':
            result = snapshot(args)
        elif args.operation == 'compare-image':
            result = compare_images(args.before, args.after)
        else:
            result = compare_k8s(*(json.loads(p.read_text()) for p in (args.before, args.after)))
        if args.operation != 'snapshot':
            result['inputs'] = [{'path': str(p.resolve()), 'sha256': sha256(p)} for p in (args.before, args.after)]
            result.setdefault('generated_at', now_iso())
        args.output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        # O_EXCL also protects against concurrent use of the same output name.
        with args.output.open('x', encoding='utf-8') as stream:
            stream.write(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
        args.output.chmod(0o600)
        print('Saved:', args.output)
        return 0
    except (OSError, ValueError, KeyError) as exc:
        print('[ERROR] ' + str(exc), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
