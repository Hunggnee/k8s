#!/usr/bin/env python3
"""Run INSIDE a rebuilt image to record actual imports, paths and duplicate installs.

This tool is prepared for the later experiment. No container is launched here.
"""
import argparse
import importlib
from importlib import metadata
import json
from pathlib import Path
import re
import sys


def inspect_module(spec):
    name, _, distribution = spec.partition(':')
    if not re.fullmatch(r'[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*', name):
        raise ValueError('Tên module import không hợp lệ')
    distribution = distribution or name.split('.')[0]
    canonical = lambda value: re.sub(r'[-_.]+', '-', value).lower()
    candidates = [{'name': d.metadata.get('Name'), 'version': d.version, 'location': str(d.locate_file('')),
                   'metadata_path': str(getattr(d, '_path', ''))}
                  for d in metadata.distributions() if canonical(d.metadata.get('Name') or '') == canonical(distribution)]
    try:
        module = importlib.import_module(name)
        imported_file = getattr(module, '__file__', None)
        owners = []
        if imported_file:
            for dist in metadata.distributions():
                if canonical(dist.metadata.get('Name') or '') != canonical(distribution):
                    continue
                owns_file = any(Path(dist.locate_file(file)).resolve() == Path(imported_file).resolve() for file in dist.files or [])
                if owns_file:
                    owners.append({'name': dist.metadata.get('Name'), 'version': dist.version, 'metadata_path': str(getattr(dist, '_path', ''))})
        result = {'module': name, 'distribution': distribution, 'import_status': 'success',
                  'imported_file': imported_file, 'module_version': str(getattr(module, '__version__', 'unavailable')),
                  'distributions': candidates,
                  'import_file_owners': owners,
                  'multiple_installs': len({(d['version'], d['metadata_path']) for d in candidates}) > 1,
                  'needs_review': len(candidates) != 1 or len(owners) != 1}
    except Exception as exc:
        result = {'module': name, 'import_status': 'error', 'error_type': type(exc).__name__, 'distributions': candidates, 'needs_review': True}
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--module', action='append', required=True, help='import_name[:distribution_name]')
    parser.add_argument('--output', type=Path, help='File mới bên trong môi trường đang kiểm tra; mặc định stdout.')
    args = parser.parse_args(argv)
    data = {'schema': 'python-runtime-evidence/1', 'python': sys.version, 'executable': sys.executable,
            'prefix': sys.prefix, 'sys_path': list(sys.path), 'modules': [inspect_module(spec) for spec in args.module],
            'note': 'Import module có thể chạy mã khởi tạo. Chạy trong container thử nghiệm không mạng; không thay thế kiểm thử /healthz.'}
    content = json.dumps(data, ensure_ascii=False, indent=2) + '\n'
    if args.output:
        with args.output.open('x') as stream:
            stream.write(content)
    else:
        print(content, end='')
    return 3 if any(row['needs_review'] for row in data['modules']) else 0


if __name__ == '__main__':
    raise SystemExit(main())
