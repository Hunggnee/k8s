#!/usr/bin/env python3
"""Compare normalized image/cluster artifacts using verified image identities."""
import argparse
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from report_module.sessions import (
    session_entrypoint,
    output_file as session_file,
    ensure_new_files,
    record_inputs,
)
from report_module.common import atomic_json
from report_module.image_cluster_comparison import compare


@session_entrypoint("compare-image-cluster")
def main():
    parser = argparse.ArgumentParser(description='Đối chiếu image và cluster theo digest/source/advisory')
    parser.add_argument('--image', type=Path, required=True)
    parser.add_argument('--cluster', type=Path, required=True)
    parser.add_argument('--owner', help='Ví dụ Deployment/security-lab/lab-app')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    try:
        left, right = (json.loads(path.read_text()) for path in (args.image, args.cluster))
        if any(report.get('comparison_schema') != 'image-advisory-units/1' for report in (left, right)):
            raise ValueError('Cần tạo lại hai JSON chuẩn hóa để có comparison_units')
        result = compare(left['comparison_units'], right['comparison_units'], args.owner)
        if args.output:
            record_inputs(args.image, args.cluster)
            args.output = session_file(args.output)
            ensure_new_files(args.output)
            atomic_json(args.output, result)
            print('Output:', args.output)
        print(json.dumps(result['summary'], ensure_ascii=False))
        print('Identity/status:', result['status'])
        return 0 if result['status'] == 'compared' else 3
    except (OSError, ValueError, KeyError) as exc:
        print('[ERROR]', exc, file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
