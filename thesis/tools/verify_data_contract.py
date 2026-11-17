#!/usr/bin/env python3
"""Verify/reprocess existing raw evidence offline into a separate new directory.

No scanner is invoked. No finding ID or historical count is an acceptance target.
"""
import argparse
import csv
import io
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from report_module.common import read_scan_metadata, sha256, processing_run_id, now_iso
from report_module.privacy import redact_text
from report_module.provenance import raw_source, verify_references
from report_module.sessions import latest_result_dir
from report_module.normalize import normalize_image as ni, normalize_manifest as nm, normalize_k8s as nk
from report_module.generators import report_image as ri, report_manifest as rm, report_k8s as rk, report_kube_hunter as rh
from report_module.contracts import validate_image_normalized, validate_manifest_normalized, validate_k8s_normalized


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', type=Path)
    parser.add_argument('--k8s', type=Path)
    parser.add_argument('--kubesec', type=Path)
    parser.add_argument('--config', type=Path)
    parser.add_argument('--secret', type=Path)
    parser.add_argument('--hunter', type=Path, nargs='+')
    parser.add_argument('--output-dir', type=Path, help='Thư mục mới; bỏ qua để kiểm tra trong bộ nhớ.')
    args = parser.parse_args(argv)
    if not any((args.image, args.k8s, args.kubesec, args.config, args.secret, args.hunter)):
        images = [p for p in latest_result_dir('image', 'raw', 'trivy').glob('*.json') if not p.name.endswith('.meta.json')]
        if len(images) == 1:
            args.image = images[0]
        elif len(images) > 1:
            parser.error('Nhiều image raw: chỉ định --image để tránh chọn nhầm dữ liệu.')
        k8s = latest_result_dir('k8s', 'raw') / 'trivy-k8s.json'
        if k8s.is_file(): args.k8s = k8s
        manifest = latest_result_dir('manifest', 'raw')
        paths = [manifest / 'kubesec/manifest-kubesec.json', manifest / 'trivy/manifest-trivy.json', manifest / 'trivy/manifest-trivy-secret.json']
        if all(p.is_file() for p in paths): args.kubesec, args.config, args.secret = paths
        args.hunter = sorted(latest_result_dir('kube-hunter', 'raw').glob('kube-hunter-*.json'))
        args.hunter = [p for p in args.hunter if not p.name.endswith('.meta.json')]
    paths = [p for p in (args.image, args.k8s, args.kubesec, args.config, args.secret, *(args.hunter or [])) if p]
    if not paths:
        parser.error('Không có đầu vào; chỉ định đường dẫn raw cần kiểm tra.')
    if any((args.kubesec, args.config, args.secret)) and not all((args.kubesec, args.config, args.secret)):
        parser.error('Manifest cần đủ --kubesec, --config và --secret.')
    artifacts, results = {}, {}
    def load(path):
        return json.loads(path.read_text(encoding='utf-8'))
    def save_json(name, value):
        artifacts[name] = json.dumps(value, ensure_ascii=False, indent=2) + '\n'
    def csv_text(writer, rows):
        class Buffer:
            def __init__(self): self.buffer = io.StringIO()
            def open(self, *a, **k):
                from contextlib import nullcontext
                return nullcontext(self.buffer)
        output = Buffer()
        writer(output, rows)
        return output.buffer.getvalue()
    try:
        immutable = paths + [p.with_suffix('.meta.json') for p in paths if p.with_suffix('.meta.json').is_file()]
        before = {str(p.resolve()): sha256(p) for p in immutable}
        if args.output_dir and args.output_dir.exists():
            raise ValueError('Từ chối dùng lại thư mục kiểm thử đã tồn tại')
        if args.image:
            scan = ni.read_scan_metadata(args.image)
            norm = ni.normalize(load(args.image), scan_metadata=scan, source=raw_source(args.image, scan))
            validate_image_normalized(norm)
            norm['evidence_verification'] = verify_references(norm)
            rows = ri.flat_rows(norm['groups'])
            save_json('image.normalized.json', norm)
            artifacts['image.csv'] = csv_text(ri.write_csv, rows)
            artifacts['image.html'] = ri.build_html(norm, rows, source_name=args.image.name, csv_name='image.csv', detail_severity='HIGH', max_findings=150, top_packages=20)
            results['image'] = {'raw_records': norm['summary']['raw_findings']['count'], 'advisory_units': len(rows), 'evidence': norm['evidence_verification']}
        if args.k8s:
            scan = read_scan_metadata(args.k8s)
            norm = nk.normalize(load(args.k8s), nk.load_rules(nk.DEFAULT_RULES), source=args.k8s.name, raw_source_info=raw_source(args.k8s, scan))
            norm['scan'] = scan
            validate_k8s_normalized(norm)
            norm['evidence_verification'] = verify_references(norm)
            mis, vul = rk.collect_misconfigurations(norm), rk.collect_vulnerabilities(norm)
            save_json('k8s.normalized.json', norm)
            artifacts['k8s-misconfigs.csv'] = csv_text(rk.write_misconf_csv, mis)
            artifacts['k8s-vulnerabilities.csv'] = csv_text(rk.write_vuln_csv, vul)
            artifacts['k8s.html'] = rk.build_html(norm, mis, vul, rk.collect_secrets(norm), rk.collect_components(vul), rk.collect_node_summary(norm), source_path=args.k8s, csv_names=['k8s-misconfigs.csv','k8s-vulnerabilities.csv'], detail_severity='HIGH', max_findings=150, top_items=25)
            results['k8s'] = {'misconfigurations': len(mis), 'vulnerabilities': len(vul), 'evidence': norm['evidence_verification']}
        if args.kubesec:
            mpaths = [args.kubesec, args.config, args.secret]
            docs = [load(p) for p in mpaths]
            sources = [{'path': str(p.resolve()), 'sha256': sha256(p), 'payload_prefix': ['trivy_result'] if 'trivy_result' in d else []} for p, d in zip(mpaths, docs)]
            norm = nm.normalize(docs[0], rm.normalize_trivy(docs[1]), rm.normalize_trivy(docs[2]), source_files=sources)
            validate_manifest_normalized(norm)
            norm['evidence_verification'] = verify_references(norm)
            save_json('manifest.normalized.json', norm)
            data = norm['report_inputs']
            artifacts['manifest.html'] = rm.build_html(data['kubesec'], data['trivy'], data['secret'])
            for name, rows in rm.manifest_csv_rows(data['kubesec'], data['trivy'], data['secret'], normalized=norm).items():
                artifacts['manifest-' + name + '.csv'] = csv_text(rm.write_manifest_csv, rows)
            results['manifest'] = {'summary': norm['summary'], 'evidence': norm['evidence_verification']}
        if args.hunter:
            targets = [rh.build_target(p) for p in args.hunter]
            norm = rh.normalized_report(targets, args.hunter)
            norm['evidence_verification'] = verify_references(norm)
            save_json('hunter.normalized.json', norm)
            artifacts['hunter.html'] = rh.build_html(targets, source_names=[p.name for p in args.hunter], csv_name='hunter.csv')
            artifacts['hunter.csv'] = csv_text(rh.write_csv, [r for t in targets for r in t['vulns']])
            results['hunter'] = {'summary': norm['summary'], 'evidence': norm['evidence_verification']}
        if any(sha256(Path(p)) != digest for p, digest in before.items()):
            raise ValueError('Input bị thay đổi trong khi xử lý')
        summary = {'schema': 'offline-contract-verification/2', 'processing_run_id': processing_run_id(), 'verified_at': now_iso(),
                   'raw_and_metadata_unchanged': True, 'inputs': before, 'results': results, 'pdf_generated': False,
                   'note': 'Kiểm chứng xử lý dữ liệu lịch sử; không chứng minh scanner/collector hiện hoạt động.'}
        if args.output_dir:
            args.output_dir.mkdir(parents=True, exist_ok=False, mode=0o700)
            for name, content in artifacts.items():
                with (args.output_dir / name).open('x') as stream: stream.write(content)
            (args.output_dir / 'verification.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2) + '\n')
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0
    except (OSError, ValueError, KeyError) as exc:
        print('[ERROR] ' + redact_text(exc), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
