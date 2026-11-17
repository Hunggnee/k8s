"""Common units for image/cluster comparison; no matching by mutable image tag."""
from collections import defaultdict
import hashlib
import json
import re
from report_module.provenance import raw_reference

SCHEMA = 'image-advisory-units/1'
RANK = {'UNKNOWN': 0, 'LOW': 1, 'MEDIUM': 2, 'HIGH': 3, 'CRITICAL': 4}


def image_identity(metadata):
    digests = sorted({d.rsplit('@', 1)[-1] for d in metadata.get('RepoDigests') or []
                      if re.fullmatch(r'sha256:[0-9a-f]{64}', d.rsplit('@', 1)[-1])})
    digest = digests[0] if len(digests) == 1 else None
    cfg = metadata.get('ImageConfig') or {}
    return {'digest': digest, 'image_id': metadata.get('ImageID'),
            'reference': metadata.get('Reference') or next(iter(metadata.get('RepoTags') or []), None),
            'architecture': cfg.get('architecture'), 'os': cfg.get('os', 'linux'),
            'verification': 'repo_digest' if digest else 'unverified'}


def units_for_results(results, metadata, owner='image', *, source=None, prefix=()):
    identity = image_identity(metadata)
    units = {}
    for result_index, result in enumerate(results):
        cls, typ = result.get('Class', ''), result.get('Type', '')
        if cls not in ('os-pkgs', 'lang-pkgs'):
            continue
        target = 'os:' + typ if cls == 'os-pkgs' else str(result.get('Target') or '')
        packages = {p.get('ID'): p for p in result.get('Packages') or [] if p.get('ID')}
        for finding_index, vuln in enumerate(result.get('Vulnerabilities') or []):
            advisory = vuln.get('VulnerabilityID')
            if not advisory:
                continue
            pkg, installed = str(vuln.get('PkgName') or ''), str(vuln.get('InstalledVersion') or '')
            record = packages.get(vuln.get('PkgID'), {}) if cls == 'os-pkgs' else {}
            source_package = record.get('SrcName') or pkg
            version = record.get('SrcVersion') or installed
            if record.get('SrcVersion') and record.get('SrcRelease'):
                version += '-' + str(record['SrcRelease'])
            if record.get('SrcVersion') and record.get('SrcEpoch'):
                version = str(record['SrcEpoch']) + ':' + version
            identity_key = identity['digest'] or 'unverified:' + owner
            parts = [identity_key, identity['architecture'], identity['os'], cls, typ, target, source_package, version, advisory]
            if record.get('SrcName') and not record.get('SrcVersion'):
                parts += ['unknown_source_version', pkg, installed]
            key = json.dumps(parts, ensure_ascii=False, separators=(',', ':'))
            row = units.setdefault(key, {'key': key, 'fingerprint': hashlib.sha256(key.encode()).hexdigest()[:20],
                'image': identity, 'kind': cls, 'type': typ, 'target': target, 'source_package': source_package,
                'source_version': version, 'advisory_id': advisory, 'severity': 'UNKNOWN',
                'owners': [], 'binary_packages': [], 'occurrences': [], 'raw_refs': []})
            severity = str(vuln.get('Severity') or 'UNKNOWN').upper()
            if RANK.get(severity, 0) > RANK[row['severity']]:
                row['severity'] = severity
            if owner not in row['owners']:
                row['owners'].append(owner)
            if pkg not in row['binary_packages']:
                row['binary_packages'].append(pkg)
            ref = raw_reference(source, *prefix, 'Results', result_index, 'Vulnerabilities', finding_index)
            row['raw_refs'].append(ref)
            row['occurrences'].append({'raw_ref': ref, 'owner': owner, 'package': pkg, 'installed': installed,
                'fixed': vuln.get('FixedVersion') or '', 'severity': severity,
                'path': vuln.get('PkgPath') or vuln.get('FilePath'), 'target': result.get('Target')})
    return sorted(units.values(), key=lambda row: row['key'])


def image_units(report, *, source=None):
    return units_for_results(report.get('Results') or [], report.get('Metadata') or {}, source=source)


def cluster_units(report, *, source=None):
    rows = []
    for resource_index, resource in enumerate(report.get('Resources') or []):
        owner = '/'.join(str(resource.get(k) or '') for k in ('Kind', 'Namespace', 'Name'))
        metadata = resource.get('Metadata') or []
        if isinstance(metadata, dict):
            metadata = [metadata]
        # Do not guess which image owns a result if more than one image is attached.
        md = metadata[0] if len(metadata) == 1 else {}
        rows.extend(units_for_results(resource.get('Results') or [], md, owner,
                                      source=source, prefix=('Resources', resource_index)))
    grouped = {}
    for row in rows:
        old = grouped.get(row['key'])
        if old is None:
            grouped[row['key']] = row
        else:
            old['occurrences'].extend(row['occurrences'])
            old['raw_refs'].extend(row['raw_refs'])
            old['owners'] = sorted(set(old['owners'] + row['owners']))
            old['binary_packages'] = sorted(set(old['binary_packages'] + row['binary_packages']))
            if RANK[row['severity']] > RANK[old['severity']]:
                old['severity'] = row['severity']
    return sorted(grouped.values(), key=lambda row: row['key'])


def compare(image_rows, cluster_rows, owner=None):
    if owner:
        cluster_rows = [r for r in cluster_rows if owner in r['owners']]
    left = {r['key']: r for r in image_rows if r['image']['digest']}
    image_digests = {r['image']['digest'] for r in image_rows if r['image']['digest']}
    candidates = [r for r in cluster_rows if r['image']['digest'] in image_digests]
    right = {r['key']: r for r in candidates}
    shared = sorted(left.keys() & right.keys())
    comparable = bool(left and candidates)
    return {'schema': 'image-cluster-comparison/1',
            'status': 'compared' if comparable else 'identity_unverified_or_mismatch',
            'owner_filter': owner, 'image_digests': sorted(image_digests),
            'summary': {'image_units': len(left), 'cluster_units': len(right), 'matched': len(shared),
                        'only_image': len(left.keys() - right.keys()), 'only_cluster': len(right.keys() - left.keys())},
            'only_image': sorted(left.keys() - right.keys()), 'only_cluster': sorted(right.keys() - left.keys()),
            'severity_differences': [{'key': key, 'image': left[key]['severity'], 'cluster': right[key]['severity']}
                                     for key in shared if left[key]['severity'] != right[key]['severity']],
            'note': 'Đối chiếu theo repo digest, kiến trúc, target, source/version/advisory; không suy ra cùng image từ tag.'}
