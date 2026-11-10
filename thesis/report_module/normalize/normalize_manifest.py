#!/usr/bin/env python3
"""Normalize manifest scanner evidence, preserving resource/container scope and execution state."""
import argparse
from collections import Counter
import copy
import hashlib
import json
from pathlib import Path
import re
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from report_module.common import atomic_json, now_iso, new_run_id, sha256

SCHEMA = 'manifest-normalized/1'
SEVERITIES = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')
RANK = {name: index for index, name in enumerate(SEVERITIES)}


def fingerprint(parts):
    return hashlib.sha256(json.dumps(parts, ensure_ascii=False, separators=(',', ':')).encode()).hexdigest()[:20]


def sanitized(value):
    """Omit raw diagnostics and source code contexts; never trust upstream redaction."""
    if isinstance(value, dict):
        return {k: sanitized(v) for k, v in value.items()
                if k not in ('Match', 'Code', 'Secret', 'Value', 'stdout', 'stderr') and not k.endswith('_raw')}
    if isinstance(value, list):
        return [sanitized(v) for v in value]
    return value


def scope_of(message):
    match = re.search(r'\bcontainer\s+[\'\"]([^\'\"]+)[\'\"]', message, re.I)
    scope = 'container' if re.search(r'\bcontainer\b', message, re.I) else 'pod' if re.search(r'\bpod\b', message, re.I) else 'resource'
    return scope, match[1] if match else ''


def severity(value):
    value = str(value or 'UNKNOWN').upper()
    return value if value in RANK else 'UNKNOWN'


def source_contexts(documents):
    """Read source positions only when inventory SHA-256 still matches the YAML."""
    import yaml
    contexts = {}
    seen = set()
    def value(node, name):
        if isinstance(node, yaml.MappingNode):
            return next((v for k, v in node.value if k.value == name), None)
        return None
    def scalar(node):
        return node.value if isinstance(node, yaml.ScalarNode) else ''
    def containers(node, out):
        if isinstance(node, yaml.MappingNode):
            for key, child in node.value:
                if key.value in ('containers', 'initContainers', 'ephemeralContainers') and isinstance(child, yaml.SequenceNode):
                    for container in child.value:
                        out.append({'name': scalar(value(container, 'name')), 'start': container.start_mark.line + 1,
                                    'end': container.end_mark.line + 1})
                containers(child, out)
        elif isinstance(node, yaml.SequenceNode):
            for child in node.value:
                containers(child, out)
    for document in documents:
        for item in document.get('expected_files') or []:
            path = Path(item.get('path') or '')
            if str(path) in seen:
                continue
            seen.add(str(path))
            try:
                if not path.is_file() or sha256(path) != item.get('sha256'):
                    continue
                records = []
                for node in yaml.compose_all(path.read_text(), Loader=yaml.SafeLoader):
                    if not isinstance(node, yaml.MappingNode):
                        continue
                    meta = value(node, 'metadata')
                    owner = '/'.join((scalar(value(node, 'kind')), scalar(value(meta, 'namespace')), scalar(value(meta, 'name'))))
                    record = {'resource': owner, 'start': node.start_mark.line + 1,
                              'end': node.end_mark.line + 1, 'containers': []}
                    containers(node, record['containers'])
                    records.append(record)
                contexts[str(path)] = records
                relative = item.get('relative_path')
                if relative:
                    contexts[relative] = records
            except (OSError, ValueError, yaml.YAMLError):
                continue
    return contexts


def normalize(kubesec, config, secret, *, source_files=None):
    if not all(isinstance(document, dict) for document in (kubesec, config, secret)):
        raise ValueError("Các JSON manifest phải có root object")
    for document in (config, secret):
        payload = document.get('trivy_result') or {}
        if not isinstance(payload, dict) or not isinstance(payload.get('Results', []), list):
            raise ValueError("trivy_result/Results không đúng cấu trúc")
    documents = {'kubesec': sanitized(copy.deepcopy(kubesec)),
                 'trivy': sanitized(copy.deepcopy(config)), 'secret': sanitized(copy.deepcopy(secret))}
    contexts = source_contexts((kubesec, config, secret))
    config_rows, secret_rows = {}, {}
    raw_config = raw_secrets = 0
    for result in (documents['trivy'].get('trivy_result') or {}).get('Results') or []:
        selected = []
        for item in result.get('Misconfigurations') or []:
            if str(item.get('Status') or 'FAIL').upper() != 'FAIL':
                continue
            raw_config += 1
            message = ' '.join(str(item.get('Message') or '').split())
            scope, container = scope_of(message)
            cause = item.get('CauseMetadata') or {}
            resource = cause.get('Resource')
            start = cause.get('StartLine')
            if isinstance(start, int):
                for context in contexts.get(str(result.get('Target')), []):
                    if context['start'] <= start < context['end']:
                        resource = context['resource']
                        for candidate in context['containers']:
                            if candidate['start'] <= start < candidate['end']:
                                container = candidate['name']
                                if scope == 'resource':
                                    scope = 'container'
                        break
            # Unknown owners/containers must not collapse different source positions.
            fallback = [start, cause.get('EndLine')] if not resource or (scope == 'container' and not container) else None
            parts = [result.get('Target'), resource, item.get('ID'), scope, container, message, fallback]
            key = fingerprint(parts)
            row = config_rows.get(key)
            if row is None:
                row = {'fingerprint': key, 'target': result.get('Target'), 'check': item.get('ID'),
                       'resource': resource, 'scope': scope, 'container': container, 'message': message,
                       'severity': severity(item.get('Severity')), 'occurrences': [], 'finding': item}
                config_rows[key] = row
                selected.append(item)
            else:
                # Keep representative fields and severity consistent when policies repeat a finding.
                if RANK[severity(item.get('Severity'))] < RANK[row['severity']]:
                    row['finding'].update(item)
                    row['severity'] = severity(item.get('Severity'))
            row['occurrences'].append({'target': result.get('Target'), 'scope': scope,
                                       'start': cause.get('StartLine'), 'end': cause.get('EndLine')})
        result['Misconfigurations'] = selected
    for result in (documents['secret'].get('trivy_result') or {}).get('Results') or []:
        selected = []
        for item in result.get('Secrets') or []:
            raw_secrets += 1
            key = fingerprint([result.get('Target'), item.get('RuleID'), item.get('StartLine'), item.get('EndLine')])
            if key not in secret_rows:
                secret_rows[key] = {'fingerprint': key, 'target': result.get('Target'),
                    'rule_id': item.get('RuleID'), 'severity': severity(item.get('Severity')),
                    'title': item.get('Title'), 'category': item.get('Category'),
                    'start': item.get('StartLine'), 'end': item.get('EndLine'), 'occurrences': 0}
                selected.append(item)
            secret_rows[key]['occurrences'] += 1
        result['Secrets'] = selected
    misconfigs, secrets = list(config_rows.values()), list(secret_rows.values())
    for row in misconfigs:
        row['finding']['Severity'] = row['severity']
        row['finding']['Occurrences'] = len(row['occurrences'])
    counter = lambda rows: {s: sum(row['severity'] == s for row in rows) for s in SEVERITIES}
    summary = {'raw_misconfig_fail': raw_config, 'misconfig_after_dedupe': len(misconfigs),
               'raw_secret_records': raw_secrets, 'secret_after_dedupe': len(secrets),
               'config_severity': counter(misconfigs), 'secret_severity': counter(secrets)}
    for name, count in (('trivy', len(misconfigs)), ('secret', len(secrets))):
        documents[name]['security_summary'] = {'finding_count': count,
            'severity_counts': summary['config_severity' if name == 'trivy' else 'secret_severity']}
    executions = {}
    for name, document in documents.items():
        executions[name] = {k: document.get(k) for k in ('status', 'execution_status', 'exit_code', 'payload_valid', 'complete')}
        if name == 'kubesec':
            executions[name]['resources'] = [{k: record.get(k) for k in ('target_object', 'status', 'exit_code', 'payload_valid')}
                                               for record in document.get('results') or []]
    return {'schema': SCHEMA, 'run_id': new_run_id(), 'generated_at': now_iso(),
            'source_files': source_files or [], 'summary': summary, 'executions': executions,
            'coverage': {'config': documents['trivy'].get('coverage'), 'secret': documents['secret'].get('coverage')},
            'misconfigs': sorted(misconfigs, key=lambda row: (RANK[row['severity']], row['fingerprint'])),
            'secrets': secrets, 'report_inputs': documents,
            'warnings': ['Secret Match/Code và diagnostics thô không được đưa vào artifact chuẩn hóa.',
                         'Đơn vị gộp gồm target, resource, check, scope Pod/Container, container và message; không gộp chỉ theo check ID.']}


def main():
    parser = argparse.ArgumentParser(description='Chuẩn hóa JSON manifest trước khi sinh báo cáo')
    parser.add_argument('--kubesec', type=Path, required=True)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--secret', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        paths = [args.kubesec, args.config, args.secret]
        sources = [{'path': str(path.resolve()), 'sha256': sha256(path)} for path in paths]
        result = normalize(*(json.loads(path.read_text()) for path in paths), source_files=sources)
        atomic_json(args.output, result)
        print('Manifest normalized:', result['summary'], '->', args.output)
        return 0
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print('[ERROR]', exc, file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
