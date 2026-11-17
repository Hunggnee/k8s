"""Small, explicit contracts at raw/normalized boundaries.

Errors contain field paths, never the rejected value (which may be a credential).
Optional Trivy arrays may be absent/null. Required normalized/hunter arrays may not.
"""
import math

SEVERITIES = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')
DISPOSITIONS = ('ACTIONABLE', 'UPGRADE', 'REVIEW', 'NO_FIX', 'BY_DESIGN', 'NOT_APPLICABLE')


def object_array(value, label, *, nullable=True):
    if value is None and nullable:
        return []
    if not isinstance(value, list) or not all(isinstance(x, dict) for x in value):
        raise ValueError(label + ' phải là array object' + (' hoặc null' if nullable else ''))
    return value


def mapping(value, label):
    if not isinstance(value, dict):
        raise ValueError(label + ' phải là object')
    return value


def string(value, label, *, required=False):
    if value is None and not required:
        return
    if not isinstance(value, str) or (required and not value.strip()):
        raise ValueError(label + ' phải là string' + (' không rỗng' if required else ' hoặc null'))


def strings(value, label, *, nullable=True):
    if value is None and nullable:
        return
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise ValueError(label + ' phải là array string')


def integer(value, label, *, minimum=0):
    if type(value) is not int or value < minimum:
        raise ValueError(label + ' phải là integer >= ' + str(minimum))


def severity(value, label, *, required=False):
    if value is None and not required:
        return
    if not isinstance(value, str) or (value or 'UNKNOWN').upper() not in SEVERITIES:
        raise ValueError(label + ' có severity không hợp lệ')


def text_fields(row, fields, label):
    for field in fields.split():
        string(row.get(field), label + '.' + field)


def misconfiguration_id(row, label='Misconfiguration'):
    """Prefer a nonblank ID, then AVDID; reject malformed identifier fields."""
    mapping(row, label)
    text_fields(row, 'ID AVDID', label)
    for field in ('ID', 'AVDID'):
        value = row.get(field)
        if isinstance(value, str) and value.strip():
            return value
    raise ValueError(label + '.ID/AVDID phải là string không rỗng')


def image_metadata(md, label):
    mapping(md, label)
    for field in ('RepoDigests', 'RepoTags', 'DiffIDs'):
        strings(md.get(field), label + '.' + field)
    text_fields(md, 'ImageID Reference', label)
    for field in ('OS', 'ImageConfig'):
        if md.get(field) is not None:
            mapping(md[field], label + '.' + field)
    osinfo, cfg = md.get('OS') or {}, md.get('ImageConfig') or {}
    text_fields(osinfo, 'Family Name', label + '.OS')
    if osinfo.get('EOSL') is not None and type(osinfo['EOSL']) is not bool:
        raise ValueError(label + '.OS.EOSL phải là boolean hoặc null')
    if md.get('Size') is not None and (type(md['Size']) not in (int, float) or not math.isfinite(md['Size']) or md['Size'] < 0):
        raise ValueError(label + '.Size phải là số không âm hoặc null')
    text_fields(cfg, 'architecture os created', label + '.ImageConfig')
    if cfg.get('config') is not None:
        mapping(cfg['config'], label + '.ImageConfig.config')
        strings(cfg['config'].get('Env'), label + '.ImageConfig.config.Env')


def trivy_results(payload, label='Trivy'):
    mapping(payload, label)
    if 'SchemaVersion' in payload:
        integer(payload['SchemaVersion'], label + '.SchemaVersion', minimum=1)
    if payload.get('Trivy') is not None:
        mapping(payload['Trivy'], label + '.Trivy')
        text_fields(payload['Trivy'], 'Version', label + '.Trivy')
    text_fields(payload, 'ArtifactName ArtifactType CreatedAt ClusterName', label)
    results = object_array(payload.get('Results'), label + '.Results')
    for i, result in enumerate(results):
        loc = f'{label}.Results[{i}]'
        text_fields(result, 'Target Class Type Container ContainerName', loc)
        for field in ('Packages', 'Vulnerabilities', 'Misconfigurations', 'Secrets'):
            for j, item in enumerate(object_array(result.get(field), loc + '.' + field)):
                pos = f'{loc}.{field}[{j}]'
                if field == 'Packages':
                    text_fields(item, 'ID Name Version SrcName SrcVersion SrcRelease', pos)
                    if item.get('SrcEpoch') is not None and type(item['SrcEpoch']) not in (str, int):
                        raise ValueError(pos + '.SrcEpoch phải là string/integer hoặc null')
                    continue
                severity(item.get('Severity'), pos + '.Severity')
                text_fields(item, 'Title Description Message Resolution PrimaryURL Status', pos)
                if field == 'Vulnerabilities':
                    for key in ('VulnerabilityID', 'PkgName'):
                        string(item.get(key), pos + '.' + key, required=True)
                    text_fields(item, 'InstalledVersion FixedVersion PkgID PkgPath FilePath SeveritySource Fingerprint', pos)
                    for key in ('CVSS', 'VendorSeverity', 'DataSource', 'Layer'):
                        if item.get(key) is not None:
                            mapping(item[key], pos + '.' + key)
                    for vendor, scores in (item.get('CVSS') or {}).items():
                        if scores is None:  # Some Trivy DB sources explicitly report null.
                            continue
                        mapping(scores, pos + '.CVSS.vendor')
                        text_fields(scores, 'V2Vector V3Vector V4Vector', pos + '.CVSS.vendor')
                        for key in ('V2Score', 'V3Score', 'V4Score'):
                            score = scores.get(key)
                            if score is not None and (type(score) not in (int, float) or not math.isfinite(score) or not 0 <= score <= 10):
                                raise ValueError(pos + '.CVSS.vendor.' + key + ' phải là số trong [0,10] hoặc null')
                    for score in (item.get('VendorSeverity') or {}).values():
                        if type(score) is not int or score not in range(5):
                            raise ValueError(pos + '.VendorSeverity phải chứa integer 0..4')
                elif field == 'Misconfigurations':
                    misconfiguration_id(item, pos)
                    if item.get('Status') is not None and item['Status'].upper() not in ('FAIL', 'PASS', 'EXCEPTION'):
                        raise ValueError(pos + '.Status không hợp lệ')
                    if item.get('CauseMetadata') is not None:
                        cause = mapping(item['CauseMetadata'], pos + '.CauseMetadata')
                        text_fields(cause, 'Resource Container', pos + '.CauseMetadata')
                        for key in ('StartLine', 'EndLine'):
                            if cause.get(key) is not None:
                                integer(cause[key], pos + '.CauseMetadata.' + key)
                else:
                    string(item.get('RuleID'), pos + '.RuleID', required=True)
                    text_fields(item, 'Category Match', pos)
                    for key in ('StartLine', 'EndLine'):
                        if item.get(key) is not None:
                            integer(item[key], pos + '.' + key)
        summary = result.get('MisconfSummary')
        if summary is not None:
            mapping(summary, loc + '.MisconfSummary')
            for key in ('Successes', 'Failures', 'Exceptions'):
                if key in summary:
                    integer(summary[key], loc + '.MisconfSummary.' + key)
    return results


def validate_image_payload(data, *, strict=False):
    trivy_results(data, 'Image')
    if not any(k in data for k in ('Results', 'SchemaVersion', 'ArtifactName')):
        raise ValueError('Không nhận diện được JSON Trivy image')
    if data.get('ArtifactType') not in (None, 'container_image'):
        raise ValueError('ArtifactType phải là container_image')
    if strict:
        integer(data.get('SchemaVersion'), 'Image.SchemaVersion', minimum=1)
        if data.get('ArtifactType') != 'container_image':
            raise ValueError('ArtifactType phải là container_image')
        string(data.get('ArtifactName'), 'Image.ArtifactName', required=True)
        mapping(data.get('Metadata'), 'Image.Metadata')
        for row in data.get('Results') or []:
            string(row.get('Target'), 'Image.Results[].Target', required=True)
    if data.get('Metadata') is not None:
        image_metadata(data['Metadata'], 'Image.Metadata')
    return data


def validate_k8s_payload(data):
    mapping(data, 'K8s')
    text_fields(data, 'ClusterName', 'K8s')
    for i, resource in enumerate(object_array(data.get('Resources'), 'Resources', nullable=False)):
        label = f'Resources[{i}]'
        text_fields(resource, 'Kind Namespace Name Container ContainerName', label)
        results = trivy_results(resource, label)
        if any(row.get(field) for row in results for field in ('Misconfigurations', 'Vulnerabilities', 'Secrets')):
            string(resource.get('Kind'), label + '.Kind', required=True)
            string(resource.get('Name'), label + '.Name', required=True)
        md = resource.get('Metadata')
        if md is not None:
            for value in ([md] if isinstance(md, dict) else object_array(md, label + '.Metadata', nullable=False)):
                image_metadata(value, label + '.Metadata[]')
    return data


def validate_manifest_documents(kubesec, config, secret):
    def execution_fields(record, label):
        text_fields(record, 'status execution_status target_object target_path target_directory started_at finished_at error_type error_message', label)
        strings(record.get('command'), label + '.command')
        if record.get('exit_code') is not None and type(record['exit_code']) is not int:
            raise ValueError(label + '.exit_code phải là integer hoặc null')
        for key in ('payload_valid', 'complete'):
            if record.get(key) is not None and type(record[key]) is not bool:
                raise ValueError(label + '.' + key + ' phải là boolean hoặc null')
    for name, document in (('kubesec', kubesec), ('config', config), ('secret', secret)):
        mapping(document, name)
        execution_fields(document, name)
        for item in object_array(document.get('expected_files'), name + '.expected_files'):
            string(item.get('path'), name + '.expected_files.path', required=True)
            text_fields(item, 'relative_path sha256 read_error', name + '.expected_files')
        for key in ('metadata', 'coverage', 'security_summary'):
            if document.get(key) is not None:
                mapping(document[key], name + '.' + key)
        if name != 'kubesec':
            payload = document.get('trivy_result')
            if payload is not None:
                trivy_results(payload, name + '.trivy_result')
            elif document.get('status') in ('success', 'success_with_findings'):
                raise ValueError(name + ': status success nhưng thiếu payload')
            continue
        if document.get('status') in ('success', 'success_with_findings') and not document.get('results'):
            raise ValueError('kubesec success nhưng thiếu results')
        for i, record in enumerate(object_array(document.get('results'), 'kubesec.results', nullable='results' not in document)):
            execution_fields(record, f'kubesec.results[{i}]')
            if record.get('status') in ('success', 'success_with_findings') and not record.get('scan'):
                raise ValueError('kubesec record success nhưng thiếu scan')
            for j, scan in enumerate(object_array(record.get('scan'), f'kubesec.results[{i}].scan', nullable='scan' not in record)):
                if scan.get('score') is not None and (type(scan['score']) not in (int, float) or not math.isfinite(scan['score'])):
                    raise ValueError('kubesec.score phải là số hữu hạn')
                scoring = mapping(scan.get('scoring', {}), f'kubesec.scan[{j}].scoring')
                for group, checks in scoring.items():
                    for check in object_array(checks, 'kubesec.scoring.' + group, nullable=False):
                        text_fields(check, 'id selector reason', 'kubesec.check')


def count_matches(summary, key, actual):
    integer(summary.get(key), 'summary.' + key)
    if summary[key] != actual:
        raise ValueError('summary.' + key + ' không khớp danh sách finding')


def scan_metadata(value):
    mapping(value, 'scan')
    text_fields(value, 'run_id status output_path verification started_at finished_at log_path', 'scan')
    for key in ('tool', 'tool_before', 'tool_after', 'coverage', 'requested_options', 'configuration'):
        if value.get(key) is not None:
            mapping(value[key], 'scan.' + key)
    for key in ('tool_before', 'tool_after'):
        snapshot = value.get(key) or {}
        if snapshot.get('data') is not None:
            mapping(snapshot['data'], 'scan.' + key + '.data')
            if snapshot['data'].get('VulnerabilityDB') is not None:
                mapping(snapshot['data']['VulnerabilityDB'], 'scan.' + key + '.data.VulnerabilityDB')
    strings(value.get('command'), 'scan.command')
    strings((value.get('requested_options') or {}).get('scanners'), 'scan.requested_options.scanners')


def normalized_rows(data, key, required_fields):
    rows = object_array(data.get(key), key, nullable=False)
    for i, row in enumerate(rows):
        label = f'{key}[{i}]'
        for field in required_fields.split():
            string(row.get(field), label + '.' + field, required=True)
        severity(row.get('severity'), label + '.severity', required=True)
        if 'disposition' in row and row['disposition'] not in DISPOSITIONS:
            raise ValueError(label + '.disposition không hợp lệ')
        if 'occurrences' in row and type(row['occurrences']) is not list:
            integer(row['occurrences'], label + '.occurrences', minimum=1)
        if 'raw_refs' in row:
            object_array(row['raw_refs'], label + '.raw_refs', nullable=False)
    return rows


def validate_k8s_normalized(data):
    mapping(data, 'K8s normalized')
    if type(data.get('schema')) is not int or data['schema'] != 1:
        raise ValueError('Cần schema integer=1 của Trivy K8s normalized')
    text_fields(data, 'run_id processing_run_id source_file source_sha256', 'K8s normalized')
    mis = normalized_rows(data, 'misconfigs', 'check owner')
    vul = normalized_rows(data, 'vulnerabilities', 'cve pkg owner')
    for rows in (mis, vul):
        for row in rows:
            if 'occurrences' in row:
                integer(row['occurrences'], 'finding.occurrences', minimum=1)
            text_fields(row, 'installed fixed container status title resolution rule reason', 'finding')
            for field in ('messages', 'lines', 'targets', 'fixed_versions', 'severity_sources'):
                if field in row:
                    strings(row[field], 'finding.' + field, nullable=False)
    for key in ('nodes', 'root_causes', 'secrets'):
        object_array(data.get(key, []), key, nullable=False)
    for secret in data.get('secrets', []):
        string(secret.get('rule_id') or secret.get('RuleID'), 'secrets.rule_id', required=True)
        severity(secret.get('severity') or secret.get('Severity'), 'secrets.severity', required=True)
    for node in data.get('nodes', []):
        string(node.get('name'), 'nodes.name', required=True)
        for field in ('passed', 'failed'):
            integer(node.get(field), 'nodes.' + field)
    summary = mapping(data.get('summary'), 'summary')
    count_matches(summary, 'misconfig_after_dedupe', len(mis))
    count_matches(summary, 'vulnerability_after_dedupe', len(vul))
    for key in ('raw_misconfig_fail', 'raw_vulnerability_entries'):
        integer(summary.get(key), 'summary.' + key)
    if summary['raw_misconfig_fail'] < len(mis) or summary['raw_vulnerability_entries'] < len(vul):
        raise ValueError('Số raw nhỏ hơn số finding chuẩn hóa')
    if data.get('scan') is not None:
        scan_metadata(data['scan'])
    if 'warnings' in data:
        strings(data['warnings'], 'warnings', nullable=False)
    return data


def validate_image_normalized(data):
    mapping(data, 'Image normalized')
    if data.get('schema') != 'trivy-normalized/1':
        raise ValueError('Cần trivy-normalized/1')
    text_fields(data, 'run_id source_file source_sha256', 'Image normalized')
    mapping(data.get('image'), 'image')
    for key in ('tags', 'digests'):
        strings(data['image'].get(key), 'image.' + key)
    summary = mapping(data.get('summary'), 'summary')
    total = runtime = kernel = 0
    for group in object_array(data.get('groups'), 'groups', nullable=False):
        for field in ('kind', 'source_package', 'scope'):
            string(group.get(field), 'groups.' + field, required=True)
        if group['scope'] not in ('runtime', 'kernel_headers'):
            raise ValueError('groups.scope không hợp lệ')
        if not isinstance(group.get('installed_source_version'), str):
            raise ValueError('groups.installed_source_version phải là string')
        if not isinstance(group.get('fix_to_version'), str):
            raise ValueError('groups.fix_to_version phải là string')
        mapping(group.get('unfixed_status'), 'groups.unfixed_status')
        strings(group.get('binary_packages'), 'groups.binary_packages', nullable=False)
        rows = object_array(group.get('cves'), 'groups.cves', nullable=False)
        for row in rows:
            for field in ('cve', 'severity_source'):
                string(row.get(field), 'groups.cves.' + field, required=True)
            for field in ('fixed', 'status', 'title'):
                if not isinstance(row.get(field), str):
                    raise ValueError('groups.cves.' + field + ' phải là string')
            if type(row.get('disputed')) is not bool:
                raise ValueError('groups.cves.disputed phải là boolean')
            score = row.get('cvss3')
            if score is not None and (type(score) not in (int, float) or not math.isfinite(score) or not 0 <= score <= 10):
                raise ValueError('groups.cves.cvss3 không hợp lệ')
            severity(row.get('severity'), 'groups.cves.severity', required=True)
            mapping(row.get('vendor'), 'groups.cves.vendor')
            for occurrence in object_array(row.get('occurrences', []), 'groups.cves.occurrences', nullable=False):
                text_fields(occurrence, 'package installed fixed pkg_path file_path', 'occurrence')
            if 'raw_record_count' in row:
                integer(row['raw_record_count'], 'groups.cves.raw_record_count', minimum=1)
                if row.get('occurrences') is not None and len(row['occurrences']) != row['raw_record_count']:
                    raise ValueError('Image occurrence count không khớp')
        count_matches(group, 'unique_cves', len(rows))
        mapping(group.get('severity'), 'groups.severity')
        for level in SEVERITIES:
            count_matches(group['severity'], level, sum(r['severity'] == level for r in rows))
        for field in ('fixable_cves', 'unfixed_cves'):
            integer(group.get(field), 'groups.' + field)
        total += len(rows)
        runtime += len(rows) if group['scope'] == 'runtime' else 0
        kernel += len(rows) if group['scope'] == 'kernel_headers' else 0
    for key, count in (('after_dedupe_by_source', total), ('runtime_scope', runtime), ('kernel_headers_scope', kernel)):
        part = mapping(summary.get(key), 'summary.' + key)
        count_matches(part, 'findings_or_units', count)
        integer(part.get('critical_high'), 'summary.' + key + '.critical_high')
        mapping(part.get('severity'), 'summary.' + key + '.severity')
        relevant = [g for g in data['groups'] if key == 'after_dedupe_by_source' or g['scope'] == ('runtime' if key == 'runtime_scope' else 'kernel_headers')]
        for level in SEVERITIES:
            count_matches(part['severity'], level, sum(r['severity'] == level for g in relevant for r in g['cves']))
    raw = mapping(summary.get('raw_findings'), 'summary.raw_findings')
    for field in ('count', 'critical_high', 'unique_cve_ids'):
        integer(raw.get(field), 'summary.raw_findings.' + field)
    if raw['count'] < total:
        raise ValueError('Image raw count nhỏ hơn normalized count')
    for field in ('source_packages', 'fixable_units', 'unfixed_units'):
        integer(summary['runtime_scope'].get(field), 'summary.runtime_scope.' + field)
    mapping(summary.get('base_image'), 'summary.base_image')
    for key in ('runtime_eol', 'os_support', 'optional_footprint'):
        if summary['base_image'].get(key) is not None:
            mapping(summary['base_image'][key], 'summary.base_image.' + key)
    if data.get('scan') is not None:
        scan_metadata(data['scan'])
    if data.get('normalization') is not None:
        mapping(data['normalization'], 'normalization')
    object_array(data.get('secrets', []), 'secrets', nullable=False)
    return data


def validate_manifest_normalized(data):
    mapping(data, 'Manifest normalized')
    if data.get('schema') != 'manifest-normalized/1':
        raise ValueError('Cần manifest-normalized/1')
    inputs = mapping(data.get('report_inputs'), 'report_inputs')
    validate_manifest_documents(*(inputs.get(key) for key in ('kubesec', 'trivy', 'secret')))
    mis = normalized_rows(data, 'misconfigs', 'check')
    secrets = normalized_rows(data, 'secrets', 'rule_id')
    for row in mis:
        object_array(row.get('occurrences'), 'misconfigs.occurrences', nullable=False)
        mapping(row.get('finding'), 'misconfigs.finding')
    summary = mapping(data.get('summary'), 'summary')
    count_matches(summary, 'misconfig_after_dedupe', len(mis))
    count_matches(summary, 'secret_after_dedupe', len(secrets))
    for key in ('raw_misconfig_fail', 'raw_secret_records'):
        integer(summary.get(key), 'summary.' + key)
    for name, field, count in (('trivy', 'Misconfigurations', len(mis)), ('secret', 'Secrets', len(secrets))):
        rows = trivy_results(inputs[name].get('trivy_result') or {})
        actual = sum(1 for r in rows for f in r.get(field) or []
                     if field == 'Secrets' or str(f.get('Status') or 'FAIL').upper() == 'FAIL')
        if actual != count:
            raise ValueError('report_inputs không khớp canonical ' + name)
    return data
