"""Redact detected secret material before deriving shareable artifacts.

Raw evidence/diagnostics remain sensitive. Pattern matching alone cannot recognize
every credential in arbitrary prose; preserve restricted raw for investigation.
"""
import re

OMIT_KEYS = {'match', 'code', 'secret', 'value', 'password', 'token', 'credential', 'stdout', 'stderr'}
PATTERNS = (
    (re.compile(r'(?is)-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'), '[REDACTED PRIVATE KEY]'),
    (re.compile(r'(?i)\b(Bearer|Basic)\s+[A-Za-z0-9_./+=-]+'), r'\1 [REDACTED]'),
    (re.compile(r'(?i)\b(password|passwd|token|api[_-]?key|client[_-]?secret|credential)\s*[:=]\s*[\"\']?[^\s\"\'<>;,]+'), r'\1=[REDACTED]'),
    (re.compile(r'\b(?:gh[pousr]_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,}|AKIA[A-Z0-9]{16})\b'), '[REDACTED]'),
    (re.compile(r'(?i)(https?://)[^\s/@:]+:[^\s/@]+@'), r'\1[REDACTED]@'),
)


def secret_values(value):
    """Collect exact detected matches/code, without exposing them in diagnostics."""
    found = set()
    def strings(item):
        if isinstance(item, str) and len(item) >= 4:
            found.add(item)
        elif isinstance(item, dict):
            for child in item.values():
                strings(child)
        elif isinstance(item, list):
            for child in item:
                strings(child)
    def visit(item):
        if isinstance(item, dict):
            for key, child in item.items():
                if key.lower() in {'match', 'password', 'token', 'credential'}:
                    strings(child)
                elif key == 'Code' and ('RuleID' in item or 'Match' in item):
                    strings(child)
                else:
                    visit(child)
        elif isinstance(item, list):
            for child in item:
                visit(child)
    visit(value)
    return found


def redact_text(value, known=()):
    text = str(value)
    for match in sorted(known, key=len, reverse=True):
        text = text.replace(match, '[REDACTED]')
    for pattern, replacement in PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def sanitized(value, known=None):
    known = secret_values(value) if known is None else known
    if isinstance(value, dict):
        return {key: sanitized(child, known) for key, child in value.items()
                if (key.lower() not in OMIT_KEYS or (key == 'secret' and isinstance(child, dict)
                    and (not child or 'trivy_result' in child or 'source_tool' in child))) and not key.endswith('_raw')}
    if isinstance(value, list):
        return [sanitized(child, known) for child in value]
    return redact_text(value, known) if isinstance(value, str) else value


def csv_safe(value):
    if type(value) in (int, float):
        return value
    text = redact_text('' if value is None else value)
    # Spreadsheet import may strip leading whitespace/control characters.
    probe = text.lstrip(' \t\r\n\x00\ufeff')
    return "'" + text if probe[:1] in {'=', '+', '-', '@'} or text[:1] in {'\t', '\r', '\n'} else text
