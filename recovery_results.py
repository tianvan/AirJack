"""Read and present recovered credentials without scanning or launching tools."""

import json
import os
from pathlib import Path
import re
import tempfile

from offline_jobs import confined_artifact_path


def _passwords(path):
    output = []
    for line in Path(path).read_bytes().split(b'\n'):
        line = line[:-1] if line.endswith(b'\r') else line
        if not line:
            continue
        if re.fullmatch(rb'\$HEX\[(?:[0-9a-fA-F]{2})+\]', line):
            line = bytes.fromhex(line[5:-1].decode('ascii'))
        try:
            password = line.decode('utf-8')
        except UnicodeDecodeError:
            password = '$HEX[' + line.hex() + ']'
        if password not in output:
            output.append(password)
    return output


def read_recoveries(directory, results):
    """Map only successful AP records to their current, confined password file."""
    directory = Path(directory).resolve()
    output = []
    for result in results:
        if not isinstance(result, dict):
            continue
        if not (result.get('guess_status') == 'recovered'
                or result.get('offline', {}).get('recovered')):
            continue
        row = {'ssid': result.get('ssid') or '(hidden/unknown)',
               'bssid': result.get('bssid', '(unknown)'), 'passwords': []}
        try:
            default = (Path(result['hashcat_file']).parent if result.get('hashcat_file')
                       else directory / row['bssid'].replace(':', '-')) / 'recovered.txt'
            path = confined_artifact_path(directory, result.get('recovered_file') or str(default))
            row['passwords'] = _passwords(path)
            if not row['passwords']:
                row['error'] = 'password file is empty'
        except (OSError, ValueError) as error:
            row['error'] = str(error)
        output.append(row)
    return output


def _visible(value):
    value = str(value)
    if (not value or value != value.strip()
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        return json.dumps(value, ensure_ascii=False)
    return value


def format_recoveries(directory, records):
    lines = ['=' * 64, f'Recovered Wi-Fi: {len(records)} AP(s)',
             'Run: ' + _visible(directory), '=' * 64]
    if not records:
        lines.append('No passwords recovered yet.')
    for row in records:
        lines.extend(['Wi-Fi (SSID): ' + _visible(row['ssid']),
                      'AP (BSSID):   ' + _visible(row['bssid'])])
        if row['passwords']:
            lines.extend('Password:     ' + _visible(password) for password in row['passwords'])
        else:
            lines.append('Password:     unavailable (' + _visible(row.get('error', 'missing file')) + ')')
        lines.append('-' * 64)
    return '\n'.join(lines) + '\n'


def write_recovery_summary(directory, text):
    """Publish a complete private text report alongside the existing JSON state."""
    directory = Path(directory)
    destination = directory / 'recovered-summary.txt'
    descriptor, temporary = tempfile.mkstemp(prefix='recovered-summary-', suffix='.tmp', dir=directory)
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
        descriptor = os.open(str(directory), os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return destination
