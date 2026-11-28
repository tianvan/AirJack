"""Durable offline work and checkpoint-aware process scheduling.

This module has no macOS framework dependency; filesystem and process behavior
can be verified without listening to a network or running a password search.
"""

import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pty
import re
import select
import signal
import stat
import subprocess
import tempfile
import threading
import time
import logging
from dataclasses import dataclass


STATE_VERSION = 1


def file_fingerprint(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def _write_json(path, value):
    path = Path(path)
    descriptor, temporary = tempfile.mkstemp(prefix=path.name + '-', suffix='.tmp', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2, allow_nan=False)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(str(path.parent), os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def atomic_json(path, value, backup=True):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if backup and path.is_file():
        try:
            previous = json.loads(path.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            previous = None
        if previous is not None:
            _write_json(Path(str(path) + '.bak'), previous)
    _write_json(path, value)


def confined_artifact_path(directory, path):
    root = Path(directory).expanduser().resolve()
    candidate = Path(path).expanduser()
    if not candidate.is_absolute():
        candidate = root / candidate
    candidate = candidate.resolve()
    try:
        candidate.relative_to(root)
    except ValueError as error:
        raise ValueError(f'Artifact path is outside the run directory: {path}') from error
    if candidate == root:
        raise ValueError('Artifact path points at the run directory itself')
    return str(candidate)


def _bind_artifact_paths(document, directory):
    root = Path(directory).expanduser().resolve()
    origin = document.get('run_directory')
    rebased = False

    def bind(path, marker):
        nonlocal rebased
        if not isinstance(path, str) or not path:
            return path
        try:
            return confined_artifact_path(root, path)
        except ValueError:
            candidate = Path(path).expanduser()
            if not candidate.is_absolute():
                raise
            try:
                candidate.relative_to(root)
            except ValueError:
                pass
            else:
                raise ValueError(f'Artifact symlink escapes the run directory: {path}')
            relative = None
            if isinstance(origin, str):
                try:
                    relative = candidate.relative_to(Path(origin).expanduser())
                except ValueError:
                    pass
            if relative is None:
                for index, part in enumerate(candidate.parts):
                    if part.lower() in (marker, 'channels'):
                        relative = Path(*candidate.parts[index:])
                        break
            if relative is None:
                raise ValueError(f'Cannot map saved artifact into this run: {path}')
            rebased = True
            return confined_artifact_path(root, root / relative)

    for result in document['results']:
        if not isinstance(result, dict):
            continue
        marker = str(result.get('bssid', '')).replace(':', '-').lower()
        for name in ('capture_file', 'hashcat_file', 'recovered_file', 'channel_capture_file', 'conversion_log', 'potfile'):
            if result.get(name):
                result[name] = bind(result[name], marker)
        offline = result.get('offline', {})
        records = ([offline.get('dictionary', {})] + list(offline.get('fallback', {}).values())
                   + list(offline.get('stages', {}).values()))
        for record in records:
            if record.get('restore_file'):
                record['restore_file'] = bind(record['restore_file'], marker)
    if rebased or (origin and Path(origin).expanduser().resolve() != root):
        document['active_process'] = None
    document['run_directory'] = str(root)
    return document


def load_run_state(directory):
    directory = Path(directory).expanduser().resolve()
    for name in ('state.json', 'state.json.bak'):
        try:
            document = json.loads((directory / name).read_text(encoding='utf-8'))
        except (OSError, UnicodeError, json.JSONDecodeError):
            continue
        if (not isinstance(document, dict) or document.get('schema_version') != STATE_VERSION
                or not isinstance(document.get('results'), list)
                or not isinstance(document.get('config', {}), dict)
                or not isinstance(document.get('progress', {}), dict)):
            continue
        document.setdefault('config', {})
        document.setdefault('progress', {})
        document['_loaded_from'] = name
        document.setdefault('legacy', False)
        # A readable current snapshot with unsafe paths is an error, not a
        # reason to revive an older capture/password from the backup.
        return _bind_artifact_paths(document, directory)
    try:
        summary = json.loads((directory / 'summary.json').read_text(encoding='utf-8'))
        if not isinstance(summary, dict) or not isinstance(summary.get('results'), list):
            raise ValueError('Invalid batch summary')
        bssids = [item['bssid'].lower() for item in summary['results']
                  if isinstance(item, dict) and isinstance(item.get('bssid'), str)]
        document = {
            'schema_version': STATE_VERSION,
            'legacy': True,
            'config': {'batch_bssids': list(dict.fromkeys(bssids))},
            'results': summary['results'],
            'progress': {key: value for key, value in summary.items() if key != 'results'},
            '_loaded_from': 'summary.json',
        }
        return _bind_artifact_paths(document, directory)
    except (OSError, ValueError) as error:
        raise ValueError(f'No recoverable run state in {directory}') from error


def resolve_resume_directory(parent, requested=None):
    parent = Path(parent).expanduser().resolve()
    if requested is not None and requested != 'latest':
        directory = Path(requested).expanduser().resolve()
        load_run_state(directory)
        return directory
    candidates = []
    if parent.is_dir():
        for directory in parent.iterdir():
            if not directory.is_dir():
                continue
            try:
                document = load_run_state(directory)
                modified = (directory / document['_loaded_from']).stat().st_mtime_ns
                candidates.append((modified, directory.name, directory.resolve()))
            except (OSError, ValueError):
                continue
    if not candidates:
        raise ValueError(f'No recoverable run under {parent}; specify --resume DIR')
    return max(candidates)[2]


def prepare_ap_recapture(directory, document, bssids, capture_name, hash_name):
    """Prepare new AP attempts; the caller publishes the document under its run lock.

    Old paths remain intact, so an interruption before the new state is
    committed cannot leave the previous snapshot pointing at missing files.
    """
    root = Path(directory).resolve()
    requested = list(dict.fromkeys(str(bssid).lower() for bssid in bssids))
    by_bssid = {row.get('bssid', '').lower(): row for row in document['results']
                if isinstance(row, dict)}
    targets = []
    for bssid in requested:
        if not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', bssid):
            raise ValueError(f'Invalid recapture BSSID: {bssid}')
        if bssid not in by_bssid:
            raise ValueError(f'Recapture AP not found in this run: {bssid}')
        folder = Path(confined_artifact_path(root, root / bssid.replace(':', '-')))
        targets.append((bssid, by_bssid[bssid], folder))
    capture_name, hash_name = Path(capture_name).name, Path(hash_name).name
    if capture_name in ('', '.', '..') or hash_name in ('', '.', '..') or capture_name == hash_name:
        raise ValueError('Capture and hash filenames must be distinct regular filenames')
    attempts = []
    for bssid, result, folder in targets:
        folder.mkdir(parents=True, mode=0o700, exist_ok=True)
        attempt = Path(tempfile.mkdtemp(prefix='recapture-', dir=folder))
        atomic_json(attempt / 'previous-attempt.json', result, backup=False)
        replacement = {key: result[key] for key in ('ssid', 'rssi', 'channel') if key in result}
        replacement.update(bssid=bssid, status='pending',
                           capture_file=str(attempt / capture_name),
                           hashcat_file=str(attempt / hash_name),
                           potfile=str(attempt / 'hashcat.potfile'))
        result.clear()
        result.update(replacement)
        attempts.append((bssid, str(attempt)))
    return attempts


class RunDirectoryLock:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.stream = None

    def __enter__(self):
        path = self.directory / '.run.lock'
        try:
            descriptor = os.open(str(path), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        except OSError as error:
            if error.errno == errno.ELOOP:
                raise RuntimeError(f'Run lock must not be a symlink: {path}') from error
            raise
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            os.close(descriptor)
            raise RuntimeError(f'Run lock must be a regular file with a single link: {path}')
        self.stream = os.fdopen(descriptor, 'r+', encoding='utf-8')
        try:
            fcntl.flock(self.stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            self.stream.close()
            self.stream = None
            if error.errno in (errno.EACCES, errno.EAGAIN):
                raise RuntimeError(f'Run is already running: {self.directory}') from error
            raise
        self.stream.seek(0)
        self.stream.truncate()
        self.stream.write(str(os.getpid()) + '\n')
        self.stream.flush()
        return self

    def __exit__(self, *error):
        if self.stream is not None:
            fcntl.flock(self.stream.fileno(), fcntl.LOCK_UN)
            self.stream.close()
            self.stream = None


@dataclass(frozen=True)
class OfflineTask:
    result: dict
    kind: str
    restore_file: str
    digits: object = None
    resume: bool = False
    stage: object = None

    @property
    def key(self):
        if self.stage is not None:
            return self.stage.key
        return 'fallback-' + str(self.digits) if self.kind == 'fallback' else 'dictionary'


@dataclass(frozen=True)
class TaskOutcome:
    status: str
    returncode: int
    checkpoint: bool = False
    error: str = ''
    checkpoint_reused: bool = False


def process_identity(pid):
    """Read start time and command together, without trusting a stale PID alone."""
    try:
        report = subprocess.run(
            ['ps', '-p', str(int(pid)), '-o', 'pid=,lstart=,command='],
            capture_output=True, text=True, timeout=5, env=dict(os.environ, LC_ALL='C'))
        match = re.match(
            r'^\s*(\d+)\s+(\w{3}\s+\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\d{4})\s+(.*)',
            report.stdout.strip())
        if report.returncode == 0 and match:
            return {'pid': int(match.group(1)), 'started_at': match.group(2), 'command': match.group(3)}
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return None


def stop_owned_process(process, grace=2):
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGKILL):
        if process.poll() is not None:
            return
        try:
            if os.getpgid(process.pid) == process.pid:
                os.killpg(process.pid, sig)
            else:
                process.send_signal(sig)
        except ProcessLookupError:
            return
        try:
            process.wait(timeout=grace)
            return
        except subprocess.TimeoutExpired:
            continue
    raise RuntimeError(f'Could not stop owned process {process.pid}')


def recover_orphan(record, logger=None):
    if not record:
        return
    log = logger or logging.getLogger('airjack')
    def belongs(identity):
        session = record.get('session')
        path = record.get('hash_file')
        return bool(session and path
                    and re.search(r'(?:^|\s)--session(?:=|\s+)' + re.escape(session) + r'(?:\s|$)', identity['command'])
                    and path in identity['command'])
    pid = record.get('pid')
    if not isinstance(pid, int) or pid <= 1:
        if not record.get('launching'):
            raise RuntimeError('Invalid saved process identity')
        report = subprocess.run(['ps', '-axo', 'pid=,lstart=,command='], capture_output=True,
                                text=True, timeout=5, env=dict(os.environ, LC_ALL='C'))
        matches = []
        for line in report.stdout.splitlines():
            match = re.match(r'^\s*(\d+)\s+(\w{3}\s+\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\d{4})\s+(.*)', line)
            if match:
                candidate = {'pid': int(match.group(1)), 'started_at': match.group(2), 'command': match.group(3)}
                if belongs(candidate):
                    matches.append(candidate)
        if len(matches) > 1:
            raise RuntimeError('Multiple abandoned Hashcat processes match the saved launch')
        if not matches:
            return
        identity = matches[0]
    else:
        identity = process_identity(pid)
    if identity is None:
        try:
            os.kill(pid, 0)
        except (ProcessLookupError, ValueError):
            return
        raise RuntimeError('Cannot verify the previous Hashcat process; refusing concurrent recovery')
    if record.get('started_at') is not None and identity['started_at'] != record['started_at']:
        log.warning('Previous Hashcat PID has been reused; leaving the unrelated process alone')
        return
    session = record.get('session')
    if not belongs(identity):
        raise RuntimeError('Previous Hashcat identity cannot be verified; not stopping it')
    log.info('Stopping abandoned Hashcat session %s before resuming', session)
    pid = identity['pid']
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGKILL):
        current = process_identity(pid)
        if current is None:
            return
        if current != identity:
            raise RuntimeError('Hashcat process identity changed during recovery')
        try:
            if os.getpgid(pid) == pid:
                os.killpg(pid, sig)
            else:
                os.kill(pid, sig)
        except ProcessLookupError:
            return
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            if process_identity(pid) is None:
                return
            time.sleep(0.1)
    raise RuntimeError('Abandoned Hashcat did not stop')


class CheckpointRunner:
    def __init__(self, checkpoint_timeout=30, logger=None):
        self.checkpoint_timeout = checkpoint_timeout
        self.log = logger or logging.getLogger('airjack')
        self._restore_support = {}

    def run(self, command, stop_event=None, preempt_event=None, restore_file=None,
            resume=False, deadline=None, slice_seconds=None, rotate=None,
            on_output=None, on_process=None, on_tick=None, on_launch=None,
            recovery_detected=None):
        command = list(command)
        stop_event = stop_event or threading.Event()
        if stop_event.is_set():
            return TaskOutcome('interrupted', 2)
        if resume:
            if not restore_file or not Path(restore_file).is_file():
                return TaskOutcome('failed', -1, error='Restore file is missing')
            if command[0] not in self._restore_support:
                try:
                    help_result = subprocess.run([command[0], '--help'], capture_output=True, text=True, timeout=5)
                    self._restore_support[command[0]] = '--restore-position' in help_result.stdout
                except (OSError, subprocess.SubprocessError):
                    self._restore_support[command[0]] = False
            if not self._restore_support[command[0]]:
                return TaskOutcome('failed', -1, error='Hashcat does not support --restore-position')
            command.append('--restore-position')

        master = slave = None
        process = None
        reader = None
        reader_stop = threading.Event()
        try:
            if on_launch:
                on_launch()
            master, slave = pty.openpty()
            process = subprocess.Popen(command, stdin=slave, stdout=subprocess.PIPE,
                                       stderr=subprocess.STDOUT, start_new_session=True, bufsize=0)
            os.close(slave)
            slave = None
            if on_process is not None:
                identity = process_identity(process.pid) if process.poll() is None else None
                if identity is None and process.poll() is None:
                    identity = {'pid': process.pid, 'started_at': None, 'launching': True}
                on_process(identity)

            def drain():
                pending = b''
                try:
                    descriptor = process.stdout.fileno()
                    while not reader_stop.is_set():
                        if not select.select([descriptor], [], [], 0.1)[0]:
                            continue
                        block = os.read(descriptor, 65536)
                        if not block:
                            break
                        pending += block
                        while b'\n' in pending:
                            line, pending = pending.split(b'\n', 1)
                            if on_output:
                                on_output(line.decode('utf-8', errors='replace').rstrip('\r'))
                    if pending and on_output:
                        on_output(pending.decode('utf-8', errors='replace'))
                except (OSError, ValueError):
                    pass

            if process.stdout is not None:
                try:
                    descriptor = process.stdout.fileno()
                except (OSError, ValueError):
                    descriptor = None
                if isinstance(descriptor, int):
                    reader = threading.Thread(target=drain, daemon=True)
                    reader.start()
            started = time.monotonic()
            requested_at = None
            request_reason = None
            forced_stop = False
            recovered = False
            tick_at = started
            while process.poll() is None:
                now = time.monotonic()
                if not recovered and recovery_detected is not None and recovery_detected():
                    recovered = True
                    request_reason = 'recovered'
                    requested_at = now
                    self.log.info('Password recovered; stopping the current AP search')
                    os.write(master, b'q')
                if requested_at is None:
                    if stop_event.is_set():
                        request_reason = 'interrupted'
                    elif preempt_event is not None and preempt_event.is_set():
                        request_reason = 'preempted'
                    elif deadline is not None and now >= deadline:
                        request_reason = 'budget_ended'
                    elif slice_seconds is not None and now - started >= slice_seconds and rotate and rotate():
                        request_reason = 'rotated'
                    if request_reason is not None:
                        self.log.info('Requesting Hashcat checkpoint (%s)', request_reason)
                        os.write(master, b'c')
                        requested_at = now
                elif now - requested_at >= self.checkpoint_timeout:
                    self.log.warning('Checkpoint wait expired; preserving the last saved position')
                    forced_stop = True
                    stop_owned_process(process)
                if on_tick is not None and now - tick_at >= 10:
                    on_tick()
                    tick_at = now
                try:
                    process.wait(timeout=0.1)
                except subprocess.TimeoutExpired:
                    pass
            code = process.wait()
            checkpoint = bool(restore_file and Path(restore_file).is_file()
                              and Path(restore_file).stat().st_size > 0)
            if recovered:
                return TaskOutcome('recovered', code)
            if code == 0:
                return TaskOutcome('recovered', code)
            if code == 1:
                return TaskOutcome('exhausted', code)
            if code in (3, 4) and checkpoint:
                return TaskOutcome('interrupted' if stop_event.is_set() else 'paused', code, True)
            if forced_stop and checkpoint and code in (2, -signal.SIGINT, -signal.SIGTERM):
                self.log.warning('Controlled stop will resume the existing checkpoint; unfinished tail may repeat')
                return TaskOutcome('interrupted' if stop_event.is_set() else 'paused', code,
                                   checkpoint=True, checkpoint_reused=True)
            if request_reason is not None and stop_event.is_set():
                return TaskOutcome('interrupted', code, checkpoint)
            return TaskOutcome('failed', code, checkpoint, 'Hashcat exited without a usable checkpoint' if request_reason else '')
        except Exception as error:
            return TaskOutcome('failed', -1, error=str(error))
        finally:
            if process is not None and process.poll() is None:
                stop_owned_process(process)
            if reader is not None:
                reader.join(timeout=0.2)
                reader_stop.set()
                reader.join(timeout=1)
            if process is not None and process.stdout is not None:
                process.stdout.close()
            for descriptor in (master, slave):
                if descriptor is not None:
                    os.close(descriptor)
            if on_process is not None:
                on_process(None)


class OfflineScheduler(threading.Thread):
    """A single executor with durable dictionary and numeric-stage records."""
    def __init__(self, results, execute, wordlist=None, mode=1, fallback=True,
                 min_digits=8, max_digits=10, slice_seconds=300, deadline=None,
                 stop_event=None, lock=None, snapshot=None, logger=None,
                 tool_fingerprint='', options_fingerprint=''):
        super().__init__(name='airjack-offline-guessing')
        if not (8 <= min_digits <= max_digits <= 63) or slice_seconds <= 0:
            raise ValueError('Fallback needs 8 <= min digits <= max digits <= 63 and a positive slice')
        self.results = results
        self.execute = execute
        self.wordlist_sha = file_fingerprint(wordlist) if mode == 1 and wordlist else None
        self.mode = mode
        self.fallback = fallback and mode == 1
        self.min_digits, self.max_digits = min_digits, max_digits
        self.slice_seconds = slice_seconds
        self.deadline = deadline
        self.stop_event = stop_event or threading.Event()
        self.condition = threading.Condition(lock or threading.RLock())
        self.snapshot = snapshot or (lambda: None)
        self.log = logger or logging.getLogger('airjack')
        self.tool_fingerprint = tool_fingerprint
        self.options_fingerprint = options_fingerprint
        self.preempt = threading.Event()
        self.producer_finished = False
        self.active = None
        self.error = None
        self.submitted = set()
        self.order = max([0] + [stage.get('order', 0) for result in results
                               for stage in [result.get('offline', {}).get('dictionary', {})]
                               + list(result.get('offline', {}).get('fallback', {}).values())])

    def _next_order(self):
        self.order += 1
        return self.order

    def _archive(self, path):
        path = Path(path)
        if path.is_file():
            path.rename(str(path) + '.stale-' + str(time.time_ns()))

    def submit(self, result):
        with self.condition:
            if result['bssid'] in self.submitted:
                return
            hash_sha = file_fingerprint(result['hashcat_file'])
            old = result.get('offline', {})
            same_hash = old.get('hash_sha256') == hash_sha
            same_words = old.get('wordlist_sha256') == self.wordlist_sha and old.get('mode') == self.mode
            same_tool = (old.get('tool_fingerprint') == self.tool_fingerprint
                         and old.get('options_fingerprint', '') == self.options_fingerprint)
            folder = Path(result['hashcat_file']).parent
            dictionary = dict(old.get('dictionary', {})) if same_hash else {}
            dictionary.setdefault('restore_file', str(folder / 'dictionary.restore'))
            dictionary.setdefault('order', self._next_order())
            if not same_hash or not same_words:
                self._archive(dictionary['restore_file'])
                dictionary.update(status='queued', order=self._next_order(), checkpoint_saved=False)
                if old:
                    self.log.info('Input or wordlist changed; queuing current dictionary for %s', result['bssid'])
            elif dictionary.get('status') not in ('recovered', 'exhausted'):
                dictionary['status'] = 'queued'
                if not same_tool:
                    self._archive(dictionary['restore_file'])
                    dictionary['checkpoint_saved'] = False
                    self.log.info('Hashcat configuration changed; restarting the unfinished dictionary for %s', result['bssid'])
                elif dictionary.get('checkpoint_saved') and not Path(dictionary['restore_file']).is_file():
                    dictionary.update(status='failed', error='Saved dictionary checkpoint is missing')
                    self.log.error('Saved dictionary checkpoint is missing for %s', result['bssid'])
            stages = dict(old.get('fallback', {})) if same_hash else {}
            if not same_hash:
                for previous in old.get('fallback', {}).values():
                    self._archive(previous.get('restore_file', str(folder / 'missing.restore')))
            if self.fallback:
                for digits in range(self.min_digits, self.max_digits + 1):
                    stage = dict(stages.get(str(digits), {}))
                    stage.setdefault('restore_file', str(folder / f'fallback-{digits}.restore'))
                    stage.setdefault('order', self._next_order())
                    if stage.get('status') not in ('exhausted', 'recovered'):
                        stage['status'] = 'waiting'
                        if not same_hash or not same_tool:
                            self._archive(stage['restore_file'])
                            stage['checkpoint_saved'] = False
                        elif stage.get('checkpoint_saved') and not Path(stage['restore_file']).is_file():
                            stage.update(status='failed', error='Saved fallback checkpoint is missing')
                            self.log.error('Saved fallback checkpoint is missing for %s, %d digits', result['bssid'], digits)
                    stages[str(digits)] = stage
            result['offline'] = {
                'hash_sha256': hash_sha, 'wordlist_sha256': self.wordlist_sha,
                'mode': self.mode, 'tool_fingerprint': self.tool_fingerprint,
                'options_fingerprint': self.options_fingerprint,
                'dictionary': dictionary, 'fallback': stages,
            }
            if result.pop('_recovered_verified', False):
                dictionary['status'] = 'recovered'
            result['guess_status'] = dictionary['status']
            result['fallback_status'] = 'waiting' if self.fallback else 'disabled'
            if dictionary['status'] == 'recovered':
                result['fallback_status'] = 'cancelled'
            elif self.fallback:
                statuses = [stages[str(digits)]['status'] for digits in range(self.min_digits, self.max_digits + 1)]
                if 'failed' in statuses:
                    result['fallback_status'] = 'failed'
                elif all(status in ('exhausted', 'recovered') for status in statuses):
                    result['fallback_status'] = 'exhausted'
            self.submitted.add(result['bssid'])
            if self.active is not None and self.active.kind == 'fallback' and dictionary['status'] == 'queued':
                self.log.info('New dictionary task preempts fallback: %s', result['bssid'])
                self.preempt.set()
            self.snapshot()
            self.condition.notify_all()

    def finish_capture(self):
        with self.condition:
            self.producer_finished = True
            self.condition.notify_all()

    def _dictionary_candidates(self):
        return [result for result in self.results if result['bssid'] in self.submitted
                and result['offline']['dictionary']['status'] == 'queued']

    def _fallback_candidates(self):
        if not self.fallback or (self.deadline is not None and time.monotonic() >= self.deadline):
            return []
        candidates = []
        for result in self.results:
            if result['bssid'] not in self.submitted or result['offline']['dictionary']['status'] != 'exhausted':
                continue
            for digits in range(self.min_digits, self.max_digits + 1):
                stage = result['offline']['fallback'][str(digits)]
                if stage['status'] == 'waiting':
                    candidates.append((digits, stage['order'], result['bssid'], result, stage))
                    break
                if stage['status'] not in ('exhausted', 'recovered'):
                    break
        return candidates

    def needs_rotation(self, task):
        with self.condition:
            return any(item[0] <= task.digits for item in self._fallback_candidates())

    def _choose(self):
        dictionaries = self._dictionary_candidates()
        if dictionaries:
            result = min(dictionaries, key=lambda item: item['offline']['dictionary']['order'])
            stage = result['offline']['dictionary']
            return OfflineTask(result, 'dictionary', stage['restore_file'], resume=Path(stage['restore_file']).is_file())
        candidates = self._fallback_candidates()
        if candidates:
            digits, _, _, result, stage = min(candidates, key=lambda item: item[:3])
            return OfflineTask(result, 'fallback', stage['restore_file'], digits,
                               Path(stage['restore_file']).is_file())
        return None

    def _record(self, task):
        return task.result['offline']['dictionary'] if task.kind == 'dictionary' else task.result['offline']['fallback'][str(task.digits)]

    def _budget_ended(self):
        if self.deadline is None or time.monotonic() < self.deadline:
            return
        for result in self.results:
            if result['bssid'] not in self.submitted or not self.fallback:
                continue
            stages = [result['offline']['fallback'][str(digits)]
                      for digits in range(self.min_digits, self.max_digits + 1)]
            unfinished = False
            for stage in stages:
                if stage['status'] == 'waiting':
                    stage['status'] = 'budget_ended'
                    unfinished = True
            if unfinished and result['offline']['dictionary']['status'] != 'recovered':
                result['fallback_status'] = 'budget_ended'

    def run(self):
        try:
            self._work()
        except Exception as error:
            self.error = str(error)
            self.stop_event.set()
            self.log.exception('Offline scheduler failed')

    def _work(self):
        last_snapshot = time.monotonic()
        while True:
            with self.condition:
                if self.stop_event.is_set():
                    for result in self.results:
                        if result['bssid'] in self.submitted and result['offline']['dictionary']['status'] == 'queued':
                            result['offline']['dictionary']['status'] = 'interrupted'
                            result['guess_status'] = 'interrupted'
                    self.snapshot()
                    return
                self._budget_ended()
                task = self._choose()
                if task is None:
                    if self.producer_finished:
                        self.snapshot()
                        return
                    if time.monotonic() - last_snapshot >= 10:
                        self.snapshot()
                        last_snapshot = time.monotonic()
                    self.condition.wait(timeout=0.5)
                    continue
                self.active = task
                self.preempt.clear()
                self._record(task)['status'] = 'running'
                if task.kind == 'dictionary':
                    task.result['guess_status'] = 'running'
                    self.log.info('Starting offline guessing for %s (%s)%s', task.result.get('ssid', ''),
                                  task.result['bssid'], ' from checkpoint' if task.resume else '')
                else:
                    task.result['fallback_status'] = 'running'
                    self.log.info('%s numeric fallback for %s: %d digits', 'Resuming' if task.resume else 'Starting',
                                  task.result['bssid'], task.digits)
                self.snapshot()
            started = time.monotonic()
            try:
                outcome = self.execute(task, self.preempt, lambda: self.needs_rotation(task))
            except Exception as error:
                outcome = TaskOutcome('failed', -1, error=str(error))
            with self.condition:
                record = self._record(task)
                record['active_seconds'] = record.get('active_seconds', 0) + time.monotonic() - started
                record['returncode'] = outcome.returncode
                record['checkpoint_saved'] = outcome.checkpoint
                record['checkpoint_reused'] = outcome.checkpoint_reused
                if outcome.error:
                    record['error'] = outcome.error
                    self.log.error('Offline task failed for %s: %s', task.result['bssid'], outcome.error)
                else:
                    record.pop('error', None)
                if task.kind == 'dictionary':
                    state = 'interrupted' if outcome.status in ('paused', 'interrupted') else outcome.status
                    record['status'] = state
                    task.result['guess_status'] = state
                    if state == 'recovered':
                        task.result['fallback_status'] = 'cancelled'
                    elif state == 'exhausted' and self.fallback:
                        self.log.info('Dictionary exhausted; numeric fallback queued for %s', task.result['bssid'])
                    self.log.info('Offline guessing result for %s (%s): %s', task.result.get('ssid', ''),
                                  task.result['bssid'], state)
                else:
                    record['status'] = 'waiting' if outcome.status in ('paused', 'interrupted') else outcome.status
                    if record['status'] == 'waiting':
                        if not self.preempt.is_set():
                            record['order'] = self._next_order()
                        task.result['fallback_status'] = 'paused'
                        record['preemptions'] = record.get('preemptions', 0) + int(self.preempt.is_set())
                        if outcome.checkpoint_reused:
                            self.log.info('Fallback paused at the existing checkpoint for %s, %d digits', task.result['bssid'], task.digits)
                        else:
                            self.log.info('Fallback checkpoint saved for %s, %d digits', task.result['bssid'], task.digits)
                    else:
                        task.result['fallback_status'] = outcome.status
                        if outcome.status == 'exhausted' and any(
                                task.result['offline']['fallback'][str(digits)]['status'] not in ('exhausted', 'recovered')
                                for digits in range(self.min_digits, self.max_digits + 1)):
                            task.result['fallback_status'] = 'waiting'
                    if outcome.status == 'recovered':
                        task.result['guess_status'] = 'recovered'
                        task.result['offline']['dictionary']['status'] = 'recovered'
                    if outcome.status == 'exhausted':
                        self.log.info('Numeric stage exhausted for %s: %d digits', task.result['bssid'], task.digits)
                self.active = None
                self.snapshot()
                self.condition.notify_all()


class ProfileScheduler(OfflineScheduler):
    """Ordered per-AP stages with default-group priority over extended work."""
    TERMINAL = ('exhausted', 'skipped', 'recovered')

    def __init__(self, results, execute, stages_for_result, profile_id, deadline=None,
                 stop_event=None, lock=None, snapshot=None, logger=None,
                 tool_fingerprint='', reset_progress=False, extended=True):
        threading.Thread.__init__(self, name='airjack-profile-guessing')
        if not re.fullmatch(r'[a-z0-9-]+', profile_id):
            raise ValueError('Invalid candidate profile identifier')
        self.results, self.execute = results, execute
        self.stages_for_result, self.profile_id = stages_for_result, profile_id
        self.deadline = deadline
        self.stop_event = stop_event or threading.Event()
        self.condition = threading.Condition(lock or threading.RLock())
        self.snapshot = snapshot or (lambda: None)
        self.log = logger or logging.getLogger('airjack')
        self.tool_fingerprint, self.reset_progress = tool_fingerprint, reset_progress
        self.extended = extended
        self.preempt = threading.Event()
        self.producer_finished = False
        self.active = None
        self.error = None
        self.submitted = set()
        self.definitions = {}
        self.order = max([0] + [record.get('order', 0) for result in results
                               for record in result.get('offline', {}).get('stages', {}).values()])

    def submit(self, result):
        with self.condition:
            bssid = result['bssid']
            if bssid in self.submitted:
                return
            definitions = self.stages_for_result(result)
            self.definitions[bssid] = definitions
            old = result.get('offline', {})
            same_profile = old.get('profile') == self.profile_id and not self.reset_progress
            folder = Path(result['hashcat_file']).parent
            hash_sha = file_fingerprint(result['hashcat_file'])
            same_hash = old.get('hash_sha256') == hash_sha
            same_tool = old.get('tool_fingerprint') == self.tool_fingerprint
            if old and not same_profile:
                atomic_json(folder / f'offline-progress-before-{time.time_ns()}.json', old, backup=False)
                self.log.info('Restarting offline progress for %s with %s; capture inputs retained', bssid, self.profile_id)
            records = {}
            previous = old.get('stages', {}) if same_profile and same_hash else {}
            for stage in definitions:
                saved = dict(previous.get(stage.id, {}))
                path = confined_artifact_path(folder, folder / f'{self.profile_id}-{stage.id}.restore')
                # Snapshot paths are validated on load; all new execution paths
                # are reconstructed locally from the profile's fixed stage IDs.
                matches = saved.get('fingerprint') == stage.fingerprint
                completed = saved.get('status') in self.TERMINAL
                if not matches or (not same_tool and not completed):
                    self._archive(path)
                    saved = {'status': 'waiting', 'order': self._next_order(), 'checkpoint_saved': False}
                elif not completed:
                    saved['status'] = 'waiting'
                saved.update(restore_file=path, fingerprint=stage.fingerprint,
                             group=stage.group, ordinal=stage.ordinal, name=stage.name,
                             candidates=stage.candidates)
                saved.setdefault('order', self._next_order())
                if stage.skip_reason:
                    saved.update(status='skipped', reason=stage.skip_reason, checkpoint_saved=False)
                    self.log.info('Skipping extended stage %d for %s: %s', stage.ordinal, bssid, stage.skip_reason)
                elif saved.get('checkpoint_saved') and not Path(path).is_file():
                    saved.update(status='failed', error='Saved stage checkpoint is missing')
                    self.log.error('Saved checkpoint is missing for %s, stage %s', bssid, stage.id)
                records[stage.id] = saved
            result['offline'] = {'profile': self.profile_id, 'hash_sha256': hash_sha,
                                 'tool_fingerprint': self.tool_fingerprint, 'stages': records,
                                 'recovered': bool(result.pop('_recovered_verified', False)
                                                   or (same_hash and old.get('recovered')))}
            self.submitted.add(bssid)
            self._refresh(result)
            ready = self._ready_for(result)
            if self.active is not None and ready is not None:
                if (ready.group == 'default' and
                        (self.active.stage.group == 'extended' or ready.ordinal < self.active.stage.ordinal)):
                    self.log.info('New default task preempts %s: %s', self.active.stage.id, bssid)
                    self.preempt.set()
            self.snapshot()
            self.condition.notify_all()

    def _refresh(self, result):
        offline = result['offline']
        if offline.get('recovered'):
            result.update(guess_status='recovered', fallback_status='cancelled')
            return
        for group, field in (('default', 'guess_status'), ('extended', 'fallback_status')):
            if group == 'extended' and not self.extended:
                result[field] = 'disabled'
                continue
            records = [r for r in offline['stages'].values() if r['group'] == group]
            statuses = [r['status'] for r in records]
            if not records:
                state = 'disabled' if group == 'extended' else 'exhausted'
            elif all(s in self.TERMINAL for s in statuses):
                state = 'exhausted'
            elif 'failed' in statuses:
                state = 'failed'
            elif 'running' in statuses:
                state = 'running'
            elif 'interrupted' in statuses:
                state = 'interrupted'
            elif 'budget_ended' in statuses:
                state = 'budget_ended'
            else:
                state = 'queued' if group == 'default' else 'waiting'
            result[field] = state

    def _ready_for(self, result):
        if result['bssid'] not in self.submitted or result['offline'].get('recovered'):
            return None
        records = result['offline']['stages']
        for stage in self.definitions[result['bssid']]:
            status = records[stage.id]['status']
            if status in self.TERMINAL:
                continue
            if status != 'waiting':
                return None
            if stage.group == 'extended':
                if not self.extended or (self.deadline is not None and time.monotonic() >= self.deadline):
                    return None
            return stage
        return None

    def _candidates(self, group=None):
        choices = []
        for result in self.results:
            stage = self._ready_for(result)
            if stage is not None and (group is None or stage.group == group):
                record = result['offline']['stages'][stage.id]
                choices.append((stage.ordinal, record['order'], result['bssid'], result, stage))
        return choices

    def _dictionary_candidates(self):
        return self._candidates('default')

    def _fallback_candidates(self):
        return self._candidates('extended')

    def _choose(self):
        choices = self._candidates()
        if not choices:
            return None
        _, _, _, result, stage = min(choices, key=lambda item: item[:3])
        record = result['offline']['stages'][stage.id]
        return OfflineTask(result, stage.group, record['restore_file'],
                           resume=Path(record['restore_file']).is_file(), stage=stage)

    def needs_rotation(self, task):
        with self.condition:
            return any(item[0] <= task.stage.ordinal for item in self._candidates())

    def _record(self, task):
        return task.result['offline']['stages'][task.stage.id]

    def _budget_ended(self):
        if not self.extended or self.deadline is None or time.monotonic() < self.deadline:
            return
        for result in self.results:
            if result['bssid'] not in self.submitted:
                continue
            for record in result['offline']['stages'].values():
                if record['group'] == 'extended' and record['status'] == 'waiting':
                    record['status'] = 'budget_ended'
            self._refresh(result)

    def _work(self):
        last_snapshot = time.monotonic()
        while True:
            with self.condition:
                if self.stop_event.is_set():
                    for result in self.results:
                        if result['bssid'] in self.submitted:
                            for record in result['offline']['stages'].values():
                                if record['status'] == 'waiting':
                                    record['status'] = 'interrupted'
                            self._refresh(result)
                    self.snapshot()
                    return
                self._budget_ended()
                task = self._choose()
                if task is None:
                    if self.producer_finished:
                        self.snapshot()
                        return
                    if time.monotonic() - last_snapshot >= 10:
                        self.snapshot()
                        last_snapshot = time.monotonic()
                    self.condition.wait(timeout=0.5)
                    continue
                self.active = task
                self.preempt.clear()
                self._record(task)['status'] = 'running'
                self._refresh(task.result)
                self.log.info('%s [%d/10] %s for %s (%s)%s; candidate upper bound %s',
                              task.stage.group.capitalize(), task.stage.ordinal, task.stage.name,
                              task.result.get('ssid', ''), task.result['bssid'],
                              ' from checkpoint' if task.resume else '', f'{task.stage.candidates:,}')
                self.snapshot()
            started = time.monotonic()
            try:
                outcome = self.execute(task, self.preempt, lambda: self.needs_rotation(task))
            except Exception as error:
                outcome = TaskOutcome('failed', -1, error=str(error))
            with self.condition:
                record = self._record(task)
                record.update(returncode=outcome.returncode, checkpoint_saved=outcome.checkpoint,
                              checkpoint_reused=outcome.checkpoint_reused)
                record['active_seconds'] = record.get('active_seconds', 0) + time.monotonic() - started
                if outcome.error:
                    record['error'] = outcome.error
                else:
                    record.pop('error', None)
                if outcome.status in ('paused', 'interrupted'):
                    record['status'] = 'waiting'
                    if not self.preempt.is_set():
                        record['order'] = self._next_order()
                    record['preemptions'] = record.get('preemptions', 0) + int(self.preempt.is_set())
                else:
                    record['status'] = outcome.status
                if outcome.status == 'recovered':
                    task.result['offline']['recovered'] = True
                self._refresh(task.result)
                self.log.info('Stage %s result for %s: %s%s', task.stage.id, task.result['bssid'],
                              outcome.status, ' (existing checkpoint retained)' if outcome.checkpoint_reused else '')
                if outcome.error:
                    self.log.error('Stage error for %s: %s', task.result['bssid'], outcome.error)
                self.active = None
                self.snapshot()
                self.condition.notify_all()
