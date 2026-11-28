import importlib.util
import inspect
import json
import os
from pathlib import Path
import tempfile
import shutil
import logging
import sys
import threading
import time
import unittest

if importlib.util.find_spec('offline_jobs') is not None:
    import offline_jobs
else:
    offline_jobs = None


class RunStateTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(offline_jobs, 'Offline state implementation is missing')
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    def state(self, name, stamp):
        folder = self.root / name
        folder.mkdir()
        p = folder / 'state.json'
        p.write_text(json.dumps({'schema_version': 1, 'results': [], 'config': {}, 'progress': {}}))
        os.utime(p, (stamp, stamp))
        return folder

    def test_bare_resume_chooses_latest_valid_run(self):
        self.state('old', 10)
        latest = self.state('latest', 20)
        invalid = self.root / 'invalid'
        invalid.mkdir()
        (invalid / 'state.json').write_text('{broken')
        self.assertEqual(offline_jobs.resolve_resume_directory(self.root), latest)

    def test_explicit_resume_directory_overrides_latest(self):
        selected = self.state('selected', 10)
        self.state('latest', 20)
        self.assertEqual(offline_jobs.resolve_resume_directory(self.root, str(selected)), selected)

    def test_resume_without_any_saved_run_reports_parent(self):
        with self.assertRaisesRegex(ValueError, 'No recoverable run'):
            offline_jobs.resolve_resume_directory(self.root)

    def test_atomic_state_has_valid_backup_after_corruption(self):
        folder = self.root / 'run'
        folder.mkdir()
        path = folder / 'state.json'
        first = {'schema_version': 1, 'results': [], 'config': {'mode': 1}, 'progress': {}}
        offline_jobs.atomic_json(path, first)
        offline_jobs.atomic_json(path, dict(first, progress={'rounds_completed': 2}))
        path.write_text('{broken')
        restored = offline_jobs.load_run_state(folder)
        self.assertEqual(restored['config']['mode'], 1)
        self.assertEqual(restored['progress'], {})
        self.assertEqual(restored['_loaded_from'], 'state.json.bak')

    def test_legacy_import_keeps_only_recorded_bssids(self):
        folder = self.root / 'legacy'
        folder.mkdir()
        (folder / 'summary.json').write_text(json.dumps({'results': [
            {'bssid': '02:00:00:00:00:01', 'status': 'captured'}], 'rounds_completed': 3}))
        state = offline_jobs.load_run_state(folder)
        self.assertTrue(state['legacy'])
        self.assertEqual(state['config']['batch_bssids'], ['02:00:00:00:00:01'])
        self.assertEqual(state['progress']['rounds_completed'], 3)

    def test_same_run_cannot_be_locked_twice(self):
        folder = self.root / 'run'
        folder.mkdir()
        with offline_jobs.RunDirectoryLock(folder):
            with self.assertRaisesRegex(RuntimeError, 'already running'):
                with offline_jobs.RunDirectoryLock(folder):
                    self.fail('Second lock was acquired')
        with offline_jobs.RunDirectoryLock(folder):
            pass

    def test_lock_symlink_is_rejected_without_changing_target(self):
        folder = self.root / 'run'
        folder.mkdir()
        outside = self.root / 'outside.txt'
        outside.write_text('keep this content')
        (folder / '.run.lock').symlink_to(outside)
        with self.assertRaises(RuntimeError):
            with offline_jobs.RunDirectoryLock(folder):
                pass
        self.assertEqual(outside.read_text(), 'keep this content')

    def test_recapture_creates_fresh_attempt_without_changing_old_files_or_other_aps(self):
        self.assertTrue(hasattr(offline_jobs, 'prepare_ap_recapture'), 'Selective recapture is missing')
        bssid = '02:00:00:00:00:01'
        ap = self.root / bssid.replace(':', '-')
        ap.mkdir()
        for name, data in [('capture.pcap', b'old capture'), ('capture.hc22000', b'old hash'),
                           ('recovered.txt', b'OldFixture88\n'), ('stage.restore', b'73')]:
            (ap / name).write_bytes(data)
        old = {'bssid': bssid, 'ssid': 'Lab Wi-Fi', 'status': 'captured', 'guess_status': 'recovered',
               'capture_file': str(ap / 'capture.pcap'), 'hashcat_file': str(ap / 'capture.hc22000'),
               'recovered_file': str(ap / 'recovered.txt'),
               'offline': {'recovered': True}, 'channel_capture_file': str(ap / 'capture.pcap')}
        other = {'bssid': '02:00:00:00:00:02', 'status': 'captured',
                 'offline': {'stages': {'quick': {'status': 'interrupted', 'checkpoint_saved': True}}}}
        document = {'schema_version': 1, 'run_directory': str(self.root),
                    'config': {}, 'progress': {}, 'results': [dict(old), other]}
        before_other = json.dumps(other, sort_keys=True)
        offline_jobs.prepare_ap_recapture(self.root, document, [bssid], 'capture.pcap', 'capture.hc22000')
        current = document['results'][0]
        self.assertEqual(current['status'], 'pending')
        self.assertNotIn('offline', current)
        self.assertNotIn('guess_status', current)
        self.assertNotIn('channel_capture_file', current)
        attempt = Path(current['hashcat_file']).parent
        self.assertNotEqual(attempt, ap)
        self.assertEqual(attempt.parent, ap)
        self.assertFalse(Path(current['hashcat_file']).exists())
        self.assertFalse(Path(current['potfile']).exists())
        self.assertEqual(Path(current['potfile']).parent, attempt)
        self.assertEqual(json.loads((attempt / 'previous-attempt.json').read_text()), old)
        self.assertEqual((ap / 'recovered.txt').read_text(), 'OldFixture88\n')
        self.assertEqual((ap / 'capture.pcap').read_bytes(), b'old capture')
        self.assertEqual((ap / 'stage.restore').read_text(), '73')
        self.assertEqual(json.dumps(other, sort_keys=True), before_other)
        offline_jobs.atomic_json(self.root / 'state.json', document)
        copied = self.root.parent / (self.root.name + '-copy')
        shutil.copytree(self.root, copied)
        self.addCleanup(shutil.rmtree, copied)
        loaded = offline_jobs.load_run_state(copied)['results'][0]
        self.assertTrue(Path(loaded['hashcat_file']).is_relative_to(copied))
        self.assertTrue(Path(loaded['potfile']).is_relative_to(copied))

    def test_recapture_validates_all_targets_before_mutating_anything(self):
        self.assertTrue(hasattr(offline_jobs, 'prepare_ap_recapture'), 'Selective recapture is missing')
        document = {'results': [{'bssid': '02:00:00:00:00:01', 'status': 'captured'}]}
        before = json.dumps(document, sort_keys=True)
        with self.assertRaisesRegex(ValueError, 'not found'):
            offline_jobs.prepare_ap_recapture(self.root, document,
                ['02:00:00:00:00:01', '02:00:00:00:00:99'], 'capture.pcap', 'capture.hc22000')
        self.assertEqual(json.dumps(document, sort_keys=True), before)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_saved_per_ap_potfile_cannot_escape_the_run(self):
        offline_jobs.atomic_json(self.root / 'state.json', {
            'schema_version': 1, 'run_directory': str(self.root), 'config': {}, 'progress': {},
            'results': [{'bssid': '02:00:00:00:00:01', 'status': 'captured',
                         'potfile': str(self.root.parent / 'outside.potfile')}]})
        with self.assertRaises(ValueError):
            offline_jobs.load_run_state(self.root)

    def test_rejected_current_attempt_does_not_fall_back_to_old_recovered_state(self):
        bssid = '02:00:00:00:00:01'
        ap = self.root / bssid.replace(':', '-')
        ap.mkdir()
        old = {'schema_version': 1, 'run_directory': str(self.root),
               'config': {}, 'progress': {}, 'results': [
                   {'bssid': bssid, 'status': 'captured', 'guess_status': 'recovered',
                    'hashcat_file': str(ap / 'old.hc22000')}]}
        offline_jobs.atomic_json(self.root / 'state.json', old)
        attempt = ap / 'new-attempt'
        attempt.mkdir()
        outside = self.root.parent / (self.root.name + '-outside.potfile')
        outside.write_text('must not read this')
        self.addCleanup(outside.unlink)
        (attempt / 'hashcat.potfile').symlink_to(outside)
        fresh = dict(old, results=[{'bssid': bssid, 'status': 'pending',
                                   'hashcat_file': str(attempt / 'capture.hc22000'),
                                   'potfile': str(attempt / 'hashcat.potfile')}])
        offline_jobs.atomic_json(self.root / 'state.json', fresh)
        with self.assertRaises(ValueError):
            offline_jobs.load_run_state(self.root)
        self.assertEqual(outside.read_text(), 'must not read this')


class SchedulerTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(hasattr(offline_jobs, 'OfflineScheduler'), 'Offline scheduler is missing')
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.wordlist = self.root / 'words.txt'
        self.wordlist.write_text('12345678\n')
        self.results = []

    def result(self, suffix):
        folder = self.root / suffix
        folder.mkdir()
        hashes = folder / 'capture.hc22000'
        hashes.write_text('fixture-' + suffix)
        result = {'bssid': '02:00:00:00:00:' + suffix, 'ssid': 'Lab ' + suffix,
                  'rssi': -40, 'status': 'captured', 'hashcat_file': str(hashes)}
        self.results.append(result)
        return result

    def scheduler(self, execute, **options):
        return offline_jobs.OfflineScheduler(
            self.results, execute, wordlist=str(self.wordlist),
            tool_fingerprint='fixture-hashcat-8', max_digits=options.pop('max_digits', 8),
            deadline=options.pop('deadline', time.monotonic() + 5),
            logger=logging.getLogger('offline-test'), **options)

    def finish(self, scheduler):
        scheduler.finish_capture()
        scheduler.join(3)
        self.assertFalse(scheduler.is_alive(), 'Scheduler did not finish')

    def test_dictionary_queue_precedes_shorter_then_longer_fallback_stages(self):
        first, second = self.result('01'), self.result('02')
        actions = []
        def execute(task, preempt, rotate):
            actions.append((task.result['bssid'][-2:], task.kind, task.digits))
            return offline_jobs.TaskOutcome('exhausted', 1)
        scheduler = self.scheduler(execute, max_digits=9)
        scheduler.submit(first)
        scheduler.submit(second)
        scheduler.start()
        self.finish(scheduler)
        self.assertEqual(actions, [('01', 'dictionary', None), ('02', 'dictionary', None),
                                   ('01', 'fallback', 8), ('02', 'fallback', 8),
                                   ('01', 'fallback', 9), ('02', 'fallback', 9)])

    def test_new_dictionary_preempts_fallback_and_resumes_its_checkpoint(self):
        first = self.result('01')
        fallback_started = threading.Event()
        actions = []
        def execute(task, preempt, rotate):
            actions.append((task.result['bssid'][-2:], task.kind, task.resume))
            if task.kind == 'fallback' and task.result is first and not task.resume:
                fallback_started.set()
                if not preempt.wait(2):
                    raise AssertionError('New dictionary did not request preemption')
                Path(task.restore_file).write_text('saved-position-13')
                return offline_jobs.TaskOutcome('paused', 3, checkpoint=True)
            if task.kind == 'fallback' and task.result is first and task.resume:
                self.assertEqual(Path(task.restore_file).read_text(), 'saved-position-13')
            return offline_jobs.TaskOutcome('exhausted', 1)
        scheduler = self.scheduler(execute)
        scheduler.submit(first)
        scheduler.start()
        self.assertTrue(fallback_started.wait(2))
        second = self.result('02')
        scheduler.submit(second)
        self.finish(scheduler)
        self.assertEqual(actions[:4], [('01', 'dictionary', False), ('01', 'fallback', False),
                                      ('02', 'dictionary', False), ('01', 'fallback', True)])
        self.assertEqual([item['fallback_status'] for item in self.results], ['exhausted', 'exhausted'])

    def test_paused_fallback_rotates_to_other_ap_before_running_again(self):
        first, second = self.result('01'), self.result('02')
        actions, visits = [], {}
        def execute(task, preempt, rotate):
            if task.kind == 'dictionary':
                return offline_jobs.TaskOutcome('exhausted', 1)
            key = task.result['bssid'][-2:]
            actions.append(key)
            visits[key] = visits.get(key, 0) + 1
            if visits[key] == 1:
                Path(task.restore_file).write_text('checkpoint')
                return offline_jobs.TaskOutcome('paused', 3, checkpoint=True)
            return offline_jobs.TaskOutcome('exhausted', 1)
        scheduler = self.scheduler(execute)
        scheduler.submit(first)
        scheduler.submit(second)
        scheduler.start()
        self.finish(scheduler)
        self.assertEqual(actions, ['01', '02', '01', '02'])

    def test_expired_budget_finishes_dictionary_but_never_starts_fallback(self):
        result = self.result('01')
        actions = []
        def execute(task, preempt, rotate):
            actions.append(task.kind)
            return offline_jobs.TaskOutcome('exhausted', 1)
        scheduler = self.scheduler(execute, deadline=time.monotonic() - 1)
        scheduler.submit(result)
        scheduler.start()
        self.finish(scheduler)
        self.assertEqual(actions, ['dictionary'])
        self.assertEqual(result['fallback_status'], 'budget_ended')

    def test_resume_preserves_completed_stages_and_changed_words_rerun_dictionary(self):
        result = self.result('01')
        stop = threading.Event()
        def initial(task, preempt, rotate):
            if task.digits == 9:
                Path(task.restore_file).write_text('position-99')
                stop.set()
                return offline_jobs.TaskOutcome('interrupted', 3, checkpoint=True)
            return offline_jobs.TaskOutcome('exhausted', 1)
        scheduler = self.scheduler(initial, max_digits=9, stop_event=stop)
        scheduler.submit(result)
        scheduler.start()
        self.finish(scheduler)
        offline_jobs.atomic_json(self.root / 'state.json', {
            'schema_version': 1, 'results': self.results, 'config': {}, 'progress': {}})
        self.results = offline_jobs.load_run_state(self.root)['results']
        self.wordlist.write_text('87654321\n')
        actions = []
        def resumed(task, preempt, rotate):
            actions.append((task.kind, task.digits, task.resume))
            return offline_jobs.TaskOutcome('exhausted', 1)
        scheduler = self.scheduler(resumed, max_digits=9)
        scheduler.submit(self.results[0])
        scheduler.start()
        self.finish(scheduler)
        self.assertEqual(actions, [('dictionary', None, False), ('fallback', 9, True)])

    def test_dictionary_failure_does_not_start_fallback_or_block_other_ap(self):
        first, second = self.result('01'), self.result('02')
        actions = []
        def execute(task, preempt, rotate):
            actions.append((task.result['bssid'][-2:], task.kind))
            return offline_jobs.TaskOutcome('failed', -1) if task.result is first else offline_jobs.TaskOutcome('exhausted', 1)
        scheduler = self.scheduler(execute)
        scheduler.submit(first)
        scheduler.submit(second)
        scheduler.start()
        self.finish(scheduler)
        self.assertEqual(actions, [('01', 'dictionary'), ('02', 'dictionary'), ('02', 'fallback')])

    def test_completed_fallback_is_not_reported_waiting_after_resume(self):
        result = self.result('01')
        execute = lambda *args: offline_jobs.TaskOutcome('exhausted', 1)
        scheduler = self.scheduler(execute)
        scheduler.submit(result)
        scheduler.start()
        self.finish(scheduler)
        calls = []
        resumed = self.scheduler(lambda task, *args: calls.append(task))
        resumed.submit(result)
        resumed.start()
        self.finish(resumed)
        self.assertEqual(calls, [])
        self.assertEqual(result['fallback_status'], 'exhausted')

    def test_missing_saved_fallback_checkpoint_is_not_silently_restarted(self):
        result = self.result('01')
        stop = threading.Event()
        def execute(task, *args):
            if task.kind == 'fallback':
                Path(task.restore_file).write_text('saved-position')
                stop.set()
                return offline_jobs.TaskOutcome('interrupted', 3, checkpoint=True)
            return offline_jobs.TaskOutcome('exhausted', 1)
        first = self.scheduler(execute, stop_event=stop)
        first.submit(result)
        first.start()
        self.finish(first)
        Path(result['offline']['fallback']['8']['restore_file']).unlink()
        calls = []
        resumed = self.scheduler(lambda task, *args: (calls.append(task), offline_jobs.TaskOutcome('exhausted', 1))[1])
        resumed.submit(result)
        resumed.start()
        self.finish(resumed)
        self.assertEqual(calls, [])
        self.assertEqual(result['fallback_status'], 'failed')
        self.assertIn('checkpoint', result['offline']['fallback']['8']['error'].lower())


class ProfileSchedulerTests(unittest.TestCase):
    setUp = SchedulerTests.setUp
    result = SchedulerTests.result
    finish = SchedulerTests.finish
    def profile_stages(self, result):
        from candidate_profiles import CandidateStage
        return [CandidateStage(key, ordinal, key, ('-a', '0', str(self.wordlist)),
                               (self.wordlist,), 1, skip)
                for key, ordinal, skip in (
                    ('dictionary', 1, ''), ('quick', 4, ''), ('digits8', 5, ''), ('expanded', 6, ''),
                    ('digits9', 7, ''), ('factory', 8, 'No verified factory format'),
                    ('phone', 9, ''), ('structured10', 10, ''))]

    def profile_scheduler(self, execute, **kwargs):
        self.assertTrue(hasattr(offline_jobs, 'ProfileScheduler'), 'Profile scheduler is missing')
        return offline_jobs.ProfileScheduler(
            self.results, execute, self.profile_stages, profile_id='fixture-cn-v1',
            tool_fingerprint='fixture-hashcat-8', deadline=kwargs.pop('deadline', time.monotonic() + 5),
            logger=logging.getLogger('profile-test'), **kwargs)

    def test_recovery_stops_all_remaining_stages_and_stays_stopped_after_persisted_resume(self):
        first, second = self.result('01'), self.result('02')
        calls = []
        def execute(task, *args):
            calls.append((task.result['bssid'], task.stage.ordinal))
            return offline_jobs.TaskOutcome('recovered', 0) if task.result is first and task.stage.ordinal == 4 \
                else offline_jobs.TaskOutcome('exhausted', 1)
        initial = self.profile_scheduler(execute)
        initial.submit(first)
        initial.submit(second)
        initial.start()
        self.finish(initial)
        self.assertEqual([ordinal for bssid, ordinal in calls if bssid == first['bssid']], [1, 4])
        self.assertEqual([ordinal for bssid, ordinal in calls if bssid == second['bssid']],
                         [1, 4, 5, 6, 7, 9, 10])
        offline_jobs.atomic_json(self.root / 'state.json', {
            'schema_version': 1, 'run_directory': str(self.root), 'results': self.results,
            'config': {}, 'progress': {}})
        self.results = offline_jobs.load_run_state(self.root)['results']
        calls.clear()
        resumed = self.profile_scheduler(execute)
        for result in self.results:
            resumed.submit(result)
        resumed.start()
        self.finish(resumed)
        self.assertEqual(calls, [])
        self.assertEqual(self.results[0]['guess_status'], 'recovered')

    def test_profile_all_defaults_precede_extensions_and_factory_skips(self):
        first, second = self.result('01'), self.result('02')
        calls = []
        def execute(task, *args):
            calls.append((task.result['bssid'], task.stage.ordinal, task.stage.group))
            return offline_jobs.TaskOutcome('exhausted', 1)
        scheduler = self.profile_scheduler(execute)
        scheduler.submit(first)
        scheduler.submit(second)
        scheduler.start()
        self.finish(scheduler)
        self.assertEqual([ordinal for _, ordinal, _ in calls], [1, 1, 4, 4, 5, 5, 6, 6, 7, 7, 9, 9, 10, 10])
        self.assertTrue(all(r['guess_status'] == r['fallback_status'] == 'exhausted' for r in self.results))
        self.assertEqual(first['offline']['stages']['factory']['status'], 'skipped')

    def test_profile_new_default_preempts_extension_then_resumes(self):
        first = self.result('01')
        started = threading.Event()
        calls = []
        def execute(task, preempt, rotate):
            calls.append((task.result['bssid'][-2:], task.stage.ordinal, task.resume))
            if task.result is first and task.stage.ordinal == 7 and not task.resume:
                started.set()
                self.assertTrue(preempt.wait(2), 'New default work did not preempt extension')
                Path(task.restore_file).write_text('position-17')
                return offline_jobs.TaskOutcome('paused', 3, checkpoint=True)
            if task.resume:
                self.assertEqual(Path(task.restore_file).read_text(), 'position-17')
            return offline_jobs.TaskOutcome('exhausted', 1)
        scheduler = self.profile_scheduler(execute)
        scheduler.submit(first)
        scheduler.start()
        self.assertTrue(started.wait(2))
        second = self.result('02')
        scheduler.submit(second)
        self.finish(scheduler)
        resumed_index = calls.index(('01', 7, True))
        self.assertTrue(all(('02', phase, False) in calls[:resumed_index] for phase in (1, 4, 5, 6)))

    def test_profile_legacy_progress_restarts_once_and_keeps_capture_inputs(self):
        result = self.result('01')
        capture = Path(result['hashcat_file']).with_suffix('.pcap')
        capture.write_bytes(b'precious original capture')
        old_restore = capture.parent / 'fallback-10.restore'
        old_restore.write_bytes(b'old numeric position')
        result['offline'] = {'dictionary': {'status': 'exhausted'}, 'fallback': {
            '10': {'status': 'waiting', 'restore_file': str(old_restore), 'checkpoint_saved': True}}}
        calls = []
        def execute(task, *args):
            calls.append((task.stage.ordinal, task.resume))
            return offline_jobs.TaskOutcome('exhausted', 1)
        scheduler = self.profile_scheduler(execute)
        scheduler.submit(result)
        scheduler.start()
        self.finish(scheduler)
        self.assertEqual(calls[0], (1, False))
        self.assertFalse(any(resume for _, resume in calls))
        self.assertEqual(capture.read_bytes(), b'precious original capture')
        self.assertEqual(old_restore.read_bytes(), b'old numeric position')
        calls.clear()
        resumed = self.profile_scheduler(execute)
        resumed.submit(result)
        resumed.start()
        self.finish(resumed)
        self.assertEqual(calls, [])

    def test_profile_budget_finishes_defaults_but_never_starts_extensions(self):
        result = self.result('01')
        phases = []
        def execute(task, *args):
            phases.append(task.stage.ordinal)
            return offline_jobs.TaskOutcome('exhausted', 1)
        scheduler = self.profile_scheduler(execute, deadline=time.monotonic() - 1)
        scheduler.submit(result)
        scheduler.start()
        self.finish(scheduler)
        self.assertEqual(phases, [1, 4, 5, 6])
        self.assertEqual(result['fallback_status'], 'budget_ended')

    def test_profile_default_checkpoint_resumes_before_extensions_and_missing_file_fails(self):
        result = self.result('01')
        stop = threading.Event()
        def execute(task, *args):
            if task.stage.ordinal == 4:
                Path(task.restore_file).write_bytes(b'new-profile-position')
                stop.set()
                return offline_jobs.TaskOutcome('interrupted', 3, checkpoint=True)
            return offline_jobs.TaskOutcome('exhausted', 1)
        first = self.profile_scheduler(execute, stop_event=stop)
        first.submit(result)
        first.start()
        self.finish(first)
        checkpoint = Path(result['offline']['stages']['quick']['restore_file'])
        calls = []
        again = self.profile_scheduler(lambda task, *args: (
            calls.append((task.stage.ordinal, task.resume)), offline_jobs.TaskOutcome('interrupted', 3, True))[1],
            stop_event=threading.Event())
        again.submit(result)
        selected = again._choose()
        self.assertEqual((selected.stage.ordinal, selected.resume), (4, True))
        checkpoint.unlink()
        broken = self.profile_scheduler(lambda task, *args: calls.append(task))
        broken.submit(result)
        self.assertIsNone(broken._choose())
        self.assertEqual(result['guess_status'], 'failed')

    def test_profile_restore_paths_are_confined_on_state_load(self):
        result = self.result('01')
        result['offline'] = {'profile': 'fixture-cn-v1', 'stages': {'quick': {
            'status': 'waiting', 'restore_file': str(self.root.parent / 'outside.restore')}}}
        offline_jobs.atomic_json(self.root / 'state.json', {
            'schema_version': 1, 'run_directory': str(self.root), 'results': self.results,
            'config': {}, 'progress': {}})
        with self.assertRaises(ValueError):
            offline_jobs.load_run_state(self.root)

    def test_profile_disabling_extensions_preserves_their_resume_position(self):
        self.assertIn('extended', inspect.signature(offline_jobs.ProfileScheduler).parameters)
        result = self.result('01')
        stop = threading.Event()
        def execute(task, *args):
            if task.stage.ordinal == 7:
                Path(task.restore_file).write_text('saved-extension-position')
                stop.set()
                return offline_jobs.TaskOutcome('interrupted', 3, checkpoint=True)
            return offline_jobs.TaskOutcome('exhausted', 1)
        initial = self.profile_scheduler(execute, stop_event=stop)
        initial.submit(result)
        initial.start()
        self.finish(initial)
        calls = []
        disabled = self.profile_scheduler(lambda task, *args: calls.append(task), extended=False)
        disabled.submit(result)
        disabled.start()
        self.finish(disabled)
        self.assertEqual(calls, [])
        self.assertEqual(result['fallback_status'], 'disabled')
        resumed = self.profile_scheduler(execute)
        resumed.submit(result)
        task = resumed._choose()
        self.assertEqual((task.stage.ordinal, task.resume), (7, True))
        self.assertEqual(Path(task.restore_file).read_text(), 'saved-extension-position')


class CheckpointRunnerTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(hasattr(offline_jobs, 'CheckpointRunner'), 'Checkpoint runner is missing')
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.script = self.root / 'fake-hashcat'
        self.script.write_text(
            f'#!{sys.executable}\n'
            'import json, os, select, sys, tty\nfrom pathlib import Path\n'
            'if "--help" in sys.argv:\n    print("--restore-position")\n    sys.exit(0)\n'
            'if "--intent-file" in sys.argv and not Path(sys.argv[sys.argv.index("--intent-file")+1]).exists():\n    sys.exit(7)\n'
            'p = Path(sys.argv[sys.argv.index("--restore-file-path") + 1])\n'
            'resumed = "--restore-position" in sys.argv\n'
            'position = int(p.read_text()) if resumed else 0\n'
            'if "--slow-checkpoint" in sys.argv: p.write_text(str(position + 13))\n'
            'if not os.isatty(0): sys.exit(9)\n'
            'tty.setraw(0)\n'
            'p.with_suffix(".ready").write_text(json.dumps({"pid":os.getpid(), "position":position, "args":sys.argv}))\n'
            'print("READY", flush=True)\n'
            'while True:\n'
            '    if select.select([0], [], [], 0.1)[0]:\n'
            '        char = os.read(0, 1)\n'
            '        with p.with_suffix(".keys").open("ab") as keys: keys.write(char)\n'
            '        if char == b"c":\n'
            '            if "--slow-checkpoint" in sys.argv: continue\n'
            '            p.write_text(str(position + 13))\n'
            '            sys.exit(3)\n')
        self.script.chmod(0o755)

    def run_and_preempt(self, resume=False, on_launch=None, slow_checkpoint=False):
        restore = self.root / 'fallback-8.restore'
        ready = restore.with_suffix('.ready')
        ready.unlink(missing_ok=True)
        preempt = threading.Event()
        outcomes = []
        output = []
        ready_event = threading.Event()
        stop = threading.Event()
        def receive(line):
            output.append(line)
            if line == 'READY':
                ready_event.set()
        runner = offline_jobs.CheckpointRunner(checkpoint_timeout=0.15 if slow_checkpoint else 1)
        command = [str(self.script), '--session', 'fixture-session', '--restore-file-path', str(restore)]
        extra = {}
        if slow_checkpoint:
            command.append('--slow-checkpoint')
        if on_launch:
            command += ['--intent-file', str(self.root / 'intent.json')]
            extra['on_launch'] = on_launch
        thread = threading.Thread(target=lambda: outcomes.append(runner.run(
            command, stop_event=stop, preempt_event=preempt,
            restore_file=str(restore), resume=resume, on_output=receive, **extra)))
        thread.start()
        self.addCleanup(stop.set)
        self.addCleanup(lambda: (stop.set(), thread.join(3)))
        ready_event.wait(5)
        self.assertTrue(ready.exists(), f'Child did not start with a readable PTY: {outcomes}; {output}')
        saved = json.loads(ready.read_text())
        preempt.set()
        thread.join(2)
        self.assertFalse(thread.is_alive(), 'Checkpoint exit did not finish')
        self.assertEqual(outcomes[0].status, 'paused')
        self.assertTrue(outcomes[0].checkpoint)
        with self.assertRaises(ProcessLookupError):
            os.kill(saved['pid'], 0)
        saved['checkpoint_reused'] = getattr(outcomes[0], 'checkpoint_reused', False)
        saved['returncode'] = outcomes[0].returncode
        return saved

    def test_checkpoint_key_is_sent_once_and_position_is_restored(self):
        first = self.run_and_preempt()
        self.assertEqual(first['position'], 0)
        self.assertEqual((self.root / 'fallback-8.keys').read_bytes(), b'c')
        second = self.run_and_preempt(resume=True)
        self.assertEqual(second['position'], 13)
        self.assertIn('--restore-position', second['args'])
        self.assertEqual((self.root / 'fallback-8.restore').read_text(), '26')

    def test_launch_intent_is_saved_before_child_executes(self):
        self.assertIn('on_launch', inspect.signature(offline_jobs.CheckpointRunner.run).parameters)
        self.run_and_preempt(on_launch=lambda: offline_jobs.atomic_json(
            self.root / 'intent.json', {'session': 'fixture-session', 'launching': True}))
        self.assertTrue(json.loads((self.root / 'intent.json').read_text())['launching'])

    def test_controlled_checkpoint_timeout_reuses_saved_position_then_resumes(self):
        first = self.run_and_preempt(slow_checkpoint=True)
        self.assertTrue(first['checkpoint_reused'])
        self.assertEqual((self.root / 'fallback-8.restore').read_text(), '13')
        resumed = self.run_and_preempt(resume=True)
        self.assertEqual(resumed['position'], 13)


if __name__ == '__main__':
    unittest.main()
