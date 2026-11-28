import contextlib
import io
import json
from pathlib import Path
import sys
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tests import batch_capture_test as batch_tests
from candidate_profiles import CandidateStage
from offline_jobs import atomic_json, load_run_state, ProfileScheduler, file_fingerprint
from candidate_profiles import PROFILE_ID

airjack = batch_tests.airjack
FIRST_AP, SECOND_AP = batch_tests.FIRST_AP, batch_tests.SECOND_AP


class RunWorkflowTests(unittest.TestCase):
    setUp = batch_tests.BatchCaptureTests.setUp
    cracker = batch_tests.BatchCaptureTests.cracker
    network = batch_tests.BatchCaptureTests.network
    write_group_capture = batch_tests.BatchCaptureTests.write_group_capture

    def saved_run(self, name, capture_only=False, pending=False):
        root = Path(self.directory.name)
        run = root / name
        ap = run / FIRST_AP.replace(':', '-')
        ap.mkdir(parents=True)
        words = root / (name + '-words.txt')
        words.write_text('FixturePass88\n')
        hashes = ap / 'capture.hc22000'
        hashes.write_text('WPA*01*' + '0' * 32 + '*020000000001*020000000099*4c6162***\n')
        (ap / 'capture.pcap').write_bytes(b'original capture')
        results = [{'bssid': FIRST_AP, 'ssid': 'Lab WiFi', 'status': 'captured',
                    'hashcat_file': str(hashes), 'capture_file': str(ap / 'capture.pcap')}]
        if pending:
            results.append({'bssid': SECOND_AP, 'ssid': 'No saved handshake', 'status': 'pending'})
        atomic_json(run / 'state.json', {
            'schema_version': 1, 'run_directory': str(run), 'results': results,
            'config': {'batch_bssids': [], 'mode': None if capture_only else 1,
                       'capture_only': capture_only, 'wordlist': str(words),
                       'candidate_profile': 'cn', 'candidate_year': 2000,
                       'bruteforce_fallback': True},
            'progress': {'rounds_completed': 4},
        })
        fake = root / (name + '-hashcat.py')
        fake.write_text(f'#!{sys.executable}\n' + '''
import json, os, select, sys, tty
from pathlib import Path
own = Path(__file__)
if '--version' in sys.argv:
    print('fixture-hashcat-8')
    sys.exit(0)
if '--help' in sys.argv:
    print('--restore-position')
    sys.exit(0)
pot = Path(sys.argv[sys.argv.index('--potfile-path') + 1])
if '--show' in sys.argv:
    if pot.is_file():
        ap = Path(sys.argv[sys.argv.index('22000')+2]).read_text().split('*')[3]
        password = json.loads(pot.read_text()).get(ap)
        if password:
            Path(sys.argv[sys.argv.index('--outfile') + 1]).write_text(password + '\\n')
    sys.exit(0)
restore = Path(sys.argv[sys.argv.index('--restore-file-path') + 1])
resumed = '--restore-position' in sys.argv
position = int(restore.read_text()) if resumed else 0
with own.with_suffix('.jsonl').open('a') as stream:
    stream.write(json.dumps({'hash_file':sys.argv[sys.argv.index('22000')+1],
                            'restored':resumed, 'position':position, 'potfile':str(pot),
                            'restore_file':str(restore)}) + '\\n')
if own.with_suffix('.control').read_text() == 'recover':
    tty.setraw(0)
    ap = Path(sys.argv[sys.argv.index('22000')+1]).read_text().split('*')[3]
    pot.write_text(json.dumps({ap:'NewFixture88'}))
    Path(sys.argv[sys.argv.index('--outfile')+1]).write_text('NewFixture88\\n')
    while True:
        if select.select([0], [], [], 0.1)[0]:
            char = os.read(0, 1)
            own.with_suffix('.keys').write_bytes(char)
            if char == b'q':
                sys.exit(2)
            if char == b'c':
                restore.write_text('73')
                sys.exit(3)
if own.with_suffix('.control').read_text() == 'pause':
    tty.setraw(0)
    own.with_suffix('.ready').write_text('ready')
    while True:
        if select.select([0], [], [], 0.1)[0] and os.read(0, 1) == b'c':
            restore.write_text('73')
            sys.exit(3)
sys.exit(1)
''')
        fake.chmod(0o755)
        fake.with_suffix('.control').write_text('complete')
        stages = [CandidateStage(key, ordinal, key, ('-a', '0', str(words)), (words,), 1)
                  for key, ordinal in (('dictionary', 1), ('expanded', 6), ('digits9', 7))]
        profile = SimpleNamespace(directory=root, counts={'dictionary': 1},
                                  stages=lambda *a, **k: stages)
        return run, fake, profile

    def test_offline_uses_saved_inputs_without_wifi_sudo_or_capture_tools(self):
        run, fake, profile = self.saved_run('offline', capture_only=True, pending=True)
        args = airjack.setup_argparse().parse_args([
            '--offline', '--resume', str(run), '--hashcat-path', str(fake), '--no-banner'])
        with patch.object(airjack.ConfigManager, 'load_config', return_value={}), \
                patch.object(airjack, 'detect_wifi_interface_mac',
                             side_effect=AssertionError('Offline initialized a Wi-Fi interface')), \
                patch.object(airjack.CoreWLAN, 'CWWiFiClient',
                             side_effect=AssertionError('Offline initialized CoreWLAN')), \
                patch.object(airjack, 'find_tool_path',
                             side_effect=AssertionError('Offline searched for a capture tool')), \
                patch.object(airjack.shutil, 'which', return_value=None):
            cracker = airjack.WiFiCracker(args)
        self.addCleanup(cracker.sudo_session.close)
        with patch.object(cracker.sudo_session, 'ensure', side_effect=AssertionError('Offline asked for sudo')), \
                patch.object(cracker, 'request_location_permission',
                             side_effect=AssertionError('Offline requested location')), \
                patch.object(cracker, 'scan_networks', side_effect=AssertionError('Offline scanned')), \
                patch.object(cracker, 'capture_networks', side_effect=AssertionError('Offline captured')), \
                patch.object(airjack, 'prepare_profile', return_value=profile):
            self.assertEqual(cracker.run(), 0)
        saved = load_run_state(run)
        self.assertEqual(saved['results'][0]['guess_status'], 'exhausted')
        self.assertEqual(saved['results'][1]['status'], 'pending')
        self.assertEqual(saved['progress']['rounds_completed'], 4)
        self.assertEqual(saved['progress']['stop_reason'], 'offline_complete')
        self.assertNotIn('offline', saved['config'])
        self.assertFalse(list(run.glob('channels/*')))

    def test_stopped_checkpoint_is_shared_in_both_capture_offline_directions(self):
        for first_offline in (False, True):
            with self.subTest(first_offline=first_offline):
                run, fake, profile = self.saved_run('switch-' + str(first_offline))
                fake.with_suffix('.control').write_text('pause')
                common = ['--resume', str(run), '--hashcat-path', str(fake),
                          '--candidate-profile', 'cn', '--rounds', '1']
                first = self.cracker(common + (['--offline'] if first_offline else []),
                                     fallback_enabled=True)
                first.networks = [self.network(FIRST_AP)]
                signaled = threading.Event()
                def stop_when_ready():
                    for _ in range(500):
                        if fake.with_suffix('.ready').exists():
                            first.batch_stop_event.set()
                            signaled.set()
                            return
                        time.sleep(0.01)
                stopper = threading.Thread(target=stop_when_ready, daemon=True)
                stopper.start()
                with patch.object(airjack, 'prepare_profile', return_value=profile), \
                        patch.object(first, 'capture_networks',
                                     side_effect=AssertionError('Saved AP was recaptured')):
                    self.assertEqual(first.run_batch(), 1)
                stopper.join(6)
                self.assertTrue(signaled.is_set(), 'Test executable never received a checkpoint request')
                saved = load_run_state(run)
                record = saved['results'][0]['offline']['stages']['dictionary']
                self.assertEqual(record['status'], 'interrupted')
                self.assertEqual(Path(record['restore_file']).read_text(), '73')
                self.assertTrue(record['checkpoint_saved'])
                fake.with_suffix('.control').write_text('complete')
                second = self.cracker(common + ([] if first_offline else ['--offline']),
                                      fallback_enabled=True)
                second.networks = [self.network(FIRST_AP)]
                with patch.object(airjack, 'prepare_profile', return_value=profile), \
                        patch.object(second, 'capture_networks',
                                     side_effect=AssertionError('Mode switch recaptured saved AP')):
                    self.assertEqual(second.run_batch(), 0)
                executions = [json.loads(line) for line in fake.with_suffix('.jsonl').read_text().splitlines()]
                self.assertEqual([(r['restored'], r['position']) for r in executions],
                                 [(False, 0), (True, 73), (False, 0), (False, 0)])
                final = load_run_state(run)
                self.assertEqual(final['results'][0]['fallback_status'], 'exhausted')
                self.assertEqual(final['config']['candidate_year'], 2000)
                self.assertNotIn('offline', final['config'])

    def test_offline_dry_run_does_not_change_saved_progress(self):
        run, fake, _ = self.saved_run('dry-offline')
        before = {str(p.relative_to(run)): p.read_bytes() for p in run.rglob('*') if p.is_file()}
        cracker = self.cracker(['--offline', '--resume', str(run), '--dry-run',
                                '--hashcat-path', str(fake)])
        with self.assertLogs('airjack', level='INFO') as logs:
            self.assertEqual(cracker.run(), 0)
        self.assertNotIn('Would rescan', '\n'.join(logs.output))
        self.assertEqual(before, {str(p.relative_to(run)): p.read_bytes()
                                  for p in run.rglob('*') if p.is_file()})

    def test_recapture_continues_other_ap_checkpoint_and_never_reuses_old_password(self):
        run, fake, profile = self.saved_run('recapture')
        document = load_run_state(run)
        first = document['results'][0]
        old_dir = Path(first['hashcat_file']).parent
        (old_dir / 'recovered.txt').write_text('OldFixture88\n')
        (run / 'hashcat.potfile').write_text(json.dumps({'020000000001': 'OldFixture88'}))
        other_dir = run / SECOND_AP.replace(':', '-')
        other_dir.mkdir()
        (other_dir / 'capture.hc22000').write_text(
            'WPA*01*' + '0' * 32 + '*020000000002*020000000099*4c6162***\n')
        (other_dir / 'capture.pcap').write_bytes(b'other original capture')
        other = {'bssid': SECOND_AP, 'ssid': 'Other AP', 'status': 'captured',
                 'hashcat_file': str(other_dir / 'capture.hc22000'),
                 'capture_file': str(other_dir / 'capture.pcap')}
        document['results'].append(other)
        initial = ProfileScheduler(document['results'], None, lambda result: profile.stages(),
                                   profile_id=PROFILE_ID,
                                   tool_fingerprint=file_fingerprint(fake) + ':optimize=False')
        initial.submit(first)
        initial.submit(other)
        first['offline']['recovered'] = True
        first['guess_status'] = 'recovered'
        first['recovered_file'] = str(old_dir / 'recovered.txt')
        position = other['offline']['stages']['dictionary']
        position.update(status='interrupted', checkpoint_saved=True)
        Path(position['restore_file']).write_text('73')
        document['config']['batch_bssids'] = [SECOND_AP]
        atomic_json(run / 'state.json', document)
        cracker = self.cracker(['--resume', str(run), '--recapture', FIRST_AP,
                                '--hashcat-path', str(fake), '--candidate-profile', 'cn', '--rounds', '1'],
                               fallback_enabled=True)
        cracker.networks = [self.network(FIRST_AP), self.network(SECOND_AP)]
        captured = []
        def capture(bssids, *args, **kwargs):
            captured.extend(bssids)
            rows = self.write_group_capture(cracker, bssids, marker=b'new attempt')
            return {bssid: [row.replace('0' * 32, '1' * 32, 1) for row in values]
                    for bssid, values in rows.items()}
        with patch.object(airjack, 'prepare_profile', return_value=profile), \
                patch.object(cracker, 'capture_networks', side_effect=capture):
            self.assertEqual(cracker.run_batch(), 0)
        self.assertEqual(captured, [FIRST_AP])
        saved = load_run_state(run)
        new = next(r for r in saved['results'] if r['bssid'] == FIRST_AP)
        unchanged = next(r for r in saved['results'] if r['bssid'] == SECOND_AP)
        self.assertNotEqual(new['hashcat_file'], first['hashcat_file'])
        self.assertEqual(new['guess_status'], 'exhausted')
        self.assertEqual(unchanged['guess_status'], 'exhausted')
        self.assertIn('1' * 32, Path(new['hashcat_file']).read_text())
        self.assertEqual((old_dir / 'recovered.txt').read_text(), 'OldFixture88\n')
        self.assertEqual((old_dir / 'capture.pcap').read_bytes(), b'original capture')
        self.assertEqual((other_dir / 'capture.pcap').read_bytes(), b'other original capture')
        self.assertNotIn('recapture', saved['config'])
        executions = [json.loads(line) for line in fake.with_suffix('.jsonl').read_text().splitlines()]
        other_calls = [row for row in executions
                       if Path(row['hash_file']).resolve() == Path(other['hashcat_file']).resolve()]
        first_calls = [row for row in executions
                       if Path(row['hash_file']).resolve() == Path(new['hashcat_file']).resolve()]
        self.assertEqual((other_calls[0]['restored'], other_calls[0]['position']), (True, 73))
        self.assertEqual([row['restored'] for row in first_calls], [False, False, False])
        self.assertTrue(all(row['potfile'] == new['potfile'] for row in first_calls))
        self.assertNotIn('OldFixture88', (run / 'recovered-summary.txt').read_text())
        resumed = self.cracker(['--offline', '--resume', str(run), '--hashcat-path', str(fake),
                                '--candidate-profile', 'cn'], fallback_enabled=True)
        with patch.object(airjack, 'prepare_profile', return_value=profile):
            self.assertEqual(resumed.run_batch(), 0)
        self.assertEqual(len(fake.with_suffix('.jsonl').read_text().splitlines()), len(executions))
        self.assertEqual(load_run_state(run)['results'][0]['hashcat_file'], new['hashcat_file'])

    def test_recapture_dry_run_is_read_only_and_cannot_be_combined_with_offline(self):
        run, fake, _ = self.saved_run('dry-recapture')
        before = {str(p.relative_to(run)): p.read_bytes() for p in run.rglob('*') if p.is_file()}
        common = ['--resume', str(run), '--recapture', FIRST_AP, '--hashcat-path', str(fake)]
        cracker = self.cracker(common + ['--dry-run'])
        self.assertEqual(cracker.run(), 0)
        self.assertEqual(before, {str(p.relative_to(run)): p.read_bytes()
                                  for p in run.rglob('*') if p.is_file()})
        with self.assertRaisesRegex(ValueError, 'recapture.*offline|offline.*recapture'):
            self.cracker(common + ['--offline'])

    def test_recapture_restarts_guessing_from_saved_capture_only_unless_explicitly_requested(self):
        run, fake, _ = self.saved_run('recapture-capture-only', capture_only=True)
        common = ['--resume', str(run), '--recapture', FIRST_AP, '--hashcat-path', str(fake), '--dry-run']
        guessing = self.cracker(common)
        self.assertFalse(guessing.args.capture_only)
        self.assertEqual(guessing.args.mode, 1)
        capture_only = self.cracker(common + ['--capture-only'])
        self.assertTrue(capture_only.args.capture_only)

    def test_a_mid_stage_recovery_stops_the_current_search_and_all_later_stages(self):
        run, fake, profile = self.saved_run('mid-stage-recovery')
        fake.with_suffix('.control').write_text('recover')
        cracker = self.cracker(['--offline', '--resume', str(run), '--hashcat-path', str(fake),
                                '--candidate-profile', 'cn'], fallback_enabled=True)
        watchdog = threading.Timer(3, lambda: cracker.batch_stop_event.set())
        watchdog.start()
        try:
            with patch.object(airjack, 'prepare_profile', return_value=profile):
                self.assertEqual(cracker.run_batch(), 0)
        finally:
            watchdog.cancel()
            watchdog.join()
        saved = load_run_state(run)
        self.assertEqual(saved['results'][0]['guess_status'], 'recovered')
        self.assertEqual(fake.with_suffix('.keys').read_bytes(), b'q')
        self.assertEqual(len(fake.with_suffix('.jsonl').read_text().splitlines()), 1)
        self.assertIn('NewFixture88', (run / 'recovered-summary.txt').read_text())

    def test_offline_converts_saved_raw_capture_after_interruption(self):
        for status in ('interrupted', 'listening'):
            with self.subTest(status=status):
                run, fake, profile = self.saved_run('raw-' + status)
                document = load_run_state(run)
                row = document['results'][0]
                hashes = Path(row['hashcat_file'])
                known_rows = hashes.read_text()
                hashes.unlink()
                row['status'] = status
                atomic_json(run / 'state.json', document)
                cracker = self.cracker(['--offline', '--resume', str(run), '--hashcat-path', str(fake),
                                        '--candidate-profile', 'cn'], fallback_enabled=True)
                converted = []
                def convert(bssids, **kwargs):
                    self.assertEqual(bssids, [FIRST_AP])
                    self.assertEqual(Path(cracker.capture_file).resolve(), Path(row['capture_file']).resolve())
                    self.assertEqual(Path(cracker.hashcat_file).resolve(), hashes.resolve())
                    converted.append(cracker.capture_file)
                    hashes.write_text(known_rows)
                    return {FIRST_AP: [known_rows]}
                with patch.object(airjack, 'prepare_profile', return_value=profile), \
                        patch.object(cracker, '_convert_captures', side_effect=convert), \
                        patch.object(cracker, 'capture_networks', side_effect=AssertionError('Offline recaptured')):
                    self.assertEqual(cracker.run_batch(), 0)
                self.assertEqual(len(converted), 1)
                current = load_run_state(run)['results'][0]
                self.assertEqual(current['status'], 'captured')
                self.assertEqual(current['guess_status'], 'exhausted')

    def test_offline_conversion_failure_allows_other_saved_aps_to_continue(self):
        run, fake, profile = self.saved_run('raw-converter-missing')
        document = load_run_state(run)
        first = document['results'][0]
        Path(first['hashcat_file']).unlink()
        first['status'] = 'interrupted'
        other = run / SECOND_AP.replace(':', '-')
        other.mkdir()
        hashes = other / 'capture.hc22000'
        hashes.write_text('WPA*01*' + '0' * 32 + '*020000000002*020000000099*4c6162***\n')
        document['results'].append({'bssid': SECOND_AP, 'status': 'captured', 'ssid': 'Other saved AP',
                                    'hashcat_file': str(hashes)})
        atomic_json(run / 'state.json', document)
        cracker = self.cracker(['--offline', '--resume', str(run), '--hashcat-path', str(fake),
                                '--candidate-profile', 'cn'], fallback_enabled=True)
        with patch.object(airjack, 'prepare_profile', return_value=profile), \
                patch.object(cracker, '_convert_captures', side_effect=OSError('converter missing')):
            self.assertEqual(cracker.run_batch(), 0)
        current = load_run_state(run)['results']
        self.assertEqual(current[0]['status'], 'interrupted')
        self.assertEqual(current[1]['guess_status'], 'exhausted')


if __name__ == '__main__':
    unittest.main()
