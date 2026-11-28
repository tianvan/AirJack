import contextlib
import io
import json
import logging
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch


PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))
with patch("builtins.input", return_value=""), contextlib.redirect_stdout(io.StringIO()):
    import airjack


FIRST_AP = "02:00:00:00:00:01"
SECOND_AP = "02:00:00:00:00:02"
THIRD_AP = "02:00:00:00:00:03"


class CommandLineTests(unittest.TestCase):
    def test_results_query_reads_existing_recovery_without_tools_or_mutating_the_run(self):
        with tempfile.TemporaryDirectory() as directory:
            run = Path(directory) / 'saved-run'
            ap = run / FIRST_AP.replace(':', '-')
            ap.mkdir(parents=True)
            (ap / 'recovered.txt').write_text('FixturePass88\n')
            (run / 'state.json').write_text(json.dumps({
                'schema_version': 1, 'run_directory': str(run), 'config': {}, 'progress': {},
                'results': [{'bssid': FIRST_AP, 'ssid': 'Saved Lab Wi-Fi',
                             'status': 'captured', 'guess_status': 'recovered',
                             'recovered_file': str(ap / 'recovered.txt')}]}))
            before = {str(p.relative_to(run)): p.read_bytes() for p in run.rglob('*') if p.is_file()}
            for selection in (['--results', str(run)], ['--results', '--output-dir', directory]):
                with self.subTest(selection=selection):
                    result = subprocess.run(
                        [sys.executable, str(PROJECT_ROOT / 'airjack.py'), *selection,
                         '--hashcat-path', '/nonexistent/hashcat', '--no-banner'],
                        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    for value in ('Saved Lab Wi-Fi', FIRST_AP, 'FixturePass88'):
                        self.assertIn(value, result.stdout)
            after = {str(p.relative_to(run)): p.read_bytes() for p in run.rglob('*') if p.is_file()}
            self.assertEqual(after, before)

    def test_help_does_not_wait_for_virtualenv_confirmation(self):
        result = subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "airjack.py"), "--help"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0)
        self.assertNotIn("Press Enter", result.stdout)

    def test_batch_dry_run_finishes_without_creating_capture_files(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "captures"
            result = subprocess.run(
                [
                    sys.executable, str(PROJECT_ROOT / "airjack.py"),
                    "--batch", FIRST_AP, SECOND_AP,
                    "--dry-run", "--no-banner",
                    "--output-dir", str(destination),
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(FIRST_AP, result.stdout + result.stderr)
            self.assertIn(SECOND_AP, result.stdout + result.stderr)
            self.assertNotIn("Press Enter", result.stdout)
            self.assertFalse(destination.exists())


class SudoSessionTests(unittest.TestCase):
    def session(self):
        self.assertTrue(hasattr(airjack, "SudoSession"), "Sudo session support is missing")
        return airjack.SudoSession(logging.getLogger("airjack-tests"))

    def test_only_first_validation_can_request_a_password(self):
        session = self.session()
        with patch.object(airjack.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as run:
            try:
                self.assertTrue(session.ensure())
                self.assertTrue(session.ensure())
                self.assertTrue(session.ensure())
            finally:
                session.close()
        commands = [call.args[0] for call in run.call_args_list]
        self.assertEqual(commands.count(["sudo", "-v"]), 1)
        self.assertEqual(commands.count(["sudo", "-n", "-v"]), 2)

    def test_credentials_are_refreshed_during_a_long_capture(self):
        session = self.session()
        refreshed = threading.Event()

        def validate(command, **kwargs):
            if command == ["sudo", "-n", "-v"]:
                refreshed.set()
            return subprocess.CompletedProcess(command, 0)

        with patch.object(airjack.SudoSession, "REFRESH_INTERVAL", 0.01), \
                patch.object(airjack.subprocess, "run", side_effect=validate):
            try:
                self.assertTrue(session.ensure())
                self.assertTrue(refreshed.wait(2), "Credentials were not renewed")
            finally:
                session.close()
        self.assertFalse(session.thread.is_alive())

    def test_expired_credentials_fail_without_another_password_prompt(self):
        session = self.session()
        responses = [subprocess.CompletedProcess([], 0), subprocess.CompletedProcess([], 1)]
        with patch.object(airjack.subprocess, "run", side_effect=responses) as run:
            try:
                self.assertTrue(session.ensure())
                self.assertFalse(session.ensure())
            finally:
                session.close()
        self.assertEqual([call.args[0] for call in run.call_args_list], [["sudo", "-v"], ["sudo", "-n", "-v"]])


class BatchCaptureTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.interface = Mock()
        self.interface.interfaceName.return_value = "en0"
        self.interface.ssid.return_value = "Original WiFi"
        self.interface.setWLANChannel_error_.return_value = (True, None)
        self.channel = Mock()
        self.channel.channelNumber.return_value = 6

    def cracker(self, arguments, fallback_enabled=False):
        if '--candidate-profile' not in arguments:
            arguments = arguments + ['--candidate-profile', 'legacy']
        if not fallback_enabled:
            arguments = arguments + ['--no-bruteforce-fallback']
        if "--batch" in arguments and "-m" not in arguments:
            arguments = arguments + ["--capture-only"]
        if "--batch" in arguments and "--rounds" not in arguments:
            arguments = arguments + ["--rounds", "1"]
        with contextlib.redirect_stderr(io.StringIO()):
            try:
                args = airjack.setup_argparse().parse_args(arguments + ["--no-banner"])
            except SystemExit as error:
                self.fail(f"Batch arguments were rejected with exit code {error.code}")
        with patch.object(airjack.ConfigManager, "load_config", return_value={}), \
                patch.object(airjack, "detect_wifi_interface_mac", return_value="en0"), \
                patch.object(airjack.CoreWLAN, "CWWiFiClient") as client:
            client.sharedWiFiClient.return_value.interface.return_value = self.interface
            cracker = airjack.WiFiCracker(args)
        if hasattr(cracker, 'offline_runner'):
            cracker.offline_runner.checkpoint_timeout = 0.25
        self.addCleanup(cracker.sudo_session.close)
        scan = patch.object(cracker, 'scan_networks', side_effect=lambda: bool(cracker.networks))
        scan.start()
        self.addCleanup(scan.stop)
        return cracker

    def network(self, bssid):
        return {
            "ssid": "Lab WiFi",
            "bssid": bssid,
            "rssi": -40,
            "channel_object": self.channel,
            "channel_number": 6,
            "channel_band": 1,
            "security": "WPA2 Personal",
        }

    def summary(self):
        reports = list(Path(self.directory.name).glob("*/summary.json"))
        self.assertEqual(len(reports), 1)
        return json.loads(reports[0].read_text())

    def write_group_capture(self, cracker, bssids, captured=None, marker=b'fixture'):
        from scapy.all import wrpcap
        from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Elt, RadioTap

        packets = [
            RadioTap() / Dot11(type=0, subtype=8, addr1='ff:ff:ff:ff:ff:ff',
                              addr2=bssid, addr3=bssid)
            / Dot11Beacon() / Dot11Elt(ID=0, info=marker)
            for bssid in bssids
        ]
        wrpcap(cracker.capture_file, packets)
        captured = bssids if captured is None else captured
        hashes = {
            bssid: ['WPA*01*' + '0' * 32 + '*' + bssid.replace(':', '')
                    + '*020000000099*4c6162***\n']
            for bssid in captured
        }
        Path(cracker.hashcat_file).write_text(''.join(line for rows in hashes.values() for line in rows))
        return hashes

    def test_batch_captures_same_channel_aps_together_and_splits_results(self):
        from scapy.all import rdpcap
        from scapy.layers.dot11 import Dot11

        cracker = self.cracker(['--batch', '--output-dir', self.directory.name])
        first = self.network(FIRST_AP)
        second = self.network(SECOND_AP)
        second['rssi'] = -70
        third = self.network(THIRD_AP)
        channel5 = Mock()
        channel5.channelNumber.return_value = 149
        third.update(rssi=-50, channel_band=2, channel_number=149, channel_object=channel5)
        cracker.networks = [first, second, third]
        groups = []

        def capture(bssids, channel, **kwargs):
            groups.append(list(bssids))
            return self.write_group_capture(cracker, bssids)

        with patch.object(cracker, 'capture_networks', create=True, side_effect=capture), \
                patch.object(cracker, 'capture_network', side_effect=AssertionError('Per-AP capture started')):
            self.assertEqual(cracker.run_batch(), 0)
        self.assertEqual(groups, [[FIRST_AP, SECOND_AP], [THIRD_AP]])
        results = self.summary()['results']
        self.assertEqual([item['bssid'] for item in results], [FIRST_AP, THIRD_AP, SECOND_AP])
        for result in results:
            packets = rdpcap(result['capture_file'])
            self.assertTrue(packets)
            self.assertEqual({packet[Dot11].addr2 for packet in packets}, {result['bssid']})
            fields = Path(result['hashcat_file']).read_text().split('*')
            self.assertEqual(fields[3], result['bssid'].replace(':', ''))

    def test_monitor_recovered_aps_join_the_existing_channel_group(self):
        cracker = self.cracker(['--batch', '--output-dir', self.directory.name])
        cracker.networks = [self.network(FIRST_AP)]
        self.channel.channelBand.return_value = 1
        self.interface.supportedWLANChannels.return_value = [self.channel]
        cracker._merge_recovered_bssids([
            {'ssid': 'Recovered WiFi', 'bssid': SECOND_AP, 'channel': 6, 'rssi': -50},
        ])
        groups = []

        def capture(bssids, channel, **kwargs):
            groups.append(list(bssids))
            return self.write_group_capture(cracker, bssids)

        with patch.object(cracker, 'capture_networks', side_effect=capture):
            self.assertEqual(cracker.run_batch(), 0)
        self.assertEqual(groups, [[FIRST_AP, SECOND_AP]])

    def test_recovery_keeps_a_bssid_on_its_observed_channel(self):
        cracker = self.cracker(['--batch'])
        channel1 = Mock()
        channel1.channelNumber.return_value = 1
        network = self.network(None)
        network.update(channel_number=1, channel_object=channel1)
        cracker.networks = [network]
        self.channel.channelBand.return_value = 1
        self.interface.supportedWLANChannels.return_value = [self.channel]
        cracker._merge_recovered_bssids([
            {'ssid': 'Lab WiFi', 'bssid': FIRST_AP, 'channel': 6, 'rssi': -50},
        ])
        selected = cracker.select_batch_networks()
        self.assertEqual(len(selected), 1)
        self.assertEqual(selected[0]['channel_number'], 6)
        self.assertIs(selected[0]['channel_object'], self.channel)

    def test_rounds_rescan_retry_and_use_updated_channels(self):
        cracker = self.cracker(['--batch', '--rounds', '2', '--output-dir', self.directory.name])
        first = self.network(FIRST_AP)
        moved = self.network(FIRST_AP)
        channel11 = Mock()
        channel11.channelNumber.return_value = 11
        moved.update(channel_number=11, channel_object=channel11, rssi=-70)
        newcomer = self.network(SECOND_AP)
        newcomer.update(channel_number=11, channel_object=channel11, rssi=-30)
        scans = [[first], [moved, newcomer]]
        actions = []

        def scan():
            cracker.networks = scans.pop(0)
            actions.append(('scan',))
            return True

        def capture(bssids, channel, **kwargs):
            actions.append(('capture', tuple(bssids), channel.channelNumber()))
            captured = [] if len(actions) == 2 else bssids
            return self.write_group_capture(cracker, bssids, captured=captured)

        with patch.object(cracker, 'scan_networks', side_effect=scan), \
                patch.object(cracker, 'capture_networks', side_effect=capture), \
                patch.object(airjack.time, 'sleep', return_value=None):
            self.assertEqual(cracker.run_batch(), 0)
        self.assertEqual(actions, [
            ('scan',), ('capture', (FIRST_AP,), 6),
            ('scan',), ('capture', (SECOND_AP, FIRST_AP), 11),
        ])
        summary = self.summary()
        self.assertEqual(summary['rounds_completed'], 2)
        self.assertEqual(summary['stop_reason'], 'round_limit')
        self.assertEqual([row['status'] for row in summary['results']], ['captured', 'captured'])
        self.assertEqual(summary['results'][0]['channel'], 11)

    def test_default_time_budget_keeps_running_for_24_hours(self):
        cracker = self.cracker(['--batch', '--rounds', '0', '--capture-timeout', '43200',
                                '--output-dir', self.directory.name])
        cracker.networks = [self.network(FIRST_AP)]
        clock = [0.0]
        captures = []

        def scan():
            bssids = [FIRST_AP] if not captures else [FIRST_AP, SECOND_AP]
            cracker.networks = [self.network(bssid) for bssid in bssids]
            return True

        def capture(bssids, channel, deadline=None, **kwargs):
            captures.append(deadline)
            clock[0] += 43200
            return self.write_group_capture(cracker, bssids)

        with patch.object(airjack.time, 'monotonic', side_effect=lambda: clock[0]), \
                patch.object(cracker, 'capture_networks', side_effect=capture), \
                patch.object(cracker, 'scan_networks', side_effect=scan) as scans:
            self.assertEqual(cracker.run_batch(), 0)
        self.assertEqual(captures, [86400, 86400])
        self.assertEqual(scans.call_count, 2)
        self.assertEqual(self.summary()['rounds_completed'], 2)
        self.assertEqual(self.summary()['stop_reason'], 'duration_limit')

    def test_empty_rounds_rescan_until_the_time_budget_expires(self):
        cracker = self.cracker(['--batch', '--rounds', '0', '--run-hours', '0.01',
                                '--output-dir', self.directory.name])
        clock = [0.0]

        def wait(seconds):
            clock[0] += seconds

        with patch.object(cracker, 'scan_networks', return_value=True) as scan, \
                patch.object(cracker, 'capture_networks', side_effect=AssertionError('No targets to capture')), \
                patch.object(airjack.time, 'monotonic', side_effect=lambda: clock[0]), \
                patch.object(airjack.time, 'sleep', side_effect=wait):
            self.assertEqual(cracker.run_batch(), 1)
        self.assertEqual(scan.call_count, 4)
        self.assertEqual(clock[0], 36)
        self.assertEqual(self.summary()['stop_reason'], 'duration_limit')

    def test_same_channel_retries_preserve_each_round_capture(self):
        from scapy.all import rdpcap
        from scapy.layers.dot11 import Dot11Elt

        cracker = self.cracker(['--batch', '--rounds', '2', '--output-dir', self.directory.name])
        cracker.networks = [self.network(FIRST_AP)]
        captures = []

        def capture(bssids, channel, **kwargs):
            captures.append(cracker.capture_file)
            marker = b'first round' if len(captures) == 1 else b'second round'
            captured = [] if len(captures) == 1 else bssids
            return self.write_group_capture(cracker, bssids, captured=captured, marker=marker)

        with patch.object(cracker, 'capture_networks', side_effect=capture), \
                patch.object(airjack.time, 'sleep', return_value=None):
            self.assertEqual(cracker.run_batch(), 0)
        self.assertEqual(len(set(captures)), 2)
        self.assertEqual([rdpcap(path)[0][Dot11Elt].info for path in captures],
                         [b'first round', b'second round'])

    def test_guessing_continues_across_rounds_and_verified_aps_are_not_requeued(self):
        wordlist = Path(self.directory.name) / 'wordlist.txt'
        wordlist.write_text('12345678\n')
        cracker = self.cracker(['--batch', '--rounds', '2', '-m', '1', '-w', str(wordlist),
                                '--output-dir', self.directory.name])
        scans = [[self.network(FIRST_AP), self.network(SECOND_AP)],
                 [self.network(FIRST_AP), self.network(SECOND_AP), self.network(THIRD_AP)]]
        started = threading.Event()
        rescanned = threading.Event()
        captures = []
        guesses = []

        def scan():
            cracker.networks = scans.pop(0)
            if captures:
                rescanned.set()
            return True

        def capture(bssids, channel, on_verified=None, **kwargs):
            captures.append(list(bssids))
            captured = [FIRST_AP] if len(captures) == 1 else bssids
            hashes = self.write_group_capture(cracker, bssids, captured=captured)
            on_verified(hashes)
            self.assertTrue(started.wait(2))
            return hashes

        def hashcat(command, **kwargs):
            path = Path(command[command.index('22000') + 1])
            guesses.append(path.parent.name)
            if len(guesses) == 1:
                started.set()
                self.assertTrue(rescanned.wait(2), 'The worker was joined before the next scan')
                self.assertEqual(path.read_text().split('*')[3], '020000000001')
            cracker.last_hashcat_returncode = 1
            return True

        with patch.object(cracker, 'scan_networks', side_effect=scan), \
                patch.object(cracker, 'capture_networks', side_effect=capture), \
                patch.object(cracker, '_run_hashcat', side_effect=hashcat), \
                patch.object(airjack.time, 'sleep', return_value=None):
            self.assertEqual(cracker.run_batch(), 0)
        self.assertEqual(captures, [[FIRST_AP, SECOND_AP], [SECOND_AP, THIRD_AP]])
        self.assertEqual(guesses, ['02-00-00-00-00-01', '02-00-00-00-00-02', '02-00-00-00-00-03'])

    def test_busy_scan_preserves_the_original_network_for_reconnection(self):
        cracker = self.cracker(['--batch'])
        cracker.saved_ssid = 'Original WiFi'
        self.interface.scanForNetworksWithName_error_.side_effect = [
            (None, 'Resource busy'), ([], None),
        ]
        with patch.object(cracker, 'disconnect_from_network', return_value=(True, None)), \
                patch.object(airjack, 'sleep', return_value=None):
            self.assertFalse(airjack.WiFiCracker.scan_networks(cracker))
        self.assertEqual(cracker.saved_ssid, 'Original WiFi')

    def test_batch_uses_signal_order_and_continues_after_failure(self):
        cracker = self.cracker([
            "--batch", SECOND_AP, FIRST_AP.upper(), SECOND_AP, THIRD_AP,
            "--output-dir", self.directory.name,
        ])
        cracker.networks = [self.network(FIRST_AP), self.network(SECOND_AP)]
        cracker.networks[1]['rssi'] = -70
        observed = []

        def capture(bssids, channel, **kwargs):
            observed.extend(bssids)
            return self.write_group_capture(cracker, bssids, captured=[FIRST_AP])

        with patch.object(cracker, "capture_networks", side_effect=capture):
            self.assertEqual(cracker.run_batch(), 1)
        self.assertEqual(observed, [FIRST_AP, SECOND_AP])
        results = self.summary()["results"]
        self.assertEqual([result["bssid"] for result in results], [FIRST_AP, SECOND_AP, THIRD_AP])
        self.assertEqual([result["status"] for result in results], ["captured", "failed", "not_found"])
        self.assertNotEqual(results[0]["capture_file"], results[1]["capture_file"])
        self.assertTrue(Path(results[0]["capture_file"]).exists())

    def test_repeated_batches_preserve_previous_captures(self):
        cracker = self.cracker(["--batch", FIRST_AP, "--output-dir", self.directory.name])
        cracker.networks = [self.network(FIRST_AP)]

        def capture(bssids, channel, **kwargs):
            return self.write_group_capture(cracker, bssids, marker=b'previous capture')

        with patch.object(cracker, "capture_networks", side_effect=capture):
            self.assertEqual(cracker.run_batch(), 0)
            self.assertEqual(cracker.run_batch(), 0)
        captures = list(Path(self.directory.name).glob("*/*/capture.pcap"))
        self.assertEqual(len(captures), 2)
        from scapy.all import rdpcap
        from scapy.layers.dot11 import Dot11Elt
        self.assertTrue(all(rdpcap(str(path))[0][Dot11Elt].info == b'previous capture' for path in captures))

    def test_interruption_preserves_ready_hashes_in_the_current_channel(self):
        cracker = self.cracker([
            "--batch", FIRST_AP, SECOND_AP, THIRD_AP,
            "--output-dir", self.directory.name,
        ])
        cracker.networks = [self.network(bssid) for bssid in [FIRST_AP, SECOND_AP, THIRD_AP]]
        recovered = {}

        def capture(bssids, channel, **kwargs):
            recovered.update(self.write_group_capture(cracker, bssids, captured=[FIRST_AP]))
            raise KeyboardInterrupt

        with patch.object(cracker, "capture_networks", side_effect=capture), \
                patch.object(cracker, "_convert_captures", side_effect=lambda *args, **kwargs: recovered):
            with self.assertRaises(KeyboardInterrupt):
                cracker.run_batch()
        self.assertEqual([item["status"] for item in self.summary()["results"]], ["captured", "interrupted", "interrupted"])

    def test_batch_restores_original_wifi_without_prompting(self):
        cracker = self.cracker(["--batch", FIRST_AP, "--output-dir", self.directory.name])
        cracker.saved_ssid = "Original WiFi"

        def scan():
            cracker.networks = [self.network(FIRST_AP)]
            return True

        with patch.object(cracker.sudo_session, "ensure", return_value=True), \
                patch.object(cracker, "request_location_permission", return_value=True), \
                patch.object(cracker, "scan_networks", side_effect=scan), \
                patch.object(cracker, "capture_networks", side_effect=lambda bssids, channel, **kwargs: self.write_group_capture(cracker, bssids)), \
                patch.object(cracker, "reconnect_to_network", return_value=True) as reconnect, \
                patch("builtins.input", side_effect=AssertionError("Batch requested user input")):
            self.assertEqual(cracker.run(), 0)
        reconnect.assert_called_once_with("Original WiFi")

    def test_empty_conversion_output_does_not_count_as_a_handshake(self):
        cracker = self.cracker(["--capture-only", "--capture-timeout", "2"])
        cracker.capture_file = str(Path(self.directory.name) / "capture.pcap")
        cracker.hashcat_file = str(Path(self.directory.name) / "capture.hc22000")
        process = Mock()
        process.stdout = io.StringIO("")
        process.wait.return_value = 0
        process.poll.return_value = 0

        def convert(command, **kwargs):
            Path(command[command.index('-o') + 1]).write_text("")
            return subprocess.CompletedProcess(command, 0, "", "")

        Path(cracker.capture_file).write_bytes(b"pcap")
        with patch.object(cracker.sudo_session, "ensure", return_value=True), \
                patch.object(airjack.subprocess, "Popen", return_value=process), \
                patch.object(airjack.subprocess, "run", side_effect=convert):
            self.assertFalse(cracker.capture_network(FIRST_AP, self.channel))

    def test_capture_dry_run_keeps_wifi_connected(self):
        cracker = self.cracker(["--capture-only", "--dry-run"])
        self.assertTrue(cracker.capture_network(FIRST_AP, self.channel))
        self.interface.disassociate.assert_not_called()
        self.interface.setWLANChannel_error_.assert_not_called()

    def test_tcpdump_filter_keeps_padded_qos_eapol_frames(self):
        from scapy.layers.dot11 import Dot11, Dot11QoS, RadioTap
        from scapy.layers.eap import EAPOL
        from scapy.layers.l2 import LLC, SNAP
        from scapy.packet import Raw
        from scapy.utils import RawPcapWriter

        for ether_type, expected_count in ((0x888e, 1), (0x0800, 0)):
            with self.subTest(ether_type=ether_type):
                frame = (Dot11(type=2, subtype=8, FCfield=1,
                               addr1=FIRST_AP, addr2=SECOND_AP, addr3=FIRST_AP)
                         / Dot11QoS() / LLC() / SNAP(code=ether_type)
                         / EAPOL(version=2, type=3) / Raw(bytes(97)))
                body = bytes(frame)
                padded_body = body[:26] + bytes(2) + body[26:]
                raw = bytes(RadioTap(present='Flags', Flags=0x20)) + padded_body
                path = Path(self.directory.name) / f'qos-{ether_type}.pcap'
                writer = RawPcapWriter(str(path), linktype=127, sync=True)
                try:
                    writer.write_header(None)
                    writer.write_packet(raw)
                finally:
                    writer.close()
                result = subprocess.run(
                    ['/usr/sbin/tcpdump', '-nn', '-r', str(path),
                     airjack.WiFiCracker._capture_filter([FIRST_AP])],
                    capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(len(result.stdout.splitlines()), expected_count)

    def test_converter_accepts_padded_qos_without_changing_the_original_capture(self):
        import hashlib
        import zlib
        from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Elt, Dot11QoS, RadioTap
        from scapy.layers.eap import EAPOL
        from scapy.layers.l2 import LLC, SNAP
        from scapy.packet import Raw
        from scapy.utils import RawPcapWriter

        cracker = self.cracker(['--capture-only'])
        path = Path(self.directory.name) / 'capture.pcap'
        cracker.capture_file = str(path)
        cracker.hashcat_file = str(path.with_suffix('.hc22000'))
        rsn = bytes.fromhex('30140100000fac040100000fac040100000fac020000')

        def key_message(info, nonce, mic, key_data=b''):
            body = (bytes([2]) + info.to_bytes(2, 'big') + (16).to_bytes(2, 'big')
                    + (1).to_bytes(8, 'big') + nonce + bytes(16 + 8 + 8)
                    + mic + len(key_data).to_bytes(2, 'big') + key_data)
            return EAPOL(version=2, type=3) / Raw(body)

        beacon = (RadioTap() / Dot11(type=0, subtype=8, addr1='ff:ff:ff:ff:ff:ff',
                                     addr2=FIRST_AP, addr3=FIRST_AP)
                  / Dot11Beacon(cap=0x11) / Dot11Elt(ID=0, info=b'Lab WiFi')
                  / Dot11Elt(ID=48, info=rsn[2:]))
        first = (RadioTap() / Dot11(type=2, FCfield=2, addr1=SECOND_AP,
                                    addr2=FIRST_AP, addr3=FIRST_AP)
                 / LLC() / SNAP(code=0x888e)
                 / key_message(0x008a, hashlib.sha256(b'ap nonce').digest(), bytes(16)))
        second = (Dot11(type=2, subtype=8, FCfield=1, addr1=FIRST_AP,
                        addr2=SECOND_AP, addr3=FIRST_AP)
                  / Dot11QoS() / LLC() / SNAP(code=0x888e)
                  / key_message(0x010a, hashlib.sha256(b'client nonce').digest(), b'Y' * 16, rsn))
        body = bytes(second)
        fcs = zlib.crc32(body).to_bytes(4, 'little')
        for padded in (False, True):
            flags = 0x30 if padded else 0x10
            frame = body[:26] + bytes(2) + body[26:] if padded else body
            raw = bytes(RadioTap(present='Flags', Flags=flags)) + frame + fcs
            writer = RawPcapWriter(str(path), linktype=127, sync=True)
            try:
                writer.write_header(None)
                writer.write_packet(bytes(beacon))
                writer.write_packet(bytes(first))
                writer.write_packet(raw)
            finally:
                writer.close()
            original = path.read_bytes()
            hashes = cracker._convert_captures([FIRST_AP])
            self.assertIn(FIRST_AP, hashes, f'Conversion failed with padding={padded}')
            self.assertTrue(hashes[FIRST_AP][0].startswith('WPA*02*'))
            self.assertEqual(path.read_bytes(), original)

    def test_capture_filter_keeps_association_pmkids_for_conversion(self):
        from scapy.layers.dot11 import Dot11, Dot11AssoReq, Dot11Beacon, Dot11Elt, RadioTap
        from scapy.utils import wrpcap

        cracker = self.cracker(['--capture-only'])
        path = Path(self.directory.name) / 'association.pcap'
        filtered = Path(self.directory.name) / 'filtered.pcap'
        rsn = bytes.fromhex('0100000fac040100000fac040100000fac020000')
        pmkid = bytes.fromhex('1234567890abcdef1234567890abcdef')
        beacon = (RadioTap() / Dot11(type=0, subtype=8, addr1='ff:ff:ff:ff:ff:ff',
                                     addr2=FIRST_AP, addr3=FIRST_AP)
                  / Dot11Beacon(cap=0x11) / Dot11Elt(ID=0, info=b'Lab WiFi')
                  / Dot11Elt(ID=48, info=rsn))
        association = (RadioTap() / Dot11(type=0, subtype=0, addr1=FIRST_AP,
                                         addr2=SECOND_AP, addr3=FIRST_AP)
                       / Dot11AssoReq(cap=0x11) / Dot11Elt(ID=0, info=b'Lab WiFi')
                       / Dot11Elt(ID=48, info=rsn + bytes.fromhex('0100') + pmkid))
        wrpcap(str(path), [beacon, association])
        result = subprocess.run(
            ['/usr/sbin/tcpdump', '-nn', '-r', str(path), '-w', str(filtered),
             airjack.WiFiCracker._capture_filter([FIRST_AP])],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        cracker.capture_file = str(filtered)
        cracker.hashcat_file = str(filtered.with_suffix('.hc22000'))
        hashes = cracker._convert_captures([FIRST_AP])
        self.assertIn(FIRST_AP, hashes)
        self.assertTrue(hashes[FIRST_AP][0].startswith('WPA*01*'))

    def test_handshake_log_keeps_listening_until_conversion_is_usable(self):
        self.check_delayed_capture([FIRST_AP])

    def test_shared_capture_waits_for_all_requested_aps(self):
        self.check_delayed_capture([FIRST_AP, SECOND_AP])

    def test_tcpdump_validates_without_a_handshake_log(self):
        self.check_delayed_capture([FIRST_AP, SECOND_AP], capture_tool='tcpdump')

    def test_partial_capture_switches_after_handshake_grace(self):
        self.check_delayed_capture([FIRST_AP, SECOND_AP], grace=1, complete=False)

    def test_batch_deadline_bounds_an_in_progress_channel_capture(self):
        self.check_delayed_capture([FIRST_AP, SECOND_AP], complete=False, deadline_seconds=3)

    def check_delayed_capture(self, bssids, capture_tool='airsnare', grace=None, complete=True,
                              deadline_seconds=None):
        arguments = ["--capture-only", "--capture-timeout", "8"]
        if grace is not None:
            arguments += ['--handshake-grace', str(grace)]
        cracker = self.cracker(arguments)
        root = Path(self.directory.name)
        cracker.capture_file = str(root / "capture.pcap")
        cracker.hashcat_file = str(root / "capture.hc22000")
        backend = root / "backend"
        handshake_log = '' if capture_tool == 'tcpdump' else 'printf "[+] ^_^ Full handshake for a test client\\n"\n'
        finish_capture = 'sleep 1\nprintf good >> "$output"\n' if complete else ''
        backend.write_text(
            '#!/bin/sh\n'
            'printf "%s\\n" "$@" > "${0%/*}/backend.args"\n'
            'while [ "$#" -gt 0 ]; do\n'
            '  if [ "$1" = "-w" ]; then shift; output="$1"; break; fi\n'
            '  shift\n'
            'done\n'
            'printf bad > "$output"\n'
            + handshake_log + finish_capture +
            'exec sleep 10\n'
        )
        cracker.capture_tool = capture_tool
        cracker.capture_path = str(backend)
        targets = {
            bssid: ["WPA*01*" + "0" * 32 + "*" + bssid.replace(':', '')
                    + "*020000000003*4c6162***\n"]
            for bssid in bssids
        }

        def convert(command, **kwargs):
            output = Path(command[command.index('-o') + 1])
            if b'good' in Path(cracker.capture_file).read_bytes():
                output.write_text(''.join(line for rows in targets.values() for line in rows))
                return subprocess.CompletedProcess(command, 0, "usable hash\n", "")
            if len(bssids) > 1:
                output.write_text(targets[bssids[0]][0])
                return subprocess.CompletedProcess(command, 0, "one AP ready\n", "")
            output.unlink(missing_ok=True)
            return subprocess.CompletedProcess(command, 0, "EAPOL M2 missing\n", "")

        processes = []
        reported = []
        start_backend = airjack.subprocess.Popen

        def launch_backend(command, *args, **kwargs):
            self.assertEqual(command[3:6], ['sudo', '-n', str(backend)])
            # Fresh executable scripts can take longer than the capture deadline
            # to start on macOS. Keep the real process-group launcher and capture
            # I/O, but interpret this fixture with the installed shell directly.
            command = command[:3] + ['/bin/sh', str(backend)] + command[6:]
            process = start_backend(command, *args, **kwargs)
            processes.append(process)
            return process

        def on_verified(hashes):
            if deadline_seconds is None:
                self.assertIsNone(processes[0].poll(), 'Hashes were reported after listening stopped')
            reported.extend(hashes)

        with patch.object(cracker.sudo_session, "ensure", return_value=True), \
                patch.object(airjack.subprocess, 'Popen', side_effect=launch_backend), \
                patch.object(airjack.subprocess, "run", side_effect=convert):
            started = airjack.time.monotonic()
            deadline = None if deadline_seconds is None else started + deadline_seconds
            hashes = cracker.capture_networks(bssids, self.channel, on_verified=on_verified, deadline=deadline)
            elapsed = airjack.time.monotonic() - started
        self.assertEqual(set(reported), set(hashes))
        self.assertEqual(len(reported), len(hashes), 'An AP was reported more than once')
        if complete:
            self.assertEqual(set(hashes), set(bssids))
            self.assertEqual(Path(cracker.hashcat_file).read_text(), ''.join(line for rows in targets.values() for line in rows))
            self.assertIn(b'good', Path(cracker.capture_file).read_bytes())
        else:
            self.assertEqual(set(hashes), {FIRST_AP})
            self.assertLess(elapsed, 6)
        if deadline_seconds is not None:
            self.assertLess(elapsed, deadline_seconds + 2, 'The channel timeout overran the batch deadline')
        arguments = (root / 'backend.args').read_text().splitlines()
        if capture_tool == 'tcpdump':
            self.assertIn('-U', arguments)
            self.assertIn('-I', arguments)
            self.assertIn('ether proto 0x888e', arguments[-1])
        else:
            for bssid in bssids:
                self.assertIn(bssid, arguments)

    def test_filter_excludes_huawei_and_keeps_both_wifi_bands(self):
        cracker = self.cracker(["--batch"])
        names_and_bands = [
            ("HUAWEI_WLAN", 1, -20),
            ("HUAWEI_WLAN_5G", 2, -10),
            ("Lab", 1, -70),
            ("Lab-5G", 2, -30),
            ("Solo5G", 2, -40),
            ("Other", 1, -50),
            ("Lab", 2, -60),
        ]
        cracker.networks = []
        for index, (ssid, band, rssi) in enumerate(names_and_bands):
            network = self.network(f"02:00:00:00:00:{index + 1:02x}")
            network.update(ssid=ssid, channel_band=band, rssi=rssi)
            cracker.networks.append(network)
        selected = cracker.select_batch_networks()
        self.assertEqual(
            [network['bssid'] for network in selected],
            ['02:00:00:00:00:04', '02:00:00:00:00:05', '02:00:00:00:00:06',
             '02:00:00:00:00:07', '02:00:00:00:00:03'],
        )

    def test_batch_guesses_each_usable_ap_after_the_shared_capture(self):
        wordlist = Path(self.directory.name) / "wordlist.txt"
        wordlist.write_text("12345678\n")
        cracker = self.cracker([
            "--batch", FIRST_AP, SECOND_AP, "-m", "1", "-w", str(wordlist),
            "--output-dir", self.directory.name,
        ])
        cracker.networks = [self.network(FIRST_AP), self.network(SECOND_AP)]
        actions = []

        def capture(bssids, channel, on_verified=None, **kwargs):
            actions.append(("capture", tuple(bssids)))
            return self.write_group_capture(cracker, bssids)

        def guess(hashcat_file=None, **kwargs):
            actions.append(("guess", Path(hashcat_file).parent.name))
            cracker.last_hashcat_returncode = 1
            return True

        with patch.object(cracker, "capture_networks", side_effect=capture), \
                patch.object(cracker, "crack_capture", side_effect=guess):
            self.assertEqual(cracker.run_batch(), 0)
        self.assertEqual(actions, [
            ("capture", (FIRST_AP, SECOND_AP)),
            ("guess", "02-00-00-00-00-01"), ("guess", "02-00-00-00-00-02"),
        ])
        self.assertEqual([item['guess_status'] for item in self.summary()['results']], ['exhausted', 'exhausted'])

    def test_guessing_overlaps_capture_and_keeps_each_ap_input_stable(self):
        wordlist = Path(self.directory.name) / 'wordlist.txt'
        wordlist.write_text('12345678\n')
        cracker = self.cracker(['--batch', '-m', '1', '-w', str(wordlist),
                                '--output-dir', self.directory.name])
        first = self.network(FIRST_AP)
        second = self.network(SECOND_AP)
        second['rssi'] = -70
        third = self.network(THIRD_AP)
        channel5 = Mock()
        channel5.channelNumber.return_value = 149
        third.update(rssi=-50, channel_band=2, channel_number=149, channel_object=channel5)
        cracker.networks = [first, second, third]
        actions = []
        guess_started = threading.Event()
        next_channel_started = threading.Event()

        def capture(bssids, channel, on_verified=None, **kwargs):
            actions.append(('capture', tuple(bssids)))
            if FIRST_AP in bssids:
                hashes = self.write_group_capture(cracker, bssids, captured=[FIRST_AP])
                if on_verified is not None:
                    on_verified(hashes)
                    on_verified(hashes)
                self.assertTrue(guess_started.wait(2), 'Guessing did not start while listening')
                hashes = self.write_group_capture(cracker, bssids)
            else:
                next_channel_started.set()
                hashes = self.write_group_capture(cracker, bssids)
            if on_verified is not None:
                on_verified(hashes)
            return hashes

        def hashcat(command, **kwargs):
            path = Path(command[command.index('22000') + 1])
            actions.append(('guess', path.parent.name))
            if path.parent.name == '02-00-00-00-00-01':
                guess_started.set()
                self.assertTrue(next_channel_started.wait(2), 'Listening waited for guessing')
                self.assertEqual(path.read_text().split('*')[3], '020000000001')
            cracker.last_hashcat_returncode = 1
            return True

        with patch.object(cracker, 'capture_networks', side_effect=capture), \
                patch.object(cracker, '_run_hashcat', side_effect=hashcat), \
                self.assertLogs('airjack', level='INFO') as console:
            self.assertEqual(cracker.run_batch(), 0)
        self.assertEqual([action[1] for action in actions if action[0] == 'guess'],
                         ['02-00-00-00-00-01', '02-00-00-00-00-02', '02-00-00-00-00-03'])
        self.assertEqual([row['guess_status'] for row in self.summary()['results']],
                         ['exhausted', 'exhausted', 'exhausted'])
        messages = '\n'.join(console.output).lower()
        self.assertIn('queued', messages)
        self.assertIn('starting offline guessing', messages)
        self.assertIn('exhausted', messages)

    def test_interruption_cancels_active_and_queued_guessing(self):
        wordlist = Path(self.directory.name) / 'wordlist.txt'
        wordlist.write_text('12345678\n')
        cracker = self.cracker(['--batch', '-m', '1', '-w', str(wordlist),
                                '--output-dir', self.directory.name, '--cleanup'])
        cracker.networks = [self.network(FIRST_AP), self.network(SECOND_AP)]
        saved_hashes = {}
        hashcat = Path(self.directory.name) / 'hashcat.py'
        runs_file = hashcat.with_suffix('.runs.jsonl')
        hashcat.write_text(
            f'#!{sys.executable}\n'
            'import json\nimport os\nimport sys\nimport time\nfrom pathlib import Path\n'
            'with Path(__file__).with_suffix(".runs.jsonl").open("a") as runs:\n'
            '    runs.write(json.dumps({"pid": os.getpid(), "input": sys.argv[3]}) + "\\n")\n'
            'time.sleep(8)\n'
        )
        hashcat.chmod(0o755)
        cracker.hashcat_path = str(hashcat)

        def capture(bssids, channel, on_verified=None, **kwargs):
            saved_hashes.update(self.write_group_capture(cracker, bssids))
            if on_verified is not None:
                on_verified(saved_hashes)
            deadline = airjack.time.monotonic() + 2
            while airjack.time.monotonic() < deadline:
                if runs_file.exists() and runs_file.stat().st_size > 0:
                    break
                airjack.time.sleep(0.01)
            self.assertTrue(runs_file.exists(), 'Guessing was not active before interruption')
            raise KeyboardInterrupt

        with patch.object(cracker, 'capture_networks', side_effect=capture), \
                patch.object(cracker, '_convert_captures', return_value=saved_hashes):
            with self.assertRaises(KeyboardInterrupt):
                cracker.run_batch()
        runs = [json.loads(line) for line in runs_file.read_text().splitlines()]
        self.assertEqual(len(runs), 1)
        with self.assertRaises(ProcessLookupError):
            os.kill(runs[0]['pid'], 0)
        for row in self.summary()['results']:
            self.assertEqual(row['status'], 'captured')
            self.assertEqual(row['guess_status'], 'interrupted')
            self.assertTrue(Path(row['hashcat_file']).exists())
            self.assertTrue(Path(row['capture_file']).exists())

    def test_batch_hashcat_requests_periodic_console_status(self):
        wordlist = Path(self.directory.name) / 'wordlist.txt'
        wordlist.write_text('12345678\n')
        cracker = self.cracker(['--batch', '-m', '1', '-w', str(wordlist)])
        cracker.batch_directory = self.directory.name
        cracker.hashcat_file = str(Path(self.directory.name) / 'capture.hc22000')
        Path(cracker.hashcat_file).write_text('fixture hash\n')
        hashcat = Path(self.directory.name) / 'hashcat.py'
        hashcat.write_text(
            f'#!{sys.executable}\n'
            'import json\nimport sys\nfrom pathlib import Path\n'
            'Path(__file__).with_suffix(".args.json").write_text(json.dumps(sys.argv[1:]))\n'
            'sys.exit(1)\n'
        )
        hashcat.chmod(0o755)
        cracker.hashcat_path = str(hashcat)
        self.assertTrue(cracker.crack_capture())
        command = json.loads(hashcat.with_suffix('.args.json').read_text())
        self.assertIn('--status', command)
        self.assertEqual(command[command.index('--status-timer') + 1], '10')
        self.assertIn(cracker.hashcat_file, command)
        self.assertEqual(cracker.last_hashcat_returncode, 1)

    def test_ctrl_c_after_capture_waits_until_the_guessing_process_stops(self):
        wordlist = Path(self.directory.name) / 'wordlist.txt'
        wordlist.write_text('12345678\n')
        cracker = self.cracker(['--batch', '-m', '1', '-w', str(wordlist),
                                '--output-dir', self.directory.name])
        cracker.networks = [self.network(FIRST_AP)]
        hashcat = Path(self.directory.name) / 'hashcat.py'
        pid_file = hashcat.with_suffix('.pid')
        hashcat.write_text(
            f'#!{sys.executable}\n'
            'import os\nimport time\nfrom pathlib import Path\n'
            'Path(__file__).with_suffix(".pid").write_text(str(os.getpid()))\n'
            'time.sleep(8)\n'
        )
        hashcat.chmod(0o755)
        cracker.hashcat_path = str(hashcat)
        interrupt = threading.Timer(0.1, os.kill, args=(os.getpid(), signal.SIGINT))

        def capture(bssids, channel, on_verified=None, **kwargs):
            hashes = self.write_group_capture(cracker, bssids)
            on_verified(hashes)
            deadline = airjack.time.monotonic() + 2
            while airjack.time.monotonic() < deadline:
                if pid_file.exists() and pid_file.stat().st_size > 0:
                    interrupt.start()
                    return hashes
                airjack.time.sleep(0.01)
            self.fail('Hashcat did not start')

        try:
            with patch.object(cracker, 'capture_networks', side_effect=capture):
                with self.assertRaises(KeyboardInterrupt):
                    cracker.run_batch()
            self.assertEqual(self.summary()['results'][0]['guess_status'], 'interrupted')
            with self.assertRaises(ProcessLookupError):
                os.kill(int(pid_file.read_text()), 0)
        finally:
            interrupt.cancel()

    def test_split_failure_is_reported_and_keeps_the_retry_files(self):
        wordlist = Path(self.directory.name) / 'wordlist.txt'
        wordlist.write_text('12345678\n')
        cracker = self.cracker(['--batch', '-m', '1', '-w', str(wordlist),
                                '--output-dir', self.directory.name, '--cleanup'])
        cracker.networks = [self.network(FIRST_AP)]

        def capture(bssids, channel, on_verified=None, **kwargs):
            hashes = self.write_group_capture(cracker, bssids)
            on_verified(hashes)
            return hashes

        def hashcat(command, **kwargs):
            self.assertTrue(Path(command[command.index('22000') + 1]).exists())
            cracker.last_hashcat_returncode = 1
            return True

        with patch.object(cracker, 'capture_networks', side_effect=capture), \
                patch.object(cracker, '_run_hashcat', side_effect=hashcat), \
                patch.object(cracker, '_split_channel_capture', side_effect=OSError('pcap split failed')):
            self.assertEqual(cracker.run_batch(), 1)
        result = self.summary()['results'][0]
        self.assertEqual(result['status'], 'captured')
        self.assertEqual(result['guess_status'], 'exhausted')
        self.assertEqual(result['capture_error'], 'pcap split failed')
        self.assertTrue(Path(result['channel_capture_file']).exists())
        self.assertTrue(Path(result['hashcat_file']).exists())

    def test_stopping_capture_never_signals_the_parent_process_group(self):
        process = Mock(pid=12345)

        def signal_group(group, signal):
            self.assertEqual(group, 12345, "Capture cleanup tried to signal its parent's process group")

        with patch.object(airjack.os, "getpgid", return_value=54321), \
                patch.object(airjack.os, "killpg", side_effect=signal_group):
            airjack.WiFiCracker._stop_capture_process(process)

    def test_cached_passwords_are_exported_to_the_ap_result_file(self):
        wordlist = Path(self.directory.name) / "wordlist.txt"
        wordlist.write_text("12345678\n")
        cracker = self.cracker(["--batch", "-m", "1", "-w", str(wordlist)])
        cracker.batch_directory = self.directory.name
        ap_dir = Path(self.directory.name) / "ap"
        ap_dir.mkdir()
        ap_hashes = str(ap_dir / "capture.hc22000")
        Path(ap_hashes).write_text("fixture hash\n")
        cracker.hashcat_file = str(Path(self.directory.name) / "channel.hc22000")

        def hashcat(command, **kwargs):
            if "--show" in command:
                self.assertIn(ap_hashes, command)
                potfile = command[command.index("--potfile-path") + 1]
                self.assertEqual(Path(potfile).resolve(),
                                 (Path(self.directory.name) / "hashcat.potfile").resolve())
                outfile = Path(command[command.index("--outfile") + 1])
                outfile.write_text("fixture-password\n")
            return subprocess.CompletedProcess(command, 0, "", "")

        process = Mock(returncode=0)
        process.poll.return_value = 0
        process.wait.return_value = 0
        with patch.object(airjack.subprocess, "run", side_effect=hashcat), \
                patch.object(airjack.subprocess, "Popen", return_value=process):
            self.assertTrue(cracker.crack_capture(hashcat_file=ap_hashes))
        recovered = ap_dir / "recovered.txt"
        self.assertTrue(recovered.exists(), "Cached recovery was not exported")
        self.assertEqual(recovered.read_text(), "fixture-password\n")

    def test_batch_conversion_keeps_only_the_selected_ap_hash(self):
        cracker = self.cracker(["--batch", FIRST_AP])
        cracker.capture_file = str(Path(self.directory.name) / "capture.pcap")
        cracker.hashcat_file = str(Path(self.directory.name) / "capture.hc22000")
        Path(cracker.capture_file).write_bytes(b"fixture pcap")
        target = "WPA*01*" + "0" * 32 + "*020000000001*020000000003*4c6162***\n"
        other = "WPA*01*" + "1" * 32 + "*020000000002*020000000003*4f74686572***\n"
        process = Mock()
        process.stdout = io.StringIO("")
        process.wait.return_value = 0
        process.poll.return_value = 0

        def convert(command, **kwargs):
            Path(command[command.index('-o') + 1]).write_text(target + other)
            return subprocess.CompletedProcess(command, 0, "", "")

        with patch.object(cracker.sudo_session, "ensure", return_value=True), \
                patch.object(airjack.subprocess, "Popen", return_value=process), \
                patch.object(airjack.subprocess, "run", side_effect=convert):
            self.assertTrue(cracker.capture_network(FIRST_AP, self.channel))
        self.assertEqual(Path(cracker.hashcat_file).read_text(), target)

    def test_bare_resume_uses_latest_directory_and_implies_batch(self):
        old = Path(self.directory.name) / 'old'
        latest = Path(self.directory.name) / 'latest'
        for folder, stamp in ((old, 10), (latest, 20)):
            folder.mkdir()
            report = folder / 'summary.json'
            report.write_text(json.dumps({'results': [{'bssid': FIRST_AP, 'status': 'not_found'}]}))
            os.utime(report, (stamp, stamp))
        cracker = self.cracker(['--resume', '--output-dir', self.directory.name,
                                '--capture-only', '--dry-run'])
        self.assertTrue(cracker.batch_mode)
        self.assertEqual(Path(cracker.args.resume).resolve(), latest.resolve())
        self.assertEqual(cracker.args.batch, [FIRST_AP])
        self.assertEqual(cracker.args.run_hours, 24)

    def test_partial_dictionary_recovery_is_a_hit_and_does_not_need_fallback(self):
        words = Path(self.directory.name) / 'words.txt'
        words.write_text('12345678\n')
        cracker = self.cracker(['--batch', '-m', '1', '-w', str(words)], fallback_enabled=True)
        cracker.batch_directory = self.directory.name
        hashes = Path(self.directory.name) / 'capture.hc22000'
        hashes.write_text('fixture hash')
        (Path(self.directory.name) / 'hashcat.potfile').write_text('fixture cached digest')
        def export(command, **kwargs):
            if '--show' in command:
                Path(command[command.index('--outfile') + 1]).write_text('fixture-password\n')
            return subprocess.CompletedProcess(command, 0, '', '')
        process = Mock(returncode=1)
        process.poll.return_value = 1
        process.wait.return_value = 1
        with patch.object(airjack.subprocess, 'Popen', return_value=process), \
                patch.object(airjack.subprocess, 'run', side_effect=export):
            self.assertTrue(cracker.crack_capture(hashcat_file=str(hashes)))
        self.assertEqual(cracker.last_hashcat_outcome.status, 'recovered')
        self.assertEqual(cracker.last_hashcat_returncode, 1)

    def test_default_fallback_is_numeric_8_through_10_with_300_second_slices(self):
        cracker = self.cracker(['--batch', '-m', '1', '--dry-run'], fallback_enabled=True)
        self.assertTrue(cracker.args.bruteforce_fallback)
        self.assertEqual((cracker.args.fallback_min_digits, cracker.args.fallback_max_digits,
                          cracker.args.fallback_slice), (8, 10, 300))

    def test_virtual_device_option_reaches_hashcat_with_opencl_selection(self):
        wordlist = Path(self.directory.name) / 'words.txt'
        wordlist.write_text('12345678\n')
        cracker = self.cracker(['--batch', '-m', '1', '-w', str(wordlist), '--hashcat-virtmulti', '2'])
        cracker.batch_directory = self.directory.name
        hashes = Path(self.directory.name) / 'capture.hc22000'
        hashes.write_text('fixture hash')
        executable = Path(self.directory.name) / 'fake-hashcat.py'
        executable.write_text(f'#!{sys.executable}\nimport sys,json\nfrom pathlib import Path\n'
                              'Path(__file__).with_suffix(".args.json").write_text(json.dumps(sys.argv[1:]))\n'
                              'sys.exit(1)\n')
        executable.chmod(0o755)
        cracker.hashcat_path = str(executable)
        self.assertTrue(cracker.crack_capture(hashcat_file=str(hashes)))
        command = json.loads(executable.with_suffix('.args.json').read_text())
        self.assertIn('--backend-ignore-metal', command)
        self.assertEqual(command[command.index('--backend-devices-virtmulti')+1], '2')
        self.assertEqual(command[command.index('--backend-devices-virthost')+1], '1')

    def test_cn_profile_options_and_reset_are_explicit_and_not_repeated_on_resume(self):
        args = airjack.setup_argparse().parse_args(['--batch', '--dry-run'])
        with patch.object(airjack.ConfigManager, 'load_config', return_value={}):
            default = airjack.WiFiCracker(args)
        self.addCleanup(default.sudo_session.close)
        self.assertEqual(getattr(default.args, 'candidate_profile', None), 'cn')
        words = Path(self.directory.name) / 'words.txt'
        words.write_text('12345678\n')
        cracker = self.cracker(['--batch', '-m', '1', '-w', str(words), '--candidate-profile', 'cn',
                                '--candidate-year', '2000', '--factory-profile', FIRST_AP + '=hex8-lower',
                                '--reset-offline-progress'], fallback_enabled=True)
        self.assertEqual(cracker.factory_profiles, {FIRST_AP: 'hex8-lower'})
        self.assertEqual(cracker.args.candidate_year, 2000)
        self.assertTrue(cracker.args.reset_offline_progress)
        self.assertNotIn('reset_offline_progress', cracker._batch_config())

    def test_cn_batch_dispatches_profile_stages_in_group_order(self):
        from candidate_profiles import CandidateStage
        from types import SimpleNamespace
        words = Path(self.directory.name) / 'words.txt'
        words.write_text('12345678\n')
        cracker = self.cracker(['--batch', '-m', '1', '-w', str(words), '--candidate-profile', 'cn',
                                '--output-dir', self.directory.name], fallback_enabled=True)
        cracker.networks = [self.network(FIRST_AP)]
        stages = [CandidateStage('test-' + str(n), n, str(n), ('-a', '0', str(words)), (words,), 1)
                  for n in (1, 4, 5, 6, 7, 9, 10)]
        profile = SimpleNamespace(directory=Path(self.directory.name), counts={'dictionary': 1},
                                  stages=lambda *args, **kwargs: stages)
        calls = []
        def run(command, **kwargs):
            task = kwargs['task']
            calls.append((task.stage.ordinal, kwargs.get('deadline')))
            self.assertEqual(command, task.stage.command(cracker.hashcat_path, task.result['hashcat_file']))
            cracker.last_hashcat_outcome = airjack.TaskOutcome('exhausted', 1)
            return True
        with patch.object(airjack, 'prepare_profile', return_value=profile), \
                patch.object(cracker, '_run_hashcat', side_effect=run), \
                patch.object(cracker, 'capture_networks', side_effect=lambda bssids, *a, **k:
                             self.write_group_capture(cracker, bssids)):
            self.assertEqual(cracker.run_batch(), 0)
        self.assertEqual([n for n, _ in calls], [1, 4, 5, 6, 7, 9, 10])
        self.assertTrue(all(deadline is None for n, deadline in calls if n <= 6))
        self.assertTrue(all(deadline is not None for n, deadline in calls if n >= 7))
        result = self.summary()['results'][0]
        self.assertEqual(result['offline']['profile'], 'cn-wpa-v1')
        self.assertEqual(result['fallback_status'], 'exhausted')

    def test_cn_cleanup_protects_input_until_extended_stages_finish(self):
        cracker = self.cracker(['--batch', '--candidate-profile', 'cn'])
        result = {'status': 'captured', 'guess_status': 'exhausted', 'offline': {
            'profile': 'cn-wpa-v1', 'stages': {'dictionary': {'status': 'exhausted'},
                                             'phone': {'status': 'budget_ended'}}}}
        self.assertFalse(cracker._cleanup_allowed(result, True))
        result['offline']['stages']['phone']['status'] = 'exhausted'
        self.assertTrue(cracker._cleanup_allowed(result, True))

    def test_recovery_is_announced_with_name_bssid_password_and_saved_as_a_readable_summary(self):
        words = Path(self.directory.name) / 'words.txt'
        words.write_text('FixturePass88\n')
        cracker = self.cracker(['--batch', FIRST_AP, '-m', '1', '-w', str(words),
                                '--output-dir', self.directory.name])
        cracker.networks = [self.network(FIRST_AP)]
        def recovered(command, **kwargs):
            task = kwargs['task']
            (Path(task.result['hashcat_file']).parent / 'recovered.txt').write_text('FixturePass88\n')
            cracker.last_hashcat_outcome = airjack.TaskOutcome('recovered', 0)
            return True
        with patch.object(cracker, 'capture_networks', side_effect=lambda bssids, *a, **k:
                          self.write_group_capture(cracker, bssids)), \
                patch.object(cracker, '_run_hashcat', side_effect=recovered), \
                self.assertLogs('airjack', level='INFO') as logs:
            self.assertEqual(cracker.run_batch(), 0)
        summaries = list(Path(self.directory.name).glob('*/recovered-summary.txt'))
        self.assertEqual(len(summaries), 1)
        for value in ('Lab WiFi', FIRST_AP, 'FixturePass88'):
            self.assertIn(value, summaries[0].read_text())
        self.assertTrue(any(all(value in message for value in ('Lab WiFi', FIRST_AP, 'FixturePass88'))
                            for message in logs.output))

    def test_resume_uses_local_executable_selection_and_explicit_override(self):
        run = Path(self.directory.name) / 'untrusted'
        run.mkdir()
        paths = {name: '/untrusted/' + name for name in
                 ('hashcat_path', 'airsnare_path', 'zizzania_path')}
        (run / 'state.json').write_text(json.dumps({
            'schema_version': 1, 'config': paths, 'results': [], 'progress': {}}))
        cracker = self.cracker(['--resume', str(run), '--capture-only', '--dry-run'])
        for name in paths:
            self.assertIsNone(getattr(cracker.args, name), name)
        explicit = self.cracker(['--resume', str(run), '--capture-only', '--dry-run',
                                 '--airsnare-path', '/explicit/airsnare'])
        self.assertEqual(explicit.args.airsnare_path, '/explicit/airsnare')

    def test_copied_run_cleanup_affects_copy_and_preserves_original(self):
        import shutil
        original = Path(self.directory.name) / 'original'
        folder = original / FIRST_AP.replace(':', '-')
        folder.mkdir(parents=True)
        capture = folder / 'capture.pcap'
        hashes = folder / 'capture.hc22000'
        capture.write_bytes(b'original capture')
        hashes.write_text('WPA*01*' + '0' * 32 + '*020000000001*020000000099*4c6162***\n')
        (original / 'summary.json').write_text(json.dumps({'results': [{
            'bssid': FIRST_AP, 'status': 'captured', 'ssid': 'Lab',
            'capture_file': str(capture), 'hashcat_file': str(hashes)}]}))
        copied = Path(self.directory.name) / 'copied'
        shutil.copytree(original, copied)
        cracker = self.cracker(['--resume', str(copied), '--capture-only', '--cleanup',
                                '--rounds', '1'])
        cracker.networks = []
        self.assertEqual(cracker.run_batch(), 0)
        self.assertEqual(capture.read_bytes(), b'original capture')
        self.assertTrue(hashes.exists())
        self.assertFalse((copied / folder.name / capture.name).exists())
        self.assertFalse((copied / folder.name / hashes.name).exists())

    def test_resume_reuses_hashes_and_never_overwrites_previous_round_directory(self):
        wordlist = Path(self.directory.name) / 'words.txt'
        wordlist.write_text('12345678\n')
        run = Path(self.directory.name) / 'previous'
        ap_dir = run / FIRST_AP.replace(':', '-')
        ap_dir.mkdir(parents=True)
        hashes = ap_dir / 'capture.hc22000'
        hashes.write_text('WPA*01*' + '0' * 32 + '*020000000001*020000000099*4c6162***\n')
        capture = ap_dir / 'capture.pcap'
        capture.write_bytes(b'original capture')
        old_round = run / 'channels' / 'round-0003'
        old_round.mkdir(parents=True)
        (old_round / 'keep.txt').write_text('keep')
        (run / 'state.json').write_text(json.dumps({
            'schema_version': 1, 'config': {'batch_bssids': [], 'mode': 1,
                                          'wordlist': str(wordlist)},
            'progress': {'rounds_completed': 2},
            'results': [{'bssid': FIRST_AP, 'ssid': 'Lab', 'rssi': -40,
                         'status': 'captured', 'hashcat_file': str(hashes),
                         'capture_file': str(capture)}],
        }))
        cracker = self.cracker(['--resume', str(run), '--rounds', '1'])
        cracker.networks = [self.network(SECOND_AP)]
        guesses, listened = [], []
        def listen(bssids, channel, on_verified=None, **kwargs):
            listened.extend(bssids)
            ready = self.write_group_capture(cracker, bssids)
            on_verified(ready)
            return ready
        def guess(hashcat_file=None, **kwargs):
            guesses.append(Path(hashcat_file).parent.name)
            cracker.last_hashcat_returncode = 1
            return True
        with patch.object(cracker, 'capture_networks', side_effect=listen), \
                patch.object(cracker, 'crack_capture', side_effect=guess):
            self.assertEqual(cracker.run_batch(), 0)
        self.assertEqual(listened, [SECOND_AP])
        self.assertEqual(guesses, [FIRST_AP.replace(':', '-'), SECOND_AP.replace(':', '-')])
        self.assertEqual((old_round / 'keep.txt').read_text(), 'keep')
        self.assertTrue((run / 'channels' / 'round-0004').exists())
        self.assertTrue((run / 'state.json').exists())
        self.assertEqual(len(list(Path(self.directory.name).glob('*/summary.json'))), 1)

    def test_cleanup_preserves_hashes_and_captures_when_fallback_budget_ends(self):
        wordlist = Path(self.directory.name) / 'words.txt'
        wordlist.write_text('12345678\n')
        cracker = self.cracker(['--batch', '-m', '1', '-w', str(wordlist),
                                '--output-dir', self.directory.name, '--rounds', '1',
                                '--run-hours', '0.00005', '--cleanup'], fallback_enabled=True)
        cracker.networks = [self.network(FIRST_AP)]
        def listen(bssids, channel, on_verified=None, **kwargs):
            ready = self.write_group_capture(cracker, bssids)
            on_verified(ready)
            return ready
        def guess(hashcat_file=None, **kwargs):
            airjack.time.sleep(0.3)
            cracker.last_hashcat_returncode = 1
            return True
        with patch.object(cracker, 'capture_networks', side_effect=listen), \
                patch.object(cracker, 'crack_capture', side_effect=guess):
            self.assertEqual(cracker.run_batch(), 0)
        saved = self.summary()['results'][0]
        self.assertEqual(saved['fallback_status'], 'budget_ended')
        self.assertTrue(Path(saved['hashcat_file']).is_file())
        self.assertTrue(Path(saved['capture_file']).is_file())


if __name__ == "__main__":
    unittest.main()
