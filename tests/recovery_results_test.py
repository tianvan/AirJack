import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

reports = None
if importlib.util.find_spec('recovery_results'):
    import recovery_results as reports


class RecoveryResultsTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(reports, 'Recovery report support is missing')
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.ap = self.root / '02-00-00-00-00-01'
        self.ap.mkdir()
        self.result = {'bssid': '02:00:00:00:00:01', 'ssid': 'Lab Wi-Fi',
                       'guess_status': 'recovered',
                       'hashcat_file': str(self.ap / 'capture.hc22000')}

    def test_report_maps_passwords_to_the_ap_and_preserves_spaces_and_hex_bytes(self):
        (self.ap / 'recovered.txt').write_bytes(
            b'  LabPass88  \n$HEX[4c6162436166653838]\n$HEX[4c6162436166653838]\n')
        pending = dict(self.result, bssid='02:00:00:00:00:02',
                       ssid='Unrecovered network', guess_status='queued')
        records = reports.read_recoveries(self.root, [self.result, pending])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]['passwords'], ['  LabPass88  ', 'LabCafe88'])
        output = reports.format_recoveries(self.root, records)
        for value in ('Lab Wi-Fi', '02:00:00:00:00:01', '"  LabPass88  "', 'LabCafe88'):
            self.assertIn(value, output)
        self.assertNotIn('Unrecovered network', output)

    def test_control_characters_are_escaped_and_missing_files_remain_visible(self):
        self.result['ssid'] = 'Lab\x1b[2J\nWi-Fi'
        output = reports.format_recoveries(
            self.root, reports.read_recoveries(self.root, [self.result]))
        self.assertIn('02:00:00:00:00:01', output)
        self.assertIn('unavailable', output.lower())
        self.assertIn('\\u001b', output)
        self.assertNotIn('\x1b', output)

    def test_password_paths_cannot_escape_the_run(self):
        outside = self.root.parent / (self.root.name + '-outside.txt')
        outside.write_text('DoNotReadThisPassword\n')
        self.addCleanup(outside.unlink)
        (self.ap / 'recovered.txt').symlink_to(outside)
        output = reports.format_recoveries(
            self.root, reports.read_recoveries(self.root, [self.result]))
        self.assertNotIn('DoNotReadThisPassword', output)
        self.assertIn('unavailable', output.lower())

    def test_readable_summary_is_private_and_replaced_without_partial_content(self):
        destination = reports.write_recovery_summary(self.root, 'first result\n')
        reports.write_recovery_summary(self.root, 'replacement result\n')
        self.assertEqual(Path(destination).read_text(), 'replacement result\n')
        self.assertEqual(os.stat(destination).st_mode & 0o777, 0o600)
        self.assertFalse(list(self.root.glob('*.tmp')))


if __name__ == '__main__':
    unittest.main()
