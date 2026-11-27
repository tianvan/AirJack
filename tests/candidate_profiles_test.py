import importlib.util
from pathlib import Path
import re
import tempfile
import unittest

if importlib.util.find_spec('candidate_profiles'):
    import candidate_profiles as profiles
else:
    profiles = None


class CandidateProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name)
        cls.sources = cls.root / 'wordlists'
        cls.sources.mkdir()
        cls.words = [b'rockyou99', b'common88', b'shared88', b'zhongguo88',
                     b'wifi_only8', b' space88', b'TailCASE8']
        cls.wordlist = cls.sources / 'wpa-dictionary.txt'
        cls.wordlist.write_bytes(b'\n'.join(cls.words) + b'\n')
        (cls.sources / 'conwnet-wpa.txt').write_bytes(b'common88\nshared88\nzhongguo88\n')
        (cls.sources / 'probable-v2-wpa-top62.txt').write_bytes(b'shared88\nwifi_only8\n')
        cls.profile = None if profiles is None else profiles.prepare_profile(
            cls.wordlist, cls.sources, cls.root / 'cache', 2000)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def setUp(self):
        self.assertIsNotNone(profiles, 'Chinese candidate profile implementation is missing')

    def test_default_dictionary_reorders_without_losing_case_spaces_or_words(self):
        output = self.profile.files['dictionary'].read_bytes().splitlines()
        self.assertEqual(output[:4], [b'common88', b'shared88', b'zhongguo88', b'wifi_only8'])
        self.assertEqual(set(output), set(self.words))
        self.assertEqual(len(output), len(self.words))
        stages = self.profile.stages('02:00:00:00:00:01', {}, False)
        self.assertEqual({s.ordinal for s in stages}, {1, 4, 5, 6})
        self.assertTrue(all(s.group == 'default' for s in stages))

    def test_short_seeds_survive_and_date_generation_checks_leap_years(self):
        self.assertIn('woaini', self.profile.files['seeds'].read_text().splitlines())
        dates = set(self.profile.files['dates8'].read_text().splitlines())
        self.assertIn('20000229', dates)
        self.assertNotIn('19000229', dates)
        self.assertNotIn('20000431', dates)
        stages = self.profile.stages('02:00:00:00:00:01')
        self.assertLessEqual(sum(s.candidates for s in stages if s.ordinal == 4), 10_000_000)
        self.assertLessEqual(sum(s.candidates for s in stages if s.ordinal == 6), 100_000_000)

    def test_quick_rules_generate_on_host_before_wpa_length_filtering(self):
        # Hashcat 8's normal WPA rule path rejected the six-byte seed woaini
        # before appending 2000. Native recovery succeeded with -S. --stdout
        # alone does not expose this rejection, so guard the execution boundary.
        stage = next(s for s in self.profile.stages('02:00:00:00:00:01')
                     if s.ordinal == 4)
        self.assertIn('-S', stage.command('/test/hashcat', '/test/known.hc22000'))

    def test_structured_ten_is_finite_and_never_uses_a_ten_digit_full_mask(self):
        stages = [s for s in self.profile.stages('02:00:00:00:00:01') if s.ordinal == 10]
        self.assertEqual(len(stages), 3)
        self.assertLess(sum(s.candidates for s in stages), 6_000_000)
        self.assertFalse(any('?d' * 10 in s.arguments for s in stages))
        repeated = self.profile.files['repeated5'].read_text().splitlines()
        self.assertEqual(len(repeated), 100_000)
        self.assertTrue(all(len(w) == 10 and w[:5] == w[5:] for w in repeated))
        self.assertIn('0000100001', repeated)
        fragments = self.profile.files['numeric10'].read_text().splitlines()
        self.assertTrue(fragments)
        self.assertTrue(all(len(w) == 10 and w.isascii() and w.isdigit() for w in fragments))

    def test_phone_parts_cover_the_published_format_without_overlap(self):
        stages = [s for s in self.profile.stages('02:00:00:00:00:01') if s.ordinal == 9]
        self.assertEqual(sum(s.candidates for s in stages), 5_216_000_000)
        patterns = []
        for stage in stages:
            args = list(stage.arguments)
            mask = next(a for a in args if '?' in a)
            charset = args[args.index('-1') + 1] if '-1' in args else ''
            pattern = re.escape(mask).replace(r'\?d', '[0-9]').replace(r'\?1', '[' + charset + ']')
            patterns.append(re.compile(pattern))
        for number in ('13000000000', '19999999999', '16100999999', '17405999999'):
            self.assertEqual(sum(bool(p.fullmatch(number)) for p in patterns), 1, number)
        for number in ('12000000000', '16110000000', '17406000000', '8613000000000'):
            self.assertFalse(any(p.fullmatch(number) for p in patterns), number)

    def test_factory_rules_require_explicit_per_ap_selection(self):
        bssid = '02:00:00:00:00:01'
        factory = lambda entries: next(s for s in entries if s.ordinal == 8)
        self.assertTrue(factory(self.profile.stages(bssid)).skip_reason)
        selected = factory(self.profile.stages(bssid, {bssid: 'hex8-lower'}))
        self.assertFalse(selected.skip_reason)
        self.assertEqual(selected.candidates, 16 ** 8)
        self.assertTrue(factory(self.profile.stages(bssid, {bssid: 'digits8'})).skip_reason)
        with self.assertRaises(ValueError):
            self.profile.stages(bssid, {bssid: '../../anything'})

    def test_cache_is_stable_repairs_corruption_and_keeps_old_input_snapshots(self):
        same = profiles.prepare_profile(self.wordlist, self.sources, self.root / 'cache', 2000)
        self.assertEqual(same.directory, self.profile.directory)
        original = same.files['dates8'].read_bytes()
        same.files['dates8'].write_bytes(b'corrupt\n')
        repaired = profiles.prepare_profile(self.wordlist, self.sources, self.root / 'cache', 2000)
        self.assertEqual(repaired.files['dates8'].read_bytes(), original)
        old_dictionary = self.profile.files['dictionary'].read_bytes()
        self.wordlist.write_bytes(self.wordlist.read_bytes() + b'newword88\n')
        updated = profiles.prepare_profile(self.wordlist, self.sources, self.root / 'cache', 2000)
        self.assertNotEqual(updated.directory, self.profile.directory)
        self.assertIn(b'newword88', updated.files['dictionary'].read_bytes())
        self.assertEqual(self.profile.files['dictionary'].read_bytes(), old_dictionary)


if __name__ == '__main__':
    unittest.main()
