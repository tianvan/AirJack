"""Deterministic, bounded candidate inputs for default and extended stages.

Large search spaces stay as native Hashcat masks/hybrids. Cached files contain
only dictionaries, short seed lists, date lists, rules and small structured sets.
"""

from dataclasses import dataclass
from datetime import date, timedelta
from functools import cached_property
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import uuid

from offline_jobs import atomic_json, file_fingerprint


PROFILE_ID = 'cn-wpa-v1'
RESOURCE = Path(__file__).resolve().parent / 'resources' / 'cn_candidates.json'
FACTORY_FORMATS = ('digits8', 'hex8-lower', 'hex8-upper', 'lower4-digits4', 'digits4-lower4')
FILE_NAMES = {
    'dictionary': 'dictionary.txt', 'seeds': 'seeds.txt',
    'digit_seeds': 'digit-seeds.txt', 'date_seeds': 'date-seeds.txt',
    'dates': 'dates.txt', 'dates8': 'dates8.txt', 'quick_rules': 'quick.rule',
    'repeated5': 'repeated5.txt', 'numeric10': 'numeric10.txt',
}


@dataclass(frozen=True)
class CandidateStage:
    id: str
    ordinal: int
    name: str
    arguments: tuple
    inputs: tuple = ()
    candidates: int = 0
    skip_reason: str = ''
    input_hashes: tuple = ()

    def __post_init__(self):
        if not re.fullmatch(r'[a-z0-9-]+', self.id) or not 1 <= self.ordinal <= 10:
            raise ValueError('Invalid candidate stage')

    @property
    def group(self):
        return 'default' if self.ordinal <= 6 else 'extended'

    @property
    def key(self):
        return self.id

    @cached_property
    def fingerprint(self):
        aliases = {str(path): f'input-{i}' for i, path in enumerate(self.inputs)}
        arguments = [aliases.get(str(arg), str(arg)) for arg in self.arguments]
        hashes = self.input_hashes or tuple(file_fingerprint(path) for path in self.inputs)
        value = json.dumps([arguments, hashes, self.skip_reason], sort_keys=True)
        return hashlib.sha256(value.encode()).hexdigest()

    def command(self, executable, hash_file):
        return [str(executable), '-m', '22000', str(hash_file)] + list(self.arguments)


class CandidateProfile:
    def __init__(self, directory, manifest):
        self.directory = Path(directory)
        self.files = {key: self.directory / name for key, name in FILE_NAMES.items()}
        self.counts = manifest['counts']
        self.hashes = manifest['hashes']
        self.year = manifest['year']

    def stages(self, bssid, factory_profiles=None, extended=True):
        stages = []

        def add(key, ordinal, name, mode, inputs=(), tail=(), candidates=0, skip=''):
            paths = tuple(self.files[item] for item in inputs)
            args = ('-a', str(mode)) + tuple(str(p) for p in paths) + tuple(tail)
            stages.append(CandidateStage(key, ordinal, name, args, paths, candidates, skip,
                                         tuple(self.hashes[item] for item in inputs)))

        def mask(key, ordinal, name, pattern, count, charset=None, skip=''):
            tail = (('-1', charset) if charset else ()) + (pattern, '--markov-disable')
            add(key, ordinal, name, 3, tail=tail, candidates=count, skip=skip)

        add('dictionary', 1, '1-3: WPA common, conwnet, RockYou', 0,
            ('dictionary',), candidates=self.counts['dictionary'])
        # Generate full candidates on the host: Hashcat 8's normal WPA rule
        # path rejects seeds shorter than eight bytes before applying rules.
        seeds, rules = self.files['seeds'], self.files['quick_rules']
        stages.append(CandidateStage('cn-quick', 4, 'Chinese quick combinations',
                                     ('-a', '0', str(seeds), '-r', str(rules), '-S'),
                                     (seeds, rules), self.counts['seeds'] * self.counts['quick_rules'],
                                     input_hashes=(self.hashes['seeds'], self.hashes['quick_rules'])))
        mask('digits-8', 5, '8-digit numbers', '?d' * 8, 10 ** 8)
        for digits in (2, 3, 4):
            suffix = '?d' * digits
            add(f'cn-suffix-{digits}', 6, f'Chinese words + {digits} digits', 6,
                ('digit_seeds',), (suffix, '--markov-disable'), self.counts['digit_seeds'] * 10 ** digits)
            path = self.files['digit_seeds']
            stages.append(CandidateStage(f'cn-prefix-{digits}', 6, f'{digits} digits + Chinese words',
                                         ('-a', '7', suffix, str(path), '--markov-disable'), (path,),
                                         self.counts['digit_seeds'] * 10 ** digits,
                                         input_hashes=(self.hashes['digit_seeds'],)))
        for key, inputs in (('cn-date-suffix', ('date_seeds', 'dates')),
                            ('cn-date-prefix', ('dates', 'date_seeds'))):
            add(key, 6, 'Chinese words and valid dates', 1, inputs,
                candidates=self.counts['date_seeds'] * self.counts['dates'])
        if not extended:
            return stages
        mask('digits-9', 7, '9-digit numbers', '?d' * 9, 10 ** 9)
        selected = (factory_profiles or {}).get(bssid.lower())
        if selected and selected not in FACTORY_FORMATS:
            raise ValueError(f'Unknown factory format: {selected}')
        if selected in (None, 'digits8'):
            reason = ('No verified factory format configured for this AP' if selected is None
                      else '8-digit factory format is already covered by default stage 5')
            add('factory', 8, 'Verified factory format', 3, skip=reason)
        else:
            patterns = {'hex8-lower': ('?h' * 8, 16 ** 8), 'hex8-upper': ('?H' * 8, 16 ** 8),
                        'lower4-digits4': ('?l' * 4 + '?d' * 4, 26 ** 4 * 10 ** 4),
                        'digits4-lower4': ('?d' * 4 + '?l' * 4, 26 ** 4 * 10 ** 4)}
            pattern, count = patterns[selected]
            mask('factory', 8, 'Verified factory format: ' + selected, pattern, count)
        # Google libphonenumber CN mobile format, blob 3136b0c2c76b4d974102d22ab018e4d97b7f50e4.
        # Independent single-mask tasks avoid relying on multi-mask restore offsets.
        for prefix in ('13', '18'):
            mask('phone-' + prefix, 9, 'CN mobile prefix ' + prefix, prefix + '?d' * 9, 10 ** 9)
        for prefix, charset in (('14', '57'), ('15', '012356789'), ('16', '2567'),
                                ('17', '01235678'), ('19', '012356789')):
            mask('phone-' + prefix, 9, 'CN mobile prefix ' + prefix,
                 prefix + '?1' + '?d' * 8, len(charset) * 10 ** 8, charset)
        mask('phone-1610', 9, 'CN mobile prefix 1610', '1610' + '?d' * 7, 10 ** 7)
        mask('phone-1740', 9, 'CN mobile prefix 1740', '1740?1' + '?d' * 6, 6 * 10 ** 6, '012345')
        add('ten-date-suffix', 10, 'Valid date + two digits', 6, ('dates8',),
            ('?d?d', '--markov-disable'), self.counts['dates8'] * 100)
        add('ten-repeat', 10, 'Five digits repeated twice', 0, ('repeated5',),
            candidates=self.counts['repeated5'])
        add('ten-fragments', 10, 'Common numeric fragments totaling ten digits', 0, ('numeric10',),
            candidates=self.counts['numeric10'])
        return stages


def _load_cached(directory, key):
    try:
        manifest = json.loads((directory / 'manifest.json').read_text())
        if manifest['cache_key'] != key or manifest['profile'] != PROFILE_ID:
            return None
        for name, filename in FILE_NAMES.items():
            path = directory / filename
            if path.is_symlink() or file_fingerprint(path) != manifest['hashes'][name]:
                return None
        return CandidateProfile(directory, manifest)
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _write_lines(path, rows):
    count = 0
    with path.open('wb') as stream:
        for row in rows:
            if isinstance(row, str):
                row = row.encode('ascii')
            stream.write(row + b'\n')
            count += 1
    return count


def _words(path):
    with path.open('rb') as stream:
        for line in stream:
            yield line.rstrip(b'\r\n')


def _seed_words(resource, conwnet, limit=10000):
    seen, output = set(), []

    def add(word):
        if not re.fullmatch('[a-z]{1,32}', word):
            return
        for variant in (word, word.capitalize(), word.upper()):
            if variant not in seen and len(output) < limit:
                seen.add(variant)
                output.append(variant)

    for phrase in resource['pinyin_terms']:
        syllables = phrase.split()
        add(''.join(syllables))
        add(''.join(part[0] for part in syllables))
    if conwnet.is_file():
        for row in _words(conwnet):
            for stem in re.findall(rb'[A-Za-z]{2,32}', row):
                add(stem.decode('ascii').lower())
            if len(output) >= limit:
                break
    return output


def prepare_profile(wordlist, source_dir, cache_dir, year):
    """Build or verify a content-addressed profile; never touches a capture run."""
    if not 1900 <= int(year) <= 2100:
        raise ValueError('Candidate year must be between 1900 and 2100')
    year = int(year)
    wordlist, source_dir, cache_dir = (Path(p).expanduser().resolve()
                                     for p in (wordlist, source_dir, cache_dir))
    conwnet = source_dir / 'conwnet-wpa.txt'
    small = [source_dir / ('probable-v2-wpa-top' + size + '.txt') for size in ('62', '447', '4800')]
    builtin = wordlist == source_dir / 'wpa-dictionary.txt'
    source_paths = list(dict.fromkeys([wordlist, RESOURCE, Path(__file__).resolve()]
                                    + ([conwnet] if conwnet.is_file() else [])
                                    + [p for p in small if builtin and p.is_file()]))
    source_hashes = {str(p): file_fingerprint(p) for p in source_paths}
    key = hashlib.sha256(json.dumps([PROFILE_ID, year, builtin, source_hashes], sort_keys=True).encode()).hexdigest()
    directory = cache_dir / key
    cached = _load_cached(directory, key)
    if cached is not None:
        return cached
    cache_dir.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix='building-', dir=cache_dir))
    try:
        resource = json.loads(RESOURCE.read_text())
        files = {name: temporary / filename for name, filename in FILE_NAMES.items()}
        counts = {}
        head, seen = [], set()
        if builtin:
            if conwnet.is_file():
                for index, word in enumerate(_words(conwnet)):
                    if index >= 2493:
                        break
                    if word not in seen:
                        seen.add(word)
                        head.append(word)
            for path in small:
                if path.is_file():
                    for word in _words(path):
                        if word not in seen:
                            seen.add(word)
                            head.append(word)

        def ordered_words():
            yield from head
            for word in _words(wordlist):
                if word not in seen:
                    yield word

        counts['dictionary'] = _write_lines(files['dictionary'], ordered_words())
        seeds = _seed_words(resource, conwnet)
        counts['seeds'] = _write_lines(files['seeds'], seeds)
        fragments = list(dict.fromkeys(resource['numeric_fragments']))
        suffixes = list(dict.fromkeys([''] + fragments + [str(y) for y in range(1970, year + 1)]))
        rules = []
        for suffix in suffixes:
            for symbol in ('', '!', '@', '.'):
                rules.append(''.join('$' + char for char in suffix + symbol) or ':')
        for prefix in fragments[:32]:
            rules.append(''.join('^' + char for char in reversed(prefix)))
        rules = list(dict.fromkeys(rules))[:10_000_000 // len(seeds)]
        counts['quick_rules'] = _write_lines(files['quick_rules'], rules)
        dates8, dates6, seen6 = [], [], set()
        day, end = date(1900, 1, 1), date(year, 12, 31)
        while day <= end:
            dates8.append(f'{day.year:04d}{day.month:02d}{day.day:02d}')
            short = f'{day.year % 100:02d}{day.month:02d}{day.day:02d}'
            if short not in seen6:
                seen6.add(short)
                dates6.append(short)
            day += timedelta(days=1)
        counts['dates8'] = _write_lines(files['dates8'], dates8)
        counts['dates'] = _write_lines(files['dates'], dates8 + dates6)
        digit_seeds = seeds[:1500]
        counts['digit_seeds'] = _write_lines(files['digit_seeds'], digit_seeds)
        numeric_derivations = len(digit_seeds) * 2 * (100 + 1000 + 10000)
        date_limit = min(400, (100_000_000 - numeric_derivations) // (2 * counts['dates']))
        counts['date_seeds'] = _write_lines(files['date_seeds'], seeds[:date_limit])
        counts['repeated5'] = _write_lines(files['repeated5'], (f'{n:05d}' * 2 for n in range(100000)))
        numeric10 = set()
        for left in fragments:
            for right in fragments:
                if len(left) + len(right) == 10:
                    numeric10.add(left + right)
                elif len(left) + len(right) < 10:
                    for last in fragments:
                        if len(left) + len(right) + len(last) == 10:
                            numeric10.add(left + right + last)
        # The other structured tasks already cover repeated halves and date+tail.
        date_set = set(dates8)
        numeric10 = sorted(word for word in numeric10
                           if word[:5] != word[5:] and word[:8] not in date_set)
        counts['numeric10'] = _write_lines(files['numeric10'], numeric10)
        manifest = {'profile': PROFILE_ID, 'cache_key': key, 'year': year,
                    'counts': counts, 'sources': source_hashes,
                    'hashes': {name: file_fingerprint(path) for name, path in files.items()},
                    'seed_provenance': resource['provenance']}
        if any(file_fingerprint(Path(path)) != digest for path, digest in source_hashes.items()):
            raise RuntimeError('Candidate sources changed while preparing the profile; retry')
        atomic_json(temporary / 'manifest.json', manifest, backup=False)
        if directory.exists() or directory.is_symlink():
            os.replace(directory, cache_dir / (key + '.invalid-' + uuid.uuid4().hex[:8]))
        os.replace(temporary, directory)
        return CandidateProfile(directory, manifest)
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)
