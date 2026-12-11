"""Unit tests of scripts/lpc_check.py without a toolchain: python3 -I -B -m unittest discover -s tests"""
import contextlib
import io
import json
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'scripts'))
import lpc_check  # noqa: E402

H1 = '1' * 64
H2 = '2' * 64


def sha(data):
    import hashlib
    return hashlib.sha256(data).hexdigest()


def make_elf(symbols, data_size=16, bss_size=32):
    """Minimal ELF32 little endian with .data, .bss, .symtab, .strtab, .shstrtab; symbols = {name: value} (global)."""
    shstr = b'\0.data\0.bss\0.symtab\0.strtab\0.shstrtab\0'
    off = {n: shstr.index(n.encode() + b'\0') for n in ('.data', '.bss', '.symtab', '.strtab', '.shstrtab')}
    strtab = b'\0'
    syms = struct.pack('<IIIBBH', 0, 0, 0, 0, 0, 0)
    for name, value in symbols.items():
        syms += struct.pack('<IIIBBH', len(strtab), value, 0, 0x10, 0, 0xFFF1)  # STB_GLOBAL, SHN_ABS
        strtab += name.encode() + b'\0'
    body = b'\0' * data_size
    pos = 52
    layout = {}
    blob = b''
    for key, content in (('data', body), ('symtab', syms), ('strtab', strtab), ('shstrtab', shstr)):
        layout[key] = (pos + len(blob), len(content))
        blob += content
    shoff = 52 + len(blob)
    header = b'\x7fELF' + bytes([1, 1, 1]) + b'\0' * 9
    header += struct.pack('<HHIIIIIHHHHHH', 2, 40, 1, 0, 0, shoff, 0, 52, 0, 0, 40, 6, 5)
    sh = struct.pack('<10I', *([0] * 10))
    sh += struct.pack('<10I', off['.data'], 1, 3, 0, layout['data'][0], data_size, 0, 0, 4, 0)
    sh += struct.pack('<10I', off['.bss'], 8, 3, 0, 0, bss_size, 0, 0, 4, 0)
    sh += struct.pack('<10I', off['.symtab'], 2, 0, 0, layout['symtab'][0], layout['symtab'][1], 4, 1, 4, 16)
    sh += struct.pack('<10I', off['.strtab'], 3, 0, 0, layout['strtab'][0], layout['strtab'][1], 0, 0, 1, 0)
    sh += struct.pack('<10I', off['.shstrtab'], 3, 0, 0, layout['shstrtab'][0], layout['shstrtab'][1], 0, 0, 1, 0)
    return header + blob + sh


RAM_SYMBOLS = {'__base_RamLoc8': 0x10000000, '__top_RamLoc8': 0x10002000, '__HeapBase': 0x10000400,
               '__StackLimit': 0x10001400, '__StackTop': 0x10001FE0, '__StackSize': 0x800}


class Files(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, content, mode='w'):
        path = os.path.join(self.dir, name)
        with open(path, mode) as f:
            f.write(content)
        return path


class HashChecks(Files):
    def images(self):
        return {'Debug_a.bin': self.write('a.bin', b'A', 'wb'), 'Release_b.bin': self.write('b.bin', b'B', 'wb')}

    def test_equal(self):
        r = lpc_check.compare_set('out8', self.images(), {'Debug_a.bin': sha(b'A'), 'Release_b.bin': sha(b'B')}, 'l')
        self.assertTrue(r.passed, r.text())

    def test_one_hash_differs(self):
        r = lpc_check.compare_set('out8', self.images(), {'Debug_a.bin': sha(b'A'), 'Release_b.bin': H1}, 'l')
        self.assertFalse(r.passed)
        self.assertEqual(len(r.details), 1)
        self.assertTrue(r.details[0].startswith('DIFF Release_b.bin'))

    def test_entry_without_image(self):
        r = lpc_check.compare_set('out8', self.images(),
                                  {'Debug_a.bin': sha(b'A'), 'Release_b.bin': sha(b'B'), 'Release_c.bin': H2}, 'l')
        self.assertFalse(r.passed)
        self.assertEqual(r.details, ['MISSING Release_c.bin'])

    def test_image_without_entry(self):
        r = lpc_check.compare_set('out8', self.images(), {'Debug_a.bin': sha(b'A')}, 'l')
        self.assertFalse(r.passed)
        self.assertEqual(r.details, ['EXTRA Release_b.bin (no entry in l)'])

    def test_single_image(self):
        path = self.write('f.bin', b'F', 'wb')
        self.assertTrue(lpc_check.compare_one('ft12', 'Release_f.bin', path, {'Release_f.bin': sha(b'F'), 'x': H1}, 'l').passed)
        r = lpc_check.compare_one('ft12', 'Release_f.bin', path, {'Release_f.bin': H1}, 'l')
        self.assertFalse(r.passed)
        r = lpc_check.compare_one('ft12', 'Release_f.bin', path, {'Release_g.bin': sha(b'F')}, 'l')
        self.assertFalse(r.passed)
        self.assertIn('no entry Release_f.bin', r.details[0])
        r = lpc_check.compare_one('ft12', 'Release_f.bin', os.path.join(self.dir, 'none.bin'), {'Release_f.bin': H1}, 'l')
        self.assertFalse(r.passed)

    def test_vector_checksum(self):
        good = struct.pack('<8I', 0x10001FE0, 1, 2, 3, 4, 5, 6, (-(0x10001FE0 + 21)) & 0xFFFFFFFF)
        path = self.write('v.bin', good, 'wb')
        self.assertTrue(lpc_check.compare_one('ft12', 'k', path, {'k': sha(good)}, 'l', True).passed)
        bad = good[:28] + struct.pack('<I', 0)
        path = self.write('w.bin', bad, 'wb')
        r = lpc_check.compare_one('ft12', 'k', path, {'k': sha(bad)}, 'l', True)
        self.assertFalse(r.passed)
        self.assertIn('vector checksum', r.details[0])

    def test_hash_list(self):
        path = self.write('l.sha256', '# comment\n%s  cmake-build_arm_Debug_a.bin\n\n%s  Release_b.bin\n' % (H1, H2))
        self.assertEqual(lpc_check.read_hash_list(path), {'Debug_a.bin': H1, 'Release_b.bin': H2})
        for broken in ('%s Release_b.bin extra\n' % H1, 'nothing\n', '', '%s  a\n%s  a\n' % (H1, H2)):
            path = self.write('x.sha256', broken)
            with self.assertRaises(lpc_check.CheckError):
                lpc_check.read_hash_list(path)


class RamChecks(Files):
    def values(self):
        return {'data': 116, 'bss': 748, 'noinit': 0, 'ram_start': 1, 'ram_end': 9, 'heap_base': 3, 'stack_limit': 7,
                'stack_top': 8, 'stack_size': 1, 'static': 2, 'app_heap': 4}

    def test_equal(self):
        r = lpc_check.compare_ram([('Release/a', self.values())], [], {'Release/a': self.values()}, 'r')
        self.assertTrue(r.passed, r.text())

    def test_field_differs(self):
        want = self.values()
        want['bss'] = 752
        r = lpc_check.compare_ram([('Release/a', self.values())], [], {'Release/a': want}, 'r')
        self.assertFalse(r.passed)
        self.assertEqual(r.details, ['RAM DIFF Release/a bss: expected 752, actual 748, difference -4 B'])

    def test_image_without_entry(self):
        r = lpc_check.compare_ram([('Release/a', self.values())], [], {'Release/b': self.values()}, 'r')
        self.assertFalse(r.passed)
        self.assertIn('RAM NO ENTRY Release/a in r', r.details)

    def test_entry_without_image_is_a_note(self):
        r = lpc_check.compare_ram([('Release/a', self.values())], [], {'Release/a': self.values(), 'Release/b': {}}, 'r')
        self.assertTrue(r.passed)
        self.assertEqual(r.details, ['note: no image for the entry Release/b'])

    def test_not_evaluable(self):
        r = lpc_check.compare_ram([], [('Release/a', 'missing: __HeapBase')], {'Release/a': self.values()}, 'r')
        self.assertFalse(r.passed)

    def test_elf(self):
        path = self.write('a.axf', make_elf(RAM_SYMBOLS), 'wb')
        v, reason = lpc_check.ram_values(path)
        self.assertIsNone(reason)
        self.assertEqual((v['data'], v['bss'], v['static'], v['app_heap'], v['stack_size']), (16, 32, 0x400, 0x1000, 0x800))
        partial = dict(RAM_SYMBOLS)
        del partial['__HeapBase']
        path = self.write('b.axf', make_elf(partial), 'wb')
        v, reason = lpc_check.ram_values(path)
        self.assertIsNone(v)
        self.assertIn('__HeapBase', reason)
        path = self.write('c.axf', b'not an elf', 'wb')
        self.assertIsNone(lpc_check.ram_values(path)[0])

    def test_ram_baseline_format(self):
        path = self.write('r.json', json.dumps({'format': 'other', 'images': {}}))
        with self.assertRaises(lpc_check.CheckError):
            lpc_check.read_ram_baseline(path)


class CacheChecks(Files):
    def cache(self, *entries):
        gcc = os.path.join(self.dir, 'tc', 'bin', 'arm-none-eabi-gcc' + lpc_check.EXE)
        return '\n'.join(['CMAKE_C_COMPILER:FILEPATH=' + gcc] + list(entries)) + '\n'

    def check(self, text, need_repo=True, sblib_path=False):
        src = os.path.join(self.dir, 'apps', 'out8')
        lib = os.path.join(self.dir, 'lib')
        lpc_check.check_cache_text('t', text, os.path.join(self.dir, 'tc'), lib, src, need_repo, sblib_path)

    def test_repo_entry_missing(self):
        with self.assertRaises(lpc_check.CheckError):
            self.check(self.cache())
        self.check(self.cache(), need_repo=False)

    def test_repo_relative_resolved_against_source(self):
        self.check(self.cache('SB_PATH_TO_SBLIB_REPO:PATH=../../lib'))
        with self.assertRaises(lpc_check.CheckError):
            self.check(self.cache('SB_PATH_TO_SBLIB_REPO:PATH=../lib'))
        with self.assertRaises(lpc_check.CheckError):
            self.check(self.cache('SB_PATH_TO_SBLIB_REPO:PATH=../lib'), need_repo=False)

    def test_sblib_path(self):
        ok = 'SBLIB_PATH:PATH=' + os.path.join(self.dir, 'lib', 'sblib')
        self.check(self.cache(ok), need_repo=False, sblib_path=True)
        with self.assertRaises(lpc_check.CheckError):
            self.check(self.cache('SBLIB_PATH:PATH=' + os.path.join(self.dir, 'other', 'sblib')), need_repo=False, sblib_path=True)
        with self.assertRaises(lpc_check.CheckError):
            self.check(self.cache(), need_repo=False, sblib_path=True)

    def test_compiler(self):
        with self.assertRaises(lpc_check.CheckError):
            self.check('CMAKE_C_COMPILER:FILEPATH=/usr/bin/gcc\nSB_PATH_TO_SBLIB_REPO:PATH=' + os.path.join(self.dir, 'lib') + '\n')


class Pointer(Files):
    def entry(self, name):
        return {'file': name, 'date': '2026-01-01', 'reason': 'r', 'previous': None}

    def doc(self):
        return {'format': 'lpc-check-pointer/1', 'baselines': {g: self.entry(g + '.txt') for g in lpc_check.GROUPS}}

    def test_good(self):
        files = lpc_check.read_pointer(self.write('p.json', json.dumps(self.doc())))
        self.assertEqual(files['ram'], os.path.join(self.dir, 'ram.txt'))

    def test_broken(self):
        cases = {'not json': '{', 'format': None, 'group missing': None, 'path in name': None, 'no reason': None}
        doc = self.doc(); doc['format'] = 'x'; cases['format'] = json.dumps(doc)
        doc = self.doc(); del doc['baselines']['ft12']; cases['group missing'] = json.dumps(doc)
        doc = self.doc(); doc['baselines']['out8']['file'] = '../out8.txt'; cases['path in name'] = json.dumps(doc)
        doc = self.doc(); doc['baselines']['ram']['reason'] = ''; cases['no reason'] = json.dumps(doc)
        for what, text in cases.items():
            with self.subTest(what):
                with self.assertRaises(lpc_check.CheckError):
                    lpc_check.read_pointer(self.write('p.json', text))

    def test_broken_pointer_fails_the_run(self):
        pointer = self.write('p.json', '{')
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = lpc_check.main(['--apps', self.dir, '--lib', self.dir, '--arm-toolchain', self.dir, '--pointer', pointer])
        self.assertEqual(rc, 1)
        self.assertTrue(out.getvalue().rstrip().endswith('LPC_CHECK_FAILED'))
        self.assertRegex(out.getvalue(), r'(?m)^(FAIL setup: |  )pointer .* not readable')


if __name__ == '__main__':
    unittest.main()
