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


class OutCs(Files):
    """Group out-cs: hash set, optional pointer entry, first entry, cache with library, toolchain file and build folder."""

    def images(self):
        return {'Debug_out-cs-bim112_6Ch_v1.21.bin': self.write('d.bin', b'D', 'wb'),
                'Release_out-cs-bim112_Flashstart_0x3000_6Ch_v1.21.bin': self.write('f.bin', b'F', 'wb')}

    def listed(self):
        return {'Debug_out-cs-bim112_6Ch_v1.21.bin': sha(b'D'), 'Release_out-cs-bim112_Flashstart_0x3000_6Ch_v1.21.bin': sha(b'F')}

    def test_equal(self):
        r = lpc_check.compare_set('out-cs', self.images(), self.listed(), 'l')
        self.assertTrue(r.passed, r.text())
        self.assertEqual(r.text(), ['PASS out-cs: all 2 images byte-identical to l'])

    def test_differs_missing_extra(self):
        listed = self.listed()
        listed['Release_out-cs-bim112_Flashstart_0x3000_6Ch_v1.21.bin'] = H1
        r = lpc_check.compare_set('out-cs', self.images(), listed, 'l')
        self.assertFalse(r.passed)
        self.assertTrue(r.details[0].startswith('DIFF Release_out-cs-bim112_Flashstart_0x3000_6Ch_v1.21.bin expected ' + H1))
        listed = self.listed()
        listed['Release_out-cs-bim112_2Ch_v1.21.bin'] = H2
        r = lpc_check.compare_set('out-cs', self.images(), listed, 'l')
        self.assertEqual((r.passed, r.details), (False, ['MISSING Release_out-cs-bim112_2Ch_v1.21.bin']))
        listed = self.listed()
        del listed['Debug_out-cs-bim112_6Ch_v1.21.bin']
        r = lpc_check.compare_set('out-cs', self.images(), listed, 'l')
        self.assertEqual((r.passed, r.details), (False, ['EXTRA Debug_out-cs-bim112_6Ch_v1.21.bin (no entry in l)']))

    def pointer(self, out_cs=None):
        entries = {g: {'file': g + '.txt', 'date': '2026-01-01', 'reason': 'r', 'previous': 'old.txt'} for g in lpc_check.GROUPS}
        if out_cs is not None:
            entries['out-cs'] = out_cs
        return self.write('p.json', json.dumps({'format': 'lpc-check-pointer/1', 'baselines': entries}))

    def test_pointer_without_entry(self):
        files = lpc_check.read_pointer(self.pointer())
        self.assertEqual(sorted(files), sorted(lpc_check.GROUPS))
        a = lpc_check.parse_args(['--apps', 'a', '--lib', 'l', '--arm-toolchain', 't', '--pointer', self.pointer()])
        self.assertNotIn('out-cs', lpc_check.resolve_baselines(a))
        a = lpc_check.parse_args(['--apps', 'a', '--lib', 'l', '--arm-toolchain', 't', '--pointer', self.pointer(),
                                  '--baseline-out-cs', 'own.sha256'])
        self.assertEqual(lpc_check.resolve_baselines(a)['out-cs'], os.path.abspath('own.sha256'))

    def test_first_entry_without_predecessor(self):
        files = lpc_check.read_pointer(self.pointer({'file': 'cs.sha256', 'date': '2026-12-27', 'reason': 'First baseline',
                                                     'previous': None}))
        self.assertEqual(files['out-cs'], os.path.join(self.dir, 'cs.sha256'))

    def test_entry_present_is_checked(self):
        for broken in ({'file': 'cs.sha256', 'date': '2026-12-27', 'reason': 'r'}, {'file': '../cs.sha256', 'date': 'd',
                       'reason': 'r', 'previous': None}, {'file': 'cs.sha256', 'date': '', 'reason': 'r', 'previous': None}, None):
            with self.subTest(broken):
                path = self.pointer(broken) if broken is not None else self.write('p.json', json.dumps({
                    'format': 'lpc-check-pointer/1', 'baselines': dict({g: {'file': g, 'date': 'd', 'reason': 'r', 'previous': None}
                                                                          for g in lpc_check.GROUPS}, **{'out-cs': None})}))
                with self.assertRaises(lpc_check.CheckError):
                    lpc_check.read_pointer(path)

    def cache(self, lib, toolchain_file, build_dir, sblib=None, sblpc=None):
        gcc = os.path.join(self.dir, 'tc', 'bin', 'arm-none-eabi-gcc' + lpc_check.EXE)
        sblib = sblib or os.path.join(lib, 'sblib')
        sblpc = sblpc or os.path.join(lib, 'vendor', 'CMSIS_CORE_LPC11xx')
        return '\n'.join(['CMAKE_C_COMPILER:FILEPATH=' + gcc, 'SB_PATH_TO_SBLIB_REPO:PATH=' + lib,
                          'CMAKE_TOOLCHAIN_FILE:FILEPATH=' + toolchain_file, 'CMAKE_CACHEFILE_DIR:INTERNAL=' + build_dir,
                          'SBLIB_PATH:PATH=' + sblib, 'SBLPC_DIR:PATH=' + sblpc]) + '\n'

    def test_cache_wrong_library_toolchain_file_or_folder(self):
        src = os.path.join(self.dir, 'apps', 'out-cs-bim112')
        build = os.path.join(src, 'cmake-build', 'arm')
        os.makedirs(build)
        lib = os.path.join(self.dir, 'lib')
        tcf = os.path.join(lib, 'cmake', 'toolchains', 'arm-none-eabi.cmake')
        b = lpc_check.Builder(os.path.join(self.dir, 'tc'), self.dir, True)
        cache = os.path.join(build, 'CMakeCache.txt')

        def run(text):
            with open(cache, 'w') as f:
                f.write(text)
            b.check_cache('out-cs', cache, lib, src, True, True, tcf)
        run(self.cache(lib, tcf, build))
        cases = {'library': self.cache(os.path.join(self.dir, 'old-lib'), tcf, build),
                 'toolchain file': self.cache(lib, os.path.join(self.dir, 'old-lib', 'cmake', 'toolchains', 'arm-none-eabi.cmake'), build),
                 'build folder': self.cache(lib, tcf, os.path.join(self.dir, 'elsewhere')),
                 # right SB_PATH_TO_SBLIB_REPO, but SBLIB_PATH or SBLPC_DIR of an old library kept in the cache
                 'SBLIB_PATH': self.cache(lib, tcf, build, sblib=os.path.join(self.dir, 'old-lib', 'sblib')),
                 'SBLPC_DIR': self.cache(lib, tcf, build, sblpc=os.path.join(self.dir, 'old-lib', 'vendor', 'CMSIS_CORE_LPC11xx'))}
        for what, text in cases.items():
            with self.subTest(what):
                with self.assertRaisesRegex(lpc_check.CheckError, what):
                    run(text)
        with self.assertRaisesRegex(lpc_check.CheckError, 'toolchain file'):
            run(self.cache(lib, tcf, build).replace('CMAKE_TOOLCHAIN_FILE', 'X'))


class Sizes(Files):
    MAP = """Memory Configuration

Name             Origin             Length             Attributes
MFlash64         0x%08x         0x%08x         xr
RamLoc8          0x10000000         0x00002000         xrw
*default*        0x00000000         0xffffffff

Linker script and memory map
"""

    def test_flash_region_from_map(self):
        path = self.write('a.map', self.MAP % (0x3000, 0xEA00 - 0x3000))
        self.assertEqual(lpc_check.flash_region(path), (0x3000, 0xBA00))
        self.assertIsNone(lpc_check.flash_region(self.write('b.map', 'Memory Configuration\n\nLinker script and memory map\n')))
        self.assertIsNone(lpc_check.flash_region(os.path.join(self.dir, 'none.map')))

    def test_limit_from_map_not_fixed(self):
        os.makedirs(os.path.join(self.dir, 'Debug'))
        axf = os.path.join(self.dir, 'Debug', 'out8-bcu1_x_v5.12.axf')
        with open(axf, 'wb') as f:
            f.write(make_elf(RAM_SYMBOLS))
        with open(os.path.splitext(axf)[0] + '.map', 'w') as f:
            f.write(self.MAP % (0, 0xEE00))
        rows = lpc_check.size_report([axf])
        self.assertIn('| 60928 |', rows[2])
        os.remove(os.path.splitext(axf)[0] + '.map')
        self.assertIn('no flash region in the .map', lpc_check.size_report([axf])[2])

    def test_out_cs_before_out8(self):
        md = lpc_check.size_sections({'out8': ['o8'], 'out-cs': ['cs']})
        self.assertLess(md.index('cs'), md.index('o8'))
        self.assertEqual(lpc_check.size_sections({'out8': ['o8']})[0], '#### out8-bcu1 LPC1115 size (report only)')


class MainOutCs(Files):
    """main() with stubbed builds: out-cs skipped without baseline, mandatory with one."""

    def setUp(self):
        Files.setUp(self)
        self.saved = {n: getattr(lpc_check, n) for n in ('build_out8', 'build_out_cs', 'build_ft12', 'build_firmware_updater')}
        self.saved_which, self.saved_run = lpc_check.shutil.which, lpc_check.subprocess.run
        tc = os.path.join(self.dir, 'tc', 'bin')
        os.makedirs(tc)
        self.write(os.path.join('tc', 'bin', 'arm-none-eabi-gcc' + lpc_check.EXE), '')
        o8 = self.write('o8.bin', b'8', 'wb')
        cs = self.write('cs.bin', b'C', 'wb')
        ft = self.write('ft.bin', struct.pack('<8I', 0, 0, 0, 0, 0, 0, 0, 0), 'wb')
        self.calls = []
        os.makedirs(os.path.join(self.dir, 'Debug'))
        axf = self.write(os.path.join('Debug', 'o8.axf'), make_elf(RAM_SYMBOLS), 'wb')
        os.makedirs(os.path.join(self.dir, 'Release'))
        ft_elf = self.write(os.path.join('Release', 'ft12_arm'), make_elf(RAM_SYMBOLS), 'wb')
        lpc_check.build_out8 = lambda b, apps, lib, preset: ({'Debug_o8.bin': o8}, [axf])
        lpc_check.build_out_cs = lambda b, apps, lib: self.calls.append('out-cs') or ({'Debug_cs.bin': cs}, [])
        lpc_check.build_ft12 = lambda b, apps, lib, d: (ft, ft_elf)
        lpc_check.build_firmware_updater = lambda b, lib, name: ft
        lpc_check.shutil.which = lambda tool: tool

        class Done:
            stdout = 'gcc 14.2.1\n'
        lpc_check.subprocess.run = lambda *args, **kwargs: Done()
        for name, content in (('o8.sha256', '%s  Debug_o8.bin\n' % sha(b'8')), ('cs.sha256', '%s  Debug_cs.bin\n' % sha(b'C')),
                              ('ft.sha256', '%s  Release_ft12_arm.bin\n%s  Release_bootloader_arm.bin\n%s  Release_bootloaderupdater_arm.bin\n'
                               % ((sha(struct.pack('<8I', *[0] * 8)),) * 3)),
                              ('ram.json', json.dumps({'format': lpc_check.RAM_FORMAT,
                                                       'images': {'Debug/o8': lpc_check.ram_values(axf)[0],
                                                                  'Release/ft12_arm': lpc_check.ram_values(axf)[0]}}))):
            self.write(name, content)

    def tearDown(self):
        for n, f in self.saved.items():
            setattr(lpc_check, n, f)
        lpc_check.shutil.which, lpc_check.subprocess.run = self.saved_which, self.saved_run
        Files.tearDown(self)

    def run_main(self, out_cs):
        files = {'out8': 'o8.sha256', 'ft12': 'ft.sha256', 'bootloader': 'ft.sha256', 'bootloaderupdater': 'ft.sha256',
                 'ram': 'ram.json'}
        entries = {g: {'file': f, 'date': 'd', 'reason': 'r', 'previous': None} for g, f in files.items()}
        if out_cs:
            entries['out-cs'] = {'file': out_cs, 'date': 'd', 'reason': 'First baseline', 'previous': None}
        pointer = self.write('p.json', json.dumps({'format': 'lpc-check-pointer/1', 'baselines': entries}))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = lpc_check.main(['--apps', self.dir, '--lib', self.dir, '--arm-toolchain', os.path.join(self.dir, 'tc'),
                                 '--pointer', pointer, '--work-dir', os.path.join(self.dir, 'w')])
        return rc, out.getvalue().splitlines()

    def test_skipped_without_entry(self):
        rc, lines = self.run_main(None)
        self.assertIn('out-cs: skipped (no baseline)', lines)
        self.assertEqual(self.calls, [])
        self.assertTrue(any(l.startswith('baselines: ') and 'out-cs=none' in l for l in lines), lines)
        self.assertFalse(any(l.startswith(('PASS out-cs', 'FAIL out-cs')) for l in lines), lines)
        self.assertEqual((rc, lines[-1]), (0, 'LPC_CHECK_PASS'), lines)

    def test_mandatory_with_entry(self):
        rc, lines = self.run_main('cs.sha256')
        self.assertIn('PASS out-cs: all 1 images byte-identical to cs.sha256', lines)
        self.assertEqual(self.calls, ['out-cs'])
        self.write('cs.sha256', '%s  Debug_cs.bin\n' % H1)
        rc, lines = self.run_main('cs.sha256')
        self.assertTrue(any(l.startswith('FAIL out-cs: 1 differences') for l in lines), lines)
        self.assertEqual(rc, 1)
        rc, lines = self.run_main('missing.sha256')
        self.assertTrue(any(l.startswith('FAIL setup:') for l in lines), lines)
        self.assertEqual((rc, self.calls), (1, ['out-cs', 'out-cs']))


if __name__ == '__main__':
    unittest.main()
