"""LPC1115 regression check: build the LPC images and compare them with the baseline.

Usage: python3 -I -B scripts/lpc_check.py --apps <dir> --lib <dir> --arm-toolchain <dir> [options]

Builds with the Arm GNU Toolchain (<dir>/bin/arm-none-eabi-gcc), cmake and ninja from the PATH:
  out8      apps/actuators/outputs/out8-bcu1, configure preset --preset (default arm), workflow build-<preset>-all;
            all BINs below cmake-build/<preset> = the out8 list (missing, extra or different image = red)
  out-cs    apps/actuators/outputs/out-cs-bim112, preset arm with library, toolchain file and build folder given
            explicitly, workflow build-arm-all; all 12 BINs = the out-cs list (missing, extra or different image = red).
            Without a baseline (pointer without entry out-cs, no --baseline-out-cs) the group is not built and the
            output says "out-cs: skipped (no baseline)"; with a baseline it is mandatory.
  ft12      apps/misc/ft12, Ninja Multi-Config, Release; hash and LPC vector checksum 0
  bootloader, bootloaderupdater   lib/firmware_updater/<name>, preset arm, build preset release-arm; hash
  ram       .data/.bss/.noinit and the linker symbols of all out8 and out-cs ELFs and ft12 against the RAM baseline
  size      Markdown size report of out-cs and out8 (report only, no verdict); limit = flash region of the .map of each image
Baseline: the pointer baselines/aktuell.json (--pointer) names one file per image group; --baseline-<group> overrides it.
Output: one line per check (PASS/FAIL), details indented, last line LPC_CHECK_PASS or LPC_CHECK_FAILED.
Exit code: 0 pass, 1 failed, 2 wrong call. --summary <file> appends Markdown (for $GITHUB_STEP_SUMMARY),
--size-report <file> writes the size report, --write-hashes <file> writes the hashes of all built images.
Only the standard library; Linux and Windows.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import time

POINTER_FORMAT = 'lpc-check-pointer/1'
RAM_FORMAT = 'lpc-ram-baseline/1'
GROUPS = ('out8', 'ft12', 'bootloader', 'bootloaderupdater', 'ram')
# Groups that a pointer may leave out (older pointers stay readable); with an entry or --baseline-<group> they are mandatory
OPTIONAL_GROUPS = ('out-cs',)
ALL_GROUPS = GROUPS + OPTIONAL_GROUPS
HASH_LINE = re.compile(r'^([0-9a-f]{64})\s+(\S+)$')
MAP_REGION = re.compile(r'^(\S+)\s+0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)(?:\s+(\S+))?\s*$')
SECTIONS = (('data', '.data'), ('bss', '.bss'), ('noinit', '.noinit'))
SYMBOLS = (('ram_start', '__base_RamLoc8'), ('ram_end', '__top_RamLoc8'), ('heap_base', '__HeapBase'),
           ('stack_limit', '__StackLimit'), ('stack_top', '__StackTop'), ('stack_size', '__StackSize'))
SYMBOL_NAMES = tuple(name for _, name in SYMBOLS)
RAM_FIELDS = ('data', 'bss', 'noinit', 'ram_start', 'ram_end', 'heap_base', 'stack_limit', 'stack_top', 'stack_size',
              'static', 'app_heap')
HEX_FIELDS = ('ram_start', 'ram_end', 'heap_base', 'stack_limit', 'stack_top', 'stack_size')
EXE = '.exe' if os.name == 'nt' else ''


class CheckError(Exception):
    """A check cannot run (broken baseline, failed build); the message is the reason."""


class Result:
    """Outcome of one check: name, passed, one summary line, detail lines."""

    def __init__(self, name, passed, line, details=()):
        self.name, self.passed, self.line, self.details = name, passed, line, list(details)

    def text(self):
        out = ['%s %s: %s' % ('PASS' if self.passed else 'FAIL', self.name, self.line)]
        out += ['  ' + d for d in self.details]
        return out


class Skipped(Result):
    """An optional group without baseline: no verdict of its own, but a visible line "<group>: skipped (no baseline)"."""

    def __init__(self, name):
        Result.__init__(self, name, True, 'skipped (no baseline)')

    def text(self):
        return ['%s: %s' % (self.name, self.line)]


# ---------------------------------------------------------------- baseline files

def read_pointer(path):
    """Pointer file -> {group: absolute path of the baseline file}; a group of OPTIONAL_GROUPS without entry is left out.
    Raises CheckError if it is not usable."""
    try:
        with open(path, encoding='utf-8') as f:
            doc = json.load(f)
    except (OSError, ValueError) as e:
        raise CheckError('pointer %s not readable: %s' % (path, e))
    if not isinstance(doc, dict) or doc.get('format') != POINTER_FORMAT:
        raise CheckError('pointer %s: format is not %s' % (path, POINTER_FORMAT))
    entries = doc.get('baselines')
    if not isinstance(entries, dict):
        raise CheckError('pointer %s: no object "baselines"' % path)
    base = os.path.dirname(os.path.abspath(path))
    files = {}
    for group in ALL_GROUPS:
        if group in OPTIONAL_GROUPS and group not in entries:
            continue
        entry = entries.get(group)
        name = entry.get('file') if isinstance(entry, dict) else None
        if not isinstance(name, str) or not name or os.path.basename(name) != name:
            raise CheckError('pointer %s: %s has no plain file name' % (path, group))
        for key in ('date', 'reason'):
            if not isinstance(entry.get(key), str) or not entry.get(key):
                raise CheckError('pointer %s: %s has no %s' % (path, group, key))
        if 'previous' not in entry:
            raise CheckError('pointer %s: %s has no previous' % (path, group))
        files[group] = os.path.join(base, name)
    return files


def read_hash_list(path):
    """Hash list (<sha256>  <name> per line, # comments) -> {name: hash}. A name without a cmake-build_<preset>_ prefix."""
    try:
        with open(path, encoding='utf-8') as f:
            lines = f.read().splitlines()
    except OSError as e:
        raise CheckError('baseline %s not readable: %s' % (path, e))
    out = {}
    for n, line in enumerate(lines, 1):
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        m = HASH_LINE.match(line.strip())
        if not m:
            raise CheckError('baseline %s line %d is not "<sha256>  <name>"' % (os.path.basename(path), n))
        name = re.sub(r'^cmake-build_[^_]+_', '', m.group(2))
        if name in out:
            raise CheckError('baseline %s: %s twice' % (os.path.basename(path), name))
        out[name] = m.group(1)
    if not out:
        raise CheckError('baseline %s has no hash' % os.path.basename(path))
    return out


def read_ram_baseline(path):
    try:
        with open(path, encoding='utf-8') as f:
            doc = json.load(f)
    except (OSError, ValueError) as e:
        raise CheckError('RAM baseline %s not readable: %s' % (path, e))
    if not isinstance(doc, dict) or doc.get('format') != RAM_FORMAT or not isinstance(doc.get('images'), dict):
        raise CheckError('RAM baseline %s: format is not %s with "images"' % (os.path.basename(path), RAM_FORMAT))
    return doc['images']


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 16), b''):
            h.update(chunk)
    return h.hexdigest()


def vector_sum(path):
    """LPC vector checksum: sum of the first 8 words modulo 2^32 (the boot ROM expects 0)."""
    with open(path, 'rb') as f:
        data = f.read(32)
    if len(data) < 32:
        raise CheckError('%s is shorter than the vector table' % os.path.basename(path))
    return sum(struct.unpack('<8I', data)) & 0xFFFFFFFF


# ---------------------------------------------------------------- comparisons (no toolchain)

def compare_set(name, images, baseline, baseline_name):
    """All images of a group against its list: names equal, hashes equal. images = {name: path}."""
    details = []
    for key in sorted(baseline):
        if key not in images:
            details.append('MISSING %s' % key)
        elif sha256(images[key]) != baseline[key]:
            details.append('DIFF %s expected %s actual %s' % (key, baseline[key], sha256(images[key])))
    for key in sorted(images):
        if key not in baseline:
            details.append('EXTRA %s (no entry in %s)' % (key, baseline_name))
    if details:
        return Result(name, False, '%d differences against %s (%d built, %d listed)' % (
            len(details), baseline_name, len(images), len(baseline)), details)
    return Result(name, True, 'all %d images byte-identical to %s' % (len(images), baseline_name))


def compare_one(name, key, path, baseline, baseline_name, need_vector_zero=False):
    """One image against its entry; other lines of the list are not checked."""
    if not os.path.isfile(path):
        return Result(name, False, 'image %s not built' % key)
    details = []
    if need_vector_zero:
        s = vector_sum(path)
        if s != 0:
            details.append('vector checksum 0x%08x, expected 0' % s)
    if key not in baseline:
        details.append('no entry %s in %s' % (key, baseline_name))
    else:
        actual = sha256(path)
        if actual != baseline[key]:
            details.append('DIFF %s expected %s actual %s' % (key, baseline[key], actual))
    if details:
        return Result(name, False, '%d differences against %s' % (len(details), baseline_name), details)
    extra = ', vector checksum 0' if need_vector_zero else ''
    return Result(name, True, '%s byte-identical to %s%s' % (key, baseline_name, extra))


def show(field, value):
    if value is None:
        return '-'
    if field == 'stack_size':
        return '0x%X' % value
    if field in HEX_FIELDS:
        return '0x%08X' % value
    return str(value)


def compare_ram(results, unevaluable, baseline, baseline_name):
    """results = [(key, values)], unevaluable = [(key, reason)]. Field difference, image without entry, image not
    evaluable = red; entry without image = note."""
    details = ['RAM %s: not evaluable (%s)' % (k, r) for k, r in unevaluable]
    notes = []
    for key, v in results:
        want = baseline.get(key)
        if not isinstance(want, dict):
            details.append('RAM NO ENTRY %s in %s' % (key, baseline_name))
            continue
        for field in RAM_FIELDS:
            soll, ist = want.get(field), v.get(field)
            if soll == ist:
                continue
            diff = ''
            if isinstance(soll, int) and isinstance(ist, int):
                diff = ', difference %+d B' % (ist - soll)
            details.append('RAM DIFF %s %s: expected %s, actual %s%s' % (key, field, show(field, soll), show(field, ist), diff))
    built = set(k for k, _ in results) | set(k for k, _ in unevaluable)
    for key in sorted(baseline):
        if key not in built:
            notes.append('note: no image for the entry %s' % key)
    if not results and not unevaluable:
        details.append('no image evaluated')
    if details:
        return Result('ram', False, '%d differences against %s' % (len(details), baseline_name), details + notes)
    return Result('ram', True, 'all %d images equal to %s' % (len(results), baseline_name), notes)


# ---------------------------------------------------------------- ELF reading (RAM split, sizes)

class ElfError(Exception):
    pass


def read_elf(path):
    """ELF32 little endian -> (section sizes by name, {symbol: [(value, global)]} of SYMBOLS or None without .symtab)."""
    with open(path, 'rb') as f:
        data = f.read()
    if data[:4] != b'\x7fELF' or len(data) < 52:
        raise ElfError('not an ELF file')
    if data[4] != 1 or data[5] != 1:
        raise ElfError('not ELF32 little endian')
    shoff, = struct.unpack_from('<I', data, 32)
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', data, 46)
    if shoff == 0 or shnum == 0 or shentsize < 40 or shoff + shnum * shentsize > len(data):
        raise ElfError('no section table')
    if shstrndx >= shnum:
        raise ElfError('e_shstrndx outside the section table')
    shdrs = [struct.unpack_from('<10I', data, shoff + i * shentsize) for i in range(shnum)]

    def strtab(index, offset):
        if index >= shnum:
            raise ElfError('string table %d outside the section table' % index)
        h = shdrs[index]
        start, size = h[4], h[5]
        if h[1] == 8 or start + size > len(data):
            raise ElfError('string table %d outside the file' % index)
        end = data.find(b'\0', start + offset, start + size)
        if offset >= size or end < 0:
            raise ElfError('name at %d outside the string table %d' % (offset, index))
        return data[start + offset:end].decode('ascii', 'replace')

    sections = {}
    for h in shdrs:
        sections[strtab(shstrndx, h[0])] = h[5]
    symbols = None
    for h in shdrs:
        if h[1] != 2:  # SHT_SYMTAB
            continue
        symbols = symbols or {}
        entsize = h[9] or 16
        if entsize < 16 or h[4] + h[5] > len(data):
            raise ElfError('.symtab outside the file')
        for i in range(1, h[5] // entsize):
            name, value, _size, info, _other, shndx = struct.unpack_from('<IIIBBH', data, h[4] + i * entsize)
            if name == 0 or shndx == 0:
                continue
            symbol = strtab(h[6], name)
            if symbol in SYMBOL_NAMES:
                symbols.setdefault(symbol, []).append((value, info >> 4 == 1))
    return sections, symbols


def read_map(path):
    """Linker map -> (sizes of .data/.bss/.noinit as lists, symbols of SYMBOLS as [(value, True)])."""
    sections, symbols, pending = {}, {}, None
    wanted = set(name for _, name in SECTIONS)
    with open(path, encoding='utf-8', errors='replace') as f:
        for line in f:
            m = re.match(r'^(\.[\w.]+)(?:\s+0x[0-9a-fA-F]+\s+0x([0-9a-fA-F]+))?(?:\s|$)', line)
            if m:
                pending = None
                if m.group(1) in wanted:
                    if m.group(2) is None:
                        pending = m.group(1)
                    else:
                        sections.setdefault(m.group(1), []).append(int(m.group(2), 16))
                continue
            if pending:
                m = re.match(r'^\s+0x[0-9a-fA-F]+\s+0x([0-9a-fA-F]+)(?:\s|$)', line)
                if m:
                    sections.setdefault(pending, []).append(int(m.group(1), 16))
                pending = None
            m = re.match(r'^\s+0x([0-9a-fA-F]+)\s+([A-Za-z_][A-Za-z0-9_]*) = ', line)
            if m and m.group(2) in SYMBOL_NAMES:
                symbols.setdefault(m.group(2), []).append((int(m.group(1), 16), True))
    return sections, symbols


def ram_values(path):
    """(values, None) or (None, reason). Symbols from the ELF, or from <name>.map next to it if the ELF has no .symtab."""
    try:
        sections, symbols = read_elf(path)
    except (OSError, ElfError) as e:
        return None, str(e)
    except Exception as e:  # any other reading error concerns only this image
        return None, '%s: %s' % (type(e).__name__, e)
    if symbols is None:
        map_file = os.path.splitext(path)[0] + '.map'
        if not os.path.isfile(map_file):
            return None, 'no symbol table and no %s' % os.path.basename(map_file)
        map_sections, symbols = read_map(map_file)
        for name in ('.data', '.bss'):
            sizes = map_sections.get(name, [])
            if len(sizes) != 1 or sections.get(name) != sizes[0]:
                return None, 'map does not match the ELF (%s)' % name
    missing = [s for s in SYMBOL_NAMES if s not in symbols]
    if missing:
        return None, 'missing: ' + ', '.join(missing)
    for name in SYMBOL_NAMES:
        entries = symbols[name]
        if len(set(v for v, _ in entries)) > 1 or not any(g for _, g in entries):
            return None, 'ambiguous: ' + name
    v = {}
    for field, name in SECTIONS:
        v[field] = sections.get(name)
    for field, name in SYMBOLS:
        v[field] = symbols[name][0][0]
    v['static'] = v['heap_base'] - v['ram_start']
    v['app_heap'] = v['stack_limit'] - v['heap_base']
    return v, None


def flash_region(map_file):
    """(origin, length) of the flash region the linker used: first executable, not writable region of "Memory
    Configuration" in the linker map; None without map or region."""
    try:
        with open(map_file, encoding='utf-8', errors='replace') as f:
            lines = f.read().splitlines()
    except OSError:
        return None
    if 'Memory Configuration' not in lines:
        return None
    for line in lines[lines.index('Memory Configuration') + 1:]:
        if line.startswith('Linker script and memory map'):
            break
        m = MAP_REGION.match(line.strip())
        if not m or m.group(1) == 'Name' or m.group(1).startswith('*'):
            continue
        attributes = (m.group(4) or '').lower()
        if 'x' in attributes and 'w' not in attributes:
            return int(m.group(2), 16), int(m.group(3), 16)
    return None


def size_report(axfs):
    """Markdown size report of LPC ELFs: sections, flash used against the limit, vector checksum (report only).
    Limit = length of the flash region in the .map next to the ELF (what the linker used), not a fixed address."""
    rows = ['| Config | Variant | .text | .data | .bss | Flash used | Limit | % | Vector checksum |',
            '|---|---|---:|---:|---:|---:|---:|---:|---|']
    for axf in axfs:
        try:
            sec, _ = read_elf(axf)
        except (OSError, ElfError) as e:
            rows.append('| %s | %s | not readable: %s | | | | | | |' % (os.path.basename(os.path.dirname(axf)), os.path.basename(axf), e))
            continue
        name = os.path.splitext(os.path.basename(axf))[0]
        region = flash_region(os.path.splitext(axf)[0] + '.map')
        if region is None:
            rows.append('| %s | %s | no flash region in the .map | | | | | | |' % (os.path.basename(os.path.dirname(axf)), name))
            continue
        limit = region[1]
        text, dat, bss = sec.get('.text', 0), sec.get('.data', 0), sec.get('.bss', 0)
        binf = os.path.splitext(axf)[0] + '.bin'
        vec = '-'
        if os.path.isfile(binf):
            vec = 'ok' if vector_sum(binf) == 0 else 'wrong'
        rows.append('| %s | %s | %d | %d | %d | %d | %d | %.1f | %s |' % (
            os.path.basename(os.path.dirname(axf)), re.sub(r'_v[0-9.]+$', '', name), text, dat, bss, text + dat, limit,
            100.0 * (text + dat) / limit, vec))
    return rows


# ---------------------------------------------------------------- builds

class Builder:
    def __init__(self, toolchain, log_dir, quiet):
        self.toolchain = toolchain
        self.log_dir = log_dir
        self.quiet = quiet
        self.toolchain_file = None
        env = dict(os.environ)
        env['ARM_TOOLCHAIN_PATH'] = toolchain.replace('\\', '/')
        env.pop('MCUXPRESSO_TOOLCHAIN_PATH', None)  # no silent fallback to another toolchain
        self.env = env

    def run(self, name, cwd, args):
        """cmake <args> in cwd, output to <log_dir>/<name>.log; raises CheckError with the log tail."""
        log = os.path.join(self.log_dir, name + '.log')
        with open(log, 'w', encoding='utf-8', errors='replace') as f:
            rc = subprocess.call(['cmake'] + args, cwd=cwd, env=self.env, stdout=f, stderr=subprocess.STDOUT)
        if rc != 0:
            with open(log, encoding='utf-8', errors='replace') as f:
                tail = f.read().splitlines()[-15:]
            raise CheckError('%s failed (exit %d), log %s:\n%s' % (name, rc, log, '\n'.join(tail)))

    def check_cache(self, name, cache, lib, src, need_repo, sblib_path=False, toolchain_file=None):
        """The build must use the given toolchain and library (CMakeCache.txt), see check_cache_text. With toolchain_file
        also the toolchain file, the build folder (the folder of CMakeCache.txt) and SBLPC_DIR, see check_cache_build."""
        try:
            with open(cache, encoding='utf-8', errors='replace') as f:
                text = f.read()
        except OSError as e:
            raise CheckError('%s: %s' % (name, e))
        check_cache_text(name, text, self.toolchain, lib, src, need_repo, sblib_path)
        if toolchain_file:
            check_cache_build(name, text, toolchain_file, os.path.dirname(cache), src, lib)


def cache_path(text, variable, src):
    """Value of a path entry of CMakeCache.txt, a relative one resolved against the source folder src; None without the entry."""
    m = re.search(r'^%s:[A-Z]+=(.*)$' % re.escape(variable), text, re.M)
    if not m or not m.group(1).strip():
        return None
    value = m.group(1).strip()
    if not os.path.isabs(value):
        value = os.path.join(src, value)
    return os.path.normpath(value)


def check_cache_text(name, text, toolchain, lib, src, need_repo, sblib_path=False):
    """Compiler = <toolchain>/bin/arm-none-eabi-gcc; SB_PATH_TO_SBLIB_REPO = lib (missing: error if need_repo, else not checked);
    with sblib_path also SBLIB_PATH = <lib>/sblib. Raises CheckError."""
    m = re.search(r'^CMAKE_C_COMPILER:[A-Z]+=(.+)$', text, re.M)
    want = os.path.join(toolchain, 'bin', 'arm-none-eabi-gcc' + EXE)
    if not m or not same_file(m.group(1).strip(), want):
        raise CheckError('%s: compiler %s, expected %s' % (name, m.group(1).strip() if m else '-', want))
    repo = cache_path(text, 'SB_PATH_TO_SBLIB_REPO', src)
    if repo is None and need_repo:
        raise CheckError('%s: no SB_PATH_TO_SBLIB_REPO in CMakeCache.txt, expected %s' % (name, lib))
    if repo is not None and not same_file(repo, lib):
        raise CheckError('%s: library %s, expected %s' % (name, repo, lib))
    if sblib_path:
        path = cache_path(text, 'SBLIB_PATH', src)
        if path is None or not same_file(path, os.path.join(lib, 'sblib')):
            raise CheckError('%s: SBLIB_PATH %s, expected %s' % (name, path or '-', os.path.join(lib, 'sblib')))


def check_cache_build(name, text, toolchain_file, build_dir, src, lib):
    """CMAKE_TOOLCHAIN_FILE = toolchain_file, CMAKE_CACHEFILE_DIR = build_dir (a cache copied from or written for another
    folder is refused) and SBLPC_DIR = <lib>/vendor/CMSIS_CORE_LPC11xx (sblib_repo.cmake keeps a value set by the user even
    when SB_PATH_TO_SBLIB_REPO changes). Raises CheckError."""
    tc = cache_path(text, 'CMAKE_TOOLCHAIN_FILE', src)
    if tc is None or not same_file(tc, toolchain_file):
        raise CheckError('%s: toolchain file %s, expected %s' % (name, tc or '-', toolchain_file))
    cache_dir = cache_path(text, 'CMAKE_CACHEFILE_DIR', src)
    if cache_dir is None or not same_file(cache_dir, build_dir):
        raise CheckError('%s: build folder %s in CMakeCache.txt, expected %s' % (name, cache_dir or '-', build_dir))
    lpc_dir = cache_path(text, 'SBLPC_DIR', src)
    want = os.path.join(lib, 'vendor', 'CMSIS_CORE_LPC11xx')
    if lpc_dir is None or not same_file(lpc_dir, want):
        raise CheckError('%s: SBLPC_DIR %s, expected %s' % (name, lpc_dir or '-', want))


def same_file(a, b):
    try:
        return os.path.samefile(a, b)
    except OSError:
        return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))


def git_head(repo):
    try:
        out = subprocess.run(['git', '-c', 'safe.directory=*', '-C', repo, 'rev-parse', '--short=10', 'HEAD'],
                             capture_output=True, text=True)
        return out.stdout.strip() or '?'
    except OSError:
        return '?'


def build_out8(b, apps, lib, preset):
    src = os.path.join(apps, 'actuators', 'outputs', 'out8-bcu1')
    build_dir = os.path.join(src, 'cmake-build', preset)
    b.run('out8-configure', src, ['--preset', preset, '-DCMAKE_TOOLCHAIN_FILE=' + b.toolchain_file])
    b.run('out8-build', src, ['--workflow', '--preset', 'build-%s-all' % preset])
    b.check_cache('out8', os.path.join(build_dir, 'CMakeCache.txt'), lib, src, True)
    return collect_images('out8', build_dir)


def collect_images(name, build_dir):
    """All .bin (key <config>_<file>) and .axf below build_dir. Raises CheckError on a duplicate key."""
    bins, axfs = {}, []
    for root, _dirs, files in os.walk(build_dir):
        for f in sorted(files):
            full = os.path.join(root, f)
            if f.endswith('.bin'):
                key = os.path.relpath(full, build_dir).replace('\\', '_').replace('/', '_')
                if key in bins:
                    raise CheckError('%s: image name %s twice' % (name, key))
                bins[key] = full
            elif f.endswith('.axf'):
                axfs.append(full)
    return bins, sorted(axfs)


def build_out_cs(b, apps, lib):
    """out-cs-bim112: preset arm with library, toolchain file and build folder on the command line, so that an old cache
    cannot keep another library; workflow build-arm-all (12 images); the cache must name all three and SBLIB_PATH and
    SBLPC_DIR of that library (a value set earlier by hand or an IDE survives a new SB_PATH_TO_SBLIB_REPO)."""
    src = os.path.join(apps, 'actuators', 'outputs', 'out-cs-bim112')
    build_dir = os.path.join(src, 'cmake-build', 'arm')
    b.run('out-cs-configure', src, ['--preset', 'arm', '-B', build_dir, '-DCMAKE_TOOLCHAIN_FILE=' + b.toolchain_file,
                                    '-DSB_PATH_TO_SBLIB_REPO=' + lib.replace('\\', '/')])
    b.check_cache('out-cs', os.path.join(build_dir, 'CMakeCache.txt'), lib, src, True, True, b.toolchain_file)
    b.run('out-cs-build', src, ['--workflow', '--preset', 'build-arm-all'])
    b.check_cache('out-cs', os.path.join(build_dir, 'CMakeCache.txt'), lib, src, True, True, b.toolchain_file)
    return collect_images('out-cs', build_dir)


def build_ft12(b, apps, lib, build_dir):
    src = os.path.join(apps, 'misc', 'ft12')
    b.run('ft12-configure', src, ['-S', '.', '-B', build_dir, '-G', 'Ninja Multi-Config',
                                  '-DCMAKE_TOOLCHAIN_FILE=' + b.toolchain_file,
                                  '-DSBLIB_PATH=' + os.path.join(lib, 'sblib').replace('\\', '/'),
                                  '-DSBLPC_DIR=' + os.path.join(lib, 'vendor', 'CMSIS_CORE_LPC11xx').replace('\\', '/')])
    b.run('ft12-build', src, ['--build', build_dir, '--config', 'Release'])
    b.check_cache('ft12', os.path.join(build_dir, 'CMakeCache.txt'), lib, src, False, True)
    return os.path.join(build_dir, 'Release', 'ft12_arm.bin'), os.path.join(build_dir, 'Release', 'ft12_arm')


def build_firmware_updater(b, lib, name):
    src = os.path.join(lib, 'firmware_updater', name)
    b.run(name + '-configure', src, ['--preset', 'arm', '-DCMAKE_TOOLCHAIN_FILE=' + b.toolchain_file])
    b.run(name + '-build', src, ['--build', '--preset', 'release-arm'])
    b.check_cache(name, os.path.join(src, 'cmake-build', 'arm', 'CMakeCache.txt'), lib, src, False)
    return os.path.join(src, 'cmake-build', 'arm', 'Release', name + '_arm.bin')


# ---------------------------------------------------------------- main

def parse_args(argv):
    ap = argparse.ArgumentParser(
        prog='lpc_check.py', formatter_class=argparse.RawDescriptionHelpFormatter,
        description='Build the LPC1115 images (out8-bcu1, out-cs-bim112, ft12, bootloader, bootloaderupdater) and compare them '
                    'with the baseline.',
        epilog='Exit 0 = LPC_CHECK_PASS, 1 = LPC_CHECK_FAILED, 2 = wrong call. cmake (3.28+) and ninja come from the PATH.')
    ap.add_argument('--apps', required=True, help='checkout of the applications (software-arm-incubation)')
    ap.add_argument('--lib', required=True, help='checkout of the library (software-arm-lib)')
    ap.add_argument('--arm-toolchain', required=True, help='Arm GNU Toolchain directory (bin/arm-none-eabi-gcc)')
    ap.add_argument('--preset', default='arm', help='configure preset of out8-bcu1 (workflow build-<preset>-all), default arm')
    here = os.path.dirname(os.path.abspath(__file__))
    ap.add_argument('--pointer', default=os.path.join(here, '..', 'baselines', 'aktuell.json'),
                    help='baseline pointer, default baselines/aktuell.json')
    for group in ALL_GROUPS:
        ap.add_argument('--baseline-' + group, metavar='FILE', help='baseline file for %s instead of the pointer' % group)
    ap.add_argument('--work-dir', help='logs and the ft12 build, default <apps>/misc/ft12/cmake-build/lpc-check')
    ap.add_argument('--summary', metavar='FILE', help='append Markdown (e.g. $GITHUB_STEP_SUMMARY)')
    ap.add_argument('--size-report', metavar='FILE', help='write the size report of out-cs and out8 (Markdown)')
    ap.add_argument('--write-hashes', metavar='FILE', help='write "<sha256>  <name>" of every built image')
    return ap.parse_args(argv)


def resolve_baselines(a):
    """{group: path}; the pointer is read only if a group has no --baseline-<group>. A group of OPTIONAL_GROUPS without
    entry in the pointer and without parameter is missing in the result (not built, reported as skipped)."""
    chosen = {g: getattr(a, 'baseline_' + g.replace('-', '_')) for g in ALL_GROUPS}
    if all(chosen.values()):
        return {g: os.path.abspath(p) for g, p in chosen.items()}
    from_pointer = read_pointer(a.pointer)
    out = {}
    for g in ALL_GROUPS:
        path = chosen[g] or from_pointer.get(g)
        if path:
            out[g] = os.path.abspath(path)
    return out


def check(name, func):
    """Run one check; a CheckError becomes a red result."""
    try:
        return func()
    except CheckError as e:
        lines = str(e).splitlines()
        return Result(name, False, lines[0], lines[1:])


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            stream.reconfigure(encoding='utf-8', line_buffering=True)
    a = parse_args(argv)
    started = time.monotonic()
    apps, lib, tc = (os.path.abspath(p) for p in (a.apps, a.lib, a.arm_toolchain))
    work = os.path.abspath(a.work_dir or os.path.join(apps, 'misc', 'ft12', 'cmake-build', 'lpc-check'))
    results = []
    header = []

    def emit(r):
        results.append(r)
        for line in r.text():
            print(line)

    setup = []
    for path, what in ((apps, '--apps'), (lib, '--lib')):
        if not os.path.isdir(path):
            setup.append('%s %s does not exist' % (what, path))
    gcc = os.path.join(tc, 'bin', 'arm-none-eabi-gcc' + EXE)
    if not os.path.isfile(gcc):
        setup.append('--arm-toolchain: %s missing' % gcc)
    for tool in ('cmake', 'ninja'):
        if not shutil.which(tool):
            setup.append('%s not found in the PATH' % tool)
    try:
        files = resolve_baselines(a)
    except CheckError as e:
        setup.append(str(e))
        files = {}
    baselines = {}
    for group, path in files.items():
        try:
            baselines[group] = read_ram_baseline(path) if group == 'ram' else read_hash_list(path)
        except CheckError as e:
            setup.append(str(e))
    if setup:
        emit(Result('setup', False, setup[0], setup[1:]))
        return finish(results, header, a, started, [])

    version = subprocess.run([gcc, '--version'], capture_output=True, text=True).stdout.splitlines()[:1]
    header = ['apps %s, lib %s, %s' % (git_head(apps), git_head(lib), version[0] if version else 'gcc ?'),
              'baselines: ' + ', '.join('%s=%s' % (g, os.path.basename(files[g]) if g in files else 'none') for g in ALL_GROUPS)]
    for line in header:
        print(line)
    os.makedirs(work, exist_ok=True)
    b = Builder(tc, work, False)
    b.toolchain_file = os.path.join(lib, 'cmake', 'toolchains', 'arm-none-eabi.cmake').replace('\\', '/')
    built = {}
    ram_images = []
    sizes = {}

    def do_out8():
        bins, axfs = build_out8(b, apps, lib, a.preset)
        built.update(bins)
        ram_images.extend(axfs)
        sizes['out8'] = size_report(axfs)
        return compare_set('out8', bins, baselines['out8'], os.path.basename(files['out8']))
    emit(check('out8', do_out8))

    def do_out_cs():
        bins, axfs = build_out_cs(b, apps, lib)
        built.update(bins)
        ram_images.extend(axfs)
        sizes['out-cs'] = size_report(axfs)
        return compare_set('out-cs', bins, baselines['out-cs'], os.path.basename(files['out-cs']))
    if 'out-cs' in files:
        emit(check('out-cs', do_out_cs))
    else:
        emit(Skipped('out-cs'))

    def do_ft12():
        binf, elf = build_ft12(b, apps, lib, os.path.join(work, 'ft12'))
        built['Release_ft12_arm.bin'] = binf
        ram_images.append(elf)
        return compare_one('ft12', 'Release_ft12_arm.bin', binf, baselines['ft12'], os.path.basename(files['ft12']), True)
    emit(check('ft12', do_ft12))

    for fw in ('bootloader', 'bootloaderupdater'):
        def do_fw(fw=fw):
            binf = build_firmware_updater(b, lib, fw)
            key = 'Release_%s_arm.bin' % fw
            built[key] = binf
            return compare_one(fw, key, binf, baselines[fw], os.path.basename(files[fw]))
        emit(check(fw, do_fw))

    def do_ram():
        if not ram_images:
            raise CheckError('no image built')
        ok, bad = [], []
        for path in ram_images:
            key = os.path.basename(os.path.dirname(path)) + '/' + os.path.splitext(os.path.basename(path))[0]
            if os.path.basename(path) == 'ft12_arm':
                key = os.path.basename(os.path.dirname(path)) + '/ft12_arm'
            v, reason = ram_values(path)
            if v is None:
                bad.append((key, reason))
            else:
                ok.append((key, v))
        return compare_ram(ok, bad, baselines['ram'], os.path.basename(files['ram']))
    emit(check('ram', do_ram))

    if a.write_hashes:
        with open(a.write_hashes, 'w', encoding='utf-8', newline='\n') as f:
            for key in sorted(built):
                if os.path.isfile(built[key]):
                    f.write('%s  %s\n' % (sha256(built[key]), key))
    size_md = size_sections(sizes)
    if a.size_report and size_md:
        with open(a.size_report, 'w', encoding='utf-8', newline='\n') as f:
            f.write('\n'.join(size_md) + '\n')
    print('size: %s in the report (no verdict)' % ', '.join(
        '%d %s images' % (max(len(sizes[g]) - 2, 0), g) for g in SIZE_ORDER if g in sizes) or 'no image')
    return finish(results, header, a, started, size_md)


SIZE_ORDER = ('out-cs', 'out8')
SIZE_TITLES = {'out-cs': 'out-cs-bim112 LPC1115 size (report only)', 'out8': 'out8-bcu1 LPC1115 size (report only)'}


def size_sections(sizes):
    """Markdown of the size tables {group: rows}, out-cs before out8, one heading each."""
    md = []
    for g in SIZE_ORDER:
        if g in sizes:
            md += ['#### ' + SIZE_TITLES[g], ''] + sizes[g] + ['']
    return md


def finish(results, header, a, started, size_md):
    passed = bool(results) and all(r.passed for r in results)
    verdict = 'LPC_CHECK_PASS' if passed else 'LPC_CHECK_FAILED'
    print('time: %.0f s' % (time.monotonic() - started))
    print(verdict)
    if a.summary:
        md = ['### LPC check', '']
        md += ['- ' + h for h in header]
        md += ['', '```'] + [line for r in results for line in r.text()] + [verdict, '```', '']
        md += size_md
        with open(a.summary, 'a', encoding='utf-8', newline='\n') as f:
            f.write('\n'.join(md) + '\n')
    return 0 if passed else 1


if __name__ == '__main__':
    sys.exit(main())
