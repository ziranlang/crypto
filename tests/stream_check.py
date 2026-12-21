#!/usr/bin/env python3
"""Current source/saved-image checks against Python hashlib (standard SHA-256)."""
import hashlib
import json
import argparse
from pathlib import Path
import subprocess

MODULE = Path(__file__).resolve().parents[1]
SDK = MODULE.parents[1]
BUILD = MODULE / 'build'

def run(*args):
    subprocess.run([str(a) for a in args], cwd=MODULE, check=True, timeout=300)

def main():
    frontends = {'typescript': None, 'c99': 'stream.c', 'javascript': 'stream.js',
                 'lua': 'stream.lua', 'python': 'stream.py', 'java': 'StreamCheck.java'}
    parser = argparse.ArgumentParser()
    parser.add_argument('--frontend', choices=frontends)
    options = parser.parse_args()
    BUILD.mkdir(exist_ok=True)
    # Generated assertions are test inputs, kept only in the normal build path.
    source = BUILD / 'stream-vectors.ts'
    lines = ["import { createSha256 } from '../stream.c';", "import { main as ownership } from '../tests/stream';",
             "function hex(b: number[]): string { return b.map(v => v.toString(16).padStart(2, '0')).join(''); }",
             'export function main(): void { ownership();']
    for length in (0, 1, 55, 56, 63, 64, 65, 119, 120, 127, 128, 129, 4096):
        payload = bytes(i * 31 % 251 for i in range(length))
        expected = hashlib.sha256(payload).hexdigest()
        for chunk in (1, 7, 63, 64, 65, 1024):
            lines += ['{ const h = createSha256();', f'for (let start = 0; start < {length}; start += {chunk}) {{',
                      'const b: number[] = [];', f'for (let i = start; i < Math.min(start + {chunk}, {length}); i++) b.push(i * 31 % 251);',
                      'h.update(b); b.fill(0); }', f"if (hex(h.finish()) !== '{expected}') throw new Error('length {length} chunk {chunk}'); }}"]
    lines += ["print('PASS: 78 independent hashlib boundary/partition vectors'); }"]
    source.write_text('\n'.join(lines) + '\n')
    inputs = [MODULE / name for name in ('stream.c', 'digest32.h', 'sha256.h', 'ziran_crypto.h',
              'tests/stream.ts', 'tests/stream.js', 'tests/stream.c', 'tests/stream.lua',
              'tests/stream.py', 'tests/StreamCheck.java', 'tests/java.bindings', 'tests/binding.c', 'tests/stream_check.py')]
    def fingerprint(paths):
        return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
    before = fingerprint(inputs)
    try:
        selected = [options.frontend] if options.frontend else list(frontends)
        initial = source if frontends[selected[0]] is None else MODULE / 'tests' / frontends[selected[0]]
        label = 'vectors' if frontends[selected[0]] is None else initial.suffix[1:]
        image = BUILD / f'stream-{label}.zx'
        native = BUILD / f'stream-{label}-native'
        run(SDK / 'ziran', 'build', initial, '-o', image)
        run(SDK / 'ziran', 'build', image, '--target', 'native', '-o', native)
        subprocess.run(['make', '-s', '-j1', 'build/ziran-run'], cwd=SDK, check=True)
        toolchain = [SDK / 'build' / name for name in ('ziran-compile', 'ziran-run', 'libzx.a')]
        compiler = fingerprint(toolchain)
        print('Toolchain before:', compiler, flush=True)
        failures = []
        for name in selected:
            entry = source if frontends[name] is None else MODULE / 'tests' / frontends[name]
            label = 'vectors' if frontends[name] is None else entry.suffix[1:]
            saved = BUILD / f'stream-{label}.zx'
            try:
                run(SDK / 'ziran', 'run', entry)
                run(SDK / 'ziran', 'build', entry, '-o', saved)
                run(SDK / 'ziran', 'run', saved)
                binary = BUILD / f'stream-{label}-native'
                run(SDK / 'ziran', 'build', saved, '--target', 'native', '-o', binary)
                run(binary)
            except subprocess.CalledProcessError:
                failures.append(name)
        after = fingerprint(toolchain)
        report = BUILD / 'stream-check.json'
        records = json.loads(report.read_text()) if report.exists() else {}
        records[options.frontend or 'all'] = {'before': compiler, 'after': after, 'sources': before,
            'stable': compiler == after and before == fingerprint(inputs), 'failures': failures}
        report.write_text(json.dumps(records, indent=2) + '\n')
        print('Toolchain after:', after, flush=True)
        if before != fingerprint(inputs) or compiler != after:
            raise RuntimeError('Stream implementation or toolchain changed during verification')
        if failures:
            raise RuntimeError('Frontend verification failed: ' + ', '.join(failures))
    finally:
        source.unlink(missing_ok=True)

if __name__ == '__main__':
    main()
