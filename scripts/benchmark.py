#!/usr/bin/env python3
"""Repeatable dry-run benchmark; generates a disposable home with a real Git index."""
import argparse
import json
import os
from pathlib import Path
import resource
import subprocess
import tempfile
import time

parser = argparse.ArgumentParser()
parser.add_argument('binary', type=Path)
parser.add_argument('--baseline', type=Path)
parser.add_argument('--files', type=int, default=10000)
parser.add_argument('--memory-mib', type=int, default=64)
args = parser.parse_args()
assert args.files > 0
with tempfile.TemporaryDirectory(prefix='cache-clean-benchmark-') as temporary:
    home = Path(temporary)
    subprocess.run(['git', 'init', '-q', str(home)], check=True)
    (home / 'tracked').write_text('keep')
    subprocess.run(['git', '-C', str(home), 'add', 'tracked'], check=True)
    cache = home / '.cache'
    cache.mkdir()
    for i in range(args.files):
        folder = cache / str(i // 1000)
        folder.mkdir(exist_ok=True)
        (folder / str(i)).write_bytes(b'cached data' * 8)
    for name in ('runtime', 'tmp'):
        (home / name).mkdir()
    old = time.time() - 30 * 86400
    for folder, dirs, files in os.walk(cache, topdown=False):
        for name in dirs + files:
            os.utime(Path(folder) / name, (old, old))
        os.utime(folder, (old, old))
    env = dict(os.environ, HOME=str(home), XDG_CACHE_HOME=str(cache), XDG_RUNTIME_DIR=str(home / 'runtime'),
               TMPDIR=str(home / 'tmp'), XDG_CONFIG_HOME=str(home / '.config'), XDG_STATE_HOME=str(home / 'state'))
    for label, binary in [('python', args.baseline), ('rust', args.binary)]:
        if binary is None:
            continue
        output = home / f'{label}-output'
        def limit():
            if label == 'rust':
                maximum = args.memory_mib * 1024 * 1024
                resource.setrlimit(resource.RLIMIT_AS, (maximum, maximum))
        with output.open('w') as stream:
            started = time.perf_counter()
            process = subprocess.Popen([str(binary.resolve()), '--no-builds', '--no-system', '--no-docker'], env=env, cwd='/',
                                       stdout=stream, stderr=stream, preexec_fn=limit)
            _, status, usage = os.wait4(process.pid, 0)
            process.returncode = os.waitstatus_to_exitcode(status)
            seconds = time.perf_counter() - started
        assert process.returncode == 0, output.read_text()
        print(json.dumps({'implementation': label, 'files': args.files, 'seconds': round(seconds, 3),
                          'peak_rss_kib': usage.ru_maxrss, 'address_space_limit_mib': args.memory_mib if label == 'rust' else None,
                          'summary': next(line for line in output.read_text().splitlines() if 'Would select' in line)}), flush=True)
