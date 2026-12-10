#!/usr/bin/env python3
"""Exercise an index larger than the cleaner's entire address-space allowance."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import struct
import subprocess
import tempfile
import time

parser = argparse.ArgumentParser()
parser.add_argument('binary', type=Path)
parser.add_argument('--entries', type=int, default=600000)
args = parser.parse_args()
with tempfile.TemporaryDirectory(prefix='cache-clean-large-index-') as temporary:
    home = Path(temporary)
    subprocess.run(['git', 'init', '-q', str(home)], check=True)
    cache = home / '.cache'
    cache.mkdir()
    tracked = cache / 'tracked'
    tracked.write_bytes(b'precious source')
    untracked = [cache / f'untracked-{number}' for number in range(64)]
    for path in untracked:
        path.write_bytes(b'disposable cache')
    oid = subprocess.run(['git', '-C', str(home), 'hash-object', '-w', str(tracked)],
                         check=True, capture_output=True).stdout.strip()
    fixed = struct.pack('>10I', 0, 0, 0, 0, 0, 0, 0o100644, 0, 0, tracked.stat().st_size) + bytes.fromhex(oid.decode())
    index = home / '.git/index'
    digest = hashlib.sha1()
    with index.open('wb') as stream:
        def write(data):
            stream.write(data)
            digest.update(data)
        write(b'DIRC' + struct.pack('>II', 2, args.entries + 1))
        for number in range(args.entries + 1):
            name = b'.cache/tracked' if number == 0 else f'source/{"x" * 80}/{number:09d}'.encode()
            entry = fixed + struct.pack('>H', len(name)) + name + b'\0'
            write(entry + b'\0' * ((-len(entry)) % 8))
        stream.write(digest.digest())
    # Git independently accepts the generated index and finds the protected path.
    result = subprocess.run(['git', '-C', str(home), 'ls-files', '--error-unmatch', '.cache/tracked'],
                            check=True, capture_output=True)
    assert result.stdout == b'.cache/tracked\n'
    old = time.time() - 30 * 86400
    for path in (tracked, *untracked, cache):
        os.utime(path, (old, old))
    env = dict(os.environ, HOME=str(home), XDG_CACHE_HOME=str(cache), XDG_CONFIG_HOME=str(home / '.config'),
               XDG_STATE_HOME=str(home / 'state'), XDG_RUNTIME_DIR=str(home / 'runtime'))
    def limit():
        resource.setrlimit(resource.RLIMIT_AS, (64 * 1024 * 1024, 64 * 1024 * 1024))
    with (home / 'output').open('w') as output:
        started = time.monotonic()
        process = subprocess.Popen([str(args.binary.resolve()), '--no-builds', '--no-system', '--no-docker', '--apply'],
                                   env=env, cwd='/', stdout=output, stderr=output, preexec_fn=limit)
        _, status, usage = os.wait4(process.pid, 0)
        process.returncode = os.waitstatus_to_exitcode(status)
    assert process.returncode == 0, (home / 'output').read_text()
    assert tracked.read_bytes() == b'precious source'
    removed = sum(not path.exists() for path in untracked)
    # Conservative Bloom collisions may retain a small fraction of untracked files.
    assert removed >= 48, (home / 'output').read_text()
    print(json.dumps({'entries': args.entries + 1, 'index_bytes': index.stat().st_size,
                      'seconds': round(time.monotonic() - started, 3), 'peak_rss_kib': usage.ru_maxrss,
                      'address_space_limit_mib': 64, 'tracked_preserved': True, 'untracked_removed': removed}))
