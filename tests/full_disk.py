#!/usr/bin/env python3
"""Actual ENOSPC integration tests in private mount namespaces; never fill the host."""
import errno
import json
import os
from pathlib import Path
import resource
import shutil
import subprocess
import sys
import tempfile
import time


def worker(binary, mountpoint, mode, filesystem):
    subprocess.run(["mount", "--make-rprivate", "/"], check=True)
    root = Path(mountpoint)
    image = root.with_suffix('.img')
    if filesystem == 'ext4':
        with image.open('wb') as stream:
            stream.truncate(64 * 1024 * 1024)
        subprocess.run(['mkfs.ext4', '-q', '-F', '-m', '0', '-N', '4096', str(image)], check=True)
        subprocess.run(['mount', '-o', 'loop', str(image), mountpoint], check=True)
    else:
        subprocess.run(["mount", "-t", "tmpfs", "-o", "size=32M,nr_inodes=4096", "tmpfs", mountpoint], check=True)
    capacity = os.statvfs(root).f_blocks * os.statvfs(root).f_frsize
    home = root / "home"
    cache = home / ".cache/app"
    cache.mkdir(parents=True)
    code = home / "code"
    code.mkdir()
    executable = home / ".local/libexec/cache-clean"
    executable.parent.mkdir(parents=True)
    shutil.copyfile(binary, executable)
    executable.chmod(0o755)
    protected = home / ".cache/ms-playwright/runtime"
    protected.parent.mkdir()
    protected.write_bytes(b"keep")
    tracked = cache / 'tracked'
    tracked.write_bytes(b'keep tracked source')
    subprocess.run(['git', '-C', str(home), 'init', '-q'], check=True)
    subprocess.run(['git', '-C', str(home), 'add', '.cache/app/tracked'], check=True)
    (home / ".cache-clean").write_text("*.disposable\n!keep/\n")
    declared = code / "artifact.disposable"
    declared.write_bytes(b"x" * 4096)
    cache_count = 48 if filesystem == 'ext4' else 24
    for number in range(cache_count):
        (cache / str(number)).write_bytes(b"x" * 1024 * 1024)
    old = time.time() - 30 * 86400
    for folder, dirs, files in os.walk(home, topdown=False):
        for name in dirs + files:
            os.utime(Path(folder) / name, (old, old))
        os.utime(folder, (old, old))
    output = (root / "full.log").open("wb", buffering=0)
    try:
        (root / 'filler').touch()
        if mode in ("inodes", "both"):
            number = 0
            while True:
                try:
                    (root / f"inode-{number}").touch()
                    number += 1
                except OSError as error:
                    assert error.errno == errno.ENOSPC, error
                    break
        if mode in ("blocks", "both"):
            with (root / "filler").open("wb", buffering=0) as filler:
                while True:
                    try:
                        filler.write(b"x" * os.statvfs(root).f_frsize)
                    except OSError as error:
                        assert error.errno == errno.ENOSPC, error
                        break
        before = os.statvfs(root)
        if mode in ("blocks", "both"):
            assert before.f_bavail == 0, before
            try:
                output.write(b"cannot fit")
                raise AssertionError("write unexpectedly succeeded on full filesystem")
            except OSError as error:
                assert error.errno == errno.ENOSPC, error
        if mode in ("inodes", "both"):
            assert before.f_ffree == 0, before
        env = dict(os.environ, HOME=str(home), XDG_CACHE_HOME=str(home / ".cache"),
                   XDG_CONFIG_HOME=str(home / ".config"), XDG_STATE_HOME=str(home / "missing/state"),
                   XDG_RUNTIME_DIR=str(home / "missing/runtime"), TMPDIR=str(home / "missing/tmp"))
        memory_limit = 64 * 1024 * 1024
        def limited():
            resource.setrlimit(resource.RLIMIT_AS, (memory_limit, memory_limit))
        result = subprocess.run([str(executable), "--pressure", "--apply", "--no-docker", "--retry-after", "300",
                                 "--filesystem", str(root), "--build-root", str(code),
                                 "--low-watermark", "30%", "--high-watermark", "40%", "--batch-size", "4"],
                                env=env, cwd="/", stdout=output, stderr=subprocess.PIPE, preexec_fn=limited, timeout=60)
        assert result.returncode == 0, result.stderr.decode()
        after = os.statvfs(root)
        assert after.f_bavail * after.f_frsize >= capacity * 0.4, after
        assert protected.read_bytes() == b"keep"
        assert tracked.read_bytes() == b'keep tracked source'
        assert executable.exists()
        assert not (home / "missing/runtime/cache-clean.lock").exists()
        assert len(list(cache.iterdir())) < cache_count
        print(json.dumps({"filesystem": filesystem, "case": mode, "before_available_bytes": before.f_bavail * before.f_frsize,
                          "before_free_inodes": before.f_ffree, "after_available_bytes": after.f_bavail * after.f_frsize,
                          "after_free_inodes": after.f_ffree, "address_space_limit_mib": 64}))
    finally:
        output.close()
        subprocess.run(["umount", mountpoint], check=True)
        image.unlink(missing_ok=True)


if __name__ == "__main__":
    if sys.argv[1] == "--worker":
        worker(*sys.argv[2:])
    else:
        binary = str(Path(sys.argv[1]).resolve())
        filesystem = sys.argv[2] if len(sys.argv) > 2 else 'tmpfs'
        for mode in ("blocks", "inodes", "both"):
            with tempfile.TemporaryDirectory(prefix="cache-clean-full-") as mountpoint:
                namespace = ['sudo', '-n', 'unshare', '--mount', '--fork'] if filesystem == 'ext4' else ['unshare', '--user', '--map-root-user', '--mount', '--fork']
                subprocess.run(namespace + [sys.executable, str(Path(__file__).resolve()), "--worker", binary, mountpoint, mode, filesystem], check=True)
