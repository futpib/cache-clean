# Local validation

Validated on Linux x86-64 with Rust 1.99.1. The release executable has SHA-256:

```
2bec77911a7ade18bd1762bc9571446c706709edadfb71115708ed497fb2a01c
```

## Performance and memory

The generated-home benchmark uses real files and a real Git index, with cleanup
disabled. Each cache file occupies one filesystem block. Measurements use
`wait4` for peak RSS and a monotonic clock for wall time; Rust processes have a
64 MiB address-space limit. The Python baseline is the dotfiles implementation
at `41ee6d6`, path `.local/bin/cache-clean`.

| # | Workload | Implementation | Wall time | Peak RSS |
|---|---|---|---|---|
| 1 | 5,000 cache files | Python | 20.359 s | 30,984 KiB |
| 2 | Same 5,000 files | Rust | 0.470 s | 12,040 KiB |
| 3 | 200,000 cache files | Rust | 5.771 s | 12,044 KiB |
| 4 | Full live pressure dry run under service limits, default build roots, Docker disabled | Rust | 175.721 s | 14,348 KiB |

The paired 5,000-file run is about 43 times faster. The 40-fold increase in file
count changed observed peak RSS by only 4 KiB. These are local measurements, not
guarantees about cold storage, other machines, path lengths or complex policies.

The live scan traversed large source/experiment trees, completed all pressure
stages under the memory limit, and projected 40.62 GiB available after 4,101
eligible removals. It returned status 1 because that did not reach the configured
8% high watermark. It performed no removals. Protected or unrecognized data was
retained. That result verifies completion and resource use on the real workload;
it does not imply the current policy can always recover enough space.

That full live run also used the service's 96/128 MiB cgroup memory limits,
single-core CPU quota and low scheduling priority. Its cgroup peaked at 96.5 MiB,
including filesystem cache and the Python measurement wrapper, with no swap use
or OOM termination. These conditions differ from the foreground synthetic
benchmarks; the table does not imply the whole live scan takes under six seconds.

## Full filesystems

The final release passed all six combinations below with a 64 MiB address-space
limit. The executable and stdout log were on the exhausted filesystem; retry
state, runtime and temporary directories did not exist. Tests checked actual
ENOSPC writes and filesystem statistics before launching cleanup.
The filesystem also contained a real Git index; tracked cache entries and the
runtime installation survived every run.

| # | Filesystem | Initial condition | Result |
|---|---|---|---|
| 1 | tmpfs | Zero available blocks | Recovered above 40% free; exit 0 |
| 2 | tmpfs | Zero free inodes | Recovered above 40% free; exit 0 |
| 3 | tmpfs | Zero blocks and zero inodes | Recovered above 40% free; exit 0 |
| 4 | ext4 loop image | Zero available blocks | Recovered above 40% free; exit 0 |
| 5 | ext4 loop image | Zero free inodes | Recovered above 40% free; exit 0 |
| 6 | ext4 loop image | Zero blocks and zero inodes | Recovered above 40% free; exit 0 |

Temporary mounts and loop images were removed after testing. No host filesystem
was filled. These tests exercise actual kernel ENOSPC behavior, not mocked free
space values.

## Behavior and packaging

`cargo test --all-targets` passed the 36 filesystem integration cases. They cover
all build families, ages and dry runs, scoped protection, policy inheritance,
oversized-policy retention, Git-tracked files including linked worktrees, active
executables, both kernel lock mechanisms, stable lock inodes, incremental working
sessions and unknown files, moved package CMake builds, hard-link projections,
retry backoff, unwritable state and stdout, and installation in a disposable home.
Git coverage includes index versions 2–4, prefix compression, extended flags,
SHA-256 repositories, split and sparse indexes, absent indexes, corrupted
checksums and unknown mandatory extensions. The parser follows Git's
[documented index format](https://git-scm.com/docs/gitformat-index).

`tests/large_index.py` generated a 96,000,112-byte index with 600,001 entries,
independently checked it with Git, then ran the cleaner with a 64 MiB address-space
limit. Cleanup completed in 2.518 seconds at 13,000 KiB peak RSS, preserved the
tracked file, and removed 61 of 64 untracked files. The fixed-size conservative
filter retained the remaining three. The index itself was larger than the entire
address-space allowance; it was read in fixed chunks with its checksum verified.

Ten applicable behavior fixtures were also run against the original Python
implementation. Docker tests use a controlled executable to verify command
arguments and local/remote builder boundaries; they do not prune the live Docker
daemon. Manual system cleanup is retained, but live pacman-cache deletion and
journal vacuuming were not exercised.

The following checks passed:

```sh
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt --all --check
shellcheck scripts/install.sh scripts/cache-clean
systemd-analyze --user verify systemd/cache-clean.service systemd/cache-clean.timer
```

The installed native command and a systemd invocation with a healthy filesystem
were smoke-tested. The existing user timer is retained, and its service points
directly at `~/.local/libexec/cache-clean`, with `MemoryHigh=96M` and
`MemoryMax=128M`. The existing watermark configuration is preserved.

Native streaming index parsing avoids loading Git's full index into a helper
process. This matters on the live Firefox checkout, whose index is about 69 MB.
The 96 MiB service soft limit leaves room for other helpers and filesystem cache;
the hard limit remains 128 MiB. This cgroup total includes helpers and charged
filesystem cache, unlike the cleaner's RSS in the benchmark table.
