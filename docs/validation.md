# Local validation

Validated on Linux x86-64 with Rust 1.99.1. The release executable has SHA-256:

```
d82eb2410a62d4ae8d6ac85823ab0fba19de07f6b37fd104a9cd028e1822242f
```

## Performance and memory

The generated-home benchmark uses real files and a real Git index, with cleanup
disabled. Each cache file occupies one filesystem block. Measurements use
`wait4` for peak RSS and a monotonic clock for wall time; Rust processes have a
64 MiB address-space limit. The Python baseline is the dotfiles implementation
at `41ee6d6`, path `.local/bin/cache-clean`.

| # | Workload | Implementation | Wall time | Peak RSS |
|---|---|---|---|---|
| 1 | 5,000 cache files | Python | 9.239 s | 30,624 KiB |
| 2 | Same 5,000 files | Rust | 0.191 s | 11,948 KiB |
| 3 | 200,000 cache files | Rust | 3.794 s | 11,948 KiB |
| 4 | Full live pressure dry run, default build roots, Docker disabled | Rust | 51.314 s | 13,828 KiB |

The paired 5,000-file run is about 48 times faster. The 40-fold increase in file
count did not increase observed peak RSS. These are local measurements, not
guarantees about cold storage, other machines, path lengths or complex policies.

The live scan traversed large source/experiment trees, completed all pressure
stages under the memory limit, and projected 40.28 GiB available after 4,086
eligible removals. It returned status 1 because that did not reach the configured
8% high watermark. It performed no removals. Protected or unrecognized data was
retained. That result verifies completion and resource use on the real workload;
it does not imply the current policy can always recover enough space.

## Full filesystems

The final release passed all six combinations below with a 64 MiB address-space
limit. The executable and stdout log were on the exhausted filesystem; retry
state, runtime and temporary directories did not exist. Tests checked actual
ENOSPC writes and filesystem statistics before launching cleanup.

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

`cargo test --all-targets` passed the 28 filesystem integration cases. They cover
all build families, ages and dry runs, scoped protection, policy inheritance,
oversized-policy retention, Git-tracked files including linked worktrees, active
executables, both kernel lock mechanisms, stable lock inodes, incremental working
sessions and unknown files, moved package CMake builds, hard-link projections,
retry backoff, unwritable state and stdout, and installation in a disposable home.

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
directly at `~/.local/libexec/cache-clean`, with `MemoryHigh=64M` and
`MemoryMax=128M`. The existing watermark configuration is preserved.
