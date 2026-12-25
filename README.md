# cache-clean

A Linux cache and build-artifact cleaner, ported from the dotfiles Python
`cache-clean`. It starts without free disk space and uses bounded working memory
instead of building an inventory of every file in RAM.

## Use

```sh
cargo build --release --locked
scripts/install.sh
cache-clean                         # seven-day dry run
cache-clean --age 3d --apply
cache-clean --audit                 # eligible space by rule, even on a healthy disk
cache-clean --pressure              # preview low-space recovery
cache-clean --pressure --apply      # stop once the high watermark is reached
cache-clean --build-root ~/code --protect ~/code/important --verbose
```

Each removal line shows the item's allocated size and a running total, for
example `(4 KiB, 12 MiB total)`. Items with no estimated savings appear
only with `-v`. Progress updates every five seconds during scans and includes the
same total across stages, including items omitted from the normal log.
Use `-v` to see each decision. The total includes selected caches (including
pacman) and build outputs. Docker and journal tools report separately.
Dry runs exclude multiply linked files, so deleting all links can free more
space than projected. On apply, the filesystem measurement also reflects
concurrent writes and deletions.

The installer puts the executable in `~/.local/libexec/cache-clean`, a protected
runtime location, and a small launcher in `~/.local/bin`. It preserves an existing
`~/.config/cache-clean.conf`. It does **not** build at startup or enable a timer.
An already-built executable can be passed to `scripts/install.sh` as its first
argument. Install before running out of space; compiling and installing require
space, running the installed program does not.

For automatic cleanup:

```sh
systemctl --user daemon-reload
systemctl --user enable --now cache-clean.timer
```

The timer checks every five minutes. The default low/high free-space watermarks
are 5%/8%, configurable through `CACHE_CLEAN_LOW_WATERMARK` and
`CACHE_CLEAN_HIGH_WATERMARK` in `~/.config/cache-clean.conf`, or the corresponding
command-line options. Values accept percentages, MiB and GiB.

## Cleanup rules

Run `cache-clean --print-defaults` to see the shipped [TOML rules](config/defaults.toml).
The binary embeds that file so it can run on its own. Both the CLI and the
timer read optional overrides from `$XDG_CONFIG_HOME/cache-clean/config.toml`
(normally `~/.config/cache-clean/config.toml`) on every invocation. Put only
the settings you want to change there to keep receiving new defaults.

For example, to protect two more paths and skip Bun cache cleanup, use

```toml
[protect]
browser = "$XDG_CACHE_HOME/my-browser"
work = "~/code/project/keep"

[tools]
bun = false
```

Preview a separate override file with `cache-clean --config ./test.toml`.
An explicit file takes the place of the user file. Invalid configuration or
a missing explicit file exits with status 2 before cleanup. Files are limited
to 64 KiB and each path list or table to 128 entries.

- Tables merge by name. Under `[protect]`, a new key adds a protection, a
  new path replaces the named rule and `false` disables that rule. For example,
  `hermit = false` makes the Hermit installation eligible for ordinary cache
  cleanup. Use this only if that directory is disposable. CLI `--protect`
  entries always apply. A protection also wins over a project `.cache-clean`.
- Paths are literal. Use absolute paths or start with `~/`, `$XDG_CACHE_HOME/`
  or `$XDG_CONFIG_HOME/`. A protection may use an inline table with `path`,
  an optional `env` naming a path override and an optional `if_dir` naming
  a child directory that must exist. No shell commands run.
- Each `[package_caches]` key names a top-level XDG cache directory.
  Set it to `true` for package build discovery or `false` to protect it.
  Both exclude it from ordinary file-by-file cache cleanup. The switches
  in `[tools]` control the specialized tool cache scans. The cleaner still
  checks tool layouts, locks, running processes and Git indexes.
- Set `build_roots` and `pressure_ages` above the first table. Each list
  replaces its default. CLI `--build-root` replaces the configured roots
  and disables additional external discovery. Pressure mode accepts 1 to 32
  strictly decreasing ages, such as `pressure_ages = ["2w", "7d", "12h"]`.
  Manual runs keep their separate `--age` setting.

### Auditing eligibility

Run `cache-clean --audit` to preview **all** pressure stages on a healthy
or full filesystem, even if the projection reaches the stop watermark.
The report ranks selected bytes by rule and groups retained candidates by
reason. Use `--audit -v` for paths and decisions or `--audit --config FILE`
to preview a proposed set of rules. An audit never applies changes, runs
Docker cleanup or updates retry state. It exits successfully after a complete
scan regardless of the watermarks. Estimates exclude hard links.

### Removing duplicate files

A project can select copies of an explicitly retained file in `.cache-clean`.
For example, keep a template and remove identical working copies with

```gitignore
!/template/input.bin
# cache-clean: duplicate /runs/*/input.bin = /template/input.bin
```

Both paths start at the policy directory. The left side is a file glob.
The right side is a literal path protected by a `!` rule. The cleaner
compares file contents before counting or deleting a copy. Missing, changed,
symlinked or unprotected originals keep the copy. Both files must belong to
the current user and share a filesystem. The copy must have a single link.
Older versions ignore the directive as a comment. Keep the parent directory
out of unconditional removal rules, which select entire trees.

When applying project rules, up to 128 consecutive regular files in one
directory can share the process snapshot for up to one second. Each file
still gets its own policy, tracking, lock, age and identity checks.

### Adding a rule

Add a named table under `[rules]` in the user TOML. This example selects only
numbered code generator caches with the expected index and object files.

```toml
[rules]
dart_analysis = false

[rules.local_codegen]
at = "generated"
parent = ["project.toml"]
select = "objects/*"
pattern = 'objects/[0-9]+'
require = ["index"]
allow_files = 'index|[a-z]+\.obj'
block_processes = ["codegen*"]
```

Each user rule replaces the **whole** default with the same name. Set a
name to `false` to disable that specific selector. Separate selectors can
still cover a parent or child. Use `[protect]` or a negative `.cache-clean`
pattern to retain a path across selectors. For example, the Flutter parent
and its compiler cache have separate rules. Use `--print-defaults` to get
the exact installed settings.

- Choose `at` for a directory basename below the build roots or `root` for
  a literal tool cache path with the same expansion as `[protect]`. The
  generic selector works in either scope. `root` rules run with the tool
  caches. A custom tool root under the XDG cache is reserved from ordinary
  file-by-file cleanup. Use `tools` to tie a rule to named tool switches.
- `select` is a relative output path with up to eight components. A whole
  component `*` matches one level. Absolute paths, upward traversal, and
  recursive wildcards are rejected. Default output type is `directory`.
  `file` and `either` are also available. `pattern` and `exclude_pattern`
  are full matches on the selected relative path. `exclude` lists literal
  relative paths. Use single-quoted TOML strings for regular expressions.
- `select = "."` selects the entire `at` directory. It needs a positive
  marker on the directory or its parent. With `at = "*"` the directory
  itself needs a marker. If several whole-directory rules match, the
  highest `priority` wins (default 0). Ties favor a literal directory name,
  then the first rule in alphabetical order. Set `manual_only` or
  `pressure_only` to limit a project rule to one mode. `label` names the
  unit in progress output. `report_each = true` shows every selected
  generated output with a nonzero size.
- `markers` applies to the anchor and `parent` to its parent. `require`
  applies to the selected unit. End directory markers with `/`. All listed
  markers must exist. `parent_any` and `any_marker` accept alternatives.
  A `parent:` prefix in `any_marker` checks the parent instead. With a
  leading wildcard directory, `group_markers` and `group_any` check that
  directory. `pressure_parent_any`, `pressure_require` and `retain_if` add
  pressure-mode conditions.
- `allow_files` restricts every file relative to the unit. Unexpected entries,
  symlinks and subdirectories preserve the entire unit. Set `allow_dirs`
  to permit matching directories. `members` requires at least one direct
  subdirectory and matches every such name. Use `member_markers` to require
  markers in each member, `member_files` to require a nonempty set of
  matching regular files in each, or both. With `member_files`, loose files
  in the unit and nested directories inside members also disqualify it.
- `locks` lists paths to required existing lock files. `sibling_lock`
  expands `{name}` relative to the unit's parent. `block_processes` matches
  Linux process names with an optional trailing wildcard. The usual age,
  use, lock, Git, policy, filesystem and ownership checks still apply.

### Reusing checks

A preset is a table of rule fields. A rule can name one preset and override
individual fields. The shipped Gradle module rule uses `preset = "maven"`
to check Maven artifacts.

```toml
[presets.maven]
members = '[0-9a-f]{1,40}|[0-9a-f]{64}'
member_files = '{parent}-{name}[.-].*'
```

For a version directory such as `widget/2.1`, the placeholders stand for
the literal names `widget` and `2.1`. A file named `widget-2.1-sources.jar`
inside a matching hash directory qualifies. An unexpected file anywhere in
the version preserves the whole version. Older `adapter = "maven"` settings
still resolve to this preset. The same alias works for the other former
adapter names.

### Active tools and project activity

Add a process group and a guard to support a new tool. This example lets
a daemon report its version as the argument after `--engine-version`.

```toml
[processes]
engine = ["engine*"]

[tool_guards.engine]
processes = "engine"
version_after = "--engine-version"
strip_prefix = "pkg-"
strip_suffixes = ["-full"]

[rules.engine_downloads]
root = "~/engine/downloads"
tools = ["engine"]
select = "*"
```

A running engine protects the whole cache when no version is known. With a
reported version of `1.0`, both `1.0` and `pkg-1.0-full` are protected as the
first path component under the root. Omit the version fields for a guard
that always covers the whole cache. New guards default to enabled. Set
`engine = false` under `[tools]` to disable rules listing it in `tools`.
Use `block_tools = ["engine"]` to block a rule whenever any version is active,
independently of the switch.

Every rule retains a unit in direct use. Plain rules can specify additional
checks in `activity` and replace them in pressure mode with `pressure_activity`.
Any match blocks cleanup. The options are `project`, `parent`,
`project_compilers`, `project_builders`, `project_build_tools`, `project_child_cwd` and
`anchor_builders`. By default whole project directories check activity in
the project, and individual generated outputs check builders in the project
or anchor. The `compilers`, `build_tools` and `builders` process groups are
cumulative in that order.

### Proving generated builds and outputs

A project rule can use `manifest` and `capture` in place of `select`.
The cleaner reads a bounded prefix of each line and accepts one captured
literal relative filename from an anchored expression. It checks that the
manifest is unchanged before removal. It never runs project commands.

Use `record` to verify a build against a text file recording the build
directory, source directory and generator. See `[records.cmake]` in the
[defaults](config/defaults.toml) for the required fields. Each prefix must
occur exactly once at the start of a line. The source must be outside the
build. The record must match the build location, source marker, proof file
and a known backend with its expected header. A whole build rule with
`scope = "extended"` also checks external and relocated package builds.

For a grouped cache, `source_outside` names a subtree under each marked
package. Only validated builds inside that tree with sources in the same
package outside the tree qualify. A conditional protection can allow those
nested builds with `allow_group_builds = true`. Explicit protections still
win. The shipped `pub_native` rule shows the complete selector.

### Cleaning nested build layouts

A marked project directory can contain several independently disposable units.
Set `select = "."` and name a `layout` on the project rule. The example below
cleans completed tile directories in any named renderer profile. It checks the
metadata at the root, the marker on the profile, and every file in the tile.

```toml
[rules.renderer]
at = "render"
markers = ["meta"]
select = "."
layout = "graphics"

[layouts.graphics]
groups = ["profiles/*"]
check = "render_root"

[[layouts.graphics.units]]
class = "early"
label = "tiles"
group = "version"
select = "tiles/*"
check = "tile"
activity = ["project_builders"]
locks = ["shared.lock"]
optional_locks = ["writer.lock"]

[trees.render_root]
json = { file = "meta", fields = { format = "integer", config = "object" } }

[trees.version]
markers = ["version2"]

[trees.tile]
name = '([a-z]+)-[0-9]+'
sibling_lock = "owner-{capture}.lock"
markers = ["done"]
allow_files = 'done|[0-9]+\.png'
```

For `render/profiles/v2/tiles/blue-1` the required locks are
`profiles/v2/shared.lock` and `profiles/v2/tiles/owner-blue.lock` under
`render`. If `profiles/v2/writer.lock` exists it must also be acquired.
Each lock must be a user-owned regular file. The cleaner holds the locks
through deletion and preserves them. Use `lock_names` under `[discovery]`
to protect extra basenames across rules. Files ending in `.lock` or `.lck`
already receive that protection.

- `groups` lists selectors relative to the anchor. A unit applies when
  its `group` tree matches and its optional `unless` tree does not. Its
  `select` is relative to the group. Here `.` selects the entire group.
  `check` on the layout validates the anchor, while `check` on the unit
  validates the selected directory. These checks run before deletion.
- `name` and `parent_name` are full regular expression matches. A tree's
  `sibling_lock` needs one capture in `name` and a basename template.
  `markers` lists required paths and `absent` forbids paths. `any_of`
  requires one of the named trees to match in addition to the other checks.
- `children` and `optional_children` map individual directory names to
  trees. `directories` applies a tree to every direct subdirectory.
  `allow_dirs` and `allow_files` match direct entry names. Setting any of
  these last three fields rejects all unlisted entries, including symlinks.
  Set `nonempty = true` to require an entry. Tree references are bounded
  to 12 levels and 256 checks per definition. Cycles fail before cleanup.
- `json` checks top-level field types in a file of at most 1 MiB. Supported
  types are `integer`, `number`, `boolean`, `string`, `object` and `array`.
  `ancestor_text` checks a small file at one of the given ancestor levels
  for both a literal prefix and a substring. Level 1 is the parent.
- Manual runs visit build units followed by early units. An explicit
  `manual_whole = true` on the layout lets the project rule select the
  whole anchor using its markers in the first pass, bypassing nested checks.
  Package source trees always use individual units.

The shipped `[layouts.cargo]` uses these fields for standard profiles,
per-crate output trees and incremental sessions. The `rust` and
`package_rust` presets share that definition.

### Ordering pressure cleanup

`pressure_stages` is an ordered list at the top of the file. Each stage has
a progress `label`, a list of `classes` and an `ages` range. Use `first`,
`rest` or `all` to select entries from `pressure_ages`. Each class must
visit every age exactly once, oldest first. Classes in the same stage
share the least-recently-used ordering. The `caches` class includes the
Docker pressure check when enabled. Layout units may choose `early` or
`builds`. Other build outputs use `builds`. The shipped schedule tries
incremental sessions before whole profiles.

The default rules also cover validated Dart analyzer buckets, Turbopack
compiler caches beside Next.js manifests, Yarn dependencies with a lockfile,
and static archives explicitly linked by a CMake-generated Ninja build.
The legacy Gradle rule requires the observed 9.3.1 store layout and skips
active Java or Gradle processes. Current transform stores need their
per-entry locks. The `[discovery]` and `[processes]` tables hold traversal
boundaries, package layout and process-name lists. Overriding a list
replaces the whole list.

### External actions

The shipped `[actions]` tables define manual package-cache cleanup, optional
journal vacuuming, manual Docker cleanup and Docker pressure recovery. Each
can be disabled independently in your normal configuration. For example,
to keep the manual Docker commands and skip package cleanup and automatic
builder pruning, use

```toml
[actions]
packages = false
docker_pressure = false
```

Ordinary configuration accepts disabled actions and unchanged copies of the
embedded definitions. Only the embedded rules can request elevation, select
a system cache directory or respond to `--docker-only`. The package rule
checks ownership and permissions on every directory in the path, considers
only regular files directly under its root and rechecks identity and age
before each batch. Project `.cache-clean` files only select filesystem paths.

To add a helper, pass `--trusted-actions /absolute/path/to/actions.toml`.
**Treat this file as executable code.** Probes and reporting steps can run
even in a dry run. Use a separate regular file owned by your non-root user,
with no symlinks in the path and no group or other write access. The file
is limited to 64 KiB. Helpers require absolute program paths and run as you
with Linux `no_new_privs`. They retain access to your files and services.
For example, a tool with a JSON status command could use

```toml
[actions.compiler]
order = 50
label = "Compiler cache"
program = "/usr/local/bin/compiler-cache"
probes = [
  { args = ["status", "--json"], format = "json", checks = [{ path = "/state", test = { equals = "idle" } }] },
]
steps = [
  { args = ["prune", "--older-than={age}s"], preview = "would prune compiler entries older than {duration}" },
]
```

- Manual actions run in ascending `order`. Set `after = "caches"`, `"early"`
  or `"builds"` for a pressure action that runs after each matching stage
  while below the high watermark. `--audit` skips all external actions.
- `when` requires all listed CLI switches. `unless` skips the action or step
  if any listed switch is set. Use names such as `all_reproducible` and
  `include_stopped_containers`.
- The engine passes each argument directly to the program. It expands
  `{age}` to seconds, `{duration}` to a readable duration and `{high}` to
  the target free bytes. Steps default to `run = "apply"`. Use `preview`
  for a dry-run message, `run = "preview"` for a dry-run reporting command
  or `run = "always"` for a report in both modes.
- Probes require successful exit. Formats `text`, `json` and `json_lines`
  also require checks. Use JSON pointers for fields. For JSON Lines,
  `select_true` must select a single distinct record. Predicates include
  `prefix`, `word`, `equals`, array `length` and `same_device`. Use `bind` and
  `matches` to compare fields across probes. `matches_env` checks a set
  variable and `matches_nonempty_env` also allows an empty override.
  Probe output can only inform comparisons. Give a check a `failure` message
  to explain why the action was skipped.
- A failed, oversized or timed-out probe skips the action. The default
  limits are 15 seconds and 1 MiB. The maximum `timeout` is 30 seconds.
  JSON Lines permits a `limit` up to 4 MiB with 256 KiB per record. A
  failed step stops cleanup unless the action sets `best_effort = true`.

## Behavior carried over

- Seven-day dry run by default, `--apply`, configurable age, verbose progress,
  explicit/repeatable build roots and protected paths, and all existing manual
  and pressure-mode switches. `cache-clean --help` lists the complete interface.
- Disposable XDG caches; Cargo registry/source/git caches; Gradle distributions,
  versioned caches, individually locked transforms and validated Maven artifacts;
  npm, Bun and Dart/Pub caches.
- Rust targets and profiles, individual rustc incremental sessions (including
  interrupted working sessions), Node dependencies, Python virtual environments
  in manual mode, CMake, relocated paru/yay CMake builds, Meson, Flutter/Dart,
  and Gradle build directories.
- Default discovery under `~/code`, `~/.scratch`, and `~/REPOS`, plus validated
  CMake builds in other non-hidden home directories and package-helper caches.
  Explicit build roots suppress the additional discovery.
- Hierarchical `.cache-clean` policies using Git ignore syntax. Positive patterns
  select disposable paths; `!` patterns preserve them; nested rules override
  parents. Excluding a directory also excludes its descendants, so a child
  exception requires the directory itself to remain included. Unmatched paths
  use normal discovery. Ordinary `.gitignore` files never authorize deletion.
- Tracked files, embedded repositories, policies, running artifacts, active
  builds, mapped files, open descriptors, command-line paths and classpaths,
  runtime installations (including Hermit's managed tools and links), globally
  installed Dart applications, foreign owners,
  and other filesystems remain protected.
- Dry runs and cleanup both check directory permissions before counting a unit.
  A nonempty read-only subtree keeps the whole unit intact. A read-only file
  in a writable directory can still be removed. Permissions are never changed.
- For build and tool-cache units, both BSD `flock` and POSIX record locks are checked. Lock files and their
  parent directories are retained, keeping their inode identities stable while
  a waiting builder might acquire them.
- Optional manual pacman-cache and archived-journal cleanup; Docker build/image/
  network cleanup, with stopped containers opt-in. Docker volumes and running
  containers are never pruned. Pressure mode only requests native Docker build
  cache GC after validating a local daemon, filesystem and builder identity.
- The same pressure stages: seven-day caches, seven-day incremental sessions,
  then caches/incrementals at three days, one day, six hours and one hour, then
  inactive builds at seven days through one hour. Within each stage, bounded
  batches are selected oldest-first, with identity, use, policy and lock checks
  before deletion. Regular-file access times contribute to pressure age;
  manual age uses modification times.
- Optional retry backoff and single-run exclusion. Exit codes: 0 for completed
  manual cleanup or resolved/no pressure, 1 for unresolved pressure or cooldown,
  and 2 for fatal/configuration errors.

## What pressure cleanup can reclaim

- Flutter test caches, compiler output in `.dart_tool/flutter_build` and
  Android module intermediates can age out independently. A served `build/web`
  tree blocks removal of its parent. A process using one Rust profile protects
  that profile. A helper script elsewhere in the checkout can run while an
  idle profile is cleaned. Build tools, open files and Cargo's build, artifact
  and profile locks still protect active work.
- Rust discovery also recognizes Cargo's per-crate `build/<crate>/<hash>`
  layout. It checks the fingerprint and output directories and preserves
  sibling binaries. Package helper discovery includes validated Cargo targets
  under a package's `src` directory beside a `PKGBUILD`.
- Hosted Pub package sources are retained. With Dart and Gradle scans enabled,
  the default Pub runtime guard permits only validated Android CMake builds
  beneath `hosted/pub.dev/<package>/android/.cxx`. Each build must have Gradle
  metadata and a CMake source directory in the package. Explicit protections
  and `--build-root` disable this additional discovery for the affected paths.

At the minimum age, the summary groups retained candidates by reason and
estimates their allocated file bytes. It excludes hard links, selected
subtrees and paths outside discovery. These figures describe the candidates
examined and can undercount inaccessible directories. Use `-v` for individual
decisions. Sizing is bounded to 8,192 directories and 1 MiB of path data.
The summary identifies units that could not be measured.

Discovery checks which branches and filenames a positive policy could select.
When only subdirectories matter it skips ordinary files. After an exhausted
pressure run with `--retry-after`, the optional retry record holds up to 10,240
fingerprints of large directories with no subdirectories. On a retry within
24 hours, matching device, inode, size and timestamps can save a directory
listing. The cleaner checks the current policy and build markers first.
With a saved inventory of these fingerprints, a retry collects incremental
sessions and other builds in one walk. Their cleanup stages, age limits and
preflight checks remain separate.
This optimization cannot select anything for deletion. A missing retry
record simply causes a full scan.

## Full disks and bounded memory

The runtime needs no temporary Git repository, disk-backed index, sort spill,
cache database or lock-file creation. A Linux abstract Unix socket provides
single-run exclusion. Retry-state persistence is best effort: ENOSPC, inode
exhaustion and read-only state paths cannot block cleanup. Log-write failures
also cannot block cleanup. User-cache traversal and generated-file reads use
`O_NOATIME`; deletion uses directory descriptors and `unlinkat` without following
symlinks.

Memory consumption is bounded independently of the number of files:

- Streaming depth-first traversal, bounded to 128 components and 4,096-byte paths.
- At most 4,096 pressure candidates by default (`--batch-size 1..65536`). A
  smaller batch saves memory but may require additional scan passes. No disk
  space is needed to sort a batch.
- Up to 16,384 discovered units per build class are reused across pressure
  stages. Larger inventories fall back to streaming rescans. Ordinary source
  files need no metadata calls during directory discovery unless a cleanup
  policy can select them; cleanup preflight still checks every candidate entry.
- Fixed-size conservative filters for process paths, tracked files and already
  selected paths. Hash collisions only retain extra
  data or underestimate reclaimable space; they never authorize deletion.
- Four cached Git indexes, represented by fixed-size filters. Index versions
  2–4 are read directly in fixed chunks with SHA-1/SHA-256 checksum validation;
  no helper loads the full index. Linked worktrees, split indexes and sparse
  indexes are supported. Split indexes conservatively retain shared entries
  deleted from the current index, and sparse directories retain descendants.
  Corrupt or unsupported indexes preserve the affected data. Process metadata
  and generated JSON/CMake files are capped at
  1 MiB; individual policy files at 64 KiB and 1,024 rules, with at most 32 nested
  policies. Oversized or ambiguous metadata is preserved rather than truncated.
- Up to 65,536 lock descriptors per unit and 1,024 remembered parent timestamps.
  Exhausted limits conservatively retain data; there is no unbounded inventory.

These bounds are not a promise that every possible policy and candidate path
fits in 64 MiB. The supplied systemd service adds a 96 MiB memory soft limit and
a 128 MiB hard limit. Foreground runs can also be placed in a memory-limited
cgroup. Git/Docker/journal helpers have their own memory needs, and an existing
Docker daemon is outside this process's memory budget.

Reclaimable space must still exist: protected, active, linked, fresh or
unrecognized data is not deleted just to meet a watermark. Filesystem damage,
read-only mounts or filesystems that cannot perform an unlink while full may
prevent recovery; errors retain the affected unit. Pressure dry runs exclude
hard links and retained locks from space estimates.

## Validation and performance

```sh
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt --all --check
shellcheck scripts/install.sh scripts/cache-clean
python3 tests/full_disk.py target/release/cache-clean
python3 tests/full_disk.py target/release/cache-clean ext4
python3 tests/large_index.py target/release/cache-clean
python3 scripts/benchmark.py target/release/cache-clean --files 200000
```

The integration tests require Python 3 and Git; the installed application does
not require Python. Full-disk tests mount disposable filesystems in private
namespaces. The tmpfs tests need unprivileged user namespaces. The ext4 tests
use `sudo -n`, `mkfs.ext4`, and a temporary loop-mounted image; they never fill the
host filesystem. Each tests zero blocks, zero inodes, and both together, with
the executable and log on the tested filesystem and a 64 MiB address-space cap.

For a comparison, pass the original script with `--baseline /path/to/cache-clean`.
The benchmark is a dry run over a generated home with a real Git index. See
[validation results](docs/validation.md) for recorded measurements and limits.
