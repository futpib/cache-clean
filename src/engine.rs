use crate::{
    cli::{Args, watermark},
    config::Paths,
    discover::{Discover, Mode},
    external,
    fs::{self, Visit},
    guard::{self, Bloom, Git, Processes},
    model::{Candidate, Kind, Progress, Usage, duration, human, log, now},
    policy::Policies,
    report::Skipped,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BinaryHeap, HashMap, HashSet},
    fs::{File, OpenOptions},
    io::Write,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    rc::Rc,
};

const MAX_LOCKS: usize = 65536;
const MAX_INVENTORY: usize = 16384;
fn ns(seconds: i64, nanos: i64) -> i64 {
    seconds.saturating_mul(1_000_000_000).saturating_add(nanos)
}
fn cutoff(now: i64, age: u64) -> i64 {
    ns(
        now.saturating_sub(i64::try_from(age).unwrap_or(i64::MAX)),
        0,
    )
}

pub fn run(args: Args) -> Result<i32> {
    let Some(_lock) = guard::run_lock()? else {
        log("Another cache-clean run is active; skipping.");
        return Ok(0);
    };
    let mut cleaner = Cleaner::new(args)?;
    cleaner.run()
}

struct ParentStamp {
    identity: (u64, u64),
    observed: i64,
    original: i64,
}
struct Cleaner {
    args: Args,
    paths: Paths,
    ages: Vec<u64>,
    filesystem: PathBuf,
    device: u64,
    low: u64,
    high: u64,
    rules: Policies,
    git: Git,
    processes: Option<Processes>,
    declared_batch: Option<(PathBuf, usize)>,
    inherited: Bloom,
    removed: Bloom,
    removed_count: u64,
    parents: HashMap<PathBuf, ParentStamp>,
    inventories: [Option<Vec<Candidate>>; 2],
    inventoried: [bool; 2],
    skipped: Skipped,
    by_rule: BTreeMap<String, (u64, u64)>,
    leaves: fs::Leaves,
    progress: Rc<Progress>,
    now: i64,
    projected: Option<u64>,
    sized_count: u64,
    cache_count: u64,
    cache_bytes: u64,
    build_count: u64,
    build_bytes: u64,
}
impl Cleaner {
    fn new(args: Args) -> Result<Self> {
        let home =
            PathBuf::from(std::env::var_os("HOME").context("HOME is not set")?).canonicalize()?;
        let filesystem = args.filesystem.as_deref().unwrap_or(&home).canonicalize()?;
        let device = std::fs::metadata(&filesystem)?.dev();
        let (paths, ages) = Paths::load(&args, home)?;
        let (capacity, _) = fs::space(&filesystem)?;
        let low = watermark(&args.low_watermark, capacity)?;
        let high = watermark(&args.high_watermark, capacity)?;
        ensure!(
            0 < low && low < high && high < capacity,
            "watermarks must satisfy 0 < low < high < filesystem capacity"
        );
        let verbose = args.verbose;
        Ok(Self {
            args,
            paths,
            ages,
            filesystem,
            device,
            low,
            high,
            rules: Policies::new(),
            git: Git::new(),
            processes: None,
            declared_batch: None,
            inherited: guard::inherited_files(),
            removed: Bloom::new(2 * 1024 * 1024),
            removed_count: 0,
            parents: HashMap::new(),
            inventories: [None, None],
            inventoried: [false; 2],
            skipped: Skipped::default(),
            by_rule: BTreeMap::new(),
            leaves: fs::Leaves::default(),
            progress: Rc::new(Progress::new(verbose)),
            now: now(),
            projected: None,
            sized_count: 0,
            cache_count: 0,
            cache_bytes: 0,
            build_count: 0,
            build_bytes: 0,
        })
    }
    fn free(&self) -> Result<u64> {
        Ok(self.projected.unwrap_or(fs::space(&self.filesystem)?.1))
    }
    fn was_removed(&self, path: &Path) -> bool {
        self.removed_count != 0 && self.removed.ancestor_present(path)
    }
    fn busy(&mut self, item: &Candidate, force: bool) -> Result<bool> {
        if self.inherited.contains(&item.path) {
            return Ok(true);
        }
        if let Some(processes) = self.processes.as_mut() {
            processes.refresh(force, &self.paths.rules.processes)?;
        } else {
            self.processes = Some(Processes::new(&self.paths.rules.processes)?);
        }
        Ok(self
            .processes
            .as_ref()
            .unwrap()
            .busy(item, self.args.pressure, &self.paths.rules))
    }
    fn busy_before_removal(&mut self, item: &Candidate) -> Result<bool> {
        // A policy may select thousands of sibling files. Share one process
        // snapshot for a short batch, still subject to the normal time limit.
        let batch = self.declared_batch.take();
        if self.args.apply && item.kind == Kind::Declared && fs::regular(&item.path) {
            let parent = item.path.parent().context("no parent")?;
            let (dir, count) = batch
                .filter(|(dir, count)| dir == parent && *count < 128)
                .unwrap_or_else(|| (parent.to_owned(), 0));
            let busy = self.busy(item, count == 0)?;
            if !busy {
                self.declared_batch = Some((dir, count + 1));
            }
            return Ok(busy);
        }
        self.busy(
            item,
            self.args.apply && item.kind != Kind::Cache && !item.early(),
        )
    }
    fn protected(&self, item: &Candidate) -> bool {
        if item.kind == Kind::GroupBuild {
            self.paths.group_build_protected(&item.path)
        } else {
            self.paths.protected(&item.path)
        }
    }
    fn inspect(&mut self, item: &Candidate, locks: Option<&Locks>) -> Result<Usage> {
        let preflight = locks.is_some();
        self.progress.check("inspect", &item.path);
        ensure!(
            !self.protected(item) && !self.was_removed(&item.path),
            "protected or already selected"
        );
        let meta = std::fs::symlink_metadata(&item.path)?;
        ensure!(
            !meta.is_symlink() || item.kind == Kind::Cache,
            "symlink build/cache unit"
        );
        // Validate parent components even for symlinks that may be unlinked as cache entries.
        let parent = item.path.parent().context("no parent")?;
        let directory = fs::open(parent, libc::O_RDONLY | libc::O_DIRECTORY)?;
        fs::require_writable(directory.as_raw_fd(), parent)?;
        let device = if self.args.pressure {
            self.device
        } else {
            meta.dev()
        };
        if preflight && self.args.apply {
            self.rules.refresh();
        }
        let decision = self.rules.state(&item.path, meta.is_dir())?;
        let state = decision.state;
        ensure!(
            state != Some(false)
                && (item.kind != Kind::Declared
                    || state == Some(true)
                    || decision.duplicate.is_some()),
            "retained by cleanup policy"
        );
        let mut usage = Usage {
            dev: meta.dev(),
            ino: meta.ino(),
            ..Usage::default()
        };
        fs::walk(&item.path, device, true, &mut |path, metadata| {
            self.progress.check("inspect contents", path);
            if let Some(rule) = &item.rule {
                ensure!(
                    rule.allows(&item.path, path, metadata),
                    "unrecognized rule contents"
                );
            }
            if self.was_removed(path) {
                return Ok(Visit::Prune);
            }
            ensure!(
                path.file_name()
                    .is_none_or(|n| n != fs::POLICY && n != ".git"),
                "protected descendant"
            );
            if state != Some(true) && path != item.path {
                let child = self.rules.state(path, metadata.is_dir())?;
                ensure!(
                    child.state != Some(false) && child.duplicate.is_none(),
                    "retained descendant"
                );
            }
            let modified = self.original_mtime(path, metadata);
            let used = if self.args.pressure && metadata.is_file() {
                modified.max(ns(metadata.atime(), metadata.atime_nsec()))
            } else {
                modified
            };
            usage.used = usage.used.max(used);
            // Another candidate or a retained path may still own these blocks.
            if metadata.is_file()
                && metadata.nlink() == 1
                && !fs::lock_name(path, &self.paths.rules.discovery.lock_names)
                && !locks.is_some_and(|l| l.identities.contains(&(metadata.dev(), metadata.ino())))
            {
                usage.bytes = usage
                    .bytes
                    .saturating_add(metadata.blocks().saturating_mul(512));
            }
            Ok(Visit::Descend)
        })?;
        if preflight && let Some(keep) = decision.duplicate {
            ensure!(
                !self.was_removed(&keep) && self.rules.state(&keep, false)?.state == Some(false),
                "duplicate requires a retained original"
            );
            fs::require_duplicate(&item.path, &meta, &keep)?;
        }
        Ok(usage)
    }
    fn valid(&self, item: &Candidate) -> Result<bool> {
        if matches!(item.kind, Kind::BuildUnit(_))
            && item
                .rule
                .as_ref()
                .is_some_and(|r| r.spec.scope == crate::rules::Scope::Package)
        {
            let target = item.target.as_deref().context("missing package target")?;
            ensure!(
                fs::regular(
                    &item
                        .project
                        .join(&self.paths.rules.discovery.package_marker)
                ) && target.starts_with(
                    item.project
                        .join(&self.paths.rules.discovery.package_sources)
                ),
                "unrecognized package layout"
            );
        }
        if let Some(rule) = &item.rule {
            ensure!(
                rule.verify(item, self.args.pressure)?,
                "unrecognized rule layout"
            );
        }
        Ok(match item.kind {
            Kind::Cache | Kind::Tool | Kind::Declared => true,
            Kind::Generated | Kind::Project | Kind::GroupBuild => item.rule.is_some(),
            Kind::BuildUnit(_) => item.unit().is_some(),
            Kind::PackageBuild => {
                let package = item.target.as_deref().context("missing package")?;
                item.rule.is_some()
                    && (fs::regular(&package.join(&self.paths.rules.discovery.package_marker))
                        || fs::exists(&package.join(".git")))
            }
        })
    }
    fn locks(&mut self, item: &Candidate) -> Result<Locks> {
        let mut locks = Locks::new();
        for lock in &item.locks {
            locks.add(lock)?;
        }
        if matches!(item.kind, Kind::BuildUnit(_)) {
            let layout = item
                .rule
                .as_ref()
                .and_then(|r| r.layout.as_ref())
                .context("missing build layout")?;
            ensure!(
                layout.verify(item, &mut |path| locks.add(path))?,
                "unrecognized build layout"
            );
        }
        if item.kind != Kind::Cache {
            let device = std::fs::symlink_metadata(&item.path)?.dev();
            fs::walk(&item.path, device, true, &mut |path, meta| {
                self.progress.check("check locks", path);
                if meta.is_file() && fs::lock_name(path, &self.paths.rules.discovery.lock_names) {
                    locks.add(path)?;
                }
                Ok(Visit::Descend)
            })?;
        }
        Ok(locks)
    }
    fn process(
        &mut self,
        mut item: Candidate,
        selected: Option<Usage>,
        age: u64,
        ignore_age: bool,
    ) -> Result<()> {
        if self.was_removed(&item.path) {
            return Ok(());
        }
        let result = (|| -> Result<()> {
            ensure!(!self.busy_before_removal(&item)?, "in use");
            let scope = item.path.parent().unwrap();
            ensure!(!self.git.tracked(&item.path, scope)?, "Git tracked");
            let locks = self.locks(&item)?;
            ensure!(self.valid(&item)?, "unrecognized build");
            let usage = self.inspect(&item, Some(&locks))?;
            if let Some(previous) = selected {
                ensure!(
                    usage.dev == previous.dev
                        && usage.ino == previous.ino
                        && usage.used <= previous.used,
                    "changed since selection"
                );
            }
            ensure!(ignore_age || usage.used <= cutoff(self.now, age), "fresh");
            if self.args.apply {
                let parent = self.remember_parent(scope, item.kind);
                fs::remove(
                    &item.path,
                    (usage.dev, usage.ino),
                    (item.kind != Kind::Cache).then_some(fs::HeldLocks {
                        names: &self.paths.rules.discovery.lock_names,
                        identities: &locks.identities,
                    }),
                )?;
                if let Some(mut stamp) = parent
                    && let Ok(meta) = std::fs::symlink_metadata(scope)
                    && stamp.identity == (meta.dev(), meta.ino())
                {
                    stamp.observed = ns(meta.mtime(), meta.mtime_nsec());
                    self.parents.insert(scope.into(), stamp);
                }
            } else if let Some(free) = &mut self.projected {
                *free = free.saturating_add(usage.bytes);
            }
            item.usage = usage;
            self.removed.insert(&item.path);
            self.removed_count += 1;
            if usage.bytes > 0 {
                self.sized_count += 1;
            }
            self.progress.add(usage.bytes);
            if self.args.audit {
                let name = item
                    .rule
                    .as_ref()
                    .map_or(item.kind.label(), |r| r.id.as_str());
                let total = self.by_rule.entry(name.to_string()).or_default();
                total.0 += 1;
                total.1 = total.1.saturating_add(usage.bytes);
            }
            if matches!(item.kind, Kind::Cache | Kind::Tool) {
                self.cache_count += 1;
                self.cache_bytes = self.cache_bytes.saturating_add(usage.bytes);
            } else {
                self.build_count += 1;
                self.build_bytes = self.build_bytes.saturating_add(usage.bytes);
            }
            if self.args.verbose
                && let Some(rule) = &item.rule
            {
                log(format_args!(
                    "rule {} matched {}",
                    rule.id,
                    item.path.display()
                ));
            }
            let sampled = item.kind == Kind::Declared
                || (item.kind == Kind::Generated
                    && item.rule.as_ref().is_none_or(|r| !r.spec.report_each));
            if self.args.verbose
                || (!self.args.audit
                    && usage.bytes > 0
                    && ((!sampled && item.kind != Kind::Cache)
                        || sampled && usage.bytes >= 16 * 1024 * 1024
                        || self.sized_count <= 10
                        || self.sized_count.is_multiple_of(1000)))
            {
                let action = if self.args.apply {
                    "removed"
                } else {
                    "would-remove"
                };
                let scope = if item.kind == Kind::PackageBuild {
                    "package-"
                } else {
                    ""
                };
                self.progress.item(
                    format_args!("{action} {scope}{} {}", item.label(), item.path.display()),
                    usage.bytes,
                );
            }
            Ok(())
        })();
        if let Err(error) = result {
            self.progress.detail(&error.to_string(), &item.path);
            if self.args.pressure && Some(&age) == self.ages.last() {
                self.skipped.record(&item, &error.to_string());
            }
        }
        Ok(())
    }
    fn original_mtime(&self, path: &Path, meta: &std::fs::Metadata) -> i64 {
        let time = ns(meta.mtime(), meta.mtime_nsec());
        if meta.is_dir()
            && let Some(stamp) = self.parents.get(path)
            && stamp.identity == (meta.dev(), meta.ino())
            && stamp.observed == time
        {
            return stamp.original;
        }
        time
    }
    fn remember_parent(&self, path: &Path, kind: Kind) -> Option<ParentStamp> {
        // Only the immediate parent changes when removing a unit. Keep early
        // child timestamps until parent cleanup, even after large batches.
        if !self.args.pressure
            || kind == Kind::Cache
            || path == self.paths.home
            || !path.starts_with(&self.paths.home)
            || (self.parents.len() >= 1024 && !self.parents.contains_key(path))
        {
            return None;
        }
        let meta = std::fs::symlink_metadata(path).ok()?;
        Some(ParentStamp {
            identity: (meta.dev(), meta.ino()),
            original: self.original_mtime(path, &meta),
            observed: ns(meta.mtime(), meta.mtime_nsec()),
        })
    }
    fn prepare_inventory(&mut self, mode: Mode, index: usize) -> Result<()> {
        if self.inventoried[index] {
            return Ok(());
        }
        // After an exhausted attempt both inventories are usually needed.
        // Share discovery only. Selection and preflight still run at each stage.
        let mode = if mode == Mode::Early && !self.inventoried[1] && self.leaves.retry() {
            Mode::Inventory
        } else {
            mode
        };
        let classes = if mode == Mode::Inventory {
            0..=1
        } else {
            index..=index
        };
        for i in classes.clone() {
            self.inventories[i] = Some(Vec::new());
        }
        let mut discovery = Discover::new(self.paths.clone(), self.progress.clone());
        discovery.leaves = std::mem::take(&mut self.leaves);
        let before = discovery.leaves.hits;
        log("discovering build units (bounded inventory)");
        discovery.scan(mode, &mut |item| {
            let slot = &mut self.inventories[usize::from(!item.early())];
            if let Some(items) = slot {
                if items.len() == MAX_INVENTORY {
                    *slot = None;
                } else {
                    items.push(item);
                }
            }
            Ok(true)
        })?;
        self.leaves = discovery.leaves;
        log(format_args!(
            "skipped listings of {} unchanged leaf directories",
            self.leaves.hits - before
        ));
        for i in classes {
            self.inventoried[i] = true;
            if let Some(items) = &self.inventories[i] {
                log(format_args!("discovered {} build unit(s)", items.len()));
            } else {
                log("build inventory bound reached; using streaming discovery for this class");
            }
        }
        Ok(())
    }
    fn consider(
        &mut self,
        mut item: Candidate,
        age: u64,
        cursor: &Option<(i64, PathBuf)>,
        batch: &mut BinaryHeap<Candidate>,
    ) -> Result<bool> {
        if self.was_removed(&item.path) || self.protected(&item) {
            return Ok(true);
        }
        let result = (|| -> Result<()> {
            ensure!(!self.busy(&item, false)?, "in use");
            item.usage = self.inspect(&item, None)?;
            ensure!(
                item.usage.bytes > 0 && item.usage.used <= cutoff(self.now, age),
                "fresh or empty"
            );
            if cursor
                .as_ref()
                .is_some_and(|(used, path)| item.key() <= (*used, path.as_path()))
            {
                return Ok(());
            }
            if batch.len() < self.args.batch_size as usize {
                batch.push(item.clone());
            } else if batch.peek().is_some_and(|last| item < *last) {
                batch.pop();
                batch.push(item.clone());
            }
            Ok(())
        })();
        if let Err(error) = result {
            self.progress.detail(&error.to_string(), &item.path);
            if cursor.is_none() && Some(&age) == self.ages.last() {
                self.skipped.record(&item, &error.to_string());
            }
        }
        Ok(true)
    }
    fn stage(&mut self, modes: &[Mode], age: u64) -> Result<()> {
        let mut cursor: Option<(i64, PathBuf)> = None;
        loop {
            if !self.args.audit && self.free()? >= self.high {
                break;
            }
            let mut batch = BinaryHeap::<Candidate>::with_capacity(self.args.batch_size as usize);
            for mode in modes {
                if matches!(mode, Mode::Builds | Mode::Early) {
                    let index = usize::from(*mode == Mode::Builds);
                    self.prepare_inventory(*mode, index)?;
                    if let Some(items) = self.inventories[index].take() {
                        for item in &items {
                            self.consider(item.clone(), age, &cursor, &mut batch)?;
                        }
                        self.inventories[index] = Some(items);
                        continue;
                    }
                }
                let mut discovery = Discover::new(self.paths.clone(), self.progress.clone());
                discovery.scan(*mode, &mut |item| {
                    self.consider(item, age, &cursor, &mut batch)
                })?;
            }
            if batch.is_empty() {
                break;
            }
            let full = batch.len() == self.args.batch_size as usize;
            let sorted = batch.into_sorted_vec();
            let last = sorted.last().unwrap();
            cursor = Some((last.usage.used, last.path.clone()));
            log(format_args!(
                "processing {} candidate(s) in LRU order",
                sorted.len()
            ));
            for item in sorted {
                if !self.args.audit && self.free()? >= self.high {
                    break;
                }
                let usage = item.usage;
                self.process(item, Some(usage), age, false)?;
            }
            if !full {
                break;
            }
        }
        Ok(())
    }
    fn retry_path(&self) -> PathBuf {
        std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| self.paths.home.join(".local/state"))
            .join("cache-clean/pressure.json")
    }
    fn clear_retry(&self) {
        if self.args.apply && self.args.retry_after != 0 {
            let _ = std::fs::remove_file(self.retry_path());
        }
    }
    fn retry_ready(&mut self) -> bool {
        if !self.args.apply || self.args.retry_after == 0 {
            return true;
        }
        let identity = serde_json::json!([self.filesystem, self.low, self.high]);
        let state_path = self.retry_path();
        if let Ok(bytes) = fs::read(&state_path, 256 * 1024)
            && let Ok(state) = serde_json::from_slice::<serde_json::Value>(&bytes)
        {
            let elapsed = (self.now as f64 - state["started"].as_f64().unwrap_or(0.0)).max(0.0);
            if state["identity"] == identity && elapsed < self.args.retry_after as f64 {
                log(format_args!(
                    "previous cleanup attempt is cooling down, retry in {}",
                    duration((self.args.retry_after as f64 - elapsed).ceil() as u64)
                ));
                return false;
            }
            if state["identity"] == identity
                && elapsed < 86400.0
                && let Some(keys) = state["leaves"].as_array()
            {
                self.leaves.restore(keys);
            }
        }
        self.write_retry(false);
        true
    }
    fn write_retry(&self, exhausted: bool) {
        if !self.args.apply || self.args.retry_after == 0 {
            return;
        }
        let state_path = self.retry_path();
        let mut record = serde_json::json!({"identity": [self.filesystem, self.low, self.high], "started": self.now});
        if exhausted {
            record["leaves"] = serde_json::json!(self.leaves.current);
        }
        let temporary = state_path.with_file_name(format!(".pressure.{}.tmp", std::process::id()));
        let result = (|| -> Result<()> {
            std::fs::create_dir_all(state_path.parent().unwrap())?;
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&temporary)?;
            serde_json::to_writer(&mut file, &record)?;
            file.flush()?;
            std::fs::rename(&temporary, &state_path)?;
            Ok(())
        })();
        if let Err(error) = result {
            let _ = std::fs::remove_file(&temporary);
            log(format_args!(
                "retry state unavailable ({error}); continuing cleanup without persistent backoff"
            ));
        }
    }
    fn run(&mut self) -> Result<i32> {
        if self.args.docker_only {
            external::docker_age(&self.args)?;
            return Ok(0);
        }
        if !self.args.pressure {
            let before = fs::space(Path::new("/"))?.1;
            let action = if self.args.apply {
                "Applying cleanup"
            } else {
                "Dry run"
            };
            let age = duration(self.args.age);
            if self.args.all_reproducible {
                log(format_args!(
                    "{action} for all reproducible items (ordinary caches, networks and journals older than {age})"
                ));
            } else {
                log(format_args!("{action} for items older than {age}"));
            }
            let mut discovery = Discover::new(self.paths.clone(), self.progress.clone());
            discovery.scan(Mode::Caches, &mut |item| {
                let ignore = self.args.all_reproducible && item.kind == Kind::Tool;
                self.process(item, None, self.args.age, ignore)?;
                Ok(true)
            })?;
            if !self.args.no_builds {
                for mode in [Mode::ManualBuilds, Mode::ManualEarly] {
                    discovery.scan(mode, &mut |item| {
                        self.process(item, None, self.args.age, self.args.all_reproducible)?;
                        Ok(true)
                    })?;
                }
            }
            if !self.args.no_system {
                let (count, bytes) = external::system(
                    &self.args,
                    &self.progress,
                    self.now
                        .saturating_sub(i64::try_from(self.args.age).unwrap_or(i64::MAX)),
                )?;
                self.cache_count += count;
                self.cache_bytes = self.cache_bytes.saturating_add(bytes);
            }
            if !self.args.no_docker {
                external::docker_age(&self.args)?;
            }
            log(format_args!(
                "{} {} cache file/unit(s) ({}) and {} build unit(s) ({}), {} total",
                if self.args.apply {
                    "Selected"
                } else {
                    "Would select"
                },
                self.cache_count,
                human(self.cache_bytes),
                self.build_count,
                human(self.build_bytes),
                self.progress.total()
            ));
            if self.args.apply {
                let after = fs::space(Path::new("/"))?.1;
                log(format_args!(
                    "root filesystem allocation {} by {}",
                    if after >= before {
                        "decreased"
                    } else {
                        "grew concurrently"
                    },
                    human(after.abs_diff(before))
                ));
            }
            return Ok(0);
        }
        let initial = self.free()?;
        log(format_args!(
            "available {}; start below {}; stop at {}",
            human(initial),
            human(self.low),
            human(self.high)
        ));
        if !self.args.audit && initial >= self.low {
            self.clear_retry();
            log("healthy; no discovery or cleanup needed");
            return Ok(0);
        }
        if !self.retry_ready() {
            return Ok(1);
        }
        if !self.args.apply {
            self.projected = Some(initial);
            log("dry run: conservative projection excludes hard-linked files and preserved locks");
        }
        let stages = self.paths.stages.clone();
        for (index, stage) in stages.iter().enumerate() {
            if !self.args.audit && self.free()? >= self.high {
                break;
            }
            log(format_args!(
                "stage {}: {} idle for at least {}",
                index + 1,
                stage.label,
                duration(stage.age)
            ));
            self.stage(&stage.classes, stage.age)?;
            if stage.classes.contains(&Mode::Caches) {
                self.docker(stage.age)?;
            }
        }
        self.skipped
            .report(self.device, &self.removed, &self.progress);
        let final_space = self.free()?;
        log(format_args!(
            "selected {} of caches and {} of build artifacts, {} total",
            human(self.cache_bytes),
            human(self.build_bytes),
            self.progress.total()
        ));
        log(format_args!(
            "{} available {}; {} removal(s)",
            if self.args.apply {
                "measured"
            } else {
                "projected"
            },
            human(final_space),
            self.removed_count
        ));
        if self.args.audit {
            let mut totals: Vec<_> = self.by_rule.iter().collect();
            totals.sort_by_key(|(_, (_, bytes))| std::cmp::Reverse(*bytes));
            for (name, (count, bytes)) in totals {
                log(format_args!(
                    "eligible {name}: {count} unit(s), {} ({bytes} bytes)",
                    human(*bytes)
                ));
            }
            log(format_args!(
                "audit complete: {} eligible on this filesystem; no changes made",
                human(final_space.saturating_sub(initial))
            ));
            return Ok(0);
        }
        if final_space < self.high {
            self.write_retry(true);
            log("target unmet; protected data retained");
            Ok(1)
        } else {
            self.clear_retry();
            log("target reached; stopping");
            Ok(0)
        }
    }
    fn docker(&self, age: u64) -> Result<()> {
        if !self.args.no_docker && self.free()? < self.high {
            external::docker_pressure(self.device, self.high, age, self.args.apply);
        }
        Ok(())
    }
}

struct Locks {
    files: Vec<File>,
    identities: HashSet<(u64, u64)>,
}
impl Locks {
    fn new() -> Self {
        Self {
            files: Vec::new(),
            identities: HashSet::new(),
        }
    }
    fn add(&mut self, path: &Path) -> Result<()> {
        let meta = std::fs::symlink_metadata(path)?;
        ensure!(meta.is_file() && meta.uid() == fs::uid(), "unsafe lock");
        if self.identities.contains(&(meta.dev(), meta.ino())) {
            return Ok(());
        }
        ensure!(
            self.files.len() < MAX_LOCKS,
            "lock count exceeds fixed bound; preserving unit"
        );
        let file = fs::open(path, libc::O_RDWR)?;
        let current = file.metadata()?;
        ensure!(
            current.dev() == meta.dev() && current.ino() == meta.ino(),
            "lock identity changed"
        );
        fs::lock(&file)?;
        self.identities.insert((meta.dev(), meta.ino()));
        self.files.push(file);
        Ok(())
    }
}
