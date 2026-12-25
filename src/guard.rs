use crate::{
    external, fs, index,
    model::{Candidate, Kind},
    rules::{Activity, ProcessNames, Rules, named},
};
use anyhow::{Result, ensure};
use std::{
    collections::{BTreeSet, VecDeque},
    fs::File,
    hash::{Hash, Hasher},
    io::Read,
    os::{
        linux::net::SocketAddrExt,
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

// Fixed-size, conservative membership: collisions can only retain extra data.
// There are no false negatives and the filters are never cleared mid-pass.
#[derive(Clone)]
pub struct Bloom {
    words: Box<[u64]>,
}
impl Bloom {
    pub fn new(bytes: usize) -> Self {
        Self {
            words: vec![0; bytes / 8].into_boxed_slice(),
        }
    }
    fn hashes<T: Hash + ?Sized>(value: &T) -> (u64, u64) {
        let mut hash = std::collections::hash_map::DefaultHasher::new();
        value.hash(&mut hash);
        let a = hash.finish();
        (a, a.rotate_left(23).wrapping_mul(0x9e3779b97f4a7c15) | 1)
    }
    pub fn insert<T: Hash + ?Sized>(&mut self, value: &T) {
        let (a, b) = Self::hashes(value);
        for i in 0..4 {
            let bit = a.wrapping_add(b.wrapping_mul(i)) as usize % (self.words.len() * 64);
            self.words[bit / 64] |= 1 << (bit % 64);
        }
    }
    pub fn contains<T: Hash + ?Sized>(&self, value: &T) -> bool {
        let (a, b) = Self::hashes(value);
        (0..4).all(|i| {
            let bit = a.wrapping_add(b.wrapping_mul(i)) as usize % (self.words.len() * 64);
            self.words[bit / 64] & (1 << (bit % 64)) != 0
        })
    }
    pub fn ancestors(&mut self, path: &Path) {
        for ancestor in path.ancestors() {
            self.insert(ancestor);
        }
    }
    pub fn ancestor_present(&self, path: &Path) -> bool {
        path.ancestors().any(|p| self.contains(p))
    }
}
pub fn run_lock() -> Result<Option<std::os::unix::net::UnixDatagram>> {
    let name = format!("cache-clean.uid.{}", fs::uid());
    let address = std::os::unix::net::SocketAddr::from_abstract_name(name)?;
    match std::os::unix::net::UnixDatagram::bind_addr(&address) {
        Ok(socket) => Ok(Some(socket)),
        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => Ok(None),
        Err(error) => Err(error.into()),
    }
}
pub fn inherited_files() -> Bloom {
    let mut paths = Bloom::new(256 * 1024);
    if let Ok(entries) = std::fs::read_dir("/proc/self/fd") {
        for entry in entries.flatten() {
            if let Ok(path) = std::fs::read_link(entry.path())
                && path.is_absolute()
                && !path.starts_with("/proc")
            {
                paths.ancestors(&path);
            }
        }
    }
    paths
}
fn proc_bytes(path: &Path) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 1024 * 1024, "process metadata too large");
    Ok(bytes)
}
pub struct Processes {
    active: Bloom,
    compilers: Bloom,
    builders: Bloom,
    build_tools: Bloom,
    child_cwds: Bloom,
    running: BTreeSet<String>,
    versions: BTreeSet<(String, String)>,
    commands: BTreeSet<String>,
    overflow: bool,
    refreshed: Instant,
}
impl Processes {
    pub fn new(names: &ProcessNames) -> Result<Self> {
        let mut snapshot = Self {
            active: Bloom::new(1024 * 1024),
            compilers: Bloom::new(256 * 1024),
            builders: Bloom::new(1024 * 1024),
            build_tools: Bloom::new(256 * 1024),
            child_cwds: Bloom::new(256 * 1024),
            running: BTreeSet::new(),
            versions: BTreeSet::new(),
            commands: Default::default(),
            overflow: false,
            refreshed: Instant::now(),
        };
        for entry in std::fs::read_dir("/proc")? {
            let entry = entry?;
            let name = entry.file_name();
            if !name.as_bytes().iter().all(u8::is_ascii_digit) {
                continue;
            }
            let process = entry.path();
            if !entry.metadata().is_ok_and(|m| m.uid() == fs::uid()) {
                continue;
            }
            if snapshot
                .process(
                    &process,
                    names,
                    name.as_bytes() == std::process::id().to_string().as_bytes(),
                )
                .is_err()
                && process.exists()
            {
                snapshot.overflow = true;
            }
        }
        Ok(snapshot)
    }
    fn process(&mut self, process: &Path, names: &ProcessNames, own: bool) -> Result<()> {
        let command = String::from_utf8_lossy(&proc_bytes(&process.join("comm"))?)
            .trim()
            .to_string();
        if self.commands.len() >= 1024 {
            self.overflow = true;
        } else {
            self.commands.insert(command.clone());
        }
        let compiler = named(&names.groups["compilers"], &command);
        let tool = compiler || named(&names.groups["build_tools"], &command);
        let builder = tool || named(&names.groups["builders"], &command);
        for (id, guard) in &names.guards {
            if named(&names.groups[&guard.processes], &command) {
                self.running.insert(id.clone());
            }
        }
        let cwd = match std::fs::read_link(process.join("cwd")) {
            Ok(cwd) => cwd,
            Err(_) => return Ok(()),
        };
        self.add(&cwd, compiler, builder, tool);
        if let Some(parent) = cwd.parent() {
            self.child_cwds.ancestors(parent);
        }
        if let Ok(exe) = std::fs::read_link(process.join("exe")) {
            self.add(&exe, compiler, builder, tool);
        }
        if !own {
            let arguments = proc_bytes(&process.join("cmdline"))?;
            let mut version_for: &[String] = &[];
            for arg in arguments.split(|b| *b == 0) {
                if !arg.is_empty() {
                    for id in version_for {
                        if self.versions.len() < 256 && arg.len() <= 128 {
                            self.versions
                                .insert((id.clone(), String::from_utf8_lossy(arg).into()));
                        } else {
                            self.overflow = true;
                        }
                    }
                }
                version_for = names
                    .version_tokens
                    .get(arg)
                    .map(Vec::as_slice)
                    .unwrap_or_default();
                let value = if arg.starts_with(b"-") {
                    arg.splitn(2, |b| *b == b'=').nth(1).unwrap_or(arg)
                } else {
                    arg
                };
                if value.starts_with(b"/") {
                    self.add(
                        Path::new(std::ffi::OsStr::from_bytes(value)),
                        compiler,
                        builder,
                        tool,
                    );
                }
                for part in value.split(|b| *b == b':').filter(|p| !p.is_empty()) {
                    let path = Path::new(std::ffi::OsStr::from_bytes(part));
                    if path.is_absolute() {
                        self.add(path, compiler, builder, tool);
                    } else if let Ok(path) = cwd.join(path).canonicalize() {
                        self.add(&path, compiler, builder, tool);
                    }
                }
            }
        }
        for folder in ["fd", "map_files"] {
            if let Ok(entries) = std::fs::read_dir(process.join(folder)) {
                for file in entries.flatten() {
                    // Streaming discovery keeps directory handles open. They
                    // are our scanner, not another program using the build.
                    // Inherited handles were captured before discovery began.
                    if own && folder == "fd" {
                        continue;
                    }
                    if let Ok(path) = std::fs::read_link(file.path())
                        && path.is_absolute()
                    {
                        self.add(&path, compiler, builder, tool);
                    }
                }
            }
        }
        Ok(())
    }
    fn add(&mut self, path: &Path, compiler: bool, builder: bool, tool: bool) {
        if tool {
            self.build_tools.ancestors(path);
        }
        self.active.ancestors(path);
        if compiler {
            self.compilers.ancestors(path);
        }
        if builder {
            self.builders.ancestors(path);
        }
    }
    pub fn refresh(&mut self, force: bool, names: &ProcessNames) -> Result<()> {
        if force || self.refreshed.elapsed() >= Duration::from_secs(1) {
            *self = Self::new(names)?;
        }
        Ok(())
    }
    pub fn busy(&self, item: &Candidate, pressure: bool, rules: &Rules) -> bool {
        if self.overflow || self.active.contains(&item.path) {
            return true;
        }
        if let Some(rule) = &item.rule {
            if rule.spec.block_processes.iter().any(|pattern| {
                if let Some(prefix) = pattern.strip_suffix('*') {
                    self.commands.iter().any(|s| s.starts_with(prefix))
                } else {
                    self.commands.contains(pattern)
                }
            }) {
                return true;
            }
            for id in &rule.spec.block_tools {
                if self.running.contains(id) || self.versions.iter().any(|(tool, _)| tool == id) {
                    return true;
                }
            }
            for id in &rule.spec.tools {
                let guard = &rules.processes.guards[id];
                let mut versions = self
                    .versions
                    .iter()
                    .filter(|(tool, _)| tool == id)
                    .peekable();
                if versions.peek().is_none() {
                    if self.running.contains(id) {
                        return true;
                    }
                    continue;
                }
                let Some(directory) = item
                    .path
                    .strip_prefix(&item.project)
                    .ok()
                    .and_then(|p| p.components().next())
                    .and_then(|c| c.as_os_str().to_str())
                else {
                    return true;
                };
                let version = guard.version(directory);
                if versions.any(|(_, v)| v == version) {
                    return true;
                }
            }
            let activity = if let Some(unit) = item.unit() {
                Some(&unit.activity)
            } else if pressure {
                rule.spec
                    .pressure_activity
                    .as_ref()
                    .or(rule.spec.activity.as_ref())
            } else {
                rule.spec.activity.as_ref()
            };
            if let Some(checks) = activity {
                return checks.iter().any(|check| match check {
                    Activity::Project => self.active.contains(&item.project),
                    Activity::Parent => item.path.parent().is_some_and(|p| self.active.contains(p)),
                    Activity::ProjectCompilers => self.compilers.contains(&item.project),
                    Activity::ProjectBuilders => self.builders.contains(&item.project),
                    Activity::ProjectBuildTools => self.build_tools.contains(&item.project),
                    Activity::ProjectChildCwd => self.child_cwds.contains(&item.project),
                    Activity::AnchorBuilders => item
                        .target
                        .as_ref()
                        .is_some_and(|base| self.builders.contains(base)),
                });
            }
        }
        match item.kind {
            Kind::Declared
                if item.path.extension().is_some_and(|ext| {
                    rules
                        .discovery
                        .build_outputs
                        .iter()
                        .any(|s| ext == s.as_str())
                }) =>
            {
                self.build_tools.contains(&item.project)
            }
            Kind::Generated => {
                self.builders.contains(&item.project)
                    || item
                        .target
                        .as_ref()
                        .is_some_and(|base| self.builders.contains(base))
            }
            Kind::Cache | Kind::Declared | Kind::Tool => false,
            _ => self.active.contains(&item.project),
        }
    }
}

pub fn repository(path: &Path) -> Option<PathBuf> {
    path.ancestors()
        .find(|p| fs::exists(&p.join(".git")))
        .map(Path::to_path_buf)
}
pub fn project(source: &Path, home: &Path) -> PathBuf {
    repository(source)
        .filter(|p| p != home)
        .unwrap_or_else(|| source.to_path_buf())
}
struct Tracked {
    root: PathBuf,
    index: PathBuf,
    stamp: Option<(u64, i64, i64, u64)>,
    paths: Bloom,
    trees: Bloom,
    valid: bool,
}
pub struct Git {
    entries: VecDeque<Tracked>,
}
impl Git {
    pub fn new() -> Self {
        Self {
            entries: VecDeque::new(),
        }
    }
    pub fn tracked(&mut self, path: &Path, scope: &Path) -> Result<bool> {
        // Discover again before deletion: a repository can be initialized or
        // nested while a long streaming scan is running.
        let root = repository(scope);
        let Some(root) = root else { return Ok(false) };
        let position = self.entries.iter().position(|e| e.root == root);
        if let Some(position) = position {
            let entry = self.entries.remove(position).unwrap();
            if stamp(&entry.index) == entry.stamp {
                let found = entry.paths.contains(path) || entry.trees.ancestor_present(path);
                let valid = entry.valid;
                self.entries.push_back(entry);
                ensure!(valid, "Git index could not be inspected");
                return Ok(found);
            }
        }
        let data = external::output(
            external::git(&root).args(["rev-parse", "--git-path", "index"]),
            fs::MAX_PATH,
        )?;
        let name = data.strip_suffix(b"\n").unwrap_or(&data);
        let index = root.join(std::ffi::OsStr::from_bytes(name));
        let before = stamp(&index);
        let mut paths = Bloom::new(512 * 1024);
        let mut trees = Bloom::new(64 * 1024);
        let result = (|| -> Result<()> {
            if let Err(error) = std::fs::symlink_metadata(&index) {
                if error.kind() == std::io::ErrorKind::NotFound {
                    return Ok(());
                }
                return Err(error.into());
            }
            let format = external::output(
                external::git(&root).args(["rev-parse", "--show-object-format"]),
                32,
            )?;
            let hash_length = match format.as_slice() {
                b"sha1\n" => 20,
                b"sha256\n" => 32,
                _ => anyhow::bail!("unsupported Git object format"),
            };
            index::read(&index, &root, hash_length, &mut paths, &mut trees)?;
            ensure!(
                stamp(&index) == before,
                "Git index changed during inspection"
            );
            Ok(())
        })();
        let found = paths.contains(path) || trees.ancestor_present(path);
        if self.entries.len() == 4 {
            self.entries.pop_front();
        }
        self.entries.push_back(Tracked {
            root,
            index,
            stamp: before,
            paths,
            trees,
            valid: result.is_ok(),
        });
        result?;
        Ok(found)
    }
}
fn stamp(path: &Path) -> Option<(u64, i64, i64, u64)> {
    std::fs::metadata(path)
        .ok()
        .map(|m| (m.ino(), m.mtime(), m.mtime_nsec(), m.len()))
}
