use std::{
    path::{Path, PathBuf},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Cache,
    Tool,
    Declared,
    Generated,
    Rust,
    Profile,
    CargoBuild,
    Incremental,
    Node,
    Venv,
    Cmake,
    PackageCmake,
    PubCmake,
    FlutterCache,
    Flutter,
    Dart,
    Gradle,
    Meson,
}
impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Cache => "cache",
            Self::Tool => "tool",
            Self::Declared => "declared",
            Self::Generated => "generated",
            Self::Rust => "rust",
            Self::CargoBuild => "cargo-build",
            Self::Profile => "rust-profile",
            Self::Incremental => "incremental",
            Self::Node => "node",
            Self::Venv => "venv",
            Self::Cmake => "cmake",
            Self::PackageCmake => "package-cmake",
            Self::PubCmake => "pub-cmake",
            Self::FlutterCache => "flutter-cache",
            Self::Flutter => "flutter",
            Self::Dart => "dart",
            Self::Gradle => "gradle",
            Self::Meson => "meson",
        }
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub used: i64,
    pub bytes: u64,
    pub dev: u64,
    pub ino: u64,
}
#[derive(Clone, Debug)]
pub struct Candidate {
    pub kind: Kind,
    pub path: PathBuf,
    pub project: PathBuf,
    pub target: Option<PathBuf>,
    pub locks: Vec<PathBuf>,
    pub usage: Usage,
    pub rule: Option<std::sync::Arc<crate::rules::Rule>>,
    pub manifest: Option<crate::rules::Stamp>,
}
impl Candidate {
    pub fn new(kind: Kind, path: PathBuf, project: PathBuf) -> Self {
        Self {
            kind,
            path,
            project,
            target: None,
            locks: Vec::new(),
            usage: Usage::default(),
            rule: None,
            manifest: None,
        }
    }
    pub fn key(&self) -> (i64, &Path) {
        (self.usage.used, &self.path)
    }
}
impl PartialEq for Candidate {
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}
impl Eq for Candidate {}
impl PartialOrd for Candidate {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Candidate {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.key().cmp(&other.key())
    }
}
pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
pub fn human(bytes: u64) -> String {
    format!("{:.2} GiB", bytes as f64 / 1024.0_f64.powi(3))
}
pub fn log(message: impl std::fmt::Display) {
    use std::io::Write;
    // A full redirected log must not prevent the cleanup that frees its disk.
    let _ = writeln!(std::io::stdout().lock(), "cache-clean: {message}");
}
pub struct Progress {
    pub count: u64,
    last: Instant,
    started: Instant,
    pub verbose: bool,
}
impl Progress {
    pub fn new(verbose: bool) -> Self {
        Self {
            count: 0,
            last: Instant::now(),
            started: Instant::now(),
            verbose,
        }
    }
    pub fn check(&mut self, action: &str, path: &Path) {
        self.count += 1;
        if self.verbose {
            log(format_args!("{action} {}", path.display()));
        }
        if self.last.elapsed().as_secs() >= 5 {
            log(format_args!(
                "{} checked, {:.0}s elapsed; {action} {}",
                self.count,
                self.started.elapsed().as_secs_f64(),
                path.display()
            ));
            self.last = Instant::now();
        }
    }
    pub fn detail(&self, reason: &str, path: &Path) {
        if self.verbose {
            log(format_args!("preserve-{reason} {}", path.display()));
        }
    }
}
