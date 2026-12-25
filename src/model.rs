use std::{
    cell::Cell,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Cache,
    Tool,
    Declared,
    Generated,
    BuildUnit(usize),
    Project,
    PackageBuild,
    GroupBuild,
}
impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Cache => "cache",
            Self::Tool => "tool",
            Self::Declared => "declared",
            Self::Generated => "generated",
            Self::BuildUnit(_) => "build",
            Self::Project => "project",
            Self::PackageBuild => "build",
            Self::GroupBuild => "group-build",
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
    pub fn unit(&self) -> Option<&crate::rules::layout::BuildUnit> {
        let Kind::BuildUnit(index) = self.kind else {
            return None;
        };
        self.rule.as_ref()?.layout.as_ref()?.units.get(index)
    }
    pub fn early(&self) -> bool {
        self.unit()
            .is_some_and(|u| u.class == crate::discover::Mode::Early)
    }
    pub fn label(&self) -> &str {
        if let Some(unit) = self.unit() {
            return &unit.label;
        }
        self.rule
            .as_ref()
            .and_then(|r| r.spec.label.as_deref())
            .unwrap_or(self.kind.label())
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
pub fn human(bytes: u64) -> impl std::fmt::Display {
    humansize::SizeFormatter::new(bytes, humansize::BINARY)
}
pub fn duration(seconds: u64) -> String {
    // Keep cleanup cutoffs exact, including mixed units and long ages.
    timeago::Formatter::new()
        .ago("")
        .too_low("0")
        .max_unit(timeago::TimeUnit::Days)
        .num_items(4)
        .convert(Duration::from_secs(seconds))
}
pub fn log(message: impl std::fmt::Display) {
    use std::io::Write;
    // A full redirected log must not prevent the cleanup that frees its disk.
    let _ = writeln!(std::io::stdout().lock(), "cache-clean: {message}");
}
pub struct Progress {
    count: Cell<u64>,
    bytes: Cell<u64>,
    last: Cell<Instant>,
    started: Instant,
    verbose: bool,
}
impl Progress {
    pub fn new(verbose: bool) -> Self {
        let started = Instant::now();
        Self {
            count: Cell::new(0),
            bytes: Cell::new(0),
            last: Cell::new(started),
            started,
            verbose,
        }
    }
    pub fn add(&self, bytes: u64) {
        self.bytes.set(self.bytes.get().saturating_add(bytes));
    }
    pub fn total(&self) -> impl std::fmt::Display {
        human(self.bytes.get())
    }
    pub fn item(&self, action: impl std::fmt::Display, bytes: u64) {
        if bytes == 0 {
            log(action);
        } else {
            log(format_args!(
                "{action} ({}, {} total)",
                human(bytes),
                self.total()
            ));
        }
    }
    pub fn check(&self, action: &str, path: &Path) {
        self.count.set(self.count.get() + 1);
        if self.verbose {
            log(format_args!("{action} {}", path.display()));
        }
        if self.last.get().elapsed().as_secs() >= 5 {
            log(format_args!(
                "{} checked, {} elapsed, {} total, {action} {}",
                self.count.get(),
                duration(self.started.elapsed().as_secs()),
                self.total(),
                path.display()
            ));
            self.last.set(Instant::now());
        }
    }
    pub fn detail(&self, reason: &str, path: &Path) {
        if self.verbose {
            log(format_args!("preserve-{reason} {}", path.display()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_scale_from_bytes_through_large_filesystems() {
        assert_eq!(human(0).to_string(), "0 B");
        assert_eq!(human(512).to_string(), "512 B");
        assert_eq!(human(1536).to_string(), "1.50 KiB");
        assert_eq!(human(1 << 20).to_string(), "1 MiB");
        assert_eq!(human(1 << 40).to_string(), "1 TiB");
        assert_eq!(human(u64::MAX).to_string(), "16 EiB");
    }

    #[test]
    fn durations_preserve_the_whole_cutoff() {
        assert_eq!(duration(0), "0 seconds");
        assert_eq!(duration(1), "1 second");
        assert_eq!(duration(604800), "7 days");
        assert_eq!(duration(90 * 86400 + 61), "90 days 1 minute 1 second");
    }
}
