use anyhow::{Result, bail, ensure};
use clap::Parser;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    version,
    about = "Reclaim reproducible caches and build artifacts. Defaults to a seven-day dry run.",
    after_help = "Active builds, running artifacts, tracked files, runtime installations and cleanup policies are protected. Docker volumes and running containers are never pruned.\n\n.cache-clean files use Git ignore syntax: patterns select disposable paths, !patterns retain them. Nested rules override parent rules; a child exception requires its parent to remain included.\n\nPressure cleanup uses bounded batches in approximate LRU order, stopping at the high watermark. No temporary files, on-disk inventory or writable lock file are required."
)]
pub struct Args {
    /// Read overrides from this TOML file (default: $XDG_CONFIG_HOME/cache-clean/config.toml)
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,
    /// Load additional executable actions from an explicitly trusted, private TOML file
    #[arg(long, value_name = "PATH")]
    pub trusted_actions: Option<PathBuf>,
    /// Print the shipped TOML defaults and exit
    #[arg(long, exclusive = true)]
    pub print_defaults: bool,
    /// Perform cleanup (default: dry run)
    #[arg(long)]
    pub apply: bool,
    /// Preview all pressure stages by rule, even on a healthy disk. Never applies changes.
    #[arg(long, conflicts_with = "apply")]
    pub audit: bool,
    /// Clean only below the low free-space watermark
    #[arg(long)]
    pub pressure: bool,
    /// Replace configured roots and disable external discovery; repeatable
    #[arg(long, value_name = "PATH")]
    pub build_root: Vec<PathBuf>,
    /// Preserve this path and its descendants; repeatable
    #[arg(long, value_name = "PATH")]
    pub protect: Vec<PathBuf>,
    /// Skip Docker cleanup
    #[arg(long)]
    pub no_docker: bool,
    /// Show scan paths and per-item decisions
    #[arg(short, long)]
    pub verbose: bool,
    /// Staleness threshold: 12h, 7d, 2w (bare numbers mean days)
    #[arg(long, default_value = "7d", value_parser = duration)]
    pub age: u64,
    /// Ignore age for tool caches/builds; prune all unused Docker images/build cache
    #[arg(long)]
    pub all_reproducible: bool,
    /// Also prune stopped Docker containers
    #[arg(long)]
    pub include_stopped_containers: bool,
    /// Also vacuum archived systemd journals
    #[arg(long)]
    pub include_journals: bool,
    /// Skip generated build artifacts
    #[arg(long)]
    pub no_builds: bool,
    /// Skip pacman and systemd journal caches
    #[arg(long)]
    pub no_system: bool,
    /// Only clean Docker
    #[arg(long, conflicts_with = "no_docker")]
    pub docker_only: bool,
    /// Back off after unsuccessful/interrupted apply attempts; state writes are best effort
    #[arg(long, default_value_t = 0)]
    pub retry_after: u64,
    /// Filesystem to monitor; pressure cleanup never crosses to other devices
    #[arg(long)]
    pub filesystem: Option<PathBuf>,
    /// Start below this available space (% or GiB/MiB)
    #[arg(long, env = "CACHE_CLEAN_LOW_WATERMARK", default_value = "5%")]
    pub low_watermark: String,
    /// Stop at this available space (% or GiB/MiB)
    #[arg(long, env = "CACHE_CLEAN_HIGH_WATERMARK", default_value = "8%")]
    pub high_watermark: String,
    /// Maximum pressure candidates in memory; smaller batches need more scan passes
    #[arg(long, default_value_t = 4096, value_parser = clap::value_parser!(u32).range(1..=65536))]
    pub batch_size: u32,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Switch {
    NoSystem,
    NoDocker,
    IncludeJournals,
    IncludeStoppedContainers,
    AllReproducible,
    NoBuilds,
}

impl Switch {
    pub fn set(self, args: &Args) -> bool {
        match self {
            Self::NoSystem => args.no_system,
            Self::NoDocker => args.no_docker,
            Self::IncludeJournals => args.include_journals,
            Self::IncludeStoppedContainers => args.include_stopped_containers,
            Self::AllReproducible => args.all_reproducible,
            Self::NoBuilds => args.no_builds,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionSelector {
    DockerOnly,
}

impl Args {
    pub fn action_selector(&self) -> Option<ActionSelector> {
        self.docker_only.then_some(ActionSelector::DockerOnly)
    }

    pub fn validate(mut self) -> Result<Self> {
        if self.audit {
            self.pressure = true;
            self.no_docker = true;
        }
        ensure!(
            self.build_root.len() <= 128 && self.protect.len() <= 128,
            "at most 128 build roots and protected paths are supported"
        );
        ensure!(
            !self.pressure
                || !(self.all_reproducible
                    || self.include_stopped_containers
                    || self.include_journals
                    || self.no_builds
                    || self.no_system
                    || self.docker_only
                    || self.age != 7 * 86400),
            "--pressure conflicts with age-based cleanup options"
        );
        Ok(self)
    }
}
pub fn duration(value: &str) -> Result<u64, String> {
    let (number, unit) = match value.as_bytes().last() {
        Some(b's') => (&value[..value.len() - 1], 1),
        Some(b'm') => (&value[..value.len() - 1], 60),
        Some(b'h') => (&value[..value.len() - 1], 3600),
        Some(b'd') => (&value[..value.len() - 1], 86400),
        Some(b'w') => (&value[..value.len() - 1], 7 * 86400),
        _ => (value, 86400),
    };
    number
        .parse::<u64>()
        .ok()
        .filter(|n| *n > 0)
        .and_then(|n| n.checked_mul(unit))
        .ok_or_else(|| "age requires a positive duration such as 12h, 7d, or 2w".into())
}
pub fn watermark(value: &str, capacity: u64) -> Result<u64> {
    let (number, factor) = if let Some(n) = value.strip_suffix('%') {
        let n: f64 = n.parse()?;
        ensure!(
            n > 0.0 && n < 100.0,
            "percentage watermarks must be between 0 and 100"
        );
        (n, capacity as f64 / 100.0)
    } else if let Some(n) = value.strip_suffix("GiB") {
        (n.parse()?, (1024_u64.pow(3)) as f64)
    } else if let Some(n) = value.strip_suffix("MiB") {
        (n.parse()?, (1024_u64.pow(2)) as f64)
    } else {
        bail!("watermarks require % or GiB/MiB units");
    };
    ensure!(
        number.is_finite() && number >= 0.0 && number * factor < u64::MAX as f64,
        "invalid watermark"
    );
    Ok((number * factor) as u64)
}
