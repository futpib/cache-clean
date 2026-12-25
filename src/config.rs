use crate::{
    actions::Actions,
    cli::{Args, duration},
    discover::Mode,
    fs,
    rules::{Discovery, ProcessNames, Rules, ToolGuard, layout, record},
};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    env,
    io::{self, Read},
    os::unix::fs::OpenOptionsExt,
    path::{Component, Path, PathBuf},
};

pub const DEFAULTS: &str = include_str!("../config/defaults.toml");
const MAX_BYTES: u64 = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    build_roots: Vec<String>,
    package_caches: BTreeMap<String, bool>,
    pressure_ages: Vec<String>,
    pressure_stages: Vec<StageSpec>,
    layouts: BTreeMap<String, layout::Layout>,
    trees: BTreeMap<String, layout::Tree>,
    actions: toml::Table,
    tools: BTreeMap<String, bool>,
    tool_guards: BTreeMap<String, ToolGuard>,
    records: BTreeMap<String, record::BuildRecord>,
    presets: BTreeMap<String, toml::Table>,
    protect: BTreeMap<String, Protection>,
    discovery: Discovery,
    processes: BTreeMap<String, Vec<String>>,
    rules: BTreeMap<String, toml::Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Ages {
    First,
    Rest,
    All,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StageSpec {
    classes: Vec<Mode>,
    label: String,
    ages: Ages,
}

#[derive(Clone)]
pub struct Stage {
    pub classes: Vec<Mode>,
    pub label: String,
    pub age: u64,
}

fn stages(specs: Vec<StageSpec>, ages: &[u64]) -> Result<Vec<Stage>> {
    ensure!(
        (1..=32).contains(&specs.len()),
        "invalid pressure_stages count"
    );
    let mut stages = Vec::new();
    for spec in specs {
        ensure!(
            !spec.classes.is_empty()
                && spec.classes.len() <= 3
                && !spec.label.is_empty()
                && spec.label.len() <= 128
                && !spec.label.chars().any(char::is_control),
            "invalid pressure stage"
        );
        let slice = match spec.ages {
            Ages::First => &ages[..1],
            Ages::Rest => &ages[1..],
            Ages::All => ages,
        };
        for &age in slice {
            stages.push(Stage {
                classes: spec.classes.clone(),
                label: spec.label.clone(),
                age,
            });
        }
    }
    for class in [Mode::Caches, Mode::Early, Mode::Builds] {
        let scheduled = stages.iter().flat_map(|stage| {
            stage
                .classes
                .iter()
                .filter(move |&&c| c == class)
                .map(|_| stage.age)
        });
        ensure!(
            scheduled.eq(ages.iter().copied()),
            "pressure_stages must visit {class:?} once per age, oldest first"
        );
    }
    Ok(stages)
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Protection {
    Switch(bool),
    Path(String),
    Conditional {
        path: String,
        env: Option<String>,
        if_dir: Option<String>,
        #[serde(default)]
        #[serde(alias = "allow_pub_cmake")]
        allow_group_builds: bool,
    },
}

#[derive(Clone)]
pub struct Paths {
    pub home: PathBuf,
    pub stages: std::sync::Arc<[Stage]>,
    pub actions: std::sync::Arc<Actions>,
    pub cache: PathBuf,
    pub roots: Vec<PathBuf>,
    pub packages: Vec<PathBuf>,
    pub rules: std::sync::Arc<Rules>,
    pub external: bool,
    protected: Vec<PathBuf>,
    group_roots: Vec<PathBuf>,
}

fn read_config(path: &Path, required: bool) -> Result<Option<String>> {
    match std::fs::symlink_metadata(path) {
        Err(e) if !required && e.kind() == io::ErrorKind::NotFound => return Ok(None),
        result => result?,
    };
    let file = std::fs::File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    ensure!(file.metadata()?.is_file(), "expected a regular file");
    let mut text = String::new();
    file.take(MAX_BYTES + 1).read_to_string(&mut text)?;
    ensure!(text.len() as u64 <= MAX_BYTES, "config exceeds 64 KiB");
    Ok(Some(text))
}

// Merge only the top level of each table. Replacing a conditional protection
// must also replace its environment and directory conditions.
fn parse(overrides: Option<&str>) -> Result<Config> {
    let mut settings: toml::Table = toml::from_str(DEFAULTS)?;
    if let Some(text) = overrides {
        for (key, value) in toml::from_str::<toml::Table>(text)? {
            // An override can remove an action or repeat the printed defaults.
            // Never dispatch commands or elevated paths supplied by --config.
            if key == "actions" {
                let defaults = settings["actions"].as_table_mut().unwrap();
                for (id, entry) in value.as_table().context("expected an actions table")? {
                    let existing = defaults
                        .get(id)
                        .with_context(|| format!("unknown action {id}"))?;
                    if entry.as_bool() == Some(false) {
                        defaults.remove(id);
                    } else {
                        ensure!(
                            entry == existing,
                            "actions.{id} can only be disabled in ordinary configuration"
                        );
                    }
                }
                continue;
            }
            if let (Some(toml::Value::Table(table)), toml::Value::Table(entries)) =
                (settings.get_mut(&key), &value)
            {
                table.extend(entries.clone());
            } else {
                settings.insert(key, value);
            }
        }
    }
    Ok(settings.try_into()?)
}

fn expand(value: &str, home: &Path, cache: &Path, config: &Path) -> Result<PathBuf> {
    let input = Path::new(value);
    let path = if let Ok(suffix) = input.strip_prefix("~") {
        home.join(suffix)
    } else if let Ok(suffix) = input.strip_prefix("$XDG_CACHE_HOME") {
        cache.join(suffix)
    } else if let Ok(suffix) = input.strip_prefix("$XDG_CONFIG_HOME") {
        config.join(suffix)
    } else {
        ensure!(
            input.is_absolute(),
            "expected an absolute, ~/ or XDG path: {value}"
        );
        input.to_owned()
    };
    fs::check_path(&path)?;
    ensure!(!value.contains('\0'), "invalid path");
    Ok(path)
}

impl Protection {
    fn resolve(self, expand: &impl Fn(&str) -> Result<PathBuf>) -> Result<Option<PathBuf>> {
        let path = match self {
            Self::Switch(false) => return Ok(None),
            Self::Switch(true) => bail!("expected a path or false"),
            Self::Path(s) => expand(&s)?,
            Self::Conditional {
                path, env, if_dir, ..
            } => {
                let mut path = expand(&path)?;
                if let Some(name) = env {
                    ensure!(
                        !name.is_empty() && !name.contains(['=', '\0']),
                        "invalid environment variable"
                    );
                    if let Some(value) = env::var_os(name) {
                        path = fs::absolute(Path::new(&value))?;
                    }
                }
                if let Some(child) = if_dir {
                    ensure!(
                        !child.is_empty()
                            && !child.contains('\0')
                            && Path::new(&child)
                                .components()
                                .all(|c| matches!(c, Component::Normal(_))),
                        "if_dir needs a relative directory"
                    );
                    let marker = path.join(child);
                    fs::check_path(&marker)?;
                    if !marker.is_dir() {
                        return Ok(None);
                    }
                }
                path
            }
        };
        Ok(Some(path))
    }
}

fn build_roots(paths: impl Iterator<Item = Result<PathBuf>>) -> Result<Vec<PathBuf>> {
    let mut roots = Vec::new();
    for path in paths {
        let path = path?;
        if path.is_dir() {
            let root = path.canonicalize()?;
            ensure!(
                root != Path::new("/"),
                "refusing filesystem root as a build root"
            );
            if !roots.contains(&root) {
                roots.push(root);
            }
        }
    }
    Ok(roots)
}

impl Paths {
    pub fn load(args: &Args, home: PathBuf) -> Result<(Self, Vec<u64>)> {
        let dir = fs::absolute(
            &env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".config")),
        )?;
        let path = args
            .config
            .clone()
            .unwrap_or_else(|| dir.join("cache-clean/config.toml"));
        read_config(&path, args.config.is_some())
            .and_then(|text| parse(text.as_deref()))
            .and_then(|settings| Self::resolve(settings, args, home, &dir, &path))
            .with_context(|| format!("configuration {}", path.display()))
    }

    fn resolve(
        settings: Config,
        args: &Args,
        home: PathBuf,
        dir: &Path,
        file: &Path,
    ) -> Result<(Self, Vec<u64>)> {
        let ages: Vec<_> = settings
            .pressure_ages
            .iter()
            .map(|s| duration(s).map_err(anyhow::Error::msg))
            .collect::<Result<_>>()?;
        ensure!(
            (1..=32).contains(&ages.len()) && ages.windows(2).all(|pair| pair[0] > pair[1]),
            "pressure_ages must contain 1 to 32 strictly decreasing durations"
        );
        let stages = stages(settings.pressure_stages, &ages)?.into();
        let cache = fs::absolute(
            &env::var_os("XDG_CACHE_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".cache")),
        )?;
        let cache = cache.canonicalize().unwrap_or(cache);
        let expand = |s: &str| expand(s, &home, &cache, dir);
        ensure!(
            settings.protect.len() <= 128
                && settings.build_roots.len() <= 128
                && settings.package_caches.len() <= 128,
            "at most 128 entries per path list"
        );
        let mut protected = vec![fs::absolute(file)?];
        let actions = std::sync::Arc::new(Actions::load(
            settings.actions,
            args.trusted_actions.as_deref(),
        )?);
        if let Some(file) = &args.trusted_actions {
            protected.push(fs::absolute(file)?);
        }
        let mut group_roots = Vec::new();
        for (key, rule) in settings.protect {
            let group_protection = matches!(
                &rule,
                Protection::Conditional {
                    allow_group_builds: true,
                    ..
                }
            );
            if let Some(path) = rule
                .resolve(&expand)
                .with_context(|| format!("protect.{key}"))?
            {
                if group_protection && fs::directory(&path) {
                    group_roots.push(path);
                } else {
                    protected.push(path);
                }
            }
        }
        for path in &args.protect {
            protected.push(fs::absolute(path)?);
        }
        let mut packages = Vec::new();
        for (name, enabled) in settings.package_caches {
            ensure!(
                !name.contains('\0')
                    && name.len() <= 255
                    && Path::new(&name)
                        .file_name()
                        .is_some_and(|n| n == name.as_str()),
                "package_caches requires top-level directory names"
            );
            if enabled {
                packages.push(cache.join(name));
            } else {
                protected.push(cache.join(name));
            }
        }
        let resolved: Vec<_> = protected
            .iter()
            .filter_map(|p| p.canonicalize().ok())
            .filter(|p| !protected.contains(p))
            .collect();
        protected.extend(resolved);
        let external = args.build_root.is_empty();
        let mut roots = build_roots(settings.build_roots.iter().map(|s| expand(s)))?;
        if !external {
            roots = build_roots(args.build_root.iter().map(|p| fs::absolute(p)))?;
        }
        let rules = std::sync::Arc::new(Rules::load(
            settings.discovery,
            ProcessNames::new(settings.processes, settings.tool_guards, settings.tools)?,
            settings.rules,
            settings.presets,
            record::load(settings.records)?,
            layout::load(settings.trees, settings.layouts)?,
            &expand,
        )?);
        Ok((
            Self {
                home,
                stages,
                actions,
                cache,
                roots,
                packages,
                protected,
                group_roots,
                external,
                rules,
            },
            ages,
        ))
    }
    pub fn inside_protected(&self, path: &Path) -> bool {
        self.protected
            .iter()
            .chain(&self.group_roots)
            .any(|p| path.starts_with(p))
    }
    pub fn protected(&self, path: &Path) -> bool {
        self.group_roots.iter().any(|p| path.starts_with(p)) || self.group_build_protected(path)
    }
    pub fn group_build_protected(&self, path: &Path) -> bool {
        // A grouped build may be below such a root, never the root or its ancestor.
        self.group_roots.iter().any(|p| p.starts_with(path))
            || self
                .protected
                .iter()
                .any(|p| path.starts_with(p) || p.starts_with(path))
    }
}
