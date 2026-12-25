pub mod layout;
pub mod record;

use crate::{
    fs,
    model::{Candidate, Kind},
};
use anyhow::{Context, Result, ensure};
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    io::{BufRead, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Discovery {
    pub package_marker: String,
    pub package_sources: String,
    pub prune: Vec<String>,
    pub package_prune: Vec<String>,
    pub external_prune: Vec<String>,
    pub cache_barriers: Vec<Vec<String>>,
    pub build_outputs: Vec<String>,
    pub lock_names: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolGuard {
    pub processes: String,
    version_after: Option<String>,
    strip_prefix: Option<String>,
    #[serde(default)]
    strip_suffixes: Vec<String>,
}

impl ToolGuard {
    pub fn version<'a>(&self, directory: &'a str) -> &'a str {
        let value = match &self.strip_prefix {
            Some(prefix) => match directory.strip_prefix(prefix) {
                Some(rest) => rest,
                None => return directory,
            },
            None => directory,
        };
        if self.strip_suffixes.is_empty() {
            return value;
        }
        self.strip_suffixes
            .iter()
            .find_map(|s| value.strip_suffix(s))
            .unwrap_or(directory)
    }
}

pub struct ProcessNames {
    pub groups: BTreeMap<String, Vec<String>>,
    pub guards: BTreeMap<String, ToolGuard>,
    pub version_tokens: BTreeMap<Vec<u8>, Vec<String>>,
    switches: BTreeMap<String, bool>,
}

fn valid_name(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
fn valid_process(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.trim_end_matches('*').contains('*')
        && !name.ends_with("**")
}
impl ProcessNames {
    pub fn new(
        groups: BTreeMap<String, Vec<String>>,
        guards: BTreeMap<String, ToolGuard>,
        switches: BTreeMap<String, bool>,
    ) -> Result<Self> {
        ensure!(
            groups.len() <= 128 && guards.len() <= 128,
            "too many process groups or guards"
        );
        let mut version_tokens: BTreeMap<Vec<u8>, Vec<String>> = BTreeMap::new();
        for (name, guard) in &guards {
            ensure!(
                valid_name(name) && groups.contains_key(&guard.processes),
                "unknown process group for tool {name}"
            );
            ensure!(
                guard.version_after.is_some()
                    || (guard.strip_prefix.is_none() && guard.strip_suffixes.is_empty()),
                "version stripping requires version_after"
            );
            if let Some(token) = &guard.version_after {
                version_tokens
                    .entry(token.as_bytes().to_owned())
                    .or_default()
                    .push(name.clone());
            }
            for s in guard
                .version_after
                .iter()
                .chain(&guard.strip_prefix)
                .chain(&guard.strip_suffixes)
            {
                ensure!(
                    !s.is_empty() && s.len() <= 256 && !s.contains('\0'),
                    "invalid version guard"
                );
            }
        }
        let roles = ["compilers", "build_tools", "builders"];
        ensure!(
            roles.iter().all(|role| groups.contains_key(*role)),
            "missing process roles"
        );
        for (group, names) in &groups {
            ensure!(valid_name(group), "invalid process group {group}");
            ensure!(
                names.len() <= 128 && names.iter().all(|s| valid_process(s)),
                "invalid process list for {group}"
            );
        }
        ensure!(
            switches.keys().all(|key| guards.contains_key(key)),
            "unknown tool switch"
        );
        Ok(Self {
            groups,
            guards,
            version_tokens,
            switches,
        })
    }
}
pub fn named(names: &[String], command: &str) -> bool {
    names.iter().any(|name| {
        name.strip_suffix('*')
            .map_or(name == command, |prefix| command.starts_with(prefix))
    })
}

#[derive(Deserialize, Debug, Clone, Copy, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    #[default]
    Project,
    Package,
    Extended,
}

#[derive(Deserialize, Debug, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum Activity {
    Project,
    Parent,
    ProjectCompilers,
    ProjectBuilders,
    ProjectBuildTools,
    ProjectChildCwd,
    AnchorBuilders,
}
#[derive(Deserialize, Debug, Default, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Unit {
    #[default]
    Directory,
    File,
    Either,
}

#[derive(Deserialize, Debug, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Spec {
    layout: Option<String>,
    record: Option<String>,
    pub scope: Scope,
    pub label: Option<String>,
    pub report_each: bool,
    pub priority: u8,
    pub activity: Option<Vec<Activity>>,
    pub pressure_activity: Option<Vec<Activity>>,
    pub pressure_only: bool,
    pub source_outside: Option<String>,
    root: Option<String>,
    pub at: Option<String>,
    pub tools: Vec<String>,
    pub block_tools: Vec<String>,
    pub block_processes: Vec<String>,
    pub manual_only: bool,
    select: String,
    #[serde(rename = "type")]
    unit: Unit,
    pattern: Option<String>,
    exclude: Vec<String>,
    exclude_pattern: Option<String>,
    sibling_lock: Option<String>,
    locks: Vec<String>,
    parent: Vec<String>,
    parent_any: Vec<String>,
    any_marker: Vec<String>,
    group_markers: Vec<String>,
    group_any: Vec<String>,
    markers: Vec<String>,
    require: Vec<String>,
    pressure_require: Vec<String>,
    pressure_parent_any: Vec<String>,
    retain_if: Vec<String>,
    allow_files: Option<String>,
    allow_dirs: Option<String>,
    members: Option<String>,
    member_markers: Vec<String>,
    member_files: Option<String>,
    manifest: Option<String>,
    capture: Option<String>,
}

#[derive(Debug)]
pub struct Rule {
    pub id: String,
    pub spec: Spec,
    pub layout: Option<Arc<layout::Layout>>,
    pub record: Option<Arc<record::BuildRecord>>,
    pub root: Option<PathBuf>,
    pub locks: Vec<PathBuf>,
    pattern: Option<Regex>,
    excluded: Option<Regex>,
    allowed_files: Option<Regex>,
    allowed_dirs: Option<Regex>,
    members: Option<Regex>,
    capture: Option<Regex>,
}

pub struct Rules {
    pub discovery: Discovery,
    pub processes: ProcessNames,
    pub reserved: Vec<PathBuf>,
    pub tools: Vec<Arc<Rule>>,
    projects: BTreeMap<String, Vec<Arc<Rule>>>,
}

fn relative(s: &str) -> bool {
    s.len() < fs::MAX_PATH
        && !s.contains('\0')
        && s.split('/')
            .all(|p| !matches!(p, "" | "." | ".." | ".git" | ".cache-clean"))
}
fn selector(s: &str) -> bool {
    relative(s)
        && s.split('/').count() <= 8
        && s.split('/').all(|part| part == "*" || !part.contains('*'))
}
fn walk_selector(
    dir: &Path,
    tail: &str,
    emit: &mut impl FnMut(PathBuf) -> Result<bool>,
) -> Result<bool> {
    if tail == "." {
        return emit(dir.into());
    }
    let (name, rest) = tail.split_once('/').unwrap_or((tail, ""));
    let mut step = |path: PathBuf| {
        if path
            .file_name()
            .is_some_and(|n| n == ".git" || n == fs::POLICY)
        {
            return Ok(true);
        }
        if rest.is_empty() {
            return emit(path);
        }
        if fs::directory(&path) && !fs::exists(&path.join(".git")) {
            return walk_selector(&path, rest, emit);
        }
        Ok(true)
    };
    if name == "*" {
        fs::for_children(dir, step)
    } else {
        step(dir.join(name))
    }
}
fn marker(root: &Path, name: &str) -> bool {
    if let Some(dir) = name.strip_suffix('/') {
        fs::directory(&root.join(dir))
    } else {
        fs::regular(&root.join(name))
    }
}
pub fn marked(root: &Path, names: &[String]) -> bool {
    names.iter().all(|s| marker(root, s))
}
fn any(root: &Path, names: &[String]) -> bool {
    names.is_empty() || names.iter().any(|s| marker(root, s))
}

fn compile(pattern: Option<&str>, capture: bool) -> Result<Option<Regex>> {
    pattern
        .map(|s| {
            ensure!(
                !s.is_empty() && s.len() <= 512,
                "pattern must be 1 to 512 bytes"
            );
            let expr = if capture {
                s.to_string()
            } else {
                format!(r"\A(?:{s})\z")
            };
            let regex = RegexBuilder::new(&expr)
                .size_limit(65536)
                .dfa_size_limit(65536)
                .build()?;
            ensure!(
                !capture || (s.starts_with('^') && regex.captures_len() == 2),
                "capture must be anchored with a single output group"
            );
            Ok(regex)
        })
        .transpose()
}

// Insert each literal once. A directory name containing a placeholder or
// regex metacharacter must never become another substitution or a pattern.
fn member_pattern(pattern: &str, parent: &str, name: &str) -> Result<Regex> {
    let name = regex::escape(name);
    let expanded = pattern
        .split("{parent}")
        .map(|part| part.replace("{name}", &name))
        .collect::<Vec<_>>()
        .join(&regex::escape(parent));
    compile(Some(&expanded), false)?.context("missing member pattern")
}

impl Rules {
    pub fn load(
        discovery: Discovery,
        processes: ProcessNames,
        entries: BTreeMap<String, toml::Value>,
        presets: BTreeMap<String, toml::Table>,
        records: record::Records,
        layouts: layout::Layouts,
        expand: &impl Fn(&str) -> Result<PathBuf>,
    ) -> Result<Self> {
        ensure!(
            discovery.lock_names.len() <= 128
                && discovery
                    .lock_names
                    .iter()
                    .all(|n| relative(n) && !n.contains('/')),
            "invalid lock names"
        );
        ensure!(entries.len() <= 128, "at most 128 discovery rules");
        ensure!(
            relative(&discovery.package_marker) && relative(&discovery.package_sources),
            "invalid package paths"
        );
        for group in &discovery.cache_barriers {
            ensure!(
                !group.is_empty() && group.iter().all(|v| relative(v.trim_end_matches('/'))),
                "invalid cache barrier"
            );
        }
        ensure!(presets.len() <= 128, "too many rule presets");
        for (name, fields) in &presets {
            ensure!(valid_name(name), "invalid preset name");
            let _: Spec = toml::Value::Table(fields.clone())
                .try_into()
                .with_context(|| format!("presets.{name}"))?;
        }
        let mut result = Self {
            discovery,
            processes,
            reserved: Vec::new(),
            tools: Vec::new(),
            projects: BTreeMap::new(),
        };
        for (id, value) in entries {
            if value.as_bool() == Some(false) {
                continue;
            }
            ensure!(valid_name(&id), "invalid rule name");
            let rule = Rule::load(&id, value, &presets, &records, &layouts, expand)
                .with_context(|| format!("rules.{id}"))?;
            for guard in rule.spec.tools.iter().chain(&rule.spec.block_tools) {
                ensure!(
                    result.processes.guards.contains_key(guard),
                    "unknown tool {guard} in rules.{id}"
                );
            }
            if let Some(path) = &rule.root {
                result.reserved.push(path.clone());
            }
            if rule
                .spec
                .tools
                .iter()
                .any(|t| result.processes.switches.get(t) == Some(&false))
            {
                continue;
            }
            if let Some(name) = rule.spec.at.clone() {
                result
                    .projects
                    .entry(name)
                    .or_default()
                    .push(Arc::new(rule));
            } else {
                result.tools.push(Arc::new(rule));
            }
        }
        Ok(result)
    }
    pub fn projects(&self, name: &str) -> impl Iterator<Item = &Arc<Rule>> {
        self.projects
            .get(name)
            .into_iter()
            .flatten()
            .chain(self.projects.get("*").into_iter().flatten())
    }
}

impl Rule {
    fn load(
        id: &str,
        value: toml::Value,
        presets: &BTreeMap<String, toml::Table>,
        records: &record::Records,
        layouts: &layout::Layouts,
        expand: &impl Fn(&str) -> Result<PathBuf>,
    ) -> Result<Self> {
        let mut fields = value
            .as_table()
            .context("expected a rule table or false")?
            .clone();
        // Older overrides used "adapter" to name what are now ordinary presets.
        let preset = fields.remove("preset").or_else(|| fields.remove("adapter"));
        let mut merged = if let Some(name) = preset {
            presets
                .get(name.as_str().context("expected a preset name")?)
                .context("unknown rule preset")?
                .clone()
        } else {
            toml::Table::new()
        };
        merged.extend(fields);
        let spec: Spec = toml::Value::Table(merged).try_into()?;
        let layout = spec
            .layout
            .as_ref()
            .map(|name| {
                layouts
                    .get(name)
                    .cloned()
                    .with_context(|| format!("unknown layout {name}"))
            })
            .transpose()?;
        let record = spec
            .record
            .as_ref()
            .map(|id| {
                records
                    .get(id)
                    .cloned()
                    .with_context(|| format!("unknown build record {id}"))
            })
            .transpose()?;
        let root = spec.root.as_deref().map(expand).transpose()?;
        ensure!(root.is_some() != spec.at.is_some(), "choose one root or at");
        ensure!(
            !spec.pressure_only || (!spec.manual_only && root.is_none()),
            "pressure_only requires a project rule without manual_only"
        );
        for list in [&spec.activity, &spec.pressure_activity]
            .into_iter()
            .flatten()
        {
            ensure!(
                !list.is_empty() && layout.is_none() && record.is_none(),
                "activity requires a nonempty list on a plain rule"
            );
        }
        ensure!(
            spec.label.as_deref().is_none_or(valid_name),
            "invalid output label"
        );
        if let Some(root) = &root {
            ensure!(
                root.parent().is_some() && spec.at.is_none(),
                "invalid rule root"
            );
        }
        if let Some(at) = &spec.at {
            ensure!(
                relative(at) && !at.contains('/') && (at != "*" || !spec.markers.is_empty()),
                "missing directory name or markers"
            );
        }
        let whole = spec.select == ".";
        let selected = !whole && !spec.select.is_empty();
        ensure!(
            spec.manifest.is_some() == spec.capture.is_some()
                && spec.manifest.is_some() == spec.select.is_empty(),
            "choose select or both manifest and capture"
        );
        ensure!(
            spec.manifest.is_none() || (root.is_none() && !spec.markers.is_empty()),
            "manifest outputs require a project marker"
        );
        ensure!(
            !whole
                || (root.is_none()
                    && (!spec.markers.is_empty()
                        || !spec.parent.is_empty()
                        || !spec.parent_any.is_empty()
                        || !spec.any_marker.is_empty())),
            "select = '.' needs a project anchor and a marker"
        );
        ensure!(
            spec.priority == 0 || whole,
            "priority applies only to whole directories"
        );
        ensure!(
            match spec.scope {
                Scope::Project => true,
                Scope::Package => whole && layout.is_some(),
                Scope::Extended => whole && record.is_some(),
            },
            "incompatible discovery scope"
        );
        let grouped = root.is_some() && record.is_some();
        ensure!(
            (layout.is_none() || whole && record.is_none())
                && (record.is_none() || whole || grouped || spec.manifest.is_some()),
            "incompatible layout and selector"
        );
        ensure!(
            grouped == spec.source_outside.is_some(),
            "grouped builds require source_outside"
        );
        if let Some(tree) = &spec.source_outside {
            ensure!(
                relative(tree)
                    && !tree.contains('*')
                    && spec.select.starts_with(&format!("*/{tree}/"))
                    && !spec.group_markers.is_empty()
                    && !spec.require.is_empty()
                    && spec.unit == Unit::Directory
                    && spec.sibling_lock.is_none()
                    && spec.locks.is_empty(),
                "grouped builds need a marked group, nested tree and output markers"
            );
        }
        if selected {
            ensure!(selector(&spec.select), "invalid relative selector");
        }
        for name in spec
            .parent
            .iter()
            .chain(&spec.parent_any)
            .chain(&spec.markers)
            .chain(&spec.any_marker)
            .chain(&spec.group_markers)
            .chain(&spec.group_any)
            .chain(&spec.require)
            .chain(&spec.pressure_require)
            .chain(&spec.pressure_parent_any)
            .chain(&spec.retain_if)
            .chain(&spec.member_markers)
            .chain(&spec.exclude)
            .chain(&spec.manifest)
        {
            ensure!(
                relative(
                    name.strip_prefix("parent:")
                        .unwrap_or(name)
                        .trim_end_matches('/')
                ),
                "invalid marker or manifest path"
            );
        }
        ensure!(
            spec.block_processes.iter().all(|s| valid_process(s)),
            "invalid process name"
        );
        ensure!(
            spec.members.is_some()
                == (!spec.member_markers.is_empty() || spec.member_files.is_some()),
            "members need member_markers or member_files"
        );
        ensure!(
            spec.members.is_none() || (spec.unit == Unit::Directory && spec.manifest.is_none()),
            "members require directory units"
        );
        if let Some(pattern) = &spec.member_files {
            ensure!(pattern.len() <= 512, "member_files exceeds 512 bytes");
            member_pattern(pattern, "parent", "name")?;
        }
        ensure!(
            spec.allow_dirs.is_none() || spec.allow_files.is_some(),
            "allow_dirs requires allow_files"
        );
        ensure!(
            spec.select.starts_with("*/")
                || (spec.group_markers.is_empty() && spec.group_any.is_empty()),
            "group markers require a leading wildcard directory"
        );
        if let Some(pattern) = &spec.sibling_lock {
            ensure!(
                selected && relative(pattern) && pattern.matches("{name}").count() == 1,
                "invalid sibling lock template"
            );
        }
        ensure!(
            selected
                || (spec.locks.is_empty()
                    && spec.pattern.is_none()
                    && spec.exclude_pattern.is_none()
                    && spec.exclude.is_empty()
                    && spec.unit == Unit::Directory
                    && spec.require.is_empty()),
            "selection options need a selector"
        );
        ensure!(
            !spec.manual_only || root.is_none(),
            "manual_only applies to project rules"
        );
        let locks = spec
            .locks
            .iter()
            .map(|s| expand(s))
            .collect::<Result<_>>()?;
        Ok(Self {
            id: id.into(),
            layout,
            record,
            root,
            locks,
            pattern: compile(spec.pattern.as_deref(), false)?,
            excluded: compile(spec.exclude_pattern.as_deref(), false)?,
            allowed_files: compile(spec.allow_files.as_deref(), false)?,
            allowed_dirs: compile(spec.allow_dirs.as_deref(), false)?,
            members: compile(spec.members.as_deref(), false)?,
            capture: compile(spec.capture.as_deref(), true)?,
            spec,
        })
    }
    pub fn whole(&self) -> bool {
        self.spec.select == "."
    }
    pub fn manifest(&self) -> bool {
        self.spec.manifest.is_some()
    }
    pub fn matches(&self, base: &Path) -> bool {
        let parent = base.parent().unwrap_or(base);
        marked(base, &self.spec.markers)
            && marked(parent, &self.spec.parent)
            && any(parent, &self.spec.parent_any)
            && (self.spec.any_marker.is_empty()
                || self.spec.any_marker.iter().any(|s| {
                    if let Some(p) = s.strip_prefix("parent:") {
                        marker(parent, p)
                    } else {
                        marker(base, s)
                    }
                }))
    }
    fn selected(&self, base: &Path, path: &Path) -> bool {
        let Ok(relative) = path.strip_prefix(base) else {
            return false;
        };
        let Some(s) = relative.to_str() else {
            return false;
        };
        if !self.spec.group_markers.is_empty() || !self.spec.group_any.is_empty() {
            let Some(group) = relative.iter().next() else {
                return false;
            };
            let group = base.join(group);
            if !marked(&group, &self.spec.group_markers) || !any(&group, &self.spec.group_any) {
                return false;
            }
        }
        !self.spec.exclude.iter().any(|p| p == s)
            && self.pattern.as_ref().is_none_or(|r| r.is_match(s))
            && !self.excluded.as_ref().is_some_and(|r| r.is_match(s))
            && ((self.spec.unit != Unit::File && fs::directory(path))
                || (self.spec.unit != Unit::Directory && fs::regular(path)))
            && marked(path, &self.spec.require)
    }
    pub fn locks(&self, path: &Path) -> Option<Vec<PathBuf>> {
        let mut locks = self.locks.clone();
        if let Some(template) = &self.spec.sibling_lock {
            let name = path.file_name()?.to_str()?;
            let lock = path.parent()?.join(template.replace("{name}", name));
            if !fs::regular(&lock) {
                return None;
            }
            locks.push(lock);
        }
        Some(locks)
    }
    pub fn visit(
        &self,
        base: &Path,
        emit: &mut impl FnMut(PathBuf) -> Result<bool>,
    ) -> Result<bool> {
        if !self.matches(base) || !self.locks.iter().all(|p| fs::regular(p)) {
            return Ok(true);
        }
        walk_selector(base, &self.spec.select, &mut |path| {
            if self.selected(base, &path)
                && (self.spec.member_files.is_none() || self.valid_members(&path).unwrap_or(false))
            {
                return emit(path);
            }
            Ok(true)
        })
    }
    pub fn allows(&self, unit: &Path, path: &Path, meta: &std::fs::Metadata) -> bool {
        let Some(files) = &self.allowed_files else {
            return true;
        };
        if unit == path {
            return true;
        }
        let Some(s) = path.strip_prefix(unit).ok().and_then(Path::to_str) else {
            return false;
        };
        if meta.is_dir() {
            self.allowed_dirs.as_ref().is_some_and(|r| r.is_match(s))
        } else {
            meta.is_file() && files.is_match(s)
        }
    }
    fn valid_members(&self, unit: &Path) -> Result<bool> {
        let Some(members) = &self.members else {
            return Ok(true);
        };
        let files = if let Some(pattern) = &self.spec.member_files {
            let component = |p: &Path| p.file_name().and_then(|n| n.to_str()).map(str::to_owned);
            let name = component(unit).context("invalid unit name")?;
            let parent = unit
                .parent()
                .and_then(component)
                .context("invalid parent name")?;
            Some(member_pattern(pattern, &parent, &name)?)
        } else {
            None
        };
        let mut found = false;
        let valid = fs::for_children(unit, |dir| {
            if !fs::directory(&dir) {
                return Ok(files.is_none() && fs::regular(&dir));
            }
            found = true;
            if !dir
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|s| members.is_match(s))
                || !marked(&dir, &self.spec.member_markers)
            {
                return Ok(false);
            }
            let Some(files) = &files else { return Ok(true) };
            let mut populated = false;
            let valid = fs::for_children(&dir, |file| {
                populated = true;
                Ok(fs::regular(&file)
                    && file
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|name| files.is_match(name)))
            })?;
            Ok(valid && populated)
        })?;
        Ok(found && valid)
    }
    pub fn group_build(&self, path: &Path, package: &Path) -> bool {
        // Only a nested build with a source inside this group and outside
        // its output tree qualifies for the runtime protection exception.
        let (Some(tree), Some(record)) = (&self.spec.source_outside, &self.record) else {
            return false;
        };
        let tree = package.join(tree);
        path.starts_with(&tree)
            && path != tree
            && record
                .source(path, None)
                .is_ok_and(|source| source.starts_with(package) && !source.starts_with(tree))
    }
    pub fn verify(&self, item: &Candidate, pressure: bool) -> Result<bool> {
        let base = if item.kind == Kind::PackageBuild {
            &item.path
        } else {
            item.target.as_deref().unwrap_or(&item.path)
        };
        if !self.matches(base)
            || (!self.whole() && !self.manifest() && !self.selected(base, &item.path))
        {
            return Ok(false);
        }
        if pressure
            && (!marked(&item.path, &self.spec.pressure_require)
                || !any(
                    base.parent().unwrap_or(base),
                    &self.spec.pressure_parent_any,
                )
                || self
                    .spec
                    .retain_if
                    .iter()
                    .any(|p| fs::exists(&item.path.join(p.trim_end_matches('/')))))
        {
            return Ok(false);
        }
        if !self.valid_members(&item.path)? {
            return Ok(false);
        }
        if let Some(record) = &self.record {
            match item.kind {
                Kind::PackageBuild => {
                    let owner = item.target.as_deref().context("missing package")?;
                    record.source(base, Some(owner))?;
                }
                Kind::GroupBuild => return Ok(self.group_build(&item.path, &item.project)),
                _ if !record.source(base, None)?.starts_with(&item.project) => return Ok(false),
                _ => {}
            }
        }
        if let Some(name) = &self.spec.manifest {
            let file = fs::open(
                &base.join(name),
                libc::O_RDONLY | libc::O_NOATIME | libc::O_NONBLOCK,
            )?;
            return Ok(fs::regular(&item.path)
                && item.manifest == Some(stamp(&file.metadata()?))
                && self.same_tree(base, &item.path));
        }
        Ok(true)
    }
    fn same_tree(&self, base: &Path, path: &Path) -> bool {
        path.starts_with(base)
            && path
                .ancestors()
                .skip(1)
                .take_while(|p| *p != base)
                .all(|p| !fs::exists(&p.join(".git")))
    }

    // Capture one literal relative output from a bounded line prefix. Never
    // execute a build file or expand variables supplied by the project.
    pub fn outputs(
        self: &Arc<Self>,
        base: &Path,
        project: &Path,
        lock_names: &[String],
        emit: &mut impl FnMut(Candidate) -> Result<bool>,
    ) -> Result<bool> {
        let file = fs::open(
            &base.join(self.spec.manifest.as_ref().unwrap()),
            libc::O_RDONLY | libc::O_NOATIME | libc::O_NONBLOCK,
        )?;
        let meta = file.metadata()?;
        ensure!(
            meta.is_file() && meta.uid() == fs::uid() && meta.len() <= 64 * 1024 * 1024,
            "invalid build manifest"
        );
        let mut reader = std::io::BufReader::new(file.take(meta.len()));
        let mut line = Vec::with_capacity(fs::MAX_PATH);
        let capture = self.capture.as_ref().unwrap();
        loop {
            line.clear();
            if reader
                .by_ref()
                .take(fs::MAX_PATH as u64)
                .read_until(b'\n', &mut line)?
                == 0
            {
                break;
            }
            if !line.ends_with(b"\n") {
                reader.skip_until(b'\n')?;
            }
            if let Ok(text) = std::str::from_utf8(&line)
                && let Some(m) = capture.captures(text).and_then(|c| c.get(1))
                && relative(m.as_str())
            {
                let path = base.join(m.as_str());
                if fs::regular(&path)
                    && !fs::lock_name(&path, lock_names)
                    && self.same_tree(base, &path)
                {
                    let mut item = Candidate::new(Kind::Generated, path, project.into());
                    item.target = Some(base.into());
                    item.rule = Some(self.clone());
                    item.manifest = Some(stamp(&meta));
                    if !emit(item)? {
                        return Ok(false);
                    }
                }
            }
        }
        Ok(true)
    }
}
pub type Stamp = (u64, u64, i64, i64, u64);
fn stamp(m: &std::fs::Metadata) -> Stamp {
    (m.dev(), m.ino(), m.ctime(), m.ctime_nsec(), m.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaced_manifest_invalidates_selected_outputs() -> Result<()> {
        let root =
            std::env::temp_dir().join(format!("cache-clean-manifest-{}", std::process::id()));
        std::fs::create_dir(&root)?;
        let result = check_manifest(&root);
        std::fs::remove_dir_all(root)?;
        result
    }

    fn check_manifest(root: &Path) -> Result<()> {
        let config: toml::Table = toml::from_str(crate::config::DEFAULTS)?;
        let rule = Arc::new(Rule::load(
            "cmake_archives",
            config["rules"]["cmake_archives"].clone(),
            &config["presets"].clone().try_into()?,
            &record::load(config["records"].clone().try_into()?)?,
            &layout::Layouts::new(),
            &|_| unreachable!(),
        )?);
        let build = root.join("build");
        std::fs::create_dir_all(build.join("CMakeFiles"))?;
        std::fs::write(root.join("CMakeLists.txt"), "")?;
        std::fs::write(
            build.join("CMakeFiles/cmake.check_cache"),
            "generated by cmake",
        )?;
        std::fs::write(
            build.join("CMakeCache.txt"),
            format!(
                "# This is the CMakeCache file.\nCMAKE_CACHEFILE_DIR:INTERNAL={}\nCMAKE_HOME_DIRECTORY:INTERNAL={}\nCMAKE_GENERATOR:INTERNAL=Ninja\n",
                build.display(),
                root.display()
            ),
        )?;
        std::fs::write(build.join("libdemo.a"), "library")?;
        let manifest = build.join("build.ninja");
        let content = "# CMAKE generated file: DO NOT EDIT!\nbuild libdemo.a: C_STATIC_LIBRARY_LINKER__demo foo.o\n";
        std::fs::write(&manifest, content)?;
        let mut selected = None;
        rule.outputs(&build, root, &[], &mut |item| {
            selected = Some(item);
            Ok(true)
        })?;
        let item = selected.context("missing archive")?;
        assert!(rule.verify(&item, true)?);
        std::fs::write(build.join("replacement"), content)?;
        std::fs::rename(build.join("replacement"), manifest)?;
        assert!(!rule.verify(&item, true)?);
        Ok(())
    }
}
