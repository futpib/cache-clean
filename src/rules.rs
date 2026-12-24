use crate::{
    config::Tools,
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
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessNames {
    pub compilers: Vec<String>,
    pub build_tools: Vec<String>,
    pub builders: Vec<String>,
    pub node: Vec<String>,
    pub bun: Vec<String>,
    pub dart: Vec<String>,
    pub gradle: Vec<String>,
}
pub fn named(names: &[String], command: &str) -> bool {
    names.iter().any(|name| {
        name.strip_suffix('*')
            .map_or(name == command, |prefix| command.starts_with(prefix))
    })
}

#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Tool {
    Cargo,
    Npm,
    Bun,
    Dart,
    Gradle,
}

#[derive(Deserialize, Debug, Clone, Copy, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Adapter {
    #[default]
    Generated,
    Maven,
    PubCmake,
    Rust,
    PackageRust,
    Node,
    Dart,
    Flutter,
    FlutterCache,
    Gradle,
    Venv,
    Meson,
    Cmake,
    CmakeOutputs,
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
    pub adapter: Adapter,
    root: Option<String>,
    pub at: Option<String>,
    pub tools: Vec<Tool>,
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
    manifest: Option<String>,
    capture: Option<String>,
}

#[derive(Debug)]
pub struct Rule {
    pub id: String,
    pub spec: Spec,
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

impl Rules {
    pub fn load(
        discovery: Discovery,
        processes: ProcessNames,
        entries: BTreeMap<String, toml::Value>,
        tools: &Tools,
        expand: &impl Fn(&str) -> Result<PathBuf>,
    ) -> Result<Self> {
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
            ensure!(
                !id.is_empty()
                    && id.len() <= 64
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
                "invalid rule name"
            );
            let rule = Rule::load(&id, value, expand).with_context(|| format!("rules.{id}"))?;
            if let Some(path) = &rule.root {
                result.reserved.push(path.clone());
            }
            if !rule.spec.tools.iter().all(|t| match t {
                Tool::Cargo => tools.cargo,
                Tool::Npm => tools.npm,
                Tool::Bun => tools.bun,
                Tool::Dart => tools.dart,
                Tool::Gradle => tools.gradle,
            }) {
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
        expand: &impl Fn(&str) -> Result<PathBuf>,
    ) -> Result<Self> {
        let spec: Spec = value.try_into()?;
        let root = spec.root.as_deref().map(expand).transpose()?;
        ensure!(root.is_some() != spec.at.is_some(), "choose one root or at");
        let tool = matches!(spec.adapter, Adapter::Maven | Adapter::PubCmake);
        ensure!(
            spec.adapter == Adapter::Generated || tool == root.is_some(),
            "adapter has incompatible scope"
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
        let selected = matches!(
            spec.adapter,
            Adapter::Generated | Adapter::PubCmake | Adapter::FlutterCache | Adapter::Maven
        );
        ensure!(
            selected == !spec.select.is_empty(),
            "select required only for a relative output rule"
        );
        if selected {
            ensure!(
                relative(&spec.select)
                    && spec.select.split('/').count() <= 8
                    && spec.select.split('/').all(|s| s == "*" || !s.contains('*')),
                "invalid relative selector"
            );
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
            spec.block_processes
                .iter()
                .all(|s| !s.is_empty() && s.len() <= 64 && !s.trim_end_matches('*').contains('*')),
            "invalid process name"
        );
        ensure!(
            spec.members.is_some() == !spec.member_markers.is_empty(),
            "members require member_markers"
        );
        ensure!(
            spec.allow_dirs.is_none() || spec.allow_files.is_some(),
            "allow_dirs requires allow_files"
        );
        ensure!(
            spec.manifest.is_some() == spec.capture.is_some()
                && (spec.adapter == Adapter::CmakeOutputs) == spec.manifest.is_some(),
            "expected manifest and capture only for manifest outputs"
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
            spec.adapter != Adapter::PubCmake
                || (spec.sibling_lock.is_none() && spec.locks.is_empty()),
            "Pub builds use native validation"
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
        fn descend(
            rule: &Rule,
            base: &Path,
            dir: &Path,
            tail: &str,
            emit: &mut impl FnMut(PathBuf) -> Result<bool>,
        ) -> Result<bool> {
            let (name, rest) = tail.split_once('/').unwrap_or((tail, ""));
            let mut step = |path: PathBuf| {
                if path
                    .file_name()
                    .is_some_and(|n| n == ".git" || n == fs::POLICY)
                {
                    return Ok(true);
                }
                if rest.is_empty() {
                    if rule.selected(base, &path) {
                        return emit(path);
                    }
                } else if fs::directory(&path) && !fs::exists(&path.join(".git")) {
                    return descend(rule, base, &path, rest, emit);
                }
                Ok(true)
            };
            if name == "*" {
                fs::for_children(dir, step)
            } else {
                step(dir.join(name))
            }
        }
        if !self.matches(base) || !self.locks.iter().all(|p| fs::regular(p)) {
            return Ok(true);
        }
        descend(self, base, base, &self.spec.select, emit)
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
    pub fn verify(&self, item: &Candidate, pressure: bool) -> Result<bool> {
        let base = item.target.as_deref().unwrap_or(&item.path);
        if !self.matches(base) || (!self.spec.select.is_empty() && !self.selected(base, &item.path))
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
        if self.spec.adapter == Adapter::Maven && !crate::discover::maven(&item.path)? {
            return Ok(false);
        }
        if let Some(rx) = &self.members {
            let mut found = false;
            let valid = fs::for_children(&item.path, |p| {
                if !fs::directory(&p) {
                    return Ok(fs::regular(&p));
                }
                found = true;
                Ok(p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|s| rx.is_match(s))
                    && marked(&p, &self.spec.member_markers))
            })?;
            if !found || !valid {
                return Ok(false);
            }
        }
        if let Some(name) = &self.spec.manifest {
            let file = fs::open(
                &base.join(name),
                libc::O_RDONLY | libc::O_NOATIME | libc::O_NONBLOCK,
            )?;
            return Ok(fs::regular(&item.path)
                && item.manifest == Some(stamp(&file.metadata()?))
                && crate::discover::cmake(base, None).is_ok()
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
                if fs::regular(&path) && !fs::lock_name(&path) && self.same_tree(base, &path) {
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
        rule.outputs(&build, root, &mut |item| {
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
