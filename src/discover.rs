use crate::{
    config::Paths,
    fs::{self, Visit},
    guard,
    model::{Candidate, Kind, Progress},
    policy::Policies,
    rules::{self, Layout, Scope},
};
use anyhow::Result;
use std::{
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    rc::Rc,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Caches,
    Incremental,
    Builds,
    Inventory,
    ManualBuilds,
}
pub struct Discover {
    pub paths: Paths,
    progress: Rc<Progress>,
    pub leaves: fs::Leaves,
    rules: Policies,
}
impl Discover {
    pub fn new(paths: Paths, progress: Rc<Progress>) -> Self {
        Self {
            paths,
            progress,
            leaves: fs::Leaves::default(),
            rules: Policies::new(),
        }
    }
    pub fn scan(
        &mut self,
        mode: Mode,
        emit: &mut impl FnMut(Candidate) -> Result<bool>,
    ) -> Result<()> {
        match mode {
            Mode::Caches => {
                self.caches(emit)?;
                self.tools(emit)?;
            }
            _ => {
                for root in self.paths.roots.clone() {
                    self.builds(&root, mode, false, false, emit)?;
                }
                if self.paths.external {
                    if matches!(mode, Mode::Builds | Mode::Inventory) {
                        for rule in &self.paths.rules.tools {
                            if rule.spec.source_outside.is_none() {
                                continue;
                            }
                            let root = rule.root.as_ref().unwrap();
                            if !fs::directory(root) {
                                continue;
                            }
                            let result = rule.visit(root, &mut |output| {
                                let package =
                                    root.join(output.strip_prefix(root)?.iter().next().unwrap());
                                if !self.paths.group_build_protected(&output)
                                    && rule.group_build(&output, &package)
                                {
                                    let mut item =
                                        Candidate::new(Kind::GroupBuild, output, package);
                                    item.rule = Some(rule.clone());
                                    item.target = Some(root.clone());
                                    return emit(item);
                                }
                                Ok(true)
                            });
                            if let Err(error) = result {
                                self.progress.detail(&error.to_string(), root);
                            }
                        }
                    }
                    for root in self.paths.packages.clone() {
                        if fs::directory(&root) {
                            self.builds(&root, mode, true, true, emit)?;
                        }
                    }
                    let home = self.paths.home.clone();
                    let device = std::fs::metadata(&home)?.dev();
                    fs::for_children(&home, |root| {
                        if root
                            .file_name()
                            .is_some_and(|n| !n.as_encoded_bytes().starts_with(b"."))
                            && fs::directory(&root)
                            && std::fs::metadata(&root)?.dev() == device
                            && !self.paths.roots.iter().any(|r| root.starts_with(r))
                        {
                            self.builds(&root, mode, true, false, emit)?;
                        }
                        Ok(true)
                    })?;
                }
            }
        }
        Ok(())
    }
    fn caches(&mut self, emit: &mut impl FnMut(Candidate) -> Result<bool>) -> Result<()> {
        let root = self.paths.cache.clone();
        if !fs::directory(&root) || root == self.paths.home || root == Path::new("/") {
            return Ok(());
        }
        let device = std::fs::metadata(&root)?.dev();
        fs::walk(&root, device, false, &mut |path, meta| {
            self.progress.check("scan cache", path);
            if path == root {
                return Ok(Visit::Descend);
            }
            if self.paths.protected(path)
                || path
                    .file_name()
                    .is_some_and(|n| n == fs::POLICY || n == ".git")
            {
                return Ok(Visit::Prune);
            }
            if meta.is_dir() {
                if self.paths.rules.reserved.iter().any(|p| path == p)
                    || self.paths.packages.iter().any(|p| path == p)
                    || fs::exists(&path.join(".git"))
                    || self
                        .paths
                        .rules
                        .discovery
                        .cache_barriers
                        .iter()
                        .any(|group| rules::marked(path, group))
                {
                    return Ok(Visit::Prune);
                }
                return Ok(Visit::Descend);
            }
            if (meta.is_file() || meta.is_symlink())
                && !emit(Candidate::new(Kind::Cache, path.into(), root.clone()))?
            {
                return Ok(Visit::Stop);
            }
            Ok(Visit::Prune)
        })?;
        Ok(())
    }
    fn tools(&mut self, emit: &mut impl FnMut(Candidate) -> Result<bool>) -> Result<()> {
        for rule in &self.paths.rules.tools {
            if rule.spec.source_outside.is_some() {
                continue;
            }
            let root = rule.root.as_ref().unwrap();
            if !fs::directory(root) || self.paths.inside_protected(root) {
                continue;
            }
            self.progress.check("scan tool cache", root);
            let result = rule.visit(root, &mut |path| {
                let Some(locks) = rule.locks(&path) else {
                    return Ok(true);
                };
                self.progress.check("inspect tool package", &path);
                let mut item = Candidate::new(Kind::Tool, path, root.clone());
                item.rule = Some(rule.clone());
                item.target = Some(root.clone());
                item.locks = locks;
                emit(item)
            });
            if let Err(error) = result {
                self.progress.detail(&format!("{error}"), root);
            }
        }
        Ok(())
    }
    fn builds(
        &mut self,
        root: &Path,
        mode: Mode,
        external: bool,
        package: bool,
        emit: &mut impl FnMut(Candidate) -> Result<bool>,
    ) -> Result<()> {
        if !fs::directory(root) {
            return Ok(());
        }
        let device = std::fs::metadata(root)?.dev();
        let mut incremental_only: Option<PathBuf> = None;
        self.leaves.walk(root, device, &mut |path, meta| {
            let mut mode = if incremental_only
                .as_ref()
                .is_some_and(|p| path.starts_with(p))
            {
                Mode::Incremental
            } else {
                incremental_only = None;
                mode
            };
            self.progress.check("scan builds", path);
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            if name == ".git"
                || name == fs::POLICY
                || self.paths.inside_protected(path)
                || meta.is_symlink()
                || package
                    && self
                        .paths
                        .rules
                        .discovery
                        .package_prune
                        .iter()
                        .any(|v| v == &name)
            {
                return Ok(Visit::Prune);
            }
            let decision = if !external {
                self.rules.state(path, meta.is_dir())?
            } else {
                crate::policy::Decision::default()
            };
            if !external
                && !matches!(mode, Mode::Incremental)
                && path != root
                && (decision.state == Some(true) || decision.duplicate.is_some())
                && !fs::lock_name(path)
                && (meta.is_dir() || meta.is_file())
            {
                if !emit(Candidate::new(
                    Kind::Declared,
                    path.into(),
                    guard::project(path.parent().unwrap(), &self.paths.home),
                ))? {
                    return Ok(Visit::Stop);
                }
                if !fs::exists(&path.join(fs::POLICY)) {
                    if mode != Mode::Inventory || !meta.is_dir() {
                        return Ok(Visit::Prune);
                    }
                    // A declared directory replaces its build descendants,
                    // but its incremental sessions still have an earlier stage.
                    incremental_only = Some(path.into());
                    mode = Mode::Incremental;
                }
            }
            if !meta.is_dir() {
                return Ok(Visit::Prune);
            }
            let descend = if mode != Mode::Incremental
                && (decision.files || fs::exists(&path.join(fs::POLICY)))
            {
                Visit::Descend
            } else {
                Visit::Directories
            };
            let parent = path.parent().unwrap_or(path);
            let mut whole: Option<(u8, Candidate)> = None;
            let mut prune = false;
            for rule in self.paths.rules.projects(&name) {
                let spec = &rule.spec;
                if (spec.manual_only && mode != Mode::ManualBuilds)
                    || (spec.pressure_only && mode == Mode::ManualBuilds)
                    || (external && spec.scope == Scope::Project)
                    || (spec.scope == Scope::Package && !package)
                    || !rule.matches(path)
                {
                    continue;
                }
                if spec.layout == Layout::Cargo && (package || mode != Mode::ManualBuilds) {
                    let project = if package {
                        let Some(owner) = parent
                            .ancestors()
                            .take_while(|p| p.starts_with(root))
                            .find(|p| {
                                fs::regular(&p.join(&self.paths.rules.discovery.package_marker))
                                    && parent.starts_with(
                                        p.join(&self.paths.rules.discovery.package_sources),
                                    )
                            })
                        else {
                            continue;
                        };
                        owner.to_owned()
                    } else {
                        guard::project(parent, &self.paths.home)
                    };
                    if !cargo_profiles(path, &project, mode, &mut |mut item| {
                        item.rule = Some(rule.clone());
                        emit(item)
                    })? {
                        return Ok(Visit::Stop);
                    }
                    if package {
                        return Ok(Visit::Prune);
                    }
                    prune = true;
                    continue;
                }
                let (kind, project, owner) = if let Some(record) = &rule.record {
                    let owner = if package {
                        let Some(owner) = path
                            .ancestors()
                            .skip(1)
                            .take_while(|p| p.starts_with(root))
                            .find(|p| {
                                fs::regular(&p.join(&self.paths.rules.discovery.package_marker))
                                    || fs::exists(&p.join(".git"))
                            })
                        else {
                            continue;
                        };
                        Some(owner)
                    } else {
                        None
                    };
                    let Ok(source) = record.source(path, owner) else {
                        continue;
                    };
                    let kind = if package {
                        Kind::PackageBuild
                    } else {
                        Kind::Project
                    };
                    (
                        kind,
                        guard::project(owner.unwrap_or(&source), &self.paths.home),
                        owner,
                    )
                } else {
                    (
                        Kind::Project,
                        guard::project(parent, &self.paths.home),
                        None,
                    )
                };
                if rule.whole() {
                    if whole
                        .as_ref()
                        .is_none_or(|(priority, _)| spec.priority > *priority)
                    {
                        let mut item = Candidate::new(kind, path.into(), project);
                        item.rule = Some(rule.clone());
                        item.target = owner.map(Path::to_owned);
                        whole = Some((spec.priority, item));
                    }
                } else if mode != Mode::Incremental {
                    let more = if rule.manifest() {
                        rule.outputs(path, &project, emit)?
                    } else {
                        rule.visit(path, &mut |output| {
                            let Some(locks) = rule.locks(&output) else {
                                return Ok(true);
                            };
                            let mut item = Candidate::new(Kind::Generated, output, project.clone());
                            item.rule = Some(rule.clone());
                            item.target = Some(path.into());
                            item.locks = locks;
                            emit(item)
                        })?
                    };
                    if !more {
                        return Ok(Visit::Stop);
                    }
                }
            }
            if let Some((_, item)) = whole {
                if mode != Mode::Incremental && !emit(item)? {
                    return Ok(Visit::Stop);
                }
                prune = true;
            }
            if prune {
                return Ok(if decision.selects {
                    descend
                } else {
                    Visit::Prune
                });
            }
            let discovery = &self.paths.rules.discovery;
            if discovery.prune.iter().any(|n| n == &name)
                || external && discovery.external_prune.iter().any(|n| n == &name)
            {
                return Ok(Visit::Prune);
            }
            Ok(descend)
        })?;
        Ok(())
    }
}
pub fn dirs(path: &Path, mut f: impl FnMut(PathBuf) -> Result<bool>) -> Result<bool> {
    fs::for_children(path, |p| if fs::directory(&p) { f(p) } else { Ok(true) })
}
pub fn split_profile(profile: &Path) -> bool {
    if fs::exists(&profile.join("build")) {
        return cargo_build(profile);
    }
    // Completed build cleanup may leave newer incremental sessions behind.
    fs::CARGO_LOCKS
        .iter()
        .all(|n| fs::regular(&profile.join(n)))
        && fs::directory(&profile.join("incremental"))
        && profile.ancestors().skip(1).take(2).any(|p| {
            fs::text(&p.join("CACHEDIR.TAG"), 4096).is_ok_and(|text| {
                text.starts_with("Signature: 8a477f597d28d172789f06886806bc55")
                    && text.contains("created by cargo")
            })
        })
}

// Cargo's per-crate layout puts both the fingerprint and output beneath
// build/<crate>/<hash>. Only claim the validated build tree, never siblings.
pub fn cargo_build(profile: &Path) -> bool {
    let build = profile.join("build");
    if !fs::directory(&build)
        || !fs::CARGO_LOCKS
            .iter()
            .all(|n| fs::regular(&profile.join(n)))
    {
        return false;
    }
    let mut found = false;
    fs::for_children(&build, |krate| {
        if !fs::directory(&krate) {
            return Ok(false);
        }
        let mut populated = false;
        let valid = fs::for_children(&krate, |hash| {
            let name = hash.file_name().unwrap_or_default().to_string_lossy();
            populated = true;
            Ok(name.len() == 16
                && hex(&name)
                && fs::directory(&hash)
                && fs::directory(&hash.join("fingerprint"))
                && fs::directory(&hash.join("out"))
                && fs::for_children(&hash, |entry| {
                    Ok(fs::directory(&entry)
                        && matches!(
                            entry.file_name().and_then(|n| n.to_str()),
                            Some("fingerprint" | "out" | "run")
                        ))
                })?)
        })?;
        found = true;
        Ok(valid && populated)
    })
    .unwrap_or(false)
        && found
}
fn cargo_profiles(
    target: &Path,
    project: &Path,
    mode: Mode,
    emit: &mut impl FnMut(Candidate) -> Result<bool>,
) -> Result<bool> {
    fn profile(
        path: &Path,
        target: &Path,
        project: &Path,
        mode: Mode,
        emit: &mut impl FnMut(Candidate) -> Result<bool>,
    ) -> Result<bool> {
        if !fs::regular(&path.join(".cargo-lock")) {
            return Ok(true);
        }
        let standard =
            fs::directory(&path.join("deps")) && fs::directory(&path.join(".fingerprint"));
        if !standard && !split_profile(path) {
            return Ok(true);
        }
        if matches!(mode, Mode::Incremental | Mode::Inventory) {
            let root = path.join("incremental");
            if fs::directory(&root)
                && !dirs(&root, |krate| {
                    dirs(&krate, |session| {
                        let mut item = Candidate::new(Kind::Incremental, session, project.into());
                        item.target = Some(target.into());
                        emit(item)
                    })
                })?
            {
                return Ok(false);
            }
        }
        if mode == Mode::Incremental {
            Ok(true)
        } else {
            if !standard && !fs::directory(&path.join("build")) {
                return Ok(true);
            }
            let mut item = if standard {
                Candidate::new(Kind::Profile, path.into(), project.into())
            } else {
                Candidate::new(Kind::CargoBuild, path.join("build"), project.into())
            };
            item.target = Some(target.into());
            emit(item)
        }
    }
    dirs(target, |child| {
        if !profile(&child, target, project, mode, emit)? {
            return Ok(false);
        }
        dirs(&child, |nested| {
            profile(&nested, target, project, mode, emit)
        })
    })
}
fn hex(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
