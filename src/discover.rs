use crate::{
    config::Paths,
    fs::{self, Visit},
    guard,
    model::{Candidate, Kind, Progress},
    policy::Policies,
    rules::{self, Scope},
};
use anyhow::Result;
use std::{
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    rc::Rc,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Caches,
    Early,
    Builds,
    #[serde(skip)]
    Inventory,
    #[serde(skip)]
    ManualBuilds,
    #[serde(skip)]
    ManualEarly,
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
        let manual = matches!(mode, Mode::ManualBuilds | Mode::ManualEarly);
        let mode = if mode == Mode::ManualEarly {
            Mode::Early
        } else {
            mode
        };
        let mut early_only: Option<PathBuf> = None;
        self.leaves.walk(root, device, &mut |path, meta| {
            let mut mode = if early_only.as_ref().is_some_and(|p| path.starts_with(p)) {
                Mode::Early
            } else {
                early_only = None;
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
                && !matches!(mode, Mode::Early)
                && path != root
                && (decision.state == Some(true) || decision.duplicate.is_some())
                && !fs::lock_name(path, &self.paths.rules.discovery.lock_names)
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
                    // but nested units can still belong to an earlier stage.
                    early_only = Some(path.into());
                    mode = Mode::Early;
                }
            }
            if !meta.is_dir() {
                return Ok(Visit::Prune);
            }
            let descend =
                if mode != Mode::Early && (decision.files || fs::exists(&path.join(fs::POLICY))) {
                    Visit::Descend
                } else {
                    Visit::Directories
                };
            let parent = path.parent().unwrap_or(path);
            let mut whole: Option<(u8, Candidate)> = None;
            let mut prune = false;
            for rule in self.paths.rules.projects(&name) {
                let spec = &rule.spec;
                if (spec.manual_only && !manual)
                    || (spec.pressure_only && manual)
                    || (external && spec.scope == Scope::Project)
                    || (spec.scope == Scope::Package && !package)
                    || !rule.matches(path)
                {
                    continue;
                }
                if let Some(layout) = &rule.layout
                    && !(layout.manual_whole && !package && mode == Mode::ManualBuilds)
                {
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
                    if !layout.visit(path, mode, &mut |index, output| {
                        let mut item =
                            Candidate::new(Kind::BuildUnit(index), output, project.clone());
                        item.target = Some(path.into());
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
                } else if mode != Mode::Early {
                    let more = if rule.manifest() {
                        rule.outputs(path, &project, &self.paths.rules.discovery.lock_names, emit)?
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
                if mode != Mode::Early && !emit(item)? {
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
