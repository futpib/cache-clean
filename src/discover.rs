use crate::{
    config::Paths,
    fs::{self, Visit},
    guard,
    model::{Candidate, Kind, Progress},
    policy::Policies,
    rules::{self, Adapter},
};
use anyhow::{Result, ensure};
use std::{
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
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
    pub progress: Progress,
    pub leaves: fs::Leaves,
    rules: Policies,
}
impl Discover {
    pub fn new(paths: Paths, verbose: bool) -> Self {
        Self {
            paths,
            progress: Progress::new(verbose),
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
                            if rule.spec.adapter != Adapter::PubCmake {
                                continue;
                            }
                            let root = rule.root.as_ref().unwrap();
                            if !fs::directory(root) {
                                continue;
                            }
                            let result = rule.visit(root, &mut |abi| {
                                let package =
                                    root.join(abi.strip_prefix(root)?.iter().next().unwrap());
                                if !self.paths.explicitly_protected(&abi)
                                    && pub_cmake(&abi, &package)
                                {
                                    let mut item = Candidate::new(Kind::PubCmake, abi, package);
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
            if rule.spec.adapter == Adapter::PubCmake {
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
                if rule.spec.adapter == Adapter::Maven && !maven(&path).unwrap_or(false) {
                    return Ok(true);
                }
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
                crate::policy::Decision {
                    state: None,
                    selects: false,
                    files: false,
                }
            };
            if !external
                && !matches!(mode, Mode::Incremental)
                && path != root
                && decision.state == Some(true)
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
            let mut whole = None;
            let mut prune = false;
            for rule in self.paths.rules.projects(&name) {
                let adapter = rule.spec.adapter;
                if (rule.spec.manual_only && mode != Mode::ManualBuilds)
                    || (external && !matches!(adapter, Adapter::Cmake | Adapter::PackageRust))
                    || (adapter == Adapter::PackageRust && !package)
                    || !rule.matches(path)
                {
                    continue;
                }
                match adapter {
                    Adapter::PackageRust => {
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
                        if !self_rust(path, owner, mode, &mut |mut item| {
                            item.rule = Some(rule.clone());
                            emit(item)
                        })? {
                            return Ok(Visit::Stop);
                        }
                        return Ok(Visit::Prune);
                    }
                    Adapter::Rust => {
                        let project = guard::project(parent, &self.paths.home);
                        let mut send = |mut item: Candidate| {
                            item.rule = Some(rule.clone());
                            emit(item)
                        };
                        let keep_going = if mode == Mode::ManualBuilds {
                            send(Candidate::new(Kind::Rust, path.into(), project))?
                        } else {
                            self_rust(path, &project, mode, &mut send)?
                        };
                        if !keep_going {
                            return Ok(Visit::Stop);
                        }
                        prune = true;
                    }
                    Adapter::Cmake if package => {
                        if let Some(owner) = path
                            .ancestors()
                            .skip(1)
                            .take_while(|p| p.starts_with(root))
                            .find(|p| {
                                fs::regular(&p.join(&self.paths.rules.discovery.package_marker))
                                    || fs::exists(&p.join(".git"))
                            })
                            && cmake(path, Some(owner)).is_ok()
                        {
                            let mut item = Candidate::new(
                                Kind::PackageCmake,
                                path.into(),
                                guard::project(owner, &self.paths.home),
                            );
                            item.target = Some(owner.into());
                            whole = Some(item);
                        }
                    }
                    Adapter::Cmake | Adapter::CmakeOutputs => {
                        let Ok(source) = cmake(path, None) else {
                            continue;
                        };
                        let project = guard::project(&source, &self.paths.home);
                        if adapter == Adapter::Cmake {
                            let mut item = Candidate::new(Kind::Cmake, path.into(), project);
                            item.rule = Some(rule.clone());
                            whole = Some(item);
                        } else if mode != Mode::Incremental
                            && !rule.outputs(path, &project, emit)?
                        {
                            return Ok(Visit::Stop);
                        }
                    }
                    Adapter::Generated | Adapter::FlutterCache => {
                        if mode == Mode::Incremental
                            || (adapter == Adapter::FlutterCache && mode == Mode::ManualBuilds)
                        {
                            continue;
                        }
                        let kind = if adapter == Adapter::FlutterCache {
                            Kind::FlutterCache
                        } else {
                            Kind::Generated
                        };
                        if !rule.visit(path, &mut |output| {
                            let mut item = Candidate::new(
                                kind,
                                output,
                                guard::project(parent, &self.paths.home),
                            );
                            item.rule = Some(rule.clone());
                            item.target = Some(path.into());
                            let Some(locks) = rule.locks(&item.path) else {
                                return Ok(true);
                            };
                            item.locks = locks;
                            emit(item)
                        })? {
                            return Ok(Visit::Stop);
                        }
                    }
                    Adapter::Maven | Adapter::PubCmake => unreachable!(),
                    other => {
                        let kind = match other {
                            Adapter::Node => Kind::Node,
                            Adapter::Dart => Kind::Dart,
                            Adapter::Flutter => Kind::Flutter,
                            Adapter::Gradle => Kind::Gradle,
                            Adapter::Venv => Kind::Venv,
                            Adapter::Meson => Kind::Meson,
                            _ => unreachable!(),
                        };
                        if whole.is_none() || kind == Kind::Meson {
                            let mut item = Candidate::new(
                                kind,
                                path.into(),
                                guard::project(parent, &self.paths.home),
                            );
                            item.rule = Some(rule.clone());
                            whole = Some(item);
                        }
                    }
                }
            }
            if let Some(item) = whole {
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
pub fn pub_cmake(path: &Path, package: &Path) -> bool {
    // Only generated native units whose source belongs to the package
    // can pass through the runtime protection.
    let Some(tree) = path.ancestors().nth(3) else {
        return false;
    };
    tree.starts_with(package)
        && tree != package
        && cmake(path, None)
            .is_ok_and(|source| source.starts_with(package) && !source.starts_with(tree))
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
fn self_rust(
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
pub fn maven(path: &Path) -> Result<bool> {
    let prefix = format!(
        "{}-{}",
        path.parent()
            .unwrap()
            .file_name()
            .unwrap()
            .to_string_lossy(),
        path.file_name().unwrap().to_string_lossy()
    );
    let mut nonempty = false;
    let mut valid = true;
    fs::for_children(path, |hash| {
        nonempty = true;
        let name = hash.file_name().unwrap().to_string_lossy();
        if !((1..=40).contains(&name.len()) || name.len() == 64)
            || !hex(&name)
            || !fs::directory(&hash)
        {
            valid = false;
            return Ok(false);
        }
        let mut artifacts = false;
        fs::for_children(&hash, |file| {
            artifacts = true;
            let name = file.file_name().unwrap().to_string_lossy();
            valid &= fs::regular(&file)
                && (name.starts_with(&format!("{prefix}."))
                    || name.starts_with(&format!("{prefix}-")));
            Ok(valid)
        })?;
        valid &= artifacts;
        Ok(valid)
    })?;
    Ok(nonempty && valid)
}
pub fn cmake(build: &Path, package: Option<&Path>) -> Result<PathBuf> {
    ensure!(
        !fs::exists(&build.join("CMakeLists.txt")),
        "in-source CMake build"
    );
    let cache = fs::text(&build.join("CMakeCache.txt"), 1024 * 1024)?;
    ensure!(
        cache.lines().next() == Some("# This is the CMakeCache file."),
        "unrecognized CMake cache"
    );
    let get = |key: &str| -> Result<&str> {
        let prefix = format!("{key}:INTERNAL=");
        let mut matches = cache.lines().filter_map(|l| l.strip_prefix(&prefix));
        let value = matches
            .next()
            .ok_or_else(|| anyhow::anyhow!("missing CMake field"))?;
        ensure!(matches.next().is_none(), "duplicate CMake field");
        Ok(value)
    };
    let original = Path::new(get("CMAKE_CACHEFILE_DIR")?);
    let mut source = PathBuf::from(get("CMAKE_HOME_DIRECTORY")?);
    fs::check_path(original)?;
    fs::check_path(&source)?;
    if let Some(package) = package {
        let relative = build.strip_prefix(package)?;
        ensure!(
            relative.components().count() > 0,
            "CMake build equals package"
        );
        let old_package = original
            .ancestors()
            .nth(relative.components().count())
            .ok_or_else(|| anyhow::anyhow!("bad relocated build"))?;
        ensure!(
            original.strip_prefix(old_package)? == relative,
            "relocated CMake layout differs"
        );
        source = package.join(source.strip_prefix(old_package)?);
        ensure!(
            fs::regular(&source.join("CMakeLists.txt")) || fs::exists(&source.join(".git")),
            "missing package source"
        );
    } else {
        ensure!(
            original == build && fs::regular(&source.join("CMakeLists.txt")),
            "CMake source mismatch"
        );
    }
    fs::open(&source, libc::O_RDONLY | libc::O_DIRECTORY)?;
    ensure!(!source.starts_with(build), "CMake source inside build");
    ensure!(
        fs::text(&build.join("CMakeFiles/cmake.check_cache"), 65536)?
            .contains("generated by cmake"),
        "missing CMake generated marker"
    );
    let generator = get("CMAKE_GENERATOR")?;
    ensure!(
        matches!(generator, "Ninja" | "Ninja Multi-Config" | "Unix Makefiles"),
        "unsupported CMake generator"
    );
    let backend = fs::open(
        &build.join(if generator == "Unix Makefiles" {
            "Makefile"
        } else {
            "build.ninja"
        }),
        libc::O_RDONLY | libc::O_NOATIME,
    )?;
    use std::io::Read;
    let marker = b"# CMAKE generated file: DO NOT EDIT!\n";
    let mut prefix = [0; 37];
    (&backend).read_exact(&mut prefix)?;
    ensure!(&prefix == marker, "unrecognized CMake backend");
    Ok(source)
}
