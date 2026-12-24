use crate::{
    config::Paths,
    fs::{self, Visit},
    guard,
    model::{Candidate, Kind, Progress},
    policy::Policies,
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
                    if matches!(mode, Mode::Builds | Mode::Inventory)
                        && self.paths.tools.dart
                        && self.paths.tools.gradle
                        && let Err(error) = self.pub_builds(emit)
                    {
                        self.progress
                            .detail(&error.to_string(), &self.paths.home.join(".pub-cache"));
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
                if self.paths.packages.iter().any(|p| path == p)
                    || fs::exists(&path.join(".git"))
                    || fs::regular(&path.join("pyvenv.cfg"))
                    || fs::directory(&path.join("bin"))
                    || fs::regular(&path.join("package.json"))
                        && fs::directory(&path.join("node_modules"))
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
        let tools = &self.paths.tools;
        for (enabled, name) in [
            (tools.gradle, ".gradle/caches"),
            (tools.gradle, ".gradle/wrapper/dists"),
            (tools.cargo, ".cargo/registry/cache"),
            (tools.cargo, ".cargo/registry/src"),
            (tools.cargo, ".cargo/git"),
            (tools.npm, ".npm/_cacache"),
            (tools.dart, ".pub-cache"),
            (tools.bun, ".bun/install/cache"),
        ] {
            if !enabled {
                continue;
            }
            let root = self.paths.home.join(name);
            if !fs::directory(&root) || self.paths.inside_protected(&root) {
                continue;
            }
            self.progress.check("scan tool cache", &root);
            let result = fs::for_children(&root, |child| {
                if std::fs::symlink_metadata(&child)?.is_symlink() {
                    return Ok(true);
                }
                let mut send = |path: PathBuf, locks: Vec<PathBuf>| {
                    self.progress.check("inspect tool package", &path);
                    let mut item = Candidate::new(Kind::Tool, path, root.clone());
                    item.locks = locks;
                    emit(item)
                };
                // Hosted packages may contain native build trees. Only the
                // validated Android build units are independently disposable.
                if name == ".pub-cache" && child.file_name().is_some_and(|n| n == "hosted") {
                    return Ok(true);
                }
                if name.starts_with(".cargo/registry/") || name == ".cargo/git" {
                    let locks: Vec<_> = [".package-cache", ".package-cache-mutate"]
                        .map(|n| self.paths.home.join(".cargo").join(n))
                        .into();
                    if !locks.iter().all(|l| fs::regular(l)) || !fs::directory(&child) {
                        return Ok(true);
                    }
                    if name == ".cargo/git" {
                        return send(child, locks);
                    }
                    return fs::for_children(&child, |package| {
                        let valid = if name.ends_with("/cache") {
                            package.extension().is_some_and(|e| e == "crate")
                                && fs::regular(&package)
                        } else {
                            fs::directory(&package)
                                && fs::regular(&package.join(".cargo-ok"))
                                && fs::regular(&package.join("Cargo.toml"))
                        };
                        if valid {
                            send(package, locks.clone())
                        } else {
                            Ok(true)
                        }
                    });
                }
                if name == ".gradle/caches" && child.file_name().is_some_and(|n| n == "modules-2") {
                    let store = child.join("files-2.1");
                    let lock = child.join("modules-2.lock");
                    if !fs::directory(&store) || !fs::regular(&lock) {
                        return Ok(true);
                    }
                    return dirs(&store, |group| {
                        dirs(&group, |module| {
                            dirs(&module, |version| {
                                if maven(&version).unwrap_or(false) {
                                    send(version, vec![lock.clone()])
                                } else {
                                    Ok(true)
                                }
                            })
                        })
                    });
                }
                let version = child.file_name().unwrap_or_default().to_string_lossy();
                if name == ".gradle/caches" && fs::directory(&child) && version_name(&version) {
                    return dirs(&child, |section| {
                        if section.file_name().is_some_and(|n| n == "transforms") {
                            dirs(&section, |transform| {
                                let name =
                                    transform.file_name().unwrap_or_default().to_string_lossy();
                                let lock =
                                    section.join(".internal/locks").join(format!("{name}.lock"));
                                if (32..=64).contains(&name.len())
                                    && hex(&name)
                                    && fs::regular(&lock)
                                {
                                    send(transform, vec![lock])
                                } else {
                                    Ok(true)
                                }
                            })
                        } else {
                            send(section, vec![])
                        }
                    });
                }
                if fs::directory(&child) || name == ".bun/install/cache" && fs::regular(&child) {
                    send(child, vec![])
                } else {
                    Ok(true)
                }
            });
            if let Err(error) = result {
                self.progress.detail(&format!("{error}"), &root);
            }
        }
        Ok(())
    }
    fn pub_builds(&mut self, emit: &mut impl FnMut(Candidate) -> Result<bool>) -> Result<()> {
        let hosted = self.paths.home.join(".pub-cache/hosted/pub.dev");
        if !fs::directory(&hosted) {
            return Ok(());
        }
        dirs(&hosted, |package| {
            let cxx = package.join("android/.cxx");
            if !fs::directory(&cxx) {
                return Ok(true);
            }
            self.progress.check("scan Pub Android builds", &cxx);
            dirs(&cxx, |variant| {
                dirs(&variant, |hash| {
                    dirs(&hash, |abi| {
                        if !self.paths.explicitly_protected(&abi) && pub_cmake(&abi, &package) {
                            return emit(Candidate::new(Kind::PubCmake, abi, package.clone()));
                        }
                        Ok(true)
                    })
                })
            })
        })?;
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
                || package && name == "pkg"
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
            let mut kind = None;
            let mut target = None;
            let mut source = parent.to_path_buf();
            if package
                && name == "target"
                && fs::regular(&parent.join("Cargo.toml"))
                && fs::regular(&path.join(".rustc_info.json"))
                && let Some(owner) = parent
                    .ancestors()
                    .take_while(|p| p.starts_with(root))
                    .find(|p| fs::regular(&p.join("PKGBUILD")) && parent.starts_with(p.join("src")))
            {
                if !self_rust(path, owner, mode, emit)? {
                    return Ok(Visit::Stop);
                }
                return Ok(Visit::Prune);
            }
            if !external {
                if name == "target"
                    && (fs::regular(&parent.join("Cargo.toml"))
                        || fs::regular(&path.join(".rustc_info.json")))
                {
                    let project = guard::project(parent, &self.paths.home);
                    if matches!(mode, Mode::ManualBuilds) {
                        if !emit(Candidate::new(Kind::Rust, path.into(), project))? {
                            return Ok(Visit::Stop);
                        }
                    } else if !self_rust(path, &project, mode, emit)? {
                        return Ok(Visit::Stop);
                    }
                    return Ok(if decision.selects {
                        descend
                    } else {
                        Visit::Prune
                    });
                }
                kind = match name.as_ref() {
                    "node_modules" if fs::regular(&parent.join("package.json")) => Some(Kind::Node),
                    ".dart_tool" if fs::regular(&parent.join("pubspec.yaml")) => Some(Kind::Dart),
                    ".gradle"
                        if ["gradlew", "settings.gradle", "settings.gradle.kts"]
                            .iter()
                            .any(|name| fs::regular(&parent.join(name))) =>
                    {
                        Some(Kind::Gradle)
                    }
                    "build" if fs::regular(&parent.join("pubspec.yaml")) => Some(Kind::Flutter),
                    "build"
                        if ["build.gradle", "build.gradle.kts"]
                            .iter()
                            .any(|name| fs::regular(&parent.join(name))) =>
                    {
                        Some(Kind::Gradle)
                    }
                    ".venv" | "venv"
                        if fs::regular(&path.join("pyvenv.cfg"))
                            && matches!(mode, Mode::ManualBuilds) =>
                    {
                        Some(Kind::Venv)
                    }
                    _ => None,
                };
                if fs::regular(&path.join("meson-private/coredata.dat")) {
                    kind = Some(Kind::Meson);
                }
            }
            if fs::regular(&path.join("CMakeCache.txt")) {
                if package {
                    let owner = path
                        .ancestors()
                        .skip(1)
                        .take_while(|p| p.starts_with(root))
                        .find(|p| fs::regular(&p.join("PKGBUILD")) || fs::exists(&p.join(".git")));
                    if let Some(owner) = owner
                        && cmake(path, Some(owner)).is_ok()
                    {
                        kind = Some(Kind::PackageCmake);
                        source = owner.into();
                        target = Some(owner.into());
                    }
                } else if let Ok(home) = cmake(path, None) {
                    kind = Some(Kind::Cmake);
                    source = home;
                }
            }
            if let Some(kind) = kind {
                if !matches!(mode, Mode::Incremental) {
                    if matches!(mode, Mode::Builds | Mode::Inventory)
                        && matches!(kind, Kind::Dart | Kind::Flutter)
                        && !flutter_caches(parent, path, kind, &self.paths.home, emit)?
                    {
                        return Ok(Visit::Stop);
                    }
                    let mut candidate = Candidate::new(
                        kind,
                        path.into(),
                        guard::project(&source, &self.paths.home),
                    );
                    candidate.target = target;
                    if !emit(candidate)? {
                        return Ok(Visit::Stop);
                    }
                }
                return Ok(if decision.selects {
                    descend
                } else {
                    Visit::Prune
                });
            }
            if matches!(
                name.as_ref(),
                "target" | "node_modules" | ".dart_tool" | ".gradle"
            ) || external && matches!(name.as_ref(), ".venv" | "venv")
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
    let android = package.join("android");
    fs::regular(&package.join("pubspec.yaml"))
        && gradle(&android)
        && path
            .strip_prefix(android.join(".cxx"))
            .is_ok_and(|p| p.components().count() == 3)
        && fs::regular(&path.join("android_gradle_build.json"))
        && cmake(path, None).is_ok_and(|source| {
            source.starts_with(package) && !source.starts_with(android.join(".cxx"))
        })
}
pub fn flutter_cache(path: &Path, app: &Path) -> bool {
    if !fs::regular(&app.join("pubspec.yaml")) || !fs::directory(path) {
        return false;
    }
    path == app.join(".dart_tool/flutter_build")
        || path == app.join("build/test_cache")
        || (path.file_name().is_some_and(|n| n == "intermediates")
            && path.parent().and_then(Path::parent) == Some(app.join("build").as_path())
            && gradle(&app.join("android")))
}
fn flutter_caches(
    app: &Path,
    path: &Path,
    kind: Kind,
    home: &Path,
    emit: &mut impl FnMut(Candidate) -> Result<bool>,
) -> Result<bool> {
    let mut send = |dir: PathBuf| {
        if !flutter_cache(&dir, app) {
            return Ok(true);
        }
        let mut item = Candidate::new(Kind::FlutterCache, dir, guard::project(app, home));
        item.target = Some(app.into());
        emit(item)
    };
    if kind == Kind::Dart {
        return send(path.join("flutter_build"));
    }
    if !send(path.join("test_cache"))? {
        return Ok(false);
    }
    dirs(path, |module| send(module.join("intermediates")))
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
pub fn gradle(path: &Path) -> bool {
    [
        "gradlew",
        "settings.gradle",
        "settings.gradle.kts",
        "build.gradle",
        "build.gradle.kts",
    ]
    .iter()
    .any(|n| fs::regular(&path.join(n)))
}
fn version_name(name: &str) -> bool {
    name.split('.').count() > 1
        && name
            .split('.')
            .next()
            .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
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
