use crate::{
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

#[derive(Clone)]
pub struct Paths {
    pub home: PathBuf,
    pub cache: PathBuf,
    pub roots: Vec<PathBuf>,
    pub protected: Vec<PathBuf>,
    pub external: bool,
}
impl Paths {
    pub fn inside_protected(&self, path: &Path) -> bool {
        self.protected.iter().any(|p| path.starts_with(p))
    }
    pub fn protected(&self, path: &Path) -> bool {
        self.protected
            .iter()
            .any(|p| path.starts_with(p) || p.starts_with(path))
    }
    pub fn packages(&self) -> [PathBuf; 2] {
        [self.cache.join("paru"), self.cache.join("yay")]
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Caches,
    Incremental,
    Builds,
    ManualBuilds,
}
pub struct Discover {
    pub paths: Paths,
    pub progress: Progress,
    rules: Policies,
}
impl Discover {
    pub fn new(paths: Paths, verbose: bool) -> Self {
        Self {
            paths,
            progress: Progress::new(verbose),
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
                    for root in self.paths.packages() {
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
                if self.paths.packages().iter().any(|p| path == p)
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
        for name in [
            ".gradle/caches",
            ".gradle/wrapper/dists",
            ".cargo/registry/cache",
            ".cargo/registry/src",
            ".cargo/git",
            ".npm/_cacache",
            ".pub-cache",
            ".bun/install/cache",
        ] {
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
        fs::walk(root, device, false, &mut |path, meta| {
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
                    return Ok(Visit::Prune);
                }
            }
            if !meta.is_dir() {
                return Ok(Visit::Prune);
            }
            let parent = path.parent().unwrap_or(path);
            let mut kind = None;
            let mut target = None;
            let mut source = parent.to_path_buf();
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
                    } else {
                        self_rust(path, &project, matches!(mode, Mode::Incremental), emit)?;
                    }
                    return Ok(if decision.selects {
                        Visit::Descend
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
                    Visit::Descend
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
            Ok(if decision.selects || fs::exists(&path.join(fs::POLICY)) {
                Visit::Descend
            } else {
                Visit::Directories
            })
        })?;
        Ok(())
    }
}
pub fn dirs(path: &Path, mut f: impl FnMut(PathBuf) -> Result<bool>) -> Result<bool> {
    fs::for_children(path, |p| if fs::directory(&p) { f(p) } else { Ok(true) })
}
fn self_rust(
    target: &Path,
    project: &Path,
    incremental: bool,
    emit: &mut impl FnMut(Candidate) -> Result<bool>,
) -> Result<()> {
    fn profile(
        path: &Path,
        target: &Path,
        project: &Path,
        incremental: bool,
        emit: &mut impl FnMut(Candidate) -> Result<bool>,
    ) -> Result<bool> {
        if !fs::regular(&path.join(".cargo-lock"))
            || !fs::directory(&path.join("deps"))
            || !fs::directory(&path.join(".fingerprint"))
        {
            return Ok(true);
        }
        if incremental {
            let root = path.join("incremental");
            if fs::directory(&root) {
                return dirs(&root, |krate| {
                    dirs(&krate, |session| {
                        let mut item = Candidate::new(Kind::Incremental, session, project.into());
                        item.target = Some(target.into());
                        emit(item)
                    })
                });
            }
            Ok(true)
        } else {
            let mut item = Candidate::new(Kind::Profile, path.into(), project.into());
            item.target = Some(target.into());
            emit(item)
        }
    }
    dirs(target, |child| {
        if !profile(&child, target, project, incremental, emit)? {
            return Ok(false);
        }
        dirs(&child, |nested| {
            profile(&nested, target, project, incremental, emit)
        })
    })?;
    Ok(())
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
