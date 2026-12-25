use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::HashSet,
    ffi::{CStr, CString, OsString},
    fs::{File, Metadata},
    hash::{DefaultHasher, Hash, Hasher},
    io::{self, Read},
    os::{
        fd::{AsRawFd, FromRawFd, IntoRawFd, RawFd},
        unix::{ffi::OsStrExt, ffi::OsStringExt, fs::MetadataExt},
    },
    path::{Component, Path, PathBuf},
    ptr::NonNull,
};

pub const MAX_DEPTH: usize = 128;
pub const MAX_PATH: usize = 4096;
pub const POLICY: &str = ".cache-clean";
pub fn uid() -> u32 {
    unsafe { libc::geteuid() }
}
pub fn regular(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file())
}
pub fn directory(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
}
pub fn exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}
pub fn check_path(path: &Path) -> Result<()> {
    ensure!(
        path.is_absolute()
            && path.as_os_str().len() < MAX_PATH
            && path.components().count() <= MAX_DEPTH,
        "path exceeds traversal bounds: {}",
        path.display()
    );
    ensure!(
        !path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir)),
        "noncanonical path"
    );
    Ok(())
}
pub fn absolute(path: &Path) -> Result<PathBuf> {
    let input = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut result = PathBuf::new();
    for c in input.components() {
        match c {
            Component::ParentDir => {
                result.pop();
            }
            Component::CurDir => {}
            _ => result.push(c),
        }
    }
    check_path(&result)?;
    Ok(result)
}

// Open every component without following symlinks, including ancestors. Linux
// openat2 keeps this to one syscall; the fallback has the same no-follow rule.
pub fn open(path: &Path, flags: i32) -> Result<File> {
    check_path(path)?;
    let name = CString::new(path.as_os_str().as_bytes())?;
    #[repr(C)]
    struct How {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    let how = How {
        flags: (flags | libc::O_CLOEXEC | libc::O_NOFOLLOW) as u64,
        mode: 0,
        resolve: 0x04,
    };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            name.as_ptr(),
            &how,
            std::mem::size_of::<How>(),
        )
    } as i32;
    if fd >= 0 {
        return Ok(unsafe { File::from_raw_fd(fd) });
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(libc::ENOSYS) {
        return Err(error.into());
    }
    let mut current = File::open("/")?;
    let parts: Vec<_> = path
        .components()
        .filter_map(|c| {
            if let Component::Normal(n) = c {
                Some(n)
            } else {
                None
            }
        })
        .collect();
    for (i, part) in parts.iter().enumerate() {
        let flags = if i + 1 == parts.len() {
            flags
        } else {
            libc::O_RDONLY | libc::O_DIRECTORY
        };
        current = open_at(current.as_raw_fd(), part, flags)?;
    }
    Ok(current)
}
pub fn open_at(parent: RawFd, name: &std::ffi::OsStr, flags: i32) -> Result<File> {
    let name = CString::new(name.as_bytes())?;
    let fd = unsafe {
        libc::openat(
            parent,
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}
pub struct Dir {
    skipped: usize,
    ptr: NonNull<libc::DIR>,
}
impl Dir {
    pub fn open(path: &Path) -> Result<Self> {
        Self::from_file(open(
            path,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOATIME,
        )?)
    }
    pub fn from_file(file: File) -> Result<Self> {
        let fd = file.into_raw_fd();
        let ptr = NonNull::new(unsafe { libc::fdopendir(fd) });
        match ptr {
            Some(ptr) => Ok(Self { ptr, skipped: 0 }),
            None => {
                let error = io::Error::last_os_error();
                unsafe {
                    libc::close(fd);
                }
                Err(error.into())
            }
        }
    }
    pub fn fd(&self) -> RawFd {
        unsafe { libc::dirfd(self.ptr.as_ptr()) }
    }
    pub fn next(&mut self) -> Result<Option<OsString>> {
        self.next_entry(false)
    }
    fn next_entry(&mut self, directories_only: bool) -> Result<Option<OsString>> {
        loop {
            unsafe {
                *libc::__errno_location() = 0;
            }
            let entry = unsafe { libc::readdir(self.ptr.as_ptr()) };
            if entry.is_null() {
                let err = io::Error::last_os_error();
                return if err.raw_os_error() == Some(0) {
                    Ok(None)
                } else {
                    Err(err.into())
                };
            }
            // Known ordinary files need no allocation or stat during build
            // discovery. DT_UNKNOWN is still inspected on filesystems without
            // type information; cleanup preflight always inspects everything.
            let kind = unsafe { (*entry).d_type };
            if directories_only && kind != libc::DT_DIR && kind != libc::DT_UNKNOWN {
                self.skipped += 1;
                continue;
            }
            // readdir's storage remains valid until the next call on this DIR.
            let bytes = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
            if bytes != b"." && bytes != b".." {
                return Ok(Some(OsString::from_vec(bytes.to_vec())));
            }
        }
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        unsafe {
            libc::closedir(self.ptr.as_ptr());
        }
    }
}
// Compare the actual files with bounded memory. Do not make an old candidate
// look recently used, or trust a comparison if either path changed meanwhile.
pub fn require_duplicate(path: &Path, meta: &Metadata, keep: &Path) -> Result<()> {
    fn stamp(m: &Metadata) -> (u64, u64, u64, i64, i64) {
        (m.dev(), m.ino(), m.len(), m.ctime(), m.ctime_nsec())
    }
    let original = std::fs::symlink_metadata(keep)?;
    ensure!(
        meta.is_file()
            && original.is_file()
            && meta.uid() == uid()
            && original.uid() == uid()
            && meta.dev() == original.dev()
            && meta.ino() != original.ino()
            && meta.nlink() == 1
            && meta.len() == original.len(),
        "invalid duplicate or retained original"
    );
    let flags = libc::O_RDONLY | libc::O_NOATIME | libc::O_NONBLOCK;
    let mut left = open(path, flags)?;
    let mut right = open(keep, flags)?;
    ensure!(
        stamp(&left.metadata()?) == stamp(meta) && stamp(&right.metadata()?) == stamp(&original),
        "duplicate changed before comparison"
    );
    let mut a = vec![0; 64 * 1024];
    let mut b = vec![0; a.len()];
    let mut remaining = meta.len();
    while remaining != 0 {
        let len = remaining.min(a.len() as u64) as usize;
        left.read_exact(&mut a[..len])?;
        right.read_exact(&mut b[..len])?;
        ensure!(a[..len] == b[..len], "different from retained original");
        remaining -= len as u64;
    }
    ensure!(
        stamp(&std::fs::symlink_metadata(path)?) == stamp(meta)
            && stamp(&std::fs::symlink_metadata(keep)?) == stamp(&original),
        "duplicate changed during comparison"
    );
    Ok(())
}

pub fn read(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = open(path, libc::O_RDONLY | libc::O_NOATIME | libc::O_NONBLOCK)?;
    ensure!(
        file.metadata()?.is_file(),
        "not a regular file: {}",
        path.display()
    );
    let mut bytes = Vec::new();
    file.take((limit + 1) as u64).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= limit,
        "metadata exceeds {limit} bytes: {}",
        path.display()
    );
    Ok(bytes)
}
pub fn text(path: &Path, limit: usize) -> Result<String> {
    Ok(String::from_utf8(read(path, limit)?)?)
}
pub fn space(path: &Path) -> Result<(u64, u64)> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let stat = unsafe { stat.assume_init() };
    Ok((
        stat.f_blocks.saturating_mul(stat.f_frsize),
        stat.f_bavail.saturating_mul(stat.f_frsize),
    ))
}
pub enum Visit {
    Descend,
    Directories,
    Prune,
    Stop,
}
// Unlink needs write/search access to the containing directory, even when the
// file itself is writable. Check the same directory descriptor we opened.
pub fn require_writable(fd: RawFd, path: &Path) -> Result<()> {
    if unsafe { libc::faccessat(fd, c".".as_ptr(), libc::W_OK | libc::X_OK, libc::AT_EACCESS) } != 0
    {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("unwritable directory: {}", path.display()));
    }
    Ok(())
}
pub fn walk(
    path: &Path,
    device: u64,
    strict: bool,
    visit: &mut impl FnMut(&Path, &Metadata) -> Result<Visit>,
) -> Result<bool> {
    walk_inner(path, device, strict, None, visit)
}

// Only remember large directories without child directories. Recheck the
// directory itself and its policy even on hits. No cached fact selects data.
#[derive(Default)]
pub struct Leaves {
    previous: HashSet<u64>,
    pub current: HashSet<u64>,
    pub hits: u64,
}
impl Leaves {
    const MAX: usize = 10240;
    pub fn retry(&self) -> bool {
        !self.previous.is_empty()
    }
    pub fn restore(&mut self, keys: &[serde_json::Value]) {
        self.previous
            .extend(keys.iter().take(Self::MAX).filter_map(|v| v.as_u64()));
    }
    fn remember(&mut self, key: u64) {
        if self.current.len() < Self::MAX {
            self.current.insert(key);
        }
    }
    pub fn walk(
        &mut self,
        path: &Path,
        device: u64,
        visit: &mut impl FnMut(&Path, &Metadata) -> Result<Visit>,
    ) -> Result<bool> {
        walk_inner(path, device, false, Some(self), visit)
    }
}
fn walk_inner(
    path: &Path,
    device: u64,
    strict: bool,
    mut leaves: Option<&mut Leaves>,
    visit: &mut impl FnMut(&Path, &Metadata) -> Result<Visit>,
) -> Result<bool> {
    check_path(path)?;
    let metadata = std::fs::symlink_metadata(path)?;
    if metadata.dev() != device || metadata.uid() != uid() {
        if strict {
            bail!("foreign filesystem or owner: {}", path.display());
        }
        return Ok(true);
    }
    let directories_only = match visit(path, &metadata)? {
        Visit::Stop => return Ok(false),
        Visit::Prune => return Ok(true),
        Visit::Descend => false,
        Visit::Directories => true,
    };
    if metadata.is_dir() {
        let mut leaf = None;
        if directories_only && let Some(cache) = &mut leaves {
            let mut hasher = DefaultHasher::new();
            (
                metadata.dev(),
                metadata.ino(),
                metadata.ctime(),
                metadata.ctime_nsec(),
                metadata.mtime(),
                metadata.mtime_nsec(),
                metadata.size(),
            )
                .hash(&mut hasher);
            let key = hasher.finish();
            if cache.previous.contains(&key) || cache.current.contains(&key) {
                cache.hits += 1;
                cache.remember(key);
                return Ok(true);
            }
            leaf = Some(key);
        }
        let mut dir = Dir::open(path)?;
        let mut check_access = strict;
        while let Some(name) = dir.next_entry(directories_only)? {
            if check_access {
                require_writable(dir.fd(), path)?;
                check_access = false;
            }
            if strict && (name == ".git" || name == POLICY) {
                bail!("protected descendant: {}", path.join(name).display());
            }
            leaf = None;
            match walk_inner(
                &path.join(name),
                device,
                strict,
                leaves.as_deref_mut(),
                visit,
            ) {
                Ok(false) => return Ok(false),
                Err(error) if strict => return Err(error),
                _ => {}
            }
        }
        if dir.skipped >= 64
            && let (Some(key), Some(cache)) = (leaf, leaves)
        {
            cache.remember(key);
        }
    }
    Ok(true)
}
pub fn for_children(path: &Path, mut f: impl FnMut(PathBuf) -> Result<bool>) -> Result<bool> {
    let mut dir = Dir::open(path)?;
    while let Some(name) = dir.next()? {
        if !f(path.join(name))? {
            return Ok(false);
        }
    }
    Ok(true)
}
pub fn lock(file: &File) -> Result<()> {
    ensure!(file.metadata()?.is_file(), "nonregular lock");
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let mut lock: libc::flock = unsafe { std::mem::zeroed() };
    lock.l_type = libc::F_WRLCK as i16;
    lock.l_whence = libc::SEEK_SET as i16;
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLK, &lock) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}
pub fn lock_name(path: &Path, names: &[String]) -> bool {
    let name = path.file_name().unwrap_or_default().as_bytes();
    names.iter().any(|n| n.as_bytes() == name)
        || name.ends_with(b".lock")
        || name.ends_with(b".lck")
}

// Template-derived and explicitly declared locks can have arbitrary names.
#[derive(Clone, Copy)]
pub struct HeldLocks<'a> {
    pub names: &'a [String],
    pub identities: &'a HashSet<(u64, u64)>,
}

// Deletion stays anchored to directory descriptors. Replacing a directory with
// a symlink during cleanup cannot redirect unlinkat to another tree.
pub fn remove(path: &Path, identity: (u64, u64), keep_locks: Option<HeldLocks<'_>>) -> Result<()> {
    let parent = open(
        path.parent().context("no parent")?,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOATIME,
    )?;
    remove_at(
        parent.as_raw_fd(),
        path.file_name().context("no name")?,
        identity.0,
        Some(identity.1),
        keep_locks,
        0,
    )?;
    Ok(())
}
fn remove_at(
    parent: RawFd,
    name: &std::ffi::OsStr,
    device: u64,
    inode: Option<u64>,
    keep_locks: Option<HeldLocks<'_>>,
    depth: usize,
) -> Result<bool> {
    ensure!(depth <= MAX_DEPTH, "deletion depth limit");
    let c_name = CString::new(name.as_bytes())?;
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe {
        libc::fstatat(
            parent,
            c_name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    let stat = unsafe { stat.assume_init() };
    ensure!(
        stat.st_dev == device && stat.st_uid == uid() && inode.is_none_or(|i| i == stat.st_ino),
        "changed identity, owner or filesystem"
    );
    ensure!(name != ".git" && name != POLICY, "protected descendant");
    if keep_locks.is_some_and(|held| {
        lock_name(Path::new(name), held.names)
            || held.identities.contains(&(stat.st_dev, stat.st_ino))
    }) {
        return Ok(false);
    }
    let is_dir = stat.st_mode & libc::S_IFMT == libc::S_IFDIR;
    if is_dir {
        let file = open_at(
            parent,
            name,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOATIME,
        )?;
        let current = file.metadata()?;
        ensure!(
            current.ino() == stat.st_ino && current.dev() == device,
            "directory changed during deletion"
        );
        let mut dir = Dir::from_file(file)?;
        let mut empty = true;
        while let Some(child) = dir.next()? {
            empty &= remove_at(dir.fd(), &child, device, None, keep_locks, depth + 1)?;
        }
        if !empty {
            return Ok(false);
        }
    }
    if unsafe {
        libc::unlinkat(
            parent,
            c_name.as_ptr(),
            if is_dir { libc::AT_REMOVEDIR } else { 0 },
        )
    } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    Ok(true)
}
