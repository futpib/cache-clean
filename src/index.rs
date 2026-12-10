use crate::{fs, guard::Bloom};
use anyhow::{Context, Result, ensure};
use sha1::Digest;
use std::{
    fs::File,
    io::{BufReader, Read, Take},
    os::unix::ffi::OsStrExt,
    path::Path,
    time::{Duration, Instant},
};

enum Hash {
    Sha1(sha1::Sha1),
    Sha256(sha2::Sha256),
}
impl Hash {
    fn new(length: usize) -> Result<Self> {
        Ok(match length {
            20 => Self::Sha1(sha1::Sha1::new()),
            32 => Self::Sha256(sha2::Sha256::new()),
            _ => anyhow::bail!("unsupported Git object format"),
        })
    }
    fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Sha1(hash) => hash.update(bytes),
            Self::Sha256(hash) => hash.update(bytes),
        }
    }
    fn finish(self) -> Vec<u8> {
        match self {
            Self::Sha1(hash) => hash.finalize().to_vec(),
            Self::Sha256(hash) => hash.finalize().to_vec(),
        }
    }
}
struct Hashed {
    file: Take<File>,
    hash: Hash,
}
impl Read for Hashed {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        let count = self.file.read(bytes)?;
        self.hash.update(&bytes[..count]);
        Ok(count)
    }
}
fn bytes<const N: usize>(input: &mut impl Read) -> Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}
fn discard(input: &mut impl Read, mut length: u64) -> Result<()> {
    let mut buffer = [0; 16384];
    while length > 0 {
        let count = length.min(buffer.len() as u64) as usize;
        input.read_exact(&mut buffer[..count])?;
        length -= count as u64;
    }
    Ok(())
}
fn prefix(input: &mut impl Read) -> Result<usize> {
    let mut byte = bytes::<1>(input)?[0];
    let mut value = usize::from(byte & 127);
    for _ in 0..8 {
        if byte & 128 == 0 {
            return Ok(value);
        }
        ensure!(value < fs::MAX_PATH, "oversized Git prefix");
        byte = bytes::<1>(input)?[0];
        value = ((value + 1) << 7) + usize::from(byte & 127);
    }
    anyhow::bail!("invalid Git prefix")
}

// https://git-scm.com/docs/gitformat-index. Keep one path and a fixed read buffer,
// including for large linked worktrees. Split indexes retain a conservative
// union of shared/current paths; sparse directory entries protect descendants.
pub fn read(
    index: &Path,
    root: &Path,
    hash_length: usize,
    paths: &mut Bloom,
    trees: &mut Bloom,
) -> Result<()> {
    read_index(index, root, hash_length, paths, trees, None)
}
fn read_index(
    index: &Path,
    root: &Path,
    hash_length: usize,
    paths: &mut Bloom,
    trees: &mut Bloom,
    shared_hash: Option<&[u8]>,
) -> Result<()> {
    let file = fs::open(index, libc::O_RDONLY)?;
    let length = file.metadata()?.len();
    let body = length
        .checked_sub(hash_length as u64)
        .context("short Git index")?;
    let mut input = BufReader::with_capacity(
        32768,
        Hashed {
            file: file.take(body),
            hash: Hash::new(hash_length)?,
        },
    );
    let header = bytes::<12>(&mut input)?;
    ensure!(&header[..4] == b"DIRC", "invalid Git index signature");
    let version = u32::from_be_bytes(header[4..8].try_into()?);
    ensure!((2..=4).contains(&version), "unsupported Git index version");
    let count = u32::from_be_bytes(header[8..].try_into()?);
    let mut offset = 12_u64;
    let mut name = Vec::with_capacity(fs::MAX_PATH);
    let mut empty = false;
    let mut sparse = false;
    let started = Instant::now();
    for number in 0..count {
        if number % 4096 == 0 {
            ensure!(
                started.elapsed() < Duration::from_secs(60),
                "Git index timed out"
            );
        }
        let stat = bytes::<40>(&mut input)?;
        let mode = u32::from_be_bytes(stat[24..28].try_into()?);
        discard(&mut input, hash_length as u64)?;
        let flags = u16::from_be_bytes(bytes::<2>(&mut input)?);
        let mut size = 42 + hash_length as u64;
        let mut extended = 0;
        if flags & 0x4000 != 0 {
            ensure!(version >= 3, "extended version 2 Git entry");
            extended = u16::from_be_bytes(bytes::<2>(&mut input)?);
            ensure!(extended & !0x6000 == 0, "unsupported Git entry flags");
            size += 2;
        }
        if version == 4 {
            let before = input.get_ref().file.limit() + input.buffer().len() as u64;
            let remove = prefix(&mut input)?;
            size += before - input.get_ref().file.limit() - input.buffer().len() as u64;
            ensure!(remove <= name.len(), "invalid Git path prefix");
            name.truncate(name.len() - remove);
        } else {
            name.clear();
        }
        loop {
            let byte = bytes::<1>(&mut input)?[0];
            size += 1;
            if byte == 0 {
                break;
            }
            ensure!(name.len() < fs::MAX_PATH, "oversized Git path");
            name.push(byte);
        }
        ensure!(
            usize::from(flags & 0x0fff) == name.len().min(0x0fff),
            "invalid Git path length"
        );
        if version < 4 {
            let padding = (8 - size % 8) % 8;
            for _ in 0..padding {
                ensure!(bytes::<1>(&mut input)?[0] == 0, "invalid Git entry padding");
            }
            size += padding;
        }
        offset = offset.checked_add(size).context("oversized Git index")?;
        if name.is_empty() {
            empty = true;
            continue;
        }
        let directory = mode & 0o170000 == 0o040000;
        ensure!(
            matches!(mode & 0o170000, 0o040000 | 0o100000 | 0o120000 | 0o160000),
            "invalid Git mode"
        );
        let plain = if directory {
            ensure!(
                extended & 0x4000 != 0 && name.ends_with(b"/"),
                "invalid sparse Git entry"
            );
            sparse = true;
            &name[..name.len() - 1]
        } else {
            name.as_slice()
        };
        ensure!(
            plain
                .split(|b| *b == b'/')
                .all(|part| !matches!(part, b"" | b"." | b".." | b".git")),
            "invalid Git path"
        );
        let path = root.join(std::ffi::OsStr::from_bytes(plain));
        fs::check_path(&path)?;
        paths.ancestors(&path);
        if directory || mode & 0o170000 == 0o160000 {
            trees.insert(&path);
        }
    }
    let mut shared = None;
    let mut split = false;
    let mut sparse_extension = false;
    while offset < body {
        ensure!(body - offset >= 8, "truncated Git extension");
        let signature = bytes::<4>(&mut input)?;
        let size = u64::from(u32::from_be_bytes(bytes::<4>(&mut input)?));
        offset += 8;
        ensure!(size <= body - offset, "oversized Git extension");
        if &signature == b"link" {
            ensure!(
                !split && shared_hash.is_none() && size >= hash_length as u64,
                "invalid split index"
            );
            split = true;
            let mut hash = vec![0; hash_length];
            input.read_exact(&mut hash)?;
            if hash.iter().any(|b| *b != 0) {
                shared = Some(hash);
            }
            discard(&mut input, size - hash_length as u64)?;
        } else {
            ensure!(
                signature[0].is_ascii_uppercase() || &signature == b"sdir",
                "unsupported Git extension"
            );
            sparse_extension |= &signature == b"sdir";
            discard(&mut input, size)?;
        }
        offset += size;
    }
    ensure!(
        (!empty || split) && (!sparse || sparse_extension),
        "missing Git index extension"
    );
    ensure!(
        offset == body && input.buffer().is_empty(),
        "invalid Git index size"
    );
    let hashed = input.into_inner();
    ensure!(hashed.file.limit() == 0, "unread Git index data");
    let digest = hashed.hash.finish();
    let mut file = hashed.file.into_inner();
    let mut checksum = vec![0; hash_length];
    file.read_exact(&mut checksum)?;
    ensure!(
        checksum == digest && shared_hash.is_none_or(|hash| hash == checksum),
        "Git index checksum mismatch"
    );
    if let Some(hash) = shared {
        use std::fmt::Write;
        let mut name = String::from("sharedindex.");
        for byte in &hash {
            write!(name, "{byte:02x}")?;
        }
        read_index(
            &index.parent().context("no Git directory")?.join(name),
            root,
            hash_length,
            paths,
            trees,
            Some(&hash),
        )?;
    }
    Ok(())
}
