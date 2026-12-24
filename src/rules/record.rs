use super::{relative, valid_name};
use crate::fs;
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildRecord {
    file: String,
    header: String,
    build_prefix: String,
    source_prefix: String,
    generator_prefix: String,
    source_marker: String,
    proof_file: String,
    proof_contains: String,
    backends: BTreeMap<String, String>,
    backend_header: String,
}

pub type Records = BTreeMap<String, Arc<BuildRecord>>;

pub fn load(records: BTreeMap<String, BuildRecord>) -> Result<Records> {
    ensure!(records.len() <= 128, "too many build records");
    records
        .into_iter()
        .map(|(id, record)| {
            ensure!(valid_name(&id), "invalid record name");
            record.validate().with_context(|| format!("records.{id}"))?;
            Ok((id, Arc::new(record)))
        })
        .collect()
}

impl BuildRecord {
    fn validate(&self) -> Result<()> {
        let literal = |s: &str| !s.is_empty() && s.len() <= 512 && !s.contains('\0');
        ensure!(
            relative(&self.file) && relative(&self.source_marker) && relative(&self.proof_file),
            "invalid record path"
        );
        ensure!(
            literal(&self.header) && literal(&self.proof_contains) && literal(&self.backend_header),
            "invalid record signature"
        );
        ensure!(
            !self.backends.is_empty()
                && self.backends.len() <= 128
                && self.backends.iter().all(|(k, v)| literal(k) && relative(v)),
            "invalid record backends"
        );
        let prefixes = [
            &self.build_prefix,
            &self.source_prefix,
            &self.generator_prefix,
        ];
        for (i, prefix) in prefixes.iter().enumerate() {
            ensure!(
                literal(prefix)
                    && !prefix.contains(['\r', '\n'])
                    && prefixes
                        .iter()
                        .enumerate()
                        .all(|(j, p)| i == j || !p.starts_with(*prefix)),
                "record field prefixes must be distinct and non-overlapping"
            );
        }
        Ok(())
    }

    // The record supplies only literal field values. All filenames, including
    // the backend selected by the generator, come from trusted configuration.
    pub fn source(&self, build: &Path, package: Option<&Path>) -> Result<PathBuf> {
        ensure!(
            !fs::exists(&build.join(&self.source_marker)),
            "in-source build"
        );
        let cache = fs::text(&build.join(&self.file), 1024 * 1024)?;
        ensure!(
            cache.lines().next() == Some(self.header.as_str()),
            "unrecognized build record"
        );
        let get = |prefix: &str| -> Result<&str> {
            let mut matches = cache.lines().filter_map(|l| l.strip_prefix(prefix));
            let value = matches.next().context("missing build field")?;
            ensure!(matches.next().is_none(), "duplicate build field");
            Ok(value)
        };
        let original = Path::new(get(&self.build_prefix)?);
        let mut source = PathBuf::from(get(&self.source_prefix)?);
        fs::check_path(original)?;
        fs::check_path(&source)?;
        if let Some(package) = package {
            let relative = build.strip_prefix(package)?;
            ensure!(relative.components().count() > 0, "build equals package");
            let old_package = original
                .ancestors()
                .nth(relative.components().count())
                .ok_or_else(|| anyhow::anyhow!("bad relocated build"))?;
            ensure!(
                original.strip_prefix(old_package)? == relative,
                "relocated layout differs"
            );
            source = package.join(source.strip_prefix(old_package)?);
            ensure!(
                fs::regular(&source.join(&self.source_marker)) || fs::exists(&source.join(".git")),
                "missing package source"
            );
        } else {
            ensure!(
                original == build && fs::regular(&source.join(&self.source_marker)),
                "source mismatch"
            );
        }
        fs::open(&source, libc::O_RDONLY | libc::O_DIRECTORY)?;
        ensure!(!source.starts_with(build), "source inside build");
        ensure!(
            fs::text(&build.join(&self.proof_file), 65536)?.contains(&self.proof_contains),
            "missing generated marker"
        );
        let generator = get(&self.generator_prefix)?;
        let filename = self
            .backends
            .get(generator)
            .context("unsupported build generator")?;
        let mut backend = fs::open(
            &build.join(filename),
            libc::O_RDONLY | libc::O_NOATIME | libc::O_NONBLOCK,
        )?;
        ensure!(backend.metadata()?.is_file(), "invalid backend");
        let mut prefix = vec![0; self.backend_header.len()];
        backend.read_exact(&mut prefix)?;
        ensure!(
            prefix == self.backend_header.as_bytes(),
            "unrecognized backend"
        );
        Ok(source)
    }
}
