use super::{Run, command};
use crate::{
    cli::Switch,
    fs,
    model::{human, log},
};
use anyhow::{Result, ensure};
use serde::Deserialize;
use std::{
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Files {
    root: PathBuf,
    batch: usize,
    ignore_age_if: Option<Switch>,
    privileged: bool,
}

type Identity = (u64, u64);

fn identity(meta: &std::fs::Metadata) -> Identity {
    (meta.dev(), meta.ino())
}

impl Files {
    pub(super) fn validate(&self) -> Result<()> {
        fs::check_path(&self.root)?;
        ensure!(
            self.root.parent().is_some() && (1..=128).contains(&self.batch),
            "invalid file root or batch size"
        );
        Ok(())
    }

    // Only compiled policy may supply the root. Require every directory
    // above a privileged deletion to be controlled by root as well.
    fn check_root(&self) -> Result<Identity> {
        let dir = fs::open(&self.root, libc::O_PATH | libc::O_DIRECTORY)?;
        if self.privileged {
            for ancestor in self.root.ancestors() {
                let meta = std::fs::symlink_metadata(ancestor)?;
                ensure!(
                    meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o022 == 0,
                    "untrusted cache directory {}",
                    ancestor.display()
                );
            }
        }
        Ok(identity(&dir.metadata()?))
    }

    fn remove(
        &self,
        root: Identity,
        batch: &mut Vec<(PathBuf, Identity)>,
        cutoff: Option<i64>,
    ) -> Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        ensure!(self.check_root()? == root, "file action root changed");
        let mut cmd = command(Path::new("/usr/bin/rm"), self.privileged);
        cmd.args(["-f", "--"]);
        for (path, expected) in batch.drain(..) {
            let meta = std::fs::symlink_metadata(&path)?;
            ensure!(
                path.parent() == Some(self.root.as_path())
                    && meta.is_file()
                    && identity(&meta) == expected
                    && cutoff.is_none_or(|age| meta.mtime() <= age),
                "cache file changed"
            );
            cmd.arg(path);
        }
        ensure!(cmd.status()?.success(), "file cleanup failed");
        Ok(())
    }

    pub(super) fn run(&self, run: &Run<'_>, label: &str) -> Result<(u64, u64)> {
        let mut count = 0u64;
        let mut bytes = 0u64;
        if self.root.try_exists()? && !run.paths.inside_protected(&self.root) {
            let root = self.check_root()?;
            let mut batch = Vec::with_capacity(self.batch);
            let cutoff = (!self.ignore_age_if.is_some_and(|flag| flag.set(run.args))).then(|| {
                run.now
                    .saturating_sub(i64::try_from(run.age).unwrap_or(i64::MAX))
            });
            for entry in std::fs::read_dir(&self.root)? {
                let path = entry?.path();
                let meta = std::fs::symlink_metadata(&path)?;
                if !meta.is_file()
                    || meta.dev() != root.0
                    || run.paths.protected(&path)
                    || path
                        .file_name()
                        .is_some_and(|n| n == fs::POLICY || n == ".git")
                    || fs::lock_name(&path, &run.paths.rules.discovery.lock_names)
                    || cutoff.is_some_and(|age| meta.mtime() > age)
                {
                    continue;
                }
                count += 1;
                let size = if meta.nlink() == 1 {
                    meta.blocks().saturating_mul(512)
                } else {
                    0
                };
                bytes = bytes.saturating_add(size);
                if run.args.apply {
                    batch.push((path, identity(&meta)));
                    if batch.len() == self.batch {
                        self.remove(root, &mut batch, cutoff)?;
                    }
                } else {
                    run.progress.add(size);
                    if run.args.verbose {
                        run.progress
                            .item(format_args!("would-remove {}", path.display()), size);
                    }
                }
            }
            self.remove(root, &mut batch, cutoff)?;
        }
        if run.args.apply {
            run.progress.add(bytes)
        }
        log(format_args!(
            "{count} {label} file(s) ({}, {} total)",
            human(bytes),
            run.progress.total()
        ));
        Ok((count, bytes))
    }
}
