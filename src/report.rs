use crate::{
    fs::{self, Visit},
    guard::Bloom,
    model::{Candidate, Progress, human, log},
};
use std::{collections::BTreeMap, os::unix::fs::MetadataExt, path::PathBuf};

#[derive(Default)]
struct Total {
    units: u64,
    bytes: u64,
    unknown: u64,
}

#[derive(Default)]
pub struct Skipped {
    totals: BTreeMap<&'static str, Total>,
    directories: BTreeMap<PathBuf, &'static str>,
    path_bytes: usize,
    files: Option<Bloom>,
}

fn category(reason: &str) -> &'static str {
    match reason {
        "in use" => "busy",
        "Git tracked" => "Git tracked",
        "fresh or empty" | "fresh" => "fresh or empty",
        "changed since selection" => "changed during scan",
        "deployed web build" => "deployed web build",
        s if s.contains("policy") || s.starts_with("retained") => "policy",
        s if s.starts_with("protected") => "protected",
        s if s.contains("unwritable") || s.contains("Permission denied") => "unwritable",
        s if s.contains("lock") || s.contains("Resource temporarily unavailable") => "locked",
        s if s.contains("unrecognized") || s.starts_with("invalid") || s.starts_with("missing") => {
            "unsupported layout"
        }
        _ => "other inspection or removal error",
    }
}

impl Skipped {
    // Record only the last age tier. Repeated batches and older age cutoffs
    // must not multiply the reported size of a single busy build.
    pub fn record(&mut self, item: &Candidate, reason: &str) {
        let reason = category(reason);
        let total = self.totals.entry(reason).or_default();
        total.units += 1;
        match std::fs::symlink_metadata(&item.path) {
            Ok(meta) if meta.is_dir() => {
                if self.directories.len() < 8192
                    && self.path_bytes + item.path.as_os_str().len() <= 1024 * 1024
                {
                    self.path_bytes += item.path.as_os_str().len();
                    self.directories.insert(item.path.clone(), reason);
                } else {
                    total.unknown += 1;
                }
            }
            Ok(meta) if meta.is_file() && meta.nlink() == 1 => {
                let files = self.files.get_or_insert_with(|| Bloom::new(1024 * 1024));
                if files.contains(&item.path) {
                    total.units -= 1;
                    return;
                }
                files.insert(&item.path);
                total.bytes = total
                    .bytes
                    .saturating_add(meta.blocks().saturating_mul(512));
            }
            Ok(_) => {}
            Err(_) => total.unknown += 1,
        }
    }

    pub fn report(&mut self, device: u64, selected: &Bloom, progress: &mut Progress) {
        // Size retained directories after all stages, so successful child
        // cleanups don't inflate the skipped parent, even during a dry run.
        for (dir, reason) in &self.directories {
            if selected.ancestor_present(dir) {
                continue;
            }
            let total = self.totals.get_mut(reason).unwrap();
            let result = fs::walk(dir, device, false, &mut |path, meta| {
                progress.check("measure retained", path);
                if path != dir && (self.directories.contains_key(path) || selected.contains(path)) {
                    return Ok(Visit::Prune);
                }
                if meta.is_file()
                    && meta.nlink() == 1
                    && !self.files.as_ref().is_some_and(|seen| seen.contains(path))
                {
                    total.bytes = total
                        .bytes
                        .saturating_add(meta.blocks().saturating_mul(512));
                }
                Ok(Visit::Descend)
            });
            if result.is_err() {
                total.unknown += 1;
            }
        }
        if !self.totals.is_empty() {
            log(
                "retained candidates at minimum age (estimated allocated bytes, excluding hard links)",
            );
        }
        for (reason, total) in &self.totals {
            log(format_args!(
                "skipped {reason}: {} unit(s), {} ({} bytes), {} unmeasured",
                total.units,
                human(total.bytes),
                total.bytes,
                total.unknown
            ));
        }
    }
}
