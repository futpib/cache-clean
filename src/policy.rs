use crate::fs;
use anyhow::{Result, ensure};
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use std::{
    collections::VecDeque,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Arc,
};

const MAX_BYTES: usize = 64 * 1024;
const MAX_RULES: usize = 1024;
const MAX_FILES: usize = 32;
type Stamp = (u64, i64, i64, u64);
struct Cached {
    path: PathBuf,
    stamp: Stamp,
    rules: Arc<Gitignore>,
}
struct Context {
    parent: PathBuf,
    rules: Vec<Arc<Gitignore>>,
    inherited: Option<bool>,
}
#[derive(Clone, Copy)]
pub struct Decision {
    pub state: Option<bool>,
    pub selects: bool,
}
pub struct Policies {
    cache: VecDeque<Cached>,
    context: Option<Context>,
}
impl Policies {
    pub fn new() -> Self {
        Self {
            cache: VecDeque::new(),
            context: None,
        }
    }
    pub fn refresh(&mut self) {
        self.context = None;
    }
    fn load(&mut self, directory: &Path) -> Result<Option<Arc<Gitignore>>> {
        let path = directory.join(fs::POLICY);
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        ensure!(
            meta.is_file() && meta.uid() == fs::uid(),
            "unsafe cleanup policy: {}",
            path.display()
        );
        let stamp = (meta.ino(), meta.mtime(), meta.mtime_nsec(), meta.len());
        if let Some(position) = self
            .cache
            .iter()
            .position(|c| c.path == path && c.stamp == stamp)
        {
            let entry = self.cache.remove(position).unwrap();
            let rules = entry.rules.clone();
            self.cache.push_back(entry);
            return Ok(Some(rules));
        }
        let contents = fs::text(&path, MAX_BYTES)?;
        let mut builder = GitignoreBuilder::new(directory);
        let mut count = 0;
        for line in contents.lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            count += 1;
            ensure!(
                count <= MAX_RULES && line.len() <= fs::MAX_PATH,
                "cleanup policy exceeds matching bounds"
            );
            builder.add_line(Some(path.clone()), line)?;
        }
        let rules = Arc::new(builder.build()?);
        if self.cache.len() == 8 {
            self.cache.pop_front();
        }
        self.cache.push_back(Cached {
            path,
            stamp,
            rules: rules.clone(),
        });
        Ok(Some(rules))
    }
    pub fn state(&mut self, path: &Path, is_dir: bool) -> Result<Decision> {
        if path.file_name().is_some_and(|n| n == fs::POLICY) {
            return Ok(Decision {
                state: Some(false),
                selects: false,
            });
        }
        let parent = path.parent().unwrap_or(Path::new("/"));
        if self.context.as_ref().is_none_or(|c| c.parent != parent) {
            let ancestors: Vec<_> = parent.ancestors().collect();
            ensure!(ancestors.len() <= fs::MAX_DEPTH, "policy depth limit");
            let mut rules = Vec::new();
            let mut inherited = None;
            for ancestor in ancestors.into_iter().rev() {
                inherited = matching(&rules, ancestor, true, inherited);
                if inherited != Some(true)
                    && let Some(rule) = self.load(ancestor)?
                {
                    ensure!(rules.len() < MAX_FILES, "too many nested cleanup policies");
                    rules.push(rule);
                }
            }
            self.context = Some(Context {
                parent: parent.to_path_buf(),
                rules,
                inherited,
            });
        }
        let context = self.context.as_ref().unwrap();
        Ok(Decision {
            state: matching(&context.rules, path, is_dir, context.inherited),
            selects: context.rules.iter().any(|r| r.num_ignores() != 0),
        })
    }
}
fn matching(
    rules: &[Arc<Gitignore>],
    path: &Path,
    is_dir: bool,
    inherited: Option<bool>,
) -> Option<bool> {
    if inherited == Some(true) {
        return inherited;
    }
    for rule in rules.iter().rev() {
        let result = rule.matched(path, is_dir);
        if result.is_ignore() {
            return Some(true);
        }
        if result.is_whitelist() {
            return Some(false);
        }
    }
    inherited
}
