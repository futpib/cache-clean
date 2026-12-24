use crate::fs;
use anyhow::{Result, ensure};
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use std::{
    collections::{HashSet, VecDeque},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Arc,
};

const MAX_BYTES: usize = 64 * 1024;
const MAX_RULES: usize = 1024;
const MAX_FILES: usize = 32;
type Stamp = (u64, i64, i64, u64);
struct Rules {
    matcher: Gitignore,
    duplicates: Gitignore,
    root: PathBuf,
    branches: Option<HashSet<String>>,
    file_parents: Option<Gitignore>,
}
impl Rules {
    // A positive rule can require discovery inside a build directory.
    // Only narrow anchored, literal first components. Ambiguity scans more.
    fn selects(&self, dir: &Path) -> bool {
        (self.matcher.num_ignores() != 0 || self.duplicates.num_ignores() != 0)
            && self.branches.as_ref().is_none_or(|branches| {
                dir.strip_prefix(&self.root)
                    .ok()
                    .and_then(|p| p.iter().next())
                    .and_then(|s| s.to_str())
                    .is_none_or(|s| branches.contains(s))
            })
    }
    fn files(&self, dir: &Path) -> bool {
        self.selects(dir)
            && self
                .file_parents
                .as_ref()
                .is_none_or(|m| m.matched(dir, true).is_ignore())
    }
}
struct Cached {
    path: PathBuf,
    stamp: Stamp,
    rules: Arc<Rules>,
}
struct Context {
    parent: PathBuf,
    rules: Vec<Arc<Rules>>,
    inherited: Option<bool>,
}
#[derive(Default)]
pub struct Decision {
    pub state: Option<bool>,
    pub duplicate: Option<PathBuf>,
    pub selects: bool,
    pub files: bool,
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
    fn load(&mut self, directory: &Path) -> Result<Option<Arc<Rules>>> {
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
        let mut duplicates = GitignoreBuilder::new(directory);
        let mut branches = Some(HashSet::new());
        let mut parents = Some(GitignoreBuilder::new(directory));
        let mut count = 0;
        for line in contents.lines() {
            let duplicate = line.strip_prefix("# cache-clean: duplicate ");
            if line.is_empty() || (line.starts_with('#') && duplicate.is_none()) {
                continue;
            }
            count += 1;
            ensure!(
                count <= MAX_RULES && line.len() <= fs::MAX_PATH,
                "cleanup policy exceeds matching bounds"
            );
            // Older versions see a comment, never an unconditional removal.
            // Store the retained file as the source of the matching glob.
            let line = if let Some(spec) = duplicate {
                let (pattern, keep) = spec
                    .split_once(" = ")
                    .ok_or_else(|| anyhow::anyhow!("invalid duplicate policy"))?;
                for name in [pattern, keep] {
                    ensure!(
                        name.starts_with('/')
                            && name[1..]
                                .split('/')
                                .all(|part| !matches!(part, "" | "." | "..")),
                        "invalid duplicate path"
                    );
                }
                ensure!(
                    !keep.contains(['*', '?', '[', '{', '\\']),
                    "expected a literal retained path"
                );
                let keep = directory.join(&keep[1..]);
                fs::check_path(&keep)?;
                duplicates.add_line(Some(keep), pattern)?;
                pattern
            } else {
                builder.add_line(Some(path.clone()), line)?;
                line
            };
            if line.starts_with('!') {
                continue;
            }
            if let Some(first) = line
                .strip_prefix('/')
                .and_then(|s| s.split_once('/').map(|(a, _)| a))
                && !first.is_empty()
                && !first.contains(['*', '?', '[', '{', '\\'])
            {
                if let Some(set) = &mut branches {
                    set.insert(first.to_owned());
                }
            } else {
                branches = None;
            }
            if !line.ends_with('/') {
                // Only exact-depth, anchored file patterns can be narrowed to
                // their parents. Recursive and escaped globs use full scans.
                if line.starts_with('/')
                    && !line.contains("**")
                    && !line.contains(['\\', '{'])
                    && let Some((parent, _)) = line.rsplit_once('/')
                    && !parent.is_empty()
                {
                    if let Some(m) = &mut parents
                        && m.add_line(None, parent).is_err()
                    {
                        parents = None;
                    }
                } else {
                    parents = None;
                }
            }
        }
        let rules = Arc::new(Rules {
            matcher: builder.build()?,
            duplicates: duplicates.build()?,
            root: directory.into(),
            branches,
            file_parents: parents.map(|b| b.build()).transpose()?,
        });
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
                ..Decision::default()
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
        let state = matching(&context.rules, path, is_dir, context.inherited);
        let duplicate = if is_dir || state == Some(false) {
            None
        } else {
            context.rules.iter().rev().find_map(|rules| {
                rules
                    .duplicates
                    .matched(path, false)
                    .inner()?
                    .from()
                    .map(Path::to_owned)
            })
        };
        Ok(Decision {
            state,
            duplicate,
            selects: is_dir && context.rules.iter().any(|r| r.selects(path)),
            files: is_dir && context.rules.iter().any(|r| r.files(path)),
        })
    }
}
fn matching(
    rules: &[Arc<Rules>],
    path: &Path,
    is_dir: bool,
    inherited: Option<bool>,
) -> Option<bool> {
    if inherited == Some(true) {
        return inherited;
    }
    for rule in rules.iter().rev() {
        let result = rule.matcher.matched(path, is_dir);
        if result.is_ignore() {
            return Some(true);
        }
        if result.is_whitelist() {
            return Some(false);
        }
    }
    inherited
}
