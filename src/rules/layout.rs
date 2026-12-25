use super::{Activity, compile, marked, relative, selector, valid_name, walk_selector};
use crate::{
    discover::Mode,
    fs,
    model::{Candidate, Kind},
};
use anyhow::{Context, Result, ensure};
use regex::Regex;
use serde::{Deserialize, Deserializer};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
};

type Trees = BTreeMap<String, Tree>;
pub type Layouts = BTreeMap<String, Arc<Layout>>;
type Lock<'a> = dyn FnMut(&Path) -> Result<()> + 'a;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Layout {
    #[serde(default)]
    pub manual_whole: bool,
    groups: Vec<String>,
    check: String,
    pub units: Vec<BuildUnit>,
    #[serde(skip)]
    trees: Arc<Trees>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildUnit {
    pub class: Mode,
    pub label: String,
    pub activity: Vec<Activity>,
    group: String,
    unless: Option<String>,
    select: String,
    check: Option<String>,
    #[serde(default)]
    locks: Vec<String>,
    #[serde(default)]
    optional_locks: Vec<String>,
}

fn pattern<'de, D: Deserializer<'de>>(de: D) -> Result<Option<Regex>, D::Error> {
    compile(Some(&String::deserialize(de)?), false).map_err(serde::de::Error::custom)
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Tree {
    #[serde(deserialize_with = "pattern")]
    name: Option<Regex>,
    #[serde(deserialize_with = "pattern")]
    parent_name: Option<Regex>,
    sibling_lock: Option<String>,
    markers: Vec<String>,
    absent: Vec<String>,
    json: Option<JsonCheck>,
    ancestor_text: Option<TextCheck>,
    any_of: Vec<String>,
    children: BTreeMap<String, String>,
    optional_children: BTreeMap<String, String>,
    directories: Option<String>,
    nonempty: bool,
    #[serde(deserialize_with = "pattern")]
    allow_dirs: Option<Regex>,
    #[serde(deserialize_with = "pattern")]
    allow_files: Option<Regex>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonCheck {
    file: String,
    fields: BTreeMap<String, JsonType>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum JsonType {
    Integer,
    Object,
    String,
    Boolean,
    Array,
    Number,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TextCheck {
    file: String,
    levels: Vec<usize>,
    prefix: String,
    contains: String,
}

impl JsonCheck {
    fn matches(&self, path: &Path) -> Result<bool> {
        let data: serde_json::Value =
            serde_json::from_slice(&fs::read(&path.join(&self.file), 1024 * 1024)?)?;
        Ok(self.fields.iter().all(|(field, kind)| {
            let value = &data[field];
            match kind {
                JsonType::Integer => value.is_u64() || value.is_i64(),
                JsonType::Object => value.is_object(),
                JsonType::String => value.is_string(),
                JsonType::Boolean => value.is_boolean(),
                JsonType::Array => value.is_array(),
                JsonType::Number => value.is_number(),
            }
        }))
    }
}

impl Tree {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.name.is_some()
                || self.parent_name.is_some()
                || self.strict()
                || !self.markers.is_empty()
                || !self.any_of.is_empty()
                || !self.children.is_empty()
                || !self.optional_children.is_empty()
                || self.ancestor_text.is_some()
                || self.json.is_some(),
            "tree has no positive checks"
        );
        ensure!(
            self.markers
                .iter()
                .all(|m| relative(m.trim_end_matches('/')))
                && self.absent.iter().all(|m| relative(m))
                && self
                    .children
                    .keys()
                    .chain(self.optional_children.keys())
                    .all(|m| relative(m) && !m.contains('/')),
            "invalid tree path"
        );
        ensure!(
            self.allow_dirs.is_none() || self.directories.is_none(),
            "choose allow_dirs or directories"
        );
        ensure!(
            !self.nonempty || self.strict(),
            "nonempty requires a member check"
        );
        if let Some(template) = &self.sibling_lock {
            ensure!(
                relative(template)
                    && !template.contains('/')
                    && template.matches("{capture}").count() == 1
                    && self.name.as_ref().is_some_and(|r| r.captures_len() == 2),
                "sibling_lock requires a basename template and one name capture"
            );
        }
        if let Some(json) = &self.json {
            ensure!(
                relative(&json.file)
                    && (1..=128).contains(&json.fields.len())
                    && json.fields.keys().all(|k| !k.is_empty()),
                "invalid JSON check"
            );
        }
        if let Some(text) = &self.ancestor_text {
            ensure!(
                relative(&text.file)
                    && !text.levels.is_empty()
                    && text.levels.len() <= 8
                    && text.levels.iter().all(|n| (1..=8).contains(n))
                    && !text.prefix.is_empty()
                    && !text.contains.is_empty(),
                "invalid ancestor text check"
            );
        }
        Ok(())
    }
    fn strict(&self) -> bool {
        self.directories.is_some() || self.allow_dirs.is_some() || self.allow_files.is_some()
    }
    fn matches(&self, path: &Path, trees: &Trees, lock: &mut Lock<'_>) -> Result<bool> {
        if !fs::directory(path)
            || !marked(path, &self.markers)
            || self.absent.iter().any(|m| fs::exists(&path.join(m)))
        {
            return Ok(false);
        }
        if let Some(re) = &self.parent_name
            && !path
                .parent()
                .and_then(Path::file_name)
                .and_then(|n| n.to_str())
                .is_some_and(|s| re.is_match(s))
        {
            return Ok(false);
        }
        if let Some(re) = &self.name {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                return Ok(false);
            };
            let Some(captures) = re.captures(name) else {
                return Ok(false);
            };
            if let Some(template) = &self.sibling_lock {
                let capture = captures.get(1).context("missing lock capture")?.as_str();
                let filename = template.replace("{capture}", capture);
                ensure!(
                    !capture.is_empty() && relative(&filename),
                    "invalid lock capture"
                );
                let sibling = path.with_file_name(filename);
                if !fs::regular(&sibling) {
                    return Ok(false);
                }
                lock(&sibling)?;
            }
        }
        if let Some(json) = &self.json
            && !json.matches(path)?
        {
            return Ok(false);
        }
        if let Some(text) = &self.ancestor_text
            && !text.levels.iter().any(|&level| {
                path.ancestors().nth(level).is_some_and(|dir| {
                    fs::text(&dir.join(&text.file), 4096)
                        .is_ok_and(|s| s.starts_with(&text.prefix) && s.contains(&text.contains))
                })
            })
        {
            return Ok(false);
        }
        if !self.any_of.is_empty() {
            let mut found = false;
            for key in &self.any_of {
                if trees[key].matches(path, trees, lock)? {
                    found = true;
                    break;
                }
            }
            if !found {
                return Ok(false);
            }
        }
        for (child, key) in &self.children {
            if !trees[key].matches(&path.join(child), trees, lock)? {
                return Ok(false);
            }
        }
        for (child, key) in &self.optional_children {
            let entry = path.join(child);
            if fs::exists(&entry) && !trees[key].matches(&entry, trees, lock)? {
                return Ok(false);
            }
        }
        if !self.strict() {
            return Ok(true);
        }
        let mut populated = false;
        let valid = fs::for_children(path, |entry| {
            populated = true;
            let directory = fs::directory(&entry);
            if directory && let Some(key) = &self.directories {
                return trees[key].matches(&entry, trees, lock);
            }
            let allowed = if directory {
                &self.allow_dirs
            } else if fs::regular(&entry) {
                &self.allow_files
            } else {
                return Ok(false);
            };
            Ok(allowed.as_ref().is_some_and(|re| {
                entry
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|s| re.is_match(s))
            }))
        })?;
        Ok(valid && (!self.nonempty || populated))
    }
}

// Bound both recursion and fan-out before touching any cleanup candidate.
fn check_references(trees: &Trees, key: &str, depth: usize, remaining: &mut usize) -> Result<()> {
    ensure!(
        depth <= 12 && *remaining > 0,
        "cyclic or oversized tree definition"
    );
    *remaining -= 1;
    let tree = trees
        .get(key)
        .with_context(|| format!("unknown tree {key}"))?;
    for next in tree
        .any_of
        .iter()
        .chain(tree.children.values())
        .chain(tree.optional_children.values())
        .chain(&tree.directories)
    {
        check_references(trees, next, depth + 1, remaining)?;
    }
    Ok(())
}

pub fn load(trees: Trees, layouts: BTreeMap<String, Layout>) -> Result<Layouts> {
    ensure!(
        trees.len() <= 128 && layouts.len() <= 128,
        "too many trees or layouts"
    );
    for (key, tree) in &trees {
        ensure!(valid_name(key), "invalid tree name");
        tree.validate()
            .and_then(|_| check_references(&trees, key, 1, &mut 256))
            .with_context(|| format!("trees.{key}"))?;
    }
    let trees = Arc::new(trees);
    layouts
        .into_iter()
        .map(|(id, mut layout)| {
            ensure!(
                valid_name(&id)
                    && trees.contains_key(&layout.check)
                    && (1..=8).contains(&layout.groups.len())
                    && layout.groups.iter().all(|s| selector(s))
                    && (1..=32).contains(&layout.units.len()),
                "invalid layout {id}"
            );
            for unit in &layout.units {
                ensure!(
                    matches!(unit.class, Mode::Early | Mode::Builds)
                        && valid_name(&unit.label)
                        && !unit.activity.is_empty()
                        && (unit.select == "." || selector(&unit.select))
                        && unit
                            .locks
                            .iter()
                            .chain(&unit.optional_locks)
                            .all(|s| relative(s))
                        && std::iter::once(&unit.group)
                            .chain(&unit.check)
                            .chain(&unit.unless)
                            .all(|k| trees.contains_key(k)),
                    "invalid unit in layout {id}"
                );
            }
            layout.trees = trees.clone();
            Ok((id, Arc::new(layout)))
        })
        .collect()
}

impl Layout {
    fn group_matches(&self, group: &Path, unit: &BuildUnit, lock: &mut Lock<'_>) -> Result<bool> {
        if !self.trees[&unit.group].matches(group, &self.trees, lock)? {
            return Ok(false);
        }
        if let Some(exclude) = &unit.unless
            && self.trees[exclude].matches(group, &self.trees, &mut |_| Ok(()))?
        {
            return Ok(false);
        }
        Ok(true)
    }
    pub fn visit(
        &self,
        anchor: &Path,
        mode: Mode,
        emit: &mut impl FnMut(usize, PathBuf) -> Result<bool>,
    ) -> Result<bool> {
        for selector in &self.groups {
            if !walk_selector(anchor, selector, &mut |group| {
                if !fs::directory(&group) || fs::exists(&group.join(".git")) {
                    return Ok(true);
                }
                for (index, unit) in self.units.iter().enumerate() {
                    if !(mode == Mode::Inventory
                        || mode == unit.class
                        || (mode == Mode::ManualBuilds && unit.class == Mode::Builds))
                        || !self
                            .group_matches(&group, unit, &mut |_| Ok(()))
                            .unwrap_or(false)
                    {
                        continue;
                    }
                    if !walk_selector(&group, &unit.select, &mut |path| {
                        if fs::directory(&path) {
                            emit(index, path)
                        } else {
                            Ok(true)
                        }
                    })? {
                        return Ok(false);
                    }
                }
                Ok(true)
            })? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    // Derive the group from the selected path again, so preflight does not
    // depend on a saved list of lock paths or on a previous tree match.
    pub fn verify(&self, item: &Candidate, lock: &mut Lock<'_>) -> Result<bool> {
        let Kind::BuildUnit(index) = item.kind else {
            return Ok(false);
        };
        let anchor = item.target.as_deref().context("missing layout anchor")?;
        let unit = self.units.get(index).context("unknown layout unit")?;
        if !fs::directory(&item.path)
            || item
                .path
                .ancestors()
                .skip(1)
                .take_while(|p| *p != anchor)
                .any(|p| fs::exists(&p.join(".git")))
        {
            return Ok(false);
        }
        let depth = if unit.select == "." {
            0
        } else {
            unit.select.split('/').count()
        };
        let group = item
            .path
            .ancestors()
            .nth(depth)
            .context("missing layout group")?;
        ensure!(
            group != anchor && group.starts_with(anchor),
            "invalid layout group"
        );
        for name in &unit.locks {
            lock(&group.join(name))?
        }
        for name in &unit.optional_locks {
            let path = group.join(name);
            if fs::exists(&path) {
                lock(&path)?
            }
        }
        if !self.trees[&self.check].matches(anchor, &self.trees, lock)?
            || !self.group_matches(group, unit, lock)?
        {
            return Ok(false);
        }
        if let Some(check) = &unit.check {
            return self.trees[check].matches(&item.path, &self.trees, lock);
        }
        Ok(true)
    }
}
