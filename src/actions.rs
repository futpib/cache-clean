mod files;
mod probe;

use crate::{
    cli::{ActionSelector, Args, Switch},
    config::Paths,
    discover::Mode,
    external, fs,
    model::{Progress, duration, log},
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read, Write},
    os::unix::{fs::MetadataExt, process::CommandExt},
    path::{Path, PathBuf},
    process::Command,
};

pub struct Actions(Vec<Action>);

pub struct Run<'a> {
    pub args: &'a Args,
    pub paths: &'a Paths,
    pub progress: &'a Progress,
    pub filesystem: &'a Path,
    pub device: u64,
    pub high: u64,
    pub age: u64,
    pub now: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Action {
    order: u16,
    label: String,
    after: Option<Mode>,
    selector: Option<ActionSelector>,
    #[serde(default)]
    when: Vec<Switch>,
    #[serde(default)]
    unless: Vec<Switch>,
    #[serde(default)]
    best_effort: bool,
    files: Option<files::Files>,
    program: Option<PathBuf>,
    #[serde(default)]
    probes: Vec<probe::Probe>,
    #[serde(default)]
    steps: Vec<Step>,
}

#[derive(Deserialize, Default, PartialEq)]
#[serde(rename_all = "snake_case")]
enum RunWhen {
    #[default]
    Apply,
    Preview,
    Always,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    args: Vec<String>,
    #[serde(default)]
    run: RunWhen,
    #[serde(default)]
    when: Vec<Switch>,
    #[serde(default)]
    unless: Vec<Switch>,
    #[serde(default)]
    privileged: bool,
    preview: Option<String>,
}

fn enabled(args: &Args, when: &[Switch], unless: &[Switch]) -> bool {
    when.iter().all(|flag| flag.set(args)) && !unless.iter().any(|flag| flag.set(args))
}

fn valid_args(args: &[String]) -> bool {
    args.len() <= 64 && args.iter().all(|s| s.len() <= 4096 && !s.contains('\0'))
}

fn command(program: &Path, privileged: bool) -> Command {
    let mut cmd = if privileged && fs::uid() != 0 {
        let mut sudo = Command::new("/usr/bin/sudo");
        sudo.arg("--").arg(program);
        sudo
    } else {
        Command::new(program)
    };
    cmd.current_dir("/");
    if !privileged {
        // Probes and unprivileged steps cannot gain privileges on exec.
        unsafe {
            cmd.pre_exec(|| {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    cmd
}

impl Run<'_> {
    fn target_reached(&self) -> Result<bool> {
        Ok(self.args.pressure && self.args.apply && fs::space(self.filesystem)?.1 >= self.high)
    }

    fn expand(&self, value: &str) -> String {
        value
            .replace("{age}", &self.age.to_string())
            .replace("{high}", &self.high.to_string())
            .replace("{duration}", &duration(self.age))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Extensions {
    actions: BTreeMap<String, Action>,
}

impl Actions {
    pub fn load(defaults: toml::Table, extra: Option<&Path>) -> Result<Self> {
        let mut definitions: BTreeMap<String, Action> = toml::Value::Table(defaults).try_into()?;
        for (id, action) in &definitions {
            action
                .validate(true)
                .with_context(|| format!("actions.{id}"))?;
        }
        if let Some(path) = extra {
            let path = fs::absolute(path)?;
            ensure!(
                fs::uid() != 0 && path.file_name().is_some_and(|n| n != fs::POLICY),
                "trusted extensions require a non-root user and a dedicated action file"
            );
            let file = fs::open(&path, libc::O_RDONLY | libc::O_NONBLOCK)?;
            let meta = file.metadata()?;
            ensure!(
                meta.is_file() && meta.uid() == fs::uid() && meta.mode() & 0o022 == 0,
                "trusted actions must be owned by this user and not group/other writable"
            );
            let mut text = String::new();
            file.take(65537).read_to_string(&mut text)?;
            ensure!(text.len() <= 65536, "trusted actions exceed 64 KiB");
            let extensions: Extensions = toml::from_str(&text)?;
            for (id, action) in extensions.actions {
                ensure!(!definitions.contains_key(&id), "duplicate action {id}");
                action
                    .validate(false)
                    .with_context(|| format!("actions.{id}"))?;
                definitions.insert(id, action);
            }
        }
        ensure!(definitions.len() <= 64, "too many actions");
        let mut actions: Vec<_> = definitions.into_values().collect();
        actions.sort_by_key(|action| action.order);
        Ok(Self(actions))
    }

    pub fn run(&self, after: &[Mode], run: &Run<'_>) -> Result<(u64, u64)> {
        let mut count = 0;
        let mut bytes = 0u64;
        if run.args.audit {
            return Ok((0, 0));
        }
        let selector = run.args.action_selector();
        for action in &self.0 {
            let scheduled = match action.after {
                Some(class) => after.contains(&class),
                None => !run.args.pressure,
            };
            if !scheduled
                || (selector.is_some() && action.selector != selector)
                || !enabled(run.args, &action.when, &action.unless)
            {
                continue;
            }
            if run.target_reached()? {
                break;
            }
            if let Some(files) = &action.files {
                let (n, size) = files.run(run, &action.label)?;
                count += n;
                bytes = bytes.saturating_add(size);
                continue;
            }
            let program = action.program.as_deref().context("missing program")?;
            if let Err(error) = probe::check(&action.probes, program, run) {
                log(format_args!("{} unavailable: {error:#}", action.label));
                continue;
            }
            for step in &action.steps {
                if run.target_reached()? {
                    break;
                }
                if let Err(error) = step.run(program, run) {
                    if !action.best_effort {
                        return Err(error).with_context(|| format!("{} failed", action.label));
                    }
                    log(format_args!("{} unavailable: {error:#}", action.label));
                    break;
                }
            }
        }
        Ok((count, bytes))
    }
}

impl Action {
    fn validate(&self, embedded: bool) -> Result<()> {
        ensure!(
            !self.label.is_empty()
                && self.label.len() <= 128
                && !self.label.chars().any(char::is_control),
            "invalid action label"
        );
        ensure!(
            self.selector.is_none() || (embedded && self.after.is_none()),
            "exclusive selection requires an embedded manual action"
        );
        if let Some(files) = &self.files {
            ensure!(
                embedded
                    && self.program.is_none()
                    && self.after.is_none()
                    && self.steps.is_empty()
                    && self.probes.is_empty()
                    && !self.best_effort,
                "file removal requires an embedded manual action"
            );
            return files.validate();
        }
        let program = self.program.as_deref().context("missing program")?;
        ensure!(
            program.file_name().is_some()
                && !program.as_os_str().as_encoded_bytes().contains(&0)
                && (program.is_absolute() || embedded && program.components().count() == 1),
            "expected an absolute program"
        );
        ensure!(
            self.probes.len() <= 16 && (1..=32).contains(&self.steps.len()),
            "invalid number of steps or probes"
        );
        let mut bindings = BTreeSet::new();
        for probe in &self.probes {
            probe.validate(&mut bindings)?;
        }
        for step in &self.steps {
            ensure!(valid_args(&step.args), "invalid action arguments");
            ensure!(
                !step.privileged
                    || embedded
                        && program.is_absolute()
                        && step.run == RunWhen::Apply
                        && self.after.is_none(),
                "elevation requires an embedded manual apply step"
            );
            ensure!(
                step.preview.is_none() || step.run == RunWhen::Apply,
                "preview requires an apply step"
            );
        }
        Ok(())
    }
}

impl Step {
    fn run(&self, program: &Path, run: &Run<'_>) -> Result<()> {
        if !enabled(run.args, &self.when, &self.unless)
            || (run.args.apply && self.run == RunWhen::Preview)
        {
            return Ok(());
        }
        let args: Vec<_> = self.args.iter().map(|s| run.expand(s)).collect();
        if !run.args.apply && self.run == RunWhen::Apply {
            if let Some(message) = &self.preview {
                log(format_args!("{}", run.expand(message)));
            } else {
                log(format_args!(
                    "would run {} {}",
                    program.display(),
                    args.join(" ")
                ));
            }
            return Ok(());
        }
        let mut cmd = command(program, self.privileged);
        cmd.args(args);
        if self.privileged {
            ensure!(cmd.status()?.success(), "privileged step failed");
            return Ok(());
        }
        external::stream(&mut cmd, 300, |bytes| {
            let _ = io::stdout().write_all(bytes);
            Ok(())
        })
    }
}
