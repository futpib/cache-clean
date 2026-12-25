use super::{Run, command, valid_args};
use crate::external;
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    os::unix::fs::MetadataExt,
    path::Path,
};

#[derive(Deserialize, Default, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Format {
    #[default]
    Status,
    Text,
    Json,
    JsonLines,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Probe {
    args: Vec<String>,
    #[serde(default)]
    format: Format,
    select_true: Option<String>,
    limit: Option<usize>,
    timeout: Option<u64>,
    #[serde(default)]
    checks: Vec<Check>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Check {
    #[serde(default)]
    path: String,
    test: Test,
    failure: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Test {
    Prefix(String),
    Word(String),
    Equals(String),
    SameDevice,
    Length(usize),
    Bind(String),
    Matches(String),
    MatchesEnv(String),
    MatchesNonemptyEnv(String),
}

type Bindings = BTreeMap<String, String>;

fn pointer(value: &str) -> bool {
    value.is_empty() || value.starts_with('/')
}

impl Probe {
    fn limit(&self) -> usize {
        self.limit.unwrap_or(1024 * 1024)
    }
    fn timeout(&self) -> u64 {
        self.timeout.unwrap_or(15)
    }
    pub(super) fn validate(&self, bindings: &mut BTreeSet<String>) -> Result<()> {
        ensure!(
            valid_args(&self.args) && (1..=30).contains(&self.timeout()),
            "invalid probe arguments or deadline"
        );
        let max = if self.format == Format::JsonLines {
            4 * 1024 * 1024
        } else {
            1024 * 1024
        };
        ensure!(
            (1..=max).contains(&self.limit()),
            "invalid probe output limit"
        );
        ensure!(
            (self.format == Format::JsonLines) == self.select_true.is_some()
                && self
                    .select_true
                    .as_deref()
                    .is_none_or(|p| p.starts_with('/')),
            "JSON lines require a selection pointer"
        );
        ensure!(
            (self.format == Format::Status) == self.checks.is_empty() && self.checks.len() <= 32,
            "expected checks for a data probe only"
        );
        for check in &self.checks {
            ensure!(
                check.failure.as_ref().is_none_or(|s| !s.is_empty()
                    && s.len() <= 256
                    && !s.chars().any(char::is_control)),
                "invalid failure message"
            );
            ensure!(
                pointer(&check.path) && (self.format != Format::Text || check.path.is_empty()),
                "invalid probe pointer"
            );
            match &check.test {
                Test::Bind(name) => ensure!(
                    !name.is_empty() && bindings.len() < 32 && bindings.insert(name.clone()),
                    "invalid or duplicate probe binding"
                ),
                Test::Matches(name) => {
                    ensure!(bindings.contains(name), "unknown probe binding {name}")
                }
                Test::MatchesEnv(name) | Test::MatchesNonemptyEnv(name) => ensure!(
                    !name.is_empty() && !name.contains(['\0', '=']),
                    "invalid environment name"
                ),
                Test::Prefix(s) | Test::Word(s) => {
                    ensure!(!s.is_empty(), "empty probe predicate")
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn read(&self, program: &Path, run: &Run<'_>) -> Result<Value> {
        let mut cmd = command(program, false);
        cmd.args(self.args.iter().map(|s| run.expand(s)));
        let output = external::bounded_output(&mut cmd, self.limit(), self.timeout())?;
        match self.format {
            Format::Status => Ok(Value::Null),
            Format::Text => Ok(Value::String(String::from_utf8(output)?)),
            Format::Json => Ok(serde_json::from_slice(&output)?),
            Format::JsonLines => {
                let selector = self
                    .select_true
                    .as_deref()
                    .context("missing selection pointer")?;
                let mut selected = None;
                for line in output.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
                    ensure!(line.len() <= 256 * 1024, "oversized JSON line");
                    let record: Value = serde_json::from_slice(line)?;
                    if record
                        .pointer(selector)
                        .and_then(Value::as_bool)
                        .context("invalid selection field")?
                    {
                        ensure!(
                            selected.as_ref().is_none_or(|s| *s == record),
                            "ambiguous probe selection"
                        );
                        selected = Some(record);
                    }
                }
                selected.context("no matching probe result")
            }
        }
    }
}

impl Check {
    fn matches(&self, data: &Value, device: u64, bindings: &mut Bindings) -> Result<bool> {
        let value = data.pointer(&self.path).context("missing probe field")?;
        let text = || {
            value
                .as_str()
                .filter(|s| !s.is_empty())
                .context("expected nonempty string")
        };
        Ok(match &self.test {
            Test::Prefix(s) => text()?.starts_with(s),
            Test::Word(s) => text()?.split_ascii_whitespace().any(|word| word == s),
            Test::Equals(s) => value.as_str() == Some(s.as_str()),
            Test::Length(n) => value.as_array().is_some_and(|a| a.len() == *n),
            Test::SameDevice => {
                let path = Path::new(text()?);
                path.is_absolute() && std::fs::metadata(path)?.dev() == device
            }
            Test::Bind(name) => {
                let s = text()?;
                ensure!(s.len() <= 4096, "oversized probe binding");
                bindings.insert(name.clone(), s.to_owned());
                true
            }
            Test::Matches(name) => bindings.get(name).context("missing binding")? == text()?,
            Test::MatchesEnv(name) | Test::MatchesNonemptyEnv(name) => {
                let s = text()?;
                env::var_os(name).is_none_or(|v| {
                    v == s || (matches!(self.test, Test::MatchesNonemptyEnv(_)) && v.is_empty())
                })
            }
        })
    }
}

// Bound values exist only for comparisons inside a single action. Helper
// output cannot supply an executable, argument, or privileged file path.
pub(super) fn check(probes: &[Probe], program: &Path, run: &Run<'_>) -> Result<()> {
    let mut bindings = Bindings::new();
    for (i, probe) in probes.iter().enumerate() {
        let data = probe
            .read(program, run)
            .with_context(|| format!("probe {}", i + 1))?;
        for check in &probe.checks {
            let failure = || {
                check.failure.clone().unwrap_or_else(|| {
                    format!(
                        "probe {} failed at {}",
                        i + 1,
                        if check.path.is_empty() {
                            "root"
                        } else {
                            &check.path
                        }
                    )
                })
            };
            ensure!(
                check
                    .matches(&data, run.device, &mut bindings)
                    .with_context(failure)?,
                "{}",
                failure()
            );
        }
    }
    Ok(())
}
