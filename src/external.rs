use crate::{fs, model::log};
use anyhow::{Result, ensure};
use serde_json::Value;
use std::{
    io::{self, Read},
    os::fd::AsRawFd,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

// Read pipes in fixed chunks with a deadline. Neither a huge Git index nor a
// noisy helper can grow our memory or leave an unbounded captured stderr.
pub fn stream(
    command: &mut Command,
    seconds: u64,
    mut consume: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let result = (|| {
        let mut stdout = child.stdout.take().expect("piped stdout");
        let started = Instant::now();
        let mut buffer = [0_u8; 16384];
        loop {
            ensure!(
                started.elapsed() < Duration::from_secs(seconds),
                "helper timed out"
            );
            let mut fd = libc::pollfd {
                fd: stdout.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let status = unsafe { libc::poll(&mut fd, 1, 100) };
            if status < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err.into());
            }
            if status == 0 {
                continue;
            }
            let length = stdout.read(&mut buffer)?;
            if length == 0 {
                break;
            }
            consume(&buffer[..length])?;
        }
        loop {
            if let Some(status) = child.try_wait()? {
                ensure!(status.success(), "helper exited with {status}");
                return Ok(());
            }
            ensure!(
                started.elapsed() < Duration::from_secs(seconds),
                "helper timed out"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}
pub fn output(command: &mut Command, limit: usize) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    stream(command, 15, |bytes| {
        ensure!(
            output.len() + bytes.len() <= limit,
            "helper output exceeds memory bound"
        );
        output.extend_from_slice(bytes);
        Ok(())
    })?;
    Ok(output)
}
pub fn git(root: &Path) -> Command {
    let mut cmd = Command::new("git");
    for (key, _) in std::env::vars_os() {
        if key.as_encoded_bytes().starts_with(b"GIT_") {
            cmd.env_remove(key);
        }
    }
    cmd.env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.untrackedCache=false",
            "--literal-pathspecs",
            "-C",
        ])
        .arg(root);
    cmd
}
fn docker_json(args: &[&str]) -> Result<Value> {
    Ok(serde_json::from_slice(&output(
        Command::new("docker").args(args),
        1024 * 1024,
    )?)?)
}
pub fn docker_pressure(device: u64, high: u64, age: u64, apply: bool) {
    let result = (|| -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let endpoint = docker_json(&[
            "context",
            "inspect",
            "--format",
            "{{json .Endpoints.docker.Host}}",
        ])?;
        ensure!(
            endpoint.as_str().is_some_and(|v| v.starts_with("unix://")),
            "Docker endpoint is not local"
        );
        if let Ok(host) = std::env::var("DOCKER_HOST") {
            ensure!(
                host.is_empty() || endpoint.as_str() == Some(host.as_str()),
                "Docker endpoint override is not verified"
            );
        }
        let info = docker_json(&["info", "--format", "{{json .}}"])?;
        let root = info["DockerRootDir"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing DockerRootDir"))?;
        ensure!(
            std::fs::metadata(root)?.dev() == device,
            "Docker uses a different filesystem"
        );
        let builders = output(
            Command::new("docker").args(["buildx", "ls", "--format", "{{json .}}"]),
            1024 * 1024,
        )?;
        let mut selected: Option<Value> = None;
        for line in builders.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
            let b: Value = serde_json::from_slice(line)?;
            if b["Current"].as_bool() == Some(true) {
                ensure!(
                    selected.as_ref().is_none_or(|s| *s == b),
                    "ambiguous current builder"
                );
                selected = Some(b);
            }
        }
        let builder = selected.ok_or_else(|| anyhow::anyhow!("no current builder"))?;
        let context = info["ClientInfo"]["Context"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing Docker client context"))?;
        let builder_name = builder["Name"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing builder name"))?;
        ensure!(
            builder["Driver"] == "docker"
                && builder["Nodes"].as_array().is_some_and(|n| n.len() == 1)
                && builder["Nodes"][0]["Endpoint"].as_str() == Some(context),
            "builder does not use the local Docker daemon"
        );
        if let Ok(name) = std::env::var("BUILDX_BUILDER") {
            ensure!(builder_name == name, "builder override mismatch");
        }
        let help = output(
            Command::new("docker").args(["builder", "prune", "--help"]),
            65536,
        )?;
        ensure!(
            String::from_utf8_lossy(&help).contains("--min-free-space"),
            "Docker lacks --min-free-space"
        );
        if apply {
            stream(
                Command::new("docker").args([
                    "builder",
                    "prune",
                    "--force",
                    "--filter",
                    &format!("until={age}s"),
                    "--min-free-space",
                    &high.to_string(),
                ]),
                300,
                |bytes| {
                    use std::io::Write;
                    std::io::stdout().write_all(bytes)?;
                    Ok(())
                },
            )?;
        } else {
            log(
                "would request native Docker build-cache LRU collection up to the free-space target",
            );
        }
        Ok(())
    })();
    if let Err(error) = result {
        log(format_args!("Docker build cache unavailable: {error}"));
    }
}
pub fn docker_age(args: &crate::cli::Args) -> Result<()> {
    if output(Command::new("docker").arg("info"), 1024 * 1024).is_err() {
        log("Docker unavailable");
        return Ok(());
    }
    let mut commands = Vec::new();
    if args.include_stopped_containers {
        let mut c = vec!["container".to_string(), "prune".into(), "--force".into()];
        if !args.all_reproducible {
            c.extend(["--filter".into(), format!("until={}s", args.age)]);
        }
        commands.push(c);
    }
    for resource in ["builder", "image"] {
        let mut c = vec![resource.to_string(), "prune".into(), "--force".into()];
        if args.all_reproducible {
            c.push("--all".into());
        } else {
            c.extend(["--filter".into(), format!("until={}s", args.age)]);
        }
        commands.push(c);
    }
    commands.push(vec![
        "network".into(),
        "prune".into(),
        "--force".into(),
        "--filter".into(),
        format!("until={}s", args.age),
    ]);
    for c in commands {
        if args.apply {
            ensure!(
                Command::new("docker").args(&c).status()?.success(),
                "Docker cleanup failed"
            );
        } else {
            log(format_args!("would run docker {}", c.join(" ")));
        }
    }
    ensure!(
        Command::new("docker")
            .args(["system", "df"])
            .status()?
            .success(),
        "Docker system df failed"
    );
    Ok(())
}
fn privileged(command: &str) -> Command {
    if fs::uid() == 0 {
        Command::new(command)
    } else {
        let mut cmd = Command::new("sudo");
        cmd.arg(command);
        cmd
    }
}
pub fn system(args: &crate::cli::Args, cutoff: i64) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let root = Path::new("/var/cache/pacman/pkg");
    let mut batch = Vec::with_capacity(100);
    let mut count = 0;
    if root.is_dir() {
        // Package caches are normally root-owned, so do not request O_NOATIME.
        for entry in std::fs::read_dir(root)? {
            let path = entry?.path();
            let meta = std::fs::symlink_metadata(&path)?;
            if !meta.is_file() || (!args.all_reproducible && meta.mtime() > cutoff) {
                continue;
            }
            count += 1;
            if args.apply {
                batch.push(path);
                if batch.len() == 100 {
                    ensure!(
                        privileged("rm")
                            .args(["-f", "--"])
                            .args(&batch)
                            .status()?
                            .success(),
                        "package cleanup failed"
                    );
                    batch.clear();
                }
            } else if args.verbose {
                log(format_args!("would-remove {}", path.display()));
            }
        }
        if !batch.is_empty() {
            ensure!(
                privileged("rm")
                    .args(["-f", "--"])
                    .args(&batch)
                    .status()?
                    .success(),
                "package cleanup failed"
            );
        }
    }
    log(format_args!("{count} package-cache file(s)"));
    if args.include_journals {
        if args.apply {
            ensure!(
                privileged("journalctl")
                    .arg(format!("--vacuum-time={}s", args.age))
                    .status()?
                    .success(),
                "journal vacuum failed"
            );
        } else {
            log(format_args!(
                "would vacuum archived journals older than {}s",
                args.age
            ));
            Command::new("journalctl").arg("--disk-usage").status()?;
        }
    }
    Ok(())
}
