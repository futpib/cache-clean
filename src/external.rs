use anyhow::{Result, ensure};
use std::{
    io::{self, Read},
    os::{fd::AsRawFd, unix::process::CommandExt},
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
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut reaped = false;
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
                reaped = true;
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
    if result.is_err() && !reaped {
        // Keep the PID reserved until the group is signalled. A helper can
        // exit while a descendant still holds the output pipe open.
        unsafe {
            libc::killpg(child.id() as i32, libc::SIGKILL);
        }
        let _ = child.wait();
    }
    result
}
pub fn output(command: &mut Command, limit: usize) -> Result<Vec<u8>> {
    bounded_output(command, limit, 15)
}
pub fn bounded_output(command: &mut Command, limit: usize, seconds: u64) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    stream(command.stderr(Stdio::null()), seconds, |bytes| {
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
