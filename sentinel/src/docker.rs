use anyhow::{bail, Context};
use std::path::Path;
use tokio::process::Command;
use std::os::unix::fs::MetadataExt;

pub async fn build_and_run(dir: &str, image: &str, name: &str) -> anyhow::Result<String> {
    let dir = Path::new(dir);
    if !dir.is_dir() {
        bail!("{} is not a directory", dir.display());
    }
    if !dir.join("Dockerfile").exists() {
        bail!("no Dockerfile in {}", dir.display());
    }

    let build = Command::new("docker")
        .current_dir(dir)
        .args(["build", "-t", image, "."])
        .output()
        .await
        .context("could not run docker build")?;
    if !build.status.success() {
        bail!("docker build failed:\n{}", String::from_utf8_lossy(&build.stderr));
    }

    let run = Command::new("docker")
        .args(["run", "-d", "--network", "host", "--label", "ai-agent=true", "--name", name, image])
        .output()
        .await
        .context("could not run docker run")?;
    if !run.status.success() {
        bail!("docker run failed:\n{}", String::from_utf8_lossy(&run.stderr));
    }

    Ok(String::from_utf8_lossy(&run.stdout).trim().to_string())
}

pub async fn cgroup_id_of(container: &str) -> anyhow::Result<u64> {
    let out = Command::new("docker")
        .args(["inspect", "-f", "{{.State.Pid}}", container])
        .output()
        .await
        .context("could not run docker inspect")?;
    if !out.status.success() {
        bail!("docker inspect failed: {}", String::from_utf8_lossy(&out.stderr));
    }
    let pid: u32 = String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .context("could not parse container pid")?;
    if pid == 0 {
        bail!("container {container} is not running");
    }

    let text = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .context("could not read the container's cgroup file")?;
    let rel = text
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .context("not a cgroup v2 system")?;

    let dir = format!("/sys/fs/cgroup{rel}");
    Ok(std::fs::metadata(&dir)
        .with_context(|| format!("cannot stat {dir}"))?
        .ino())
}