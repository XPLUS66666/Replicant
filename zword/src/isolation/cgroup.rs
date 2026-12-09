//! A cgroup v2 memory limit for one Linux worker, when the server runs in a
//! cgroup whose memory controller it may delegate (its own cgroup has
//! `memory` in `cgroup.subtree_control` and is writable). Otherwise the
//! worker relies on `RLIMIT_DATA` and the reason is reported.

use std::{
    fs,
    path::{Path, PathBuf},
};

pub struct Group {
    path: PathBuf,
}

impl Group {
    /// Create `zword-worker-<parent>-<slot>-<generation>` below this
    /// process's cgroup, limit it and move `pid` into it.
    pub fn place(pid: u32, slot: usize, generation: u64, memory: u64) -> Result<Self, String> {
        let own = fs::read_to_string("/proc/self/cgroup")
            .map_err(|error| format!("cgroup v2 unavailable: {error}"))?;
        let relative = own
            .lines()
            .find_map(|line| line.strip_prefix("0::"))
            .ok_or_else(|| "cgroup v2 unavailable: no unified hierarchy".to_owned())?;
        let base = Path::new("/sys/fs/cgroup").join(relative.trim_start_matches('/'));
        let controllers = fs::read_to_string(base.join("cgroup.subtree_control"))
            .map_err(|error| format!("cgroup v2 unavailable: {error}"))?;
        if !controllers.split_whitespace().any(|name| name == "memory") {
            return Err(format!(
                "cgroup v2 memory controller not delegated to {}",
                base.display()
            ));
        }
        let path = base.join(format!(
            "zword-worker-{}-{slot}-{generation}",
            std::process::id()
        ));
        fs::create_dir(&path).map_err(|error| format!("cgroup v2 not writable: {error}"))?;
        let group = Self { path };
        let write = |name: &str, value: String| {
            fs::write(group.path.join(name), value)
                .map_err(|error| format!("cgroup v2 {name}: {error}"))
        };
        write("memory.max", memory.to_string())?;
        // Swap would turn the limit into slow thrashing; ignore kernels
        // without swap accounting.
        let _ = write("memory.swap.max", "0".to_owned());
        write("cgroup.procs", pid.to_string())?;
        Ok(group)
    }

    pub fn describe(&self) -> String {
        format!("cgroup v2 memory.max at {}", self.path.display())
    }

    /// Whether the kernel killed a process of this group for memory.
    pub fn oom_killed(&self) -> bool {
        fs::read_to_string(self.path.join("memory.events"))
            .ok()
            .and_then(|events| {
                events.lines().find_map(|line| {
                    line.strip_prefix("oom_kill ")
                        .and_then(|count| count.trim().parse::<u64>().ok())
                })
            })
            .is_some_and(|count| count > 0)
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        // Empty once the worker was reaped.
        let _ = fs::remove_dir(&self.path);
    }
}
