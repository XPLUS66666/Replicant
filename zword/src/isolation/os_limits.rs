// FFI: Windows Job Objects (CreateJobObjectW, SetInformationJobObject,
// AssignProcessToJobObject, QueryInformationJobObject), SetErrorMode and
// GlobalMemoryStatusEx; Linux setrlimit, prctl(PR_SET_PDEATHSIG) and sysconf.
// These are the operating-system limits that contain an analysis worker
// process; none of them is reachable from file contents.
#![allow(unsafe_code)]
//! Operating-system limits for analysis worker processes.
//!
//! The parent attaches a worker to a Windows Job Object right after it
//! starts and before it sends the first request. On Linux and macOS the
//! worker lowers its own resource limits (soft and hard) before it reads
//! its first request, so analysis code can never raise them again.

use std::time::Duration;

/// The limits of one worker process.
#[derive(Clone, Debug)]
pub struct Limits {
    /// Committed (Windows), private writable (Linux `RLIMIT_DATA`), or
    /// sampled physical footprint (macOS) memory.
    pub memory_bytes: u64,
    /// Cumulative CPU time of the process, or none.
    pub cpu: Option<Duration>,
    /// Stack of the analysis threads, and `RLIMIT_STACK` on Unix.
    pub stack_bytes: u64,
    /// Added to `RLIMIT_DATA` on Unix for the thread stacks the worker
    /// may reserve: Linux counts reserved stack mappings as data.
    pub data_headroom_bytes: u64,
}

/// Installed physical memory, when the platform reports it.
pub fn physical_memory() -> Option<u64> {
    imp::physical_memory()
}

/// Apply the limits a worker sets on itself, before it reads a request.
/// Returns notes on what was applied or could not be.
pub fn apply_in_worker(limits: &Limits) -> Vec<String> {
    imp::apply_in_worker(limits)
}

/// How often the parent samples a macOS worker's physical footprint while
/// it has a call, and while it is idle. Darwin does not enforce
/// `RLIMIT_DATA`, so this sampling is the memory limit there: a soft bound
/// that can be overshot by what a worker allocates between two samples.
#[cfg(target_os = "macos")]
pub const MAC_MEMORY_ACTIVE_SAMPLE: Duration = Duration::from_millis(25);
#[cfg(target_os = "macos")]
pub const MAC_MEMORY_IDLE_SAMPLE: Duration = Duration::from_millis(100);

/// The parent's handle on one worker process's containment.
pub struct Containment {
    #[cfg(windows)]
    job: imp::Job,
    #[cfg(target_os = "macos")]
    watch: imp::MacWatch,
}

impl Containment {
    /// Contain a freshly started worker. On Windows this creates a Job
    /// Object with the memory, CPU-time, process-count and kill-on-close
    /// limits and assigns the process to it.
    pub fn attach(
        child: &std::process::Child,
        limits: &Limits,
    ) -> anyhow::Result<(Self, Vec<String>)> {
        #[cfg(windows)]
        {
            let (job, notes) = imp::Job::contain(child, limits)?;
            Ok((Self { job }, notes))
        }
        #[cfg(target_os = "macos")]
        {
            let watch = imp::MacWatch::attach(child.id())?;
            Ok((
                Self { watch },
                vec![format!(
                    "memory: sampled physical footprint (proc_pid_rusage) against {} bytes,                      every {} ms during calls and {} ms idle; a soft bound that a fast                      allocation can overshoot between samples",
                    limits.memory_bytes,
                    MAC_MEMORY_ACTIVE_SAMPLE.as_millis(),
                    MAC_MEMORY_IDLE_SAMPLE.as_millis(),
                )],
            ))
        }
        #[cfg(all(not(windows), not(target_os = "macos")))]
        {
            let _ = (child, limits);
            Ok((Self {}, Vec::new()))
        }
    }

    /// User-mode CPU time the process used, when the platform records it.
    pub fn user_time(&self) -> Option<Duration> {
        #[cfg(windows)]
        {
            self.job.user_time()
        }
        #[cfg(not(windows))]
        {
            None
        }
    }

    /// Sample the worker's physical footprint now (macOS). It also raises
    /// the recorded peak. Fails if the process is gone or the system
    /// refuses the query.
    #[cfg(target_os = "macos")]
    pub fn sample_footprint(&self) -> anyhow::Result<u64> {
        self.watch.sample()
    }

    /// Highest committed memory of the process, when the platform records it.
    /// On macOS, the highest physical footprint seen by the parent's
    /// sampler: a lower bound on the true peak.
    pub fn peak_memory(&self) -> Option<u64> {
        #[cfg(windows)]
        {
            self.job.peak_memory()
        }
        #[cfg(target_os = "macos")]
        {
            Some(self.watch.peak())
        }
        #[cfg(all(not(windows), not(target_os = "macos")))]
        {
            None
        }
    }
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;

    use anyhow::{Result, bail};

    use super::Limits;

    type Handle = *mut c_void;

    const JOB_OBJECT_LIMIT_PROCESS_TIME: u32 = 0x0000_0002;
    const JOB_OBJECT_LIMIT_ACTIVE_PROCESS: u32 = 0x0000_0008;
    const JOB_OBJECT_LIMIT_PROCESS_MEMORY: u32 = 0x0000_0100;
    const JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION: u32 = 0x0000_0400;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
    const SEM_FAILCRITICALERRORS: u32 = 0x0001;
    const SEM_NOGPFAULTERRORBOX: u32 = 0x0002;
    const SEM_NOOPENFILEERRORBOX: u32 = 0x8000;

    #[repr(C)]
    #[derive(Default)]
    struct BasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    struct ExtendedLimitInformation {
        basic: BasicLimitInformation,
        io: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    const JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION_CLASS: u32 = 1;

    #[repr(C)]
    #[derive(Default)]
    struct BasicAccountingInformation {
        total_user_time: i64,
        total_kernel_time: i64,
        this_period_total_user_time: i64,
        this_period_total_kernel_time: i64,
        total_page_fault_count: u32,
        total_processes: u32,
        active_processes: u32,
        total_terminated_processes: u32,
    }

    #[repr(C)]
    struct MemoryStatusEx {
        length: u32,
        memory_load: u32,
        total_phys: u64,
        avail_phys: u64,
        total_page_file: u64,
        avail_page_file: u64,
        total_virtual: u64,
        avail_virtual: u64,
        avail_extended_virtual: u64,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateJobObjectW(attributes: *mut c_void, name: *const u16) -> Handle;
        fn SetInformationJobObject(
            job: Handle,
            class: u32,
            info: *const c_void,
            length: u32,
        ) -> i32;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
        fn QueryInformationJobObject(
            job: Handle,
            class: u32,
            info: *mut c_void,
            length: u32,
            returned: *mut u32,
        ) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
        fn SetErrorMode(mode: u32) -> u32;
        fn GlobalMemoryStatusEx(status: *mut MemoryStatusEx) -> i32;
    }

    /// An owned Job Object handle. Closing it kills the worker
    /// (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`).
    pub(super) struct Job(Handle);

    // SAFETY: a job handle is a kernel object reference usable from any
    // thread; the wrapper only closes it once, in Drop.
    unsafe impl Send for Job {}
    // SAFETY: the Win32 job functions used here are thread-safe on a handle.
    unsafe impl Sync for Job {}

    impl Job {
        pub(super) fn contain(
            child: &std::process::Child,
            limits: &Limits,
        ) -> Result<(Self, Vec<String>)> {
            // SAFETY: both arguments may be null: default security, no name.
            let handle = unsafe { CreateJobObjectW(std::ptr::null_mut(), std::ptr::null()) };
            if handle.is_null() {
                bail!(
                    "CreateJobObjectW failed: {}",
                    std::io::Error::last_os_error()
                );
            }
            let job = Job(handle);
            let mut info = ExtendedLimitInformation::default();
            info.basic.limit_flags = JOB_OBJECT_LIMIT_PROCESS_MEMORY
                | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
                | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            // The worker starts no processes; neither can analysis code.
            info.basic.active_process_limit = 1;
            info.process_memory_limit = usize::try_from(limits.memory_bytes).unwrap_or(usize::MAX);
            let mut notes = vec![format!(
                "job object: process memory {} bytes, one active process, kill on close",
                limits.memory_bytes
            )];
            if let Some(cpu) = limits.cpu {
                info.basic.limit_flags |= JOB_OBJECT_LIMIT_PROCESS_TIME;
                // 100-nanosecond units of user-mode time.
                info.basic.per_process_user_time_limit =
                    i64::try_from(cpu.as_nanos() / 100).unwrap_or(i64::MAX);
                notes.push(format!("job object: user time {} s", cpu.as_secs()));
            }
            // SAFETY: `info` is a live, correctly sized
            // JOBOBJECT_EXTENDED_LIMIT_INFORMATION for this class.
            let set = unsafe {
                SetInformationJobObject(
                    job.0,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    (&raw const info).cast(),
                    size_of::<ExtendedLimitInformation>() as u32,
                )
            };
            if set == 0 {
                bail!(
                    "SetInformationJobObject failed: {}",
                    std::io::Error::last_os_error()
                );
            }
            let process = child.as_raw_handle();
            // SAFETY: `process` is the live process handle owned by `child`,
            // which outlives this call; the job handle is owned above.
            let assigned = unsafe { AssignProcessToJobObject(job.0, process.cast()) };
            if assigned == 0 {
                bail!(
                    "AssignProcessToJobObject failed: {}",
                    std::io::Error::last_os_error()
                );
            }
            Ok((job, notes))
        }

        pub(super) fn peak_memory(&self) -> Option<u64> {
            let mut info = ExtendedLimitInformation::default();
            // SAFETY: `info` is a writable buffer of the size passed; the
            // returned-length pointer may be null.
            let ok = unsafe {
                QueryInformationJobObject(
                    self.0,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    (&raw mut info).cast(),
                    size_of::<ExtendedLimitInformation>() as u32,
                    std::ptr::null_mut(),
                )
            };
            (ok != 0).then_some(info.peak_process_memory_used as u64)
        }

        pub(super) fn user_time(&self) -> Option<std::time::Duration> {
            let mut info = BasicAccountingInformation::default();
            // SAFETY: `info` is a writable JOBOBJECT_BASIC_ACCOUNTING_INFORMATION
            // of the size passed; the returned-length pointer may be null.
            let ok = unsafe {
                QueryInformationJobObject(
                    self.0,
                    JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION_CLASS,
                    (&raw mut info).cast(),
                    size_of::<BasicAccountingInformation>() as u32,
                    std::ptr::null_mut(),
                )
            };
            // 100-nanosecond units.
            (ok != 0).then(|| {
                std::time::Duration::from_nanos(
                    u64::try_from(info.total_user_time).unwrap_or(0) * 100,
                )
            })
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            // SAFETY: the handle is owned by this wrapper and closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    pub(super) fn physical_memory() -> Option<u64> {
        let mut status = MemoryStatusEx {
            length: size_of::<MemoryStatusEx>() as u32,
            memory_load: 0,
            total_phys: 0,
            avail_phys: 0,
            total_page_file: 0,
            avail_page_file: 0,
            total_virtual: 0,
            avail_virtual: 0,
            avail_extended_virtual: 0,
        };
        // SAFETY: `status` is a writable MEMORYSTATUSEX with its length set.
        let ok = unsafe { GlobalMemoryStatusEx(&raw mut status) };
        (ok != 0 && status.total_phys > 0).then_some(status.total_phys)
    }

    pub(super) fn apply_in_worker(_limits: &Limits) -> Vec<String> {
        // No error dialog or Windows Error Reporting wait for a crashing
        // worker: it must exit at once so the parent can report it.
        // SAFETY: SetErrorMode takes a flag word and has no pointer arguments.
        unsafe {
            SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX)
        };
        vec!["error mode: no fault dialogs".to_owned()]
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::Limits;

    fn set(resource: libc::__rlimit_resource_t, name: &str, value: u64, notes: &mut Vec<String>) {
        let limit = libc::rlimit {
            rlim_cur: value as libc::rlim_t,
            rlim_max: value as libc::rlim_t,
        };
        // SAFETY: `limit` is a valid rlimit that lives across the call.
        let result = unsafe { libc::setrlimit(resource, &raw const limit) };
        if result == 0 {
            notes.push(format!("{name}={value}"));
        } else {
            notes.push(format!(
                "{name} not applied: {}",
                std::io::Error::last_os_error()
            ));
        }
    }

    pub(super) fn apply_in_worker(limits: &Limits) -> Vec<String> {
        let mut notes = Vec::new();
        // Die with the parent: no orphaned analysis keeps running.
        // SAFETY: PR_SET_PDEATHSIG takes a signal number; no pointers.
        let death = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) };
        if death != 0 {
            notes.push("parent-death signal not set".to_owned());
        }
        // No core dump: a pipe core_pattern (WSL, systemd-coredump) ignores
        // RLIMIT_CORE=0 and would spend seconds writing a dying worker's
        // memory before the parent learns that it died.
        // SAFETY: PR_SET_DUMPABLE takes an integer flag; no pointers.
        let dumpable = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong) };
        notes.push(if dumpable == 0 {
            "not dumpable".to_owned()
        } else {
            "dumpable flag not cleared".to_owned()
        });
        set(
            libc::RLIMIT_DATA,
            "RLIMIT_DATA",
            limits
                .memory_bytes
                .saturating_add(limits.data_headroom_bytes),
            &mut notes,
        );
        set(
            libc::RLIMIT_STACK,
            "RLIMIT_STACK",
            limits.stack_bytes,
            &mut notes,
        );
        set(libc::RLIMIT_CORE, "RLIMIT_CORE", 0, &mut notes);
        if let Some(cpu) = limits.cpu {
            // The soft limit sends SIGXCPU; the hard limit a minute later SIGKILL.
            let soft = cpu.as_secs().max(1);
            let limit = libc::rlimit {
                rlim_cur: soft as libc::rlim_t,
                rlim_max: soft.saturating_add(60) as libc::rlim_t,
            };
            // SAFETY: `limit` is a valid rlimit that lives across the call.
            let result = unsafe { libc::setrlimit(libc::RLIMIT_CPU, &raw const limit) };
            notes.push(if result == 0 {
                format!("RLIMIT_CPU={soft}")
            } else {
                format!(
                    "RLIMIT_CPU not applied: {}",
                    std::io::Error::last_os_error()
                )
            });
        }
        notes
    }

    pub(super) fn physical_memory() -> Option<u64> {
        // SAFETY: sysconf takes a name constant and has no pointer arguments.
        let pages = unsafe { libc::sysconf(libc::_SC_PHYS_PAGES) };
        // SAFETY: as above.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        (pages > 0 && page > 0).then(|| pages as u64 * page as u64)
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use std::sync::atomic::{AtomicU64, Ordering};

    use anyhow::{Context, Result, ensure};
    use nix::sys::resource::{Resource, setrlimit};

    use super::Limits;

    pub(super) struct MacWatch {
        pid: libc::c_int,
        started: u64,
        peak: AtomicU64,
    }

    impl MacWatch {
        fn read(pid: libc::c_int) -> Result<libc::rusage_info_v2> {
            let mut info = std::mem::MaybeUninit::<libc::rusage_info_v2>::zeroed();
            // SAFETY: the pointer names a writable rusage_info_v2 buffer and
            // the V2 flavor determines its size. Zeroing makes every field
            // initialized even if the operating system writes fewer fields.
            let result = unsafe {
                libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V2, info.as_mut_ptr().cast())
            };
            if result != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("reading memory footprint of worker {pid}"));
            }
            // SAFETY: the buffer was zero-initialized before the system call.
            Ok(unsafe { info.assume_init() })
        }

        pub(super) fn attach(pid: u32) -> Result<Self> {
            let pid = libc::c_int::try_from(pid).context("worker pid does not fit c_int")?;
            let info = Self::read(pid)?;
            ensure!(
                info.ri_proc_start_abstime != 0,
                "worker memory sampler did not report process identity"
            );
            Ok(Self {
                pid,
                started: info.ri_proc_start_abstime,
                peak: AtomicU64::new(info.ri_phys_footprint),
            })
        }

        pub(super) fn sample(&self) -> Result<u64> {
            let info = Self::read(self.pid)?;
            ensure!(
                info.ri_proc_start_abstime == self.started,
                "worker memory sampler reported a different process"
            );
            self.peak
                .fetch_max(info.ri_phys_footprint, Ordering::Relaxed);
            Ok(info.ri_phys_footprint)
        }

        pub(super) fn peak(&self) -> u64 {
            self.peak.load(Ordering::Relaxed)
        }
    }

    pub(super) fn apply_in_worker(limits: &Limits) -> Vec<String> {
        let mut notes = Vec::new();
        let mut set = |resource: Resource, name: &str, soft: u64, hard: u64| {
            notes.push(match setrlimit(resource, soft as _, hard as _) {
                Ok(()) => format!("{name}={soft}"),
                Err(error) => format!("{name} not applied: {error}"),
            });
        };
        // Darwin does not enforce RLIMIT_DATA or RLIMIT_AS for most
        // allocations; they are set as a request only.
        let data = limits
            .memory_bytes
            .saturating_add(limits.data_headroom_bytes);
        set(Resource::RLIMIT_DATA, "RLIMIT_DATA", data, data);
        set(
            Resource::RLIMIT_STACK,
            "RLIMIT_STACK",
            limits.stack_bytes,
            limits.stack_bytes,
        );
        set(Resource::RLIMIT_CORE, "RLIMIT_CORE", 0, 0);
        if let Some(cpu) = limits.cpu {
            let soft = cpu.as_secs().max(1);
            set(
                Resource::RLIMIT_CPU,
                "RLIMIT_CPU",
                soft,
                soft.saturating_add(60),
            );
        }
        notes
    }

    pub(super) fn physical_memory() -> Option<u64> {
        None
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod imp {
    use super::Limits;

    pub(super) fn apply_in_worker(_limits: &Limits) -> Vec<String> {
        vec!["no operating-system limits on this platform".to_owned()]
    }

    pub(super) fn physical_memory() -> Option<u64> {
        None
    }
}
