//! zfuzz: a std-only mutational fuzzer for the zword parsers.
//!
//! One driver process per target mutates seeds and feeds them to worker
//! subprocesses. A worker runs each input in-process (panic hook plus
//! `catch_unwind`, counting allocator); the driver sees what a worker
//! cannot report itself: an abort, a stack overflow, an allocation failure
//! or a hang. See README.md.

#[path = "../../tests/common/mod.rs"]
#[allow(clippy::all, unused)]
pub mod common;

mod crafted;
mod formats;
mod mutate;
mod seeds;
mod targets;

use std::{
    alloc::{GlobalAlloc, Layout, System},
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    panic::{self, AssertUnwindSafe},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use mutate::Rng;

// ---------------------------------------------------------------------------
// Allocation accounting (worker side)

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static LARGEST: AtomicUsize = AtomicUsize::new(0);
/// Live-heap bytes beyond which an allocation is refused, which aborts the
/// worker the way a real allocation failure would.
static HARD_CAP: AtomicUsize = AtomicUsize::new(usize::MAX);
/// A single request at least this large has its call stack recorded.
static TRACE_AT: AtomicUsize = AtomicUsize::new(usize::MAX);
static TRACED: Mutex<Option<String>> = Mutex::new(None);

thread_local! {
    static IN_TRACE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn note(size: usize) -> bool {
    LARGEST.fetch_max(size, Ordering::Relaxed);
    let live = LIVE.fetch_add(size, Ordering::Relaxed) + size;
    PEAK.fetch_max(live, Ordering::Relaxed);
    if size >= TRACE_AT.load(Ordering::Relaxed) {
        let _ = IN_TRACE.try_with(|flag| {
            if !flag.replace(true) {
                let trace = std::backtrace::Backtrace::force_capture().to_string();
                if let Ok(mut slot) = TRACED.try_lock()
                    && slot.is_none()
                {
                    *slot = Some(format!("request of {size} bytes\n{trace}"));
                }
                flag.set(false);
            }
        });
    }
    live <= HARD_CAP.load(Ordering::Relaxed) || IN_TRACE.try_with(|flag| flag.get()).unwrap_or(true)
}

// SAFETY: every method forwards the caller's layout and pointer unchanged
// to the system allocator, or returns null as `GlobalAlloc` permits. The
// bookkeeping only touches atomics, except for a stack capture guarded
// against re-entry by a thread-local flag.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if !note(layout.size()) {
            LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
            return std::ptr::null_mut();
        }
        // SAFETY: the caller guarantees a valid layout.
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if !note(layout.size()) {
            LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
            return std::ptr::null_mut();
        }
        // SAFETY: as for `alloc`.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: `pointer` came from this allocator with this layout.
        unsafe { System.dealloc(pointer, layout) }
    }
    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if !note(new_size) {
            LIVE.fetch_sub(new_size, Ordering::Relaxed);
            return std::ptr::null_mut();
        }
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: the caller guarantees a live block and a valid new size.
        unsafe { System.realloc(pointer, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

// ---------------------------------------------------------------------------
// Options

#[derive(Clone)]
struct Options {
    target: String,
    seed: u64,
    start: u64,
    iterations: u64,
    jobs: usize,
    timeout: Duration,
    /// Live heap above which the worker's allocator refuses (abort).
    hard_mb: usize,
    /// Peak live heap reported as a memory finding.
    soft_mb: usize,
    /// A single request reported as a memory finding.
    single_mb: usize,
    stack_kb: usize,
    corpus: Vec<PathBuf>,
    findings: PathBuf,
    scratch: PathBuf,
    minimize: bool,
    seconds: u64,
}

impl Options {
    fn parse(args: &[String]) -> Self {
        let mut options = Options {
            target: String::new(),
            seed: 1,
            start: 0,
            iterations: 10_000,
            jobs: 1,
            timeout: Duration::from_secs(10),
            hard_mb: 2048,
            soft_mb: 768,
            single_mb: 256,
            // The MCP server runs tool bodies on tokio blocking threads,
            // whose default stack is 2 MiB. The CLI uses 8 MiB.
            stack_kb: 2048,
            corpus: Vec::new(),
            findings: PathBuf::from("findings"),
            scratch: if Path::new("/dev/shm").is_dir() {
                PathBuf::from("/dev/shm/zfuzz")
            } else {
                std::env::temp_dir().join("zfuzz")
            },
            minimize: true,
            seconds: 0,
        };
        let mut index = 0;
        while index < args.len() {
            let flag = args[index].as_str();
            let mut value = || {
                index += 1;
                args.get(index)
                    .unwrap_or_else(|| panic!("{flag} needs a value"))
                    .clone()
            };
            match flag {
                "--target" => options.target = value(),
                "--seed" => options.seed = value().parse().expect("--seed"),
                "--start" | "--iter" => options.start = value().parse().expect("--start"),
                "--iters" => options.iterations = value().parse().expect("--iters"),
                "--jobs" => options.jobs = value().parse().expect("--jobs"),
                "--timeout-ms" => {
                    options.timeout = Duration::from_millis(value().parse().expect("--timeout-ms"))
                }
                "--mem-mb" => options.hard_mb = value().parse().expect("--mem-mb"),
                "--soft-mb" => options.soft_mb = value().parse().expect("--soft-mb"),
                "--single-mb" => options.single_mb = value().parse().expect("--single-mb"),
                "--stack-kb" => options.stack_kb = value().parse().expect("--stack-kb"),
                "--corpus" => options.corpus.push(PathBuf::from(value())),
                "--findings" => options.findings = PathBuf::from(value()),
                "--scratch" => options.scratch = PathBuf::from(value()),
                "--no-minimize" => options.minimize = false,
                "--seconds" => options.seconds = value().parse().expect("--seconds"),
                other => panic!("unknown option {other}"),
            }
            index += 1;
        }
        options
    }
}

// ---------------------------------------------------------------------------
// Worker

#[derive(Clone, Debug, PartialEq)]
struct Outcome {
    /// ok, panic, isolated-panic, invariant, mem, oom, stack-overflow,
    /// abort, signal, timeout.
    class: String,
    /// Deduplication key within the class (panic location, top frames).
    key: String,
    detail: String,
    micros: u64,
    peak: usize,
}

impl Outcome {
    fn is_finding(&self) -> bool {
        self.class != "ok"
    }
}

fn escape(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\t', "\\t")
}

fn unescape(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some(other) => out.push(other),
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

static PANICS: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

/// Frames of our own crates from a captured backtrace, innermost first.
fn zword_frames(trace: &str, limit: usize) -> Vec<String> {
    let mut frames = Vec::new();
    for line in trace.lines() {
        let line = line.trim();
        let Some((_, name)) = line.split_once(": ") else {
            continue;
        };
        if (name.starts_with("zword::") || name.starts_with("<zword::"))
            && !frames.iter().any(|frame| frame == name)
        {
            frames.push(name.to_owned());
            if frames.len() == limit {
                break;
            }
        }
    }
    frames
}

fn run_case(run: targets::Run, dir: &Path, bytes: Vec<u8>, options: &Options) -> Outcome {
    let _ = fs::remove_dir_all(dir);
    fs::create_dir_all(dir).expect("creating case directory");
    PANICS.lock().unwrap().clear();
    *TRACED.lock().unwrap() = None;
    let baseline = LIVE.load(Ordering::Relaxed);
    PEAK.store(baseline, Ordering::Relaxed);
    LARGEST.store(0, Ordering::Relaxed);
    HARD_CAP.store(baseline + (options.hard_mb << 20), Ordering::Relaxed);
    TRACE_AT.store(options.single_mb << 20, Ordering::Relaxed);
    let started = Instant::now();
    let ctx = targets::Ctx {
        dir: dir.to_path_buf(),
    };
    let result = thread::Builder::new()
        .name("zcase".into())
        .stack_size(options.stack_kb * 1024)
        .spawn(move || panic::catch_unwind(AssertUnwindSafe(|| run(&ctx, &bytes))))
        .expect("spawning the case thread")
        .join();
    let micros = started.elapsed().as_micros() as u64;
    HARD_CAP.store(usize::MAX, Ordering::Relaxed);
    TRACE_AT.store(usize::MAX, Ordering::Relaxed);
    let peak = PEAK.load(Ordering::Relaxed).saturating_sub(baseline);
    let largest = LARGEST.load(Ordering::Relaxed);
    let panics = std::mem::take(&mut *PANICS.lock().unwrap());
    let outcome = |class: &str, key: String, detail: String| Outcome {
        class: class.into(),
        key,
        detail,
        micros,
        peak,
    };
    let unwound = !matches!(result, Ok(Ok(_)));
    if unwound {
        let (location, message) = panics
            .last()
            .cloned()
            .unwrap_or_else(|| ("unknown".into(), "panic without a hook record".into()));
        return outcome(
            "panic",
            location.clone(),
            format!("{message} at {location}"),
        );
    }
    if let Ok(Ok(Err(violation))) = &result {
        let key: String = violation
            .chars()
            .filter(|c| !c.is_ascii_digit())
            .take(60)
            .collect();
        return outcome("invariant", key, violation.clone());
    }
    if largest >= options.single_mb << 20 || peak >= options.soft_mb << 20 {
        let trace = TRACED.lock().unwrap().take().unwrap_or_default();
        let frames = zword_frames(&trace, 3);
        let key = if frames.is_empty() {
            "peak-live-heap".to_owned()
        } else {
            frames.join(" < ")
        };
        return outcome(
            "mem",
            key,
            format!(
                "largest single request {largest} bytes, peak live heap {peak} bytes above baseline\n{trace}"
            ),
        );
    }
    if let Some((location, message)) = panics.first() {
        // The library caught this panic itself (a sweep isolates a failing
        // function). The process survives, but a panic is still a defect.
        return outcome(
            "isolated-panic",
            location.clone(),
            format!("{message} at {location}"),
        );
    }
    outcome("ok", String::new(), String::new())
}

fn install_hook() {
    panic::set_hook(Box::new(|info| {
        let location = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown".into());
        let message = if let Some(text) = info.payload().downcast_ref::<&str>() {
            (*text).to_owned()
        } else if let Some(text) = info.payload().downcast_ref::<String>() {
            text.clone()
        } else {
            "non-string panic payload".to_owned()
        };
        let mut message: String = message.chars().take(400).collect();
        // A panic raised inside the standard library (an overflow in
        // `next_multiple_of`, an `unwrap`) is located by its caller.
        let trace = std::backtrace::Backtrace::force_capture().to_string();
        let frames = zword_frames(&trace, 4);
        let location = if location.starts_with("/rustc/") && !frames.is_empty() {
            format!("{location} in {}", frames[0])
        } else {
            location
        };
        message.push_str(&format!(" [frames: {}]", frames.join(" < ")));
        if let Ok(mut panics) = PANICS.lock()
            && panics.len() < 16
        {
            panics.push((location, message));
        }
    }));
}

/// Cap this process's address space, so a defect in the fuzzer itself can
/// never exhaust the machine. Children inherit the limit.
fn limit_address_space(gib: u64) {
    #[cfg(unix)]
    {
        let limit = libc::rlimit {
            rlim_cur: gib << 30,
            rlim_max: gib << 30,
        };
        let no_core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: both are valid rlimits for the duration of the calls.
        unsafe {
            libc::setrlimit(libc::RLIMIT_AS, &limit);
            // Workers are expected to abort; none of them should dump core.
            libc::setrlimit(libc::RLIMIT_CORE, &no_core);
        }
    }
    #[cfg(not(unix))]
    let _ = gib;
}

/// Have the kernel end this process after `seconds`: a run under a
/// debugger whose debugger was killed must not live on.
fn self_destruct_after(seconds: u64) {
    #[cfg(unix)]
    // SAFETY: `alarm` has no preconditions.
    unsafe {
        libc::alarm(seconds as libc::c_uint)
    };
    #[cfg(not(unix))]
    let _ = seconds;
}

fn find_target(name: &str) -> targets::Run {
    targets::select_family(name);
    targets::targets()
        .into_iter()
        .find(|target| target.name == name)
        .unwrap_or_else(|| panic!("unknown target {name}; run `zfuzz list`"))
        .run
}

fn canonical_dir(path: &Path) -> PathBuf {
    fs::create_dir_all(path).expect("creating scratch directory");
    path.canonicalize().expect("resolving scratch directory")
}

/// `zfuzz worker`: read length-prefixed inputs on stdin, answer one line
/// per input on stdout.
fn worker(options: &Options) {
    let run = find_target(&options.target);
    install_hook();
    // The in-tree checks keep their scratch files under the temp dir.
    let dir = canonical_dir(&options.scratch);
    // SAFETY: single-threaded at this point; no other thread reads the
    // environment while it is changed.
    unsafe { std::env::set_var("TMPDIR", &dir) };
    let case_dir = dir.join("case");
    let stdin = std::io::stdin();
    let mut stdin = stdin.lock();
    let stdout = std::io::stdout();
    loop {
        let mut length = [0u8; 4];
        if stdin.read_exact(&mut length).is_err() {
            return;
        }
        let mut bytes = vec![0u8; u32::from_le_bytes(length) as usize];
        if stdin.read_exact(&mut bytes).is_err() {
            return;
        }
        let outcome = run_case(run, &case_dir, bytes, options);
        let mut out = stdout.lock();
        let _ = writeln!(
            out,
            "R\t{}\t{}\t{}\t{}\t{}",
            outcome.class,
            outcome.micros,
            outcome.peak,
            escape(&outcome.key),
            escape(&outcome.detail)
        );
        let _ = out.flush();
    }
}

/// `zfuzz once`: run one file in this process with no isolation, for a
/// debugger. Exit code 0 when the input is handled, 1 for a finding.
fn once(options: &Options, file: &Path) -> i32 {
    limit_address_space(12);
    self_destruct_after(options.timeout.as_secs() * 6 + 30);
    let run = find_target(&options.target);
    install_hook();
    let dir = canonical_dir(&options.scratch.join(format!("once-{}", std::process::id())));
    // SAFETY: single-threaded here.
    unsafe { std::env::set_var("TMPDIR", &dir) };
    let bytes = fs::read(file).expect("reading the input");
    let outcome = run_case(run, &dir.join("case"), bytes, options);
    let _ = fs::remove_dir_all(&dir);
    println!(
        "{}\t{}us\tpeak {} bytes\t{}\n{}",
        outcome.class, outcome.micros, outcome.peak, outcome.key, outcome.detail
    );
    outcome.is_finding() as i32
}

// ---------------------------------------------------------------------------
// Driver

struct Worker {
    options: Options,
    scratch: PathBuf,
    child: Option<(Child, ChildStdin, mpsc::Receiver<String>)>,
    served: u64,
    /// Skip the debugger on a hang (minimisation reruns hangs many times).
    quiet: bool,
}

static WORKER_IDS: AtomicU64 = AtomicU64::new(0);

impl Worker {
    fn new(options: &Options) -> Self {
        let id = WORKER_IDS.fetch_add(1, Ordering::Relaxed);
        let scratch = options
            .scratch
            .join(format!("w{}-{}", std::process::id(), id));
        let _ = fs::remove_dir_all(&scratch);
        fs::create_dir_all(&scratch).expect("creating worker scratch");
        Worker {
            options: options.clone(),
            scratch,
            child: None,
            served: 0,
            quiet: false,
        }
    }

    fn stderr_path(&self) -> PathBuf {
        self.scratch.join("stderr.log")
    }

    fn spawn(&mut self) {
        let _ = fs::remove_dir_all(&self.scratch);
        fs::create_dir_all(&self.scratch).expect("creating worker scratch");
        let stderr = fs::File::create(self.stderr_path()).expect("creating stderr log");
        let o = &self.options;
        let mut child = Command::new(std::env::current_exe().expect("own path"))
            .args([
                "worker",
                "--target",
                &o.target,
                "--mem-mb",
                &o.hard_mb.to_string(),
                "--soft-mb",
                &o.soft_mb.to_string(),
                "--single-mb",
                &o.single_mb.to_string(),
                "--stack-kb",
                &o.stack_kb.to_string(),
                "--scratch",
            ])
            .arg(self.scratch.join("work"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(stderr)
            .spawn()
            .expect("spawning a worker");
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if line.starts_with("R\t") && sender.send(line).is_err() {
                    break;
                }
            }
        });
        self.child = Some((child, stdin, receiver));
        self.served = 0;
    }

    fn kill(&mut self) -> Option<std::process::ExitStatus> {
        let (mut child, stdin, _) = self.child.take()?;
        drop(stdin);
        let _ = child.kill();
        child.wait().ok()
    }

    /// Stack of the thread running the input, from a debugger attached to
    /// the hung worker. Empty when gdb is unavailable.
    fn hung_frames(&self, pid: u32) -> String {
        if self.quiet {
            return String::new();
        }
        let log = self.scratch.join("gdb.log");
        let Ok(file) = fs::File::create(&log) else {
            return String::new();
        };
        let _ = Command::new("timeout")
            .args([
                "-s",
                "KILL",
                "45",
                "gdb",
                "-p",
                &pid.to_string(),
                "-batch",
                "-ex",
            ])
            .arg("thread apply all bt 40")
            .stdin(Stdio::null())
            .stdout(file)
            .stderr(Stdio::null())
            .status();
        String::from_utf8_lossy(&fs::read(&log).unwrap_or_default()).into_owned()
    }

    fn run(&mut self, bytes: &[u8]) -> Outcome {
        // A fresh process now and then keeps process-wide caches of the
        // library from growing without bound across inputs.
        if self.served >= 2_000 {
            self.kill();
        }
        if self.child.is_none() {
            self.spawn();
        }
        self.served += 1;
        let started = Instant::now();
        let timeout = self.options.timeout;
        let (child, stdin, receiver) = self.child.as_mut().unwrap();
        let pid = child.id();
        let sent = stdin
            .write_all(&(bytes.len() as u32).to_le_bytes())
            .and_then(|()| stdin.write_all(bytes))
            .and_then(|()| stdin.flush());
        let reply = if sent.is_ok() {
            receiver.recv_timeout(timeout)
        } else {
            Err(mpsc::RecvTimeoutError::Disconnected)
        };
        let micros = started.elapsed().as_micros() as u64;
        match reply {
            Ok(line) => {
                let mut parts = line.splitn(6, '\t');
                parts.next();
                Outcome {
                    class: parts.next().unwrap_or("ok").to_owned(),
                    micros: parts.next().and_then(|t| t.parse().ok()).unwrap_or(micros),
                    peak: parts.next().and_then(|t| t.parse().ok()).unwrap_or(0),
                    key: unescape(parts.next().unwrap_or("")),
                    detail: unescape(parts.next().unwrap_or("")),
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let trace = self.hung_frames(pid);
                self.kill();
                let case: String = trace
                    .split("\nThread ")
                    .find(|thread| thread.contains("\"zcase\""))
                    .unwrap_or("")
                    .to_owned();
                let frames = gdb_frames(&case, 3);
                Outcome {
                    class: "timeout".into(),
                    key: if self.quiet {
                        String::new()
                    } else if frames.is_empty() {
                        "unknown".into()
                    } else {
                        frames.join(" < ")
                    },
                    detail: format!("no answer within {timeout:?}\n{case}"),
                    micros,
                    peak: 0,
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let status = self.kill();
                let stderr = fs::read(self.stderr_path()).unwrap_or_default();
                let tail = String::from_utf8_lossy(&stderr[stderr.len().saturating_sub(3000)..])
                    .into_owned();
                let class = if tail.contains("has overflowed its stack") {
                    "stack-overflow"
                } else if tail.contains("memory allocation of") {
                    "oom"
                } else if tail.contains("panic in a function that cannot unwind")
                    || tail.contains("panicked at")
                {
                    "abort"
                } else {
                    "signal"
                };
                Outcome {
                    class: class.into(),
                    key: String::new(),
                    detail: format!("worker died: {status:?}\n{tail}"),
                    micros,
                    peak: 0,
                }
            }
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.kill();
        let _ = fs::remove_dir_all(&self.scratch);
    }
}

/// `function@file` of the innermost zword frames in gdb `bt` output. gdb
/// prints Rust frames as `#N [0x.. in] name<..> (..) at path:line`; a frame
/// is zword's when its path is under the crate's `src/`.
fn gdb_frames(trace: &str, limit: usize) -> Vec<String> {
    let mut frames: Vec<String> = Vec::new();
    for line in trace.lines() {
        let line = line.trim_start();
        if !line.starts_with('#') {
            continue;
        }
        let Some((head, location)) = line.rsplit_once(" at ") else {
            continue;
        };
        let file = location.rsplit_once(':').map_or(location, |(file, _)| file);
        let file = file.strip_prefix("/root/zfuzz/src/").unwrap_or(file);
        if !file.starts_with("src/") || file == "src/targets.rs" || file == "src/main.rs" {
            if file == "src/targets.rs" {
                break;
            }
            continue;
        }
        let mut words = head.split_whitespace().skip(1);
        let mut name = words.next().unwrap_or("?");
        if name.starts_with("0x") {
            words.next();
            name = words.next().unwrap_or("?");
        }
        let name: String = name
            .chars()
            .take_while(|c| *c != '<' && *c != '(')
            .collect();
        let frame = format!("{name}@{}", file.trim_start_matches("src/"));
        if !frames.contains(&frame) {
            frames.push(frame);
            if frames.len() == limit {
                break;
            }
        }
    }
    frames
}

/// Top frames of a crash, from rerunning the input under gdb.
fn crash_frames(options: &Options, input: &Path) -> (Vec<String>, String) {
    let exe = std::env::current_exe().expect("own path");
    // The trace goes to a file, not a pipe: a pipe would stay open in the
    // debugged process if the debugger were killed first.
    let log = input.with_extension("gdb.log");
    let Ok(file) = fs::File::create(&log) else {
        return (Vec::new(), String::new());
    };
    let status = Command::new("timeout")
        .args([
            "-s", "KILL", "120", "gdb", "-batch", "-ex", "run", "-ex", "bt 60", "--args",
        ])
        .arg(exe)
        .args([
            "once",
            "--target",
            &options.target,
            "--stack-kb",
            &options.stack_kb.to_string(),
            "--mem-mb",
            &options.hard_mb.to_string(),
        ])
        .arg(input)
        .stdin(Stdio::null())
        .stdout(file)
        .stderr(Stdio::null())
        .status();
    if status.is_err() {
        return (Vec::new(), String::new());
    }
    let text = String::from_utf8_lossy(&fs::read(&log).unwrap_or_default()).into_owned();
    let _ = fs::remove_file(&log);
    let trace: String = text
        .lines()
        .filter(|line| line.trim_start().starts_with('#'))
        .take(60)
        .collect::<Vec<_>>()
        .join("\n");
    (gdb_frames(&trace, 3), trace)
}

fn fnv(text: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in text.bytes() {
        hash = (hash ^ byte as u64).wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn same_finding(a: &Outcome, b: &Outcome) -> bool {
    a.class == b.class && (a.key == b.key || a.key.is_empty() || b.key.is_empty())
}

/// Delta-minimise `input` while the worker still reports the same finding.
fn minimize(worker: &mut Worker, input: &[u8], want: &Outcome, budget: usize) -> Vec<u8> {
    let mut best = input.to_vec();
    let mut runs = 0usize;
    worker.quiet = true;
    let holds = |candidate: &[u8], runs: &mut usize, worker: &mut Worker| {
        *runs += 1;
        same_finding(&worker.run(candidate), want)
    };
    // The shortest prefix that still fails.
    let (mut low, mut high) = (0usize, best.len());
    while low < high && runs < budget {
        let middle = low + (high - low) / 2;
        if holds(&best[..middle], &mut runs, worker) {
            high = middle;
        } else {
            low = middle + 1;
        }
    }
    if high < best.len() && holds(&best[..high], &mut runs, worker) {
        best.truncate(high);
    }
    // Remove blocks, halving the block size.
    let mut block = (best.len() / 2).max(1);
    while block >= 1 && runs < budget {
        let mut at = 0;
        let mut removed = false;
        while at < best.len() && runs < budget {
            let end = (at + block).min(best.len());
            let mut candidate = best[..at].to_vec();
            candidate.extend_from_slice(&best[end..]);
            if holds(&candidate, &mut runs, worker) {
                best = candidate;
                removed = true;
            } else {
                at = end;
            }
        }
        if block == 1 && !removed {
            break;
        }
        block = if block == 1 { 1 } else { block / 2 };
        if block == 1 && best.len() > 4096 {
            // Byte-wise removal of a large input costs more runs than it
            // is worth; stop at 16-byte blocks.
            break;
        }
    }
    // Zero what cannot be removed: offsets stay valid, and what is left
    // nonzero is what the finding needs. A regression test can then embed
    // the input as a few nonzero runs (`zfuzz sparse`).
    let mut block = (best.len() / 2).max(1);
    while runs < budget * 2 {
        let mut at = 0;
        while at < best.len() && runs < budget * 2 {
            let end = (at + block).min(best.len());
            if best[at..end].iter().any(|&byte| byte != 0) {
                let mut candidate = best.clone();
                candidate[at..end].fill(0);
                if holds(&candidate, &mut runs, worker) {
                    best = candidate;
                }
            }
            at = end;
        }
        if block <= 8 {
            break;
        }
        block /= 2;
    }
    worker.quiet = false;
    best
}

/// `zfuzz sparse`: print a file as Rust source, as its length and its
/// nonzero runs.
fn sparse(file: &Path) {
    let bytes = fs::read(file).expect("reading the input");
    let mut runs: Vec<(usize, usize)> = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == 0 {
            at += 1;
            continue;
        }
        let start = at;
        let mut end = at;
        // A run ends at 8 zero bytes in a row.
        while at < bytes.len() && at - end < 8 {
            if bytes[at] != 0 {
                end = at + 1;
            }
            at += 1;
        }
        runs.push((start, end));
    }
    println!("// {} bytes, {} nonzero runs", bytes.len(), runs.len());
    println!("const LEN: usize = {};", bytes.len());
    println!("const RUNS: &[(usize, &[u8])] = &[");
    for (start, end) in runs {
        let body: Vec<String> = bytes[start..end]
            .iter()
            .map(|byte| format!("0x{byte:02x}"))
            .collect();
        println!("    (0x{start:x}, &[{}]),", body.join(", "));
    }
    println!("];");
}

/// `zfuzz minimize`: minimise a saved input again with a larger budget.
fn minimize_file(options: &Options, file: &Path) {
    let bytes = fs::read(file).expect("reading the input");
    let mut worker = Worker::new(options);
    let want = worker.run(&bytes);
    if !want.is_finding() {
        println!("{}: not a finding ({})", file.display(), want.class);
        return;
    }
    let budget = if options.iterations == 10_000 {
        2_000
    } else {
        options.iterations as usize
    };
    let minimal = minimize(&mut worker, &bytes, &want, budget);
    let out = file.with_extension("min2.bin");
    fs::write(&out, &minimal).expect("writing the minimised input");
    println!(
        "{}\t{} {}\t{} -> {} bytes, {} nonzero\t{}",
        file.display(),
        want.class,
        want.key,
        bytes.len(),
        minimal.len(),
        minimal.iter().filter(|&&byte| byte != 0).count(),
        out.display()
    );
}

struct Shared {
    next: AtomicU64,
    done: AtomicU64,
    stop: AtomicBool,
    classes: Mutex<BTreeMap<String, u64>>,
    unique: Mutex<BTreeMap<String, u64>>,
    slow: Mutex<Vec<(u64, u64)>>,
}

fn record(
    options: &Options,
    shared: &Shared,
    worker: &mut Worker,
    iteration: Option<u64>,
    seed_name: &str,
    bytes: &[u8],
    mut outcome: Outcome,
) {
    let crashed = matches!(
        outcome.class.as_str(),
        "stack-overflow" | "oom" | "abort" | "signal"
    );
    let staging = worker.scratch.join("finding.bin");
    if crashed {
        fs::write(&staging, bytes).expect("writing the finding");
        let (frames, trace) = crash_frames(options, &staging);
        if !frames.is_empty() {
            outcome.key = frames.join(" < ");
        }
        outcome.detail.push_str("\n--- gdb ---\n");
        outcome.detail.push_str(&trace);
    }
    let identity = format!("{}|{}|{}", options.target, outcome.class, outcome.key);
    {
        let mut unique = shared.unique.lock().unwrap();
        let count = unique.entry(identity.clone()).or_insert(0);
        *count += 1;
        if *count > 1 {
            return;
        }
    }
    let directory = options.findings.join(&outcome.class).join(format!(
        "{}-{:016x}",
        options.target,
        fnv(&identity)
    ));
    if directory.exists() {
        // Another driver, or an earlier run, already saved this finding.
        return;
    }
    fs::create_dir_all(&directory).expect("creating the finding directory");
    fs::write(directory.join("input.bin"), bytes).expect("saving the input");
    let mut minimal_len = None;
    if options.minimize {
        let budget = match outcome.class.as_str() {
            "timeout" => 8,
            "oom" | "mem" => 80,
            "stack-overflow" | "abort" | "signal" => 200,
            _ => 600,
        };
        let minimal = minimize(worker, bytes, &outcome, budget);
        if minimal.len() < bytes.len() {
            minimal_len = Some(minimal.len());
            fs::write(directory.join("min.bin"), &minimal).expect("saving the minimised input");
        }
    }
    let origin = match iteration {
        Some(iteration) => format!(
            "zfuzz gen --target {} --seed {} --iter {iteration} [--corpus DIR]... OUT   (derived from seed `{seed_name}`)",
            options.target, options.seed
        ),
        None => format!("unmutated seed `{seed_name}`"),
    };
    let file = if minimal_len.is_some() {
        "min.bin"
    } else {
        "input.bin"
    };
    let info = format!(
        "class: {}\ntarget: {}\nkey: {}\ninput: {} bytes{}\norigin: {origin}\nreproduce: zfuzz repro --target {} --stack-kb {} --mem-mb {} --timeout-ms {} {}/{file}\n\n{}\n",
        outcome.class,
        options.target,
        outcome.key,
        bytes.len(),
        minimal_len.map_or(String::new(), |len| format!(", minimised to {len} bytes")),
        options.target,
        options.stack_kb,
        options.hard_mb,
        options.timeout.as_millis(),
        directory.display(),
        outcome.detail,
    );
    fs::write(directory.join("info.txt"), info).expect("saving the finding record");
    eprintln!(
        "[{}] NEW {} {} ({} bytes{})",
        options.target,
        outcome.class,
        outcome.key,
        bytes.len(),
        minimal_len.map_or(String::new(), |len| format!(" -> {len}"))
    );
}

fn fuzz(options: &Options) {
    limit_address_space(12);
    let seeds = Arc::new(seeds::for_target(&options.target, &options.corpus));
    fs::create_dir_all(&options.findings).expect("creating the findings directory");
    let findings = options.findings.canonicalize().expect("findings path");
    let options = Options {
        findings,
        ..options.clone()
    };
    eprintln!(
        "[{}] {} seeds, {} bytes; seed {} iterations {}..{} jobs {}",
        options.target,
        seeds.len(),
        seeds.iter().map(|seed| seed.bytes.len()).sum::<usize>(),
        options.seed,
        options.start,
        options.start + options.iterations,
        options.jobs
    );
    let shared = Arc::new(Shared {
        next: AtomicU64::new(0),
        done: AtomicU64::new(0),
        stop: AtomicBool::new(false),
        classes: Mutex::new(BTreeMap::new()),
        unique: Mutex::new(BTreeMap::new()),
        slow: Mutex::new(Vec::new()),
    });
    let started = Instant::now();
    // Indices below the seed count run the seeds unmutated; the rest are
    // mutation iterations `start + n`.
    let total = seeds.len() as u64 + options.iterations;
    let mut threads = Vec::new();
    for _ in 0..options.jobs.max(1) {
        let (seeds, shared, options) = (seeds.clone(), shared.clone(), options.clone());
        threads.push(thread::spawn(move || {
            let mut worker = Worker::new(&options);
            loop {
                let index = shared.next.fetch_add(1, Ordering::Relaxed);
                if index >= total || shared.stop.load(Ordering::Relaxed) {
                    break;
                }
                let (iteration, seed_index, bytes) = if (index as usize) < seeds.len() {
                    (None, index as usize, seeds[index as usize].bytes.clone())
                } else {
                    let iteration = options.start + index - seeds.len() as u64;
                    let mut rng = Rng::for_case(options.seed, &options.target, iteration);
                    let (seed_index, bytes) = mutate::generate(&seeds, &mut rng);
                    (Some(iteration), seed_index, bytes)
                };
                let outcome = worker.run(&bytes);
                *shared
                    .classes
                    .lock()
                    .unwrap()
                    .entry(outcome.class.clone())
                    .or_insert(0) += 1;
                if outcome.micros > 2_000_000 {
                    let mut slow = shared.slow.lock().unwrap();
                    if slow.len() < 64 {
                        slow.push((iteration.unwrap_or(u64::MAX), outcome.micros));
                    }
                }
                if outcome.is_finding() {
                    record(
                        &options,
                        &shared,
                        &mut worker,
                        iteration,
                        &seeds[seed_index].name,
                        &bytes,
                        outcome,
                    );
                }
                shared.done.fetch_add(1, Ordering::Relaxed);
            }
        }));
    }
    let report = |last: bool| {
        let done = shared.done.load(Ordering::Relaxed);
        let seconds = started.elapsed().as_secs_f64();
        let classes = shared.classes.lock().unwrap().clone();
        let unique = shared.unique.lock().unwrap().clone();
        eprintln!(
            "[{}] {}{done}/{total} cases, {seconds:.0}s, {:.0}/s, classes {classes:?}, unique findings {}",
            options.target,
            if last { "DONE " } else { "" },
            done as f64 / seconds.max(0.001),
            unique.len()
        );
        let stats = serde_json::json!({
            "target": options.target,
            "seed": options.seed,
            "start": options.start,
            "cases": done,
            "seconds": seconds,
            "classes": classes,
            "unique": unique,
            "slow_iterations": *shared.slow.lock().unwrap(),
            "finished": last,
        });
        let _ = fs::create_dir_all(options.findings.join("stats"));
        let _ = fs::write(
            options.findings.join("stats").join(format!(
                "{}-seed{}-start{}.json",
                options.target, options.seed, options.start
            )),
            serde_json::to_vec_pretty(&stats).unwrap(),
        );
    };
    let mut last_report = Instant::now();
    while threads.iter().any(|thread| !thread.is_finished()) {
        thread::sleep(Duration::from_millis(500));
        if options.seconds != 0 && started.elapsed().as_secs() >= options.seconds {
            shared.stop.store(true, Ordering::Relaxed);
        }
        if last_report.elapsed() >= Duration::from_secs(60) {
            last_report = Instant::now();
            report(false);
        }
    }
    for thread in threads {
        let _ = thread.join();
    }
    report(true);
}

/// `zfuzz repro`: run one file through an isolated worker.
fn repro(options: &Options, file: &Path) -> i32 {
    let bytes = fs::read(file).expect("reading the input");
    let mut worker = Worker::new(options);
    let mut outcome = worker.run(&bytes);
    if matches!(
        outcome.class.as_str(),
        "stack-overflow" | "oom" | "abort" | "signal"
    ) {
        let (frames, trace) = crash_frames(options, file);
        outcome.key = frames.join(" < ");
        outcome.detail.push_str("\n--- gdb ---\n");
        outcome.detail.push_str(&trace);
    }
    println!(
        "{}\t{}\t{:.3}s\tpeak {} MiB\t{}",
        file.display(),
        outcome.class,
        outcome.micros as f64 / 1e6,
        outcome.peak >> 20,
        outcome.key
    );
    if outcome.is_finding() {
        println!("{}", outcome.detail);
    }
    outcome.is_finding() as i32
}

/// `zfuzz review`: run the crafted triggers of the source review, one
/// isolated worker each, and say which reproduce.
fn review(options: &Options, out: &Path) {
    fs::create_dir_all(out).expect("creating the output directory");
    for (name, target, bytes) in crafted::review() {
        if !options.target.is_empty() && options.target != target {
            continue;
        }
        let file = out.join(format!("{name}.bin"));
        fs::write(&file, &bytes).expect("writing the trigger");
        let options = Options {
            target: target.to_owned(),
            ..options.clone()
        };
        let mut worker = Worker::new(&options);
        let mut outcome = worker.run(&bytes);
        if matches!(
            outcome.class.as_str(),
            "stack-overflow" | "oom" | "abort" | "signal"
        ) {
            let (frames, _) = crash_frames(&options, &file);
            outcome.key = frames.join(" < ");
        }
        println!(
            "{name}\t{target}\t{} bytes\t{}\t{:.2}s\tpeak {} MiB\t{}",
            bytes.len(),
            outcome.class,
            outcome.micros as f64 / 1e6,
            outcome.peak >> 20,
            outcome.key
        );
        let first: String = outcome
            .detail
            .lines()
            .take(3)
            .collect::<Vec<_>>()
            .join(" | ");
        if !first.is_empty() {
            println!("    {first}");
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = args.first() else {
        eprintln!(
            "usage: zfuzz list | fuzz | worker | once FILE | repro FILE | minimize FILE | sparse FILE | gen OUT | review OUTDIR | seeds OUTDIR  [options]"
        );
        std::process::exit(2);
    };
    // The positional argument, when a command has one, comes last.
    let positional = matches!(
        command.as_str(),
        "once" | "repro" | "gen" | "review" | "seeds" | "sparse" | "minimize"
    );
    let (flags, last) = if positional {
        let (last, rest) = args[1..].split_last().expect("missing the file argument");
        (rest.to_vec(), Some(PathBuf::from(last)))
    } else {
        (args[1..].to_vec(), None)
    };
    let mut options = Options::parse(&flags);
    match command.as_str() {
        "list" => {
            for target in targets::targets() {
                println!("{}\t{}", target.name, target.about);
            }
        }
        "worker" => worker(&options),
        "fuzz" => fuzz(&options),
        "once" => std::process::exit(once(&options, &last.unwrap())),
        "repro" => std::process::exit(repro(&options, &last.unwrap())),
        "review" => review(&options, &last.unwrap()),
        "sparse" => sparse(&last.unwrap()),
        "minimize" => minimize_file(&options, &last.unwrap()),
        "gen" => {
            let seeds = seeds::for_target(&options.target, &options.corpus);
            let mut rng = Rng::for_case(options.seed, &options.target, options.start);
            let (index, bytes) = mutate::generate(&seeds, &mut rng);
            fs::write(last.unwrap(), &bytes).expect("writing the input");
            eprintln!("from seed `{}`, {} bytes", seeds[index].name, bytes.len());
        }
        "seeds" => {
            let out = last.unwrap();
            fs::create_dir_all(&out).expect("creating the output directory");
            options.corpus.sort();
            for (index, seed) in seeds::for_target(&options.target, &options.corpus)
                .iter()
                .enumerate()
            {
                let name: String = seed
                    .name
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                            c
                        } else {
                            '_'
                        }
                    })
                    .collect();
                fs::write(out.join(format!("{index:03}-{name}")), &seed.bytes).unwrap();
                println!(
                    "{index}\t{}\t{} bytes\t{} fields\t{} tables\t{} regions\t{} cuts",
                    seed.name,
                    seed.bytes.len(),
                    seed.fields.len(),
                    seed.tables.len(),
                    seed.regions.len(),
                    seed.cuts.len()
                );
            }
        }
        other => {
            eprintln!("unknown command {other}");
            std::process::exit(2);
        }
    }
}
