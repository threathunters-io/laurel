//! Laurel is an "audisp" plugin plugins that consume data fed by the
//! the Linux Audit daemon and reformats events as JSON Lines.

use getopts::Options;
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::ops::AddAssign;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::FromRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, SystemTime};

use anyhow::{anyhow, Context};

use nix::sys::{
    signal::{sigprocmask, SigSet, SigmaskHow::*, Signal::*},
    sysinfo::sysinfo,
};
use nix::unistd::{chown, Group, Uid, User};
use nix::unistd::{setresgid, setresuid};

use caps::{securebits::set_keepcaps, CapSet, Capability};

use exacl::{setfacl, AclEntry, Perm};

use serde::{Deserialize, Serialize};

use laurel::coalesce::{self, Coalesce};
use laurel::config::{Config, Input, Logfile};
use laurel::json;
use laurel::logger;
use laurel::rotate::FileRotate;
use laurel::types::Event;

const fn build_id() -> &'static str {
    match option_env!("LAUREL_BUILD_ID") {
        None => "generic",
        Some(s) => s,
    }
}

#[derive(Default)]
struct CPUStats {
    utime: Duration,
    stime: Duration,
}

fn get_cpu_stats() -> Option<CPUStats> {
    use laurel::procfs::{parse_proc_pid_stat, slurp_file, ProcStat, CLK_TCK};
    let buf = slurp_file("/proc/self/stat").ok()?;
    let ProcStat { utime, stime, .. } = parse_proc_pid_stat(&buf).ok()?;
    Some(CPUStats {
        utime: Duration::from_nanos(utime * 1_000_000_000 / *CLK_TCK),
        stime: Duration::from_nanos(stime * 1_000_000_000 / *CLK_TCK),
    })
}

#[derive(Default, Clone, Serialize)]
struct Stats {
    lines: u64,
    events: u64,
    errors: u64,
}

struct StatsReport {
    stats: Stats,
    overall_stats: Stats,
    last_report: SystemTime,
    cpu_stats: CPUStats,
}

impl Default for StatsReport {
    fn default() -> Self {
        Self {
            stats: Stats::default(),
            overall_stats: Stats::default(),
            last_report: SystemTime::now(),
            cpu_stats: CPUStats::default(),
        }
    }
}

impl StatsReport {
    fn log_periodic(&mut self, config: &Config) {
        // Output status information about Laurel every "statusreport_period_t" time (configurable)
        if let Some(d) = config.statusreport_period.map(Duration::from_secs) {
            let elapsed = self.last_report.elapsed().unwrap_or_default();
            if d.as_secs() > 0 && elapsed >= d {
                log::info!("Laurel version {} ({})", laurel::VERSION, build_id());
                let Stats {
                    lines,
                    events,
                    errors,
                } = &self.stats;
                log::info!(
                    "Parsing stats (until now): processed {lines} lines {events} events with {errors} errors in total",
                );
                log::info!(
                    "Running with EUID {} using config {config}",
                    Uid::effective().as_raw(),
                );
                if let Some(new_cpu_stats) = get_cpu_stats() {
                    let elapsed = elapsed.as_secs_f64();
                    let usr_percent = 100.
                        * new_cpu_stats
                            .utime
                            .saturating_sub(self.cpu_stats.utime)
                            .as_secs_f64()
                        / elapsed;
                    let sys_percent = 100.
                        * new_cpu_stats
                            .utime
                            .saturating_sub(self.cpu_stats.stime)
                            .as_secs_f64()
                        / elapsed;
                    let percent = usr_percent + sys_percent;
                    log::info!("CPU usage over span={elapsed:.1}s usr={usr_percent:4.2}%, sys={sys_percent:4.2}%, combined={percent:4.2}%");
                    self.cpu_stats = new_cpu_stats;
                } else {
                    log::warn!("Could not determine CPU usage stats");
                }
                self.overall_stats += self.stats.clone();
                self.stats = Stats::default();
                self.last_report = SystemTime::now();
            }
        }
    }

    fn log_exit(&self, config: &Config, argv0: &str) {
        // If periodical reports were enabled, stats only contains temporary statistics.
        let mut stats = &self.stats;
        if let Some(d) = config.statusreport_period.map(Duration::from_secs) {
            if d.as_secs() > 0 {
                stats = &self.overall_stats;
            }
        }
        let Stats {
            lines,
            events,
            errors,
        } = &stats;

        log::info!(
            "Stopped {argv0} processed {lines} lines {events} events with {errors} errors in total",
        );
    }
}

// Overload the += operator.
impl AddAssign for Stats {
    fn add_assign(&mut self, other: Self) {
        *self = Self {
            lines: self.lines + other.lines,
            events: self.events + other.events,
            errors: self.errors + other.errors,
        };
    }
}

/// Assume non-privileged user while retaining selected capabilities:
///
/// - CAP_DAC_READ_SEARCH is required for reading arbitrary files,
///   e.g. for calculating file hashes
/// - CAP_DAC_READ_SEARCH+CAP_SYS_PTRACE are required for accessing
///   environment variables from arbitrary processes
///   (/proc/$PID/environ).
fn drop_privileges(runas_user: &User) -> anyhow::Result<()> {
    set_keepcaps(true)?;
    let uid = runas_user.uid;
    let gid = runas_user.gid;
    setresgid(gid, gid, gid).with_context(|| format!("setresgid({gid})"))?;
    setresuid(uid, uid, uid).with_context(|| format!("setresuid({uid})"))?;

    {
        let capabilities = [Capability::CAP_SYS_PTRACE, Capability::CAP_DAC_READ_SEARCH].into();
        caps::set(None, CapSet::Permitted, &capabilities).context("set permitted capabilities")?;
        caps::set(None, CapSet::Effective, &capabilities).context("set effective capabilities")?;
        caps::set(None, CapSet::Inheritable, &capabilities)
            .context("set inheritable capabilities")?;
    }

    set_keepcaps(false)?;
    Ok(())
}

/// Wrapper around UnixStream that attempts to reconnect up to
/// `retries` times on error, using an exponential backoff algorithm,
/// starting with 100ms.
struct ReconnectableStream {
    pub path: PathBuf,
    pub retries: u64,
    stream: Option<UnixStream>,
}

impl ReconnectableStream {
    fn new<P: AsRef<Path>>(path: P, max_retry: u64) -> Self {
        let path = path.as_ref().into();
        Self {
            path,
            retries: max_retry,
            stream: None,
        }
    }
    fn reconnect(&mut self, delay_ms: u64) {
        match UnixStream::connect(&self.path) {
            Ok(s) => self.stream = Some(s),
            Err(_) => {
                self.stream = None;
                std::thread::sleep(std::time::Duration::from_millis(delay_ms));
            }
        }
    }
}

impl Write for ReconnectableStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        for i in 0..=self.retries {
            if let Some(n) = self.stream.as_mut().and_then(|s| s.write(buf).ok()) {
                return Ok(n);
            }
            self.stream = None;
            self.reconnect(100 * (1 << i));
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::Other,
            "reconnect failed",
        ))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        for i in 0..=self.retries {
            if let Some(n) = self.stream.as_mut().and_then(|s| s.flush().ok()) {
                return Ok(n);
            }
            self.stream = None;
            self.reconnect(100 * (1 << i));
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::Other,
            "reconnect failed",
        ))
    }
}

struct Logger {
    prefix: Option<String>,
    output: BufWriter<Box<dyn Write>>,
}

impl Logger {
    fn log<S: Serialize>(&mut self, message: S) -> std::io::Result<()> {
        if let Some(prefix) = &self.prefix {
            self.output.write_all(prefix.as_bytes())?;
        }
        laurel::json::to_writer(&mut self.output, &message)?;
        self.output.write_all(b"\n")?;
        self.output.flush()
    }

    fn new(def: &Logfile, dir: &Path) -> anyhow::Result<Self> {
        match &def.file {
            p if p.to_str().unwrap().starts_with('|') => {
                let command = &p.to_str().unwrap()[1..].trim_start();
                let mut child = std::process::Command::new(command)
                    .stdin(std::process::Stdio::piped())
                    .spawn()
                    .map_err(|e| anyhow!("failed to start process: {}", e))?;
                let stdin = child
                    .stdin
                    .take()
                    .ok_or_else(|| anyhow!("failed to open stdin"))?;
                Ok(Logger {
                    prefix: def.line_prefix.clone(),
                    output: BufWriter::new(Box::new(stdin)),
                })
            }
            p if p.to_str().unwrap().starts_with("unix:") => {
                let mut path = PathBuf::from(p.to_str().unwrap().strip_prefix("unix:").unwrap());
                if path.is_relative() {
                    let mut filename = dir.to_path_buf();
                    filename.push(&path);
                    path = filename;
                }
                Ok(Logger {
                    prefix: def.line_prefix.clone(),
                    output: BufWriter::new(Box::new(ReconnectableStream::new(path, 7))),
                })
            }
            p if p.as_os_str() == "-" => Ok(Logger {
                prefix: def.line_prefix.clone(),
                output: BufWriter::new(Box::new(io::stdout())),
            }),
            p if p.has_root() && p.parent().is_none() => Err(anyhow!(
                "invalid file directory={} file={}",
                dir.to_string_lossy(),
                p.to_string_lossy()
            )),
            p => {
                let mut filename = dir.to_path_buf();
                filename.push(p);
                let mut rot = FileRotate::new(filename);
                for user in &def.clone().users.unwrap_or_default() {
                    let Ok(Some(_)) = User::from_name(user) else {
                        log::warn!("user {user} for logger not found");
                        continue;
                    };
                    rot = rot.with_user(user);
                }
                for group in &def.clone().groups.unwrap_or_default() {
                    let Ok(Some(_)) = Group::from_name(group) else {
                        log::warn!("group {group} for logger not found");
                        continue;
                    };
                    rot = rot.with_group(group);
                }
                if def.other {
                    rot = rot.with_other(true);
                }
                if let Some(generations) = &def.generations {
                    rot = rot.with_generations(*generations);
                }
                if let Some(filesize) = &def.size {
                    rot = rot.with_filesize(*filesize);
                }
                Ok(Logger {
                    prefix: def.line_prefix.clone(),
                    output: BufWriter::new(Box::new(rot)),
                })
            }
        }
    }
}

#[derive(Default, Serialize, Deserialize)]
struct AppState<'a> {
    ts: u64,
    state: coalesce::State<'a>,
}

fn read_state(path: &Path, max_age: Duration) -> Option<coalesce::State<'_>> {
    let r = fs::File::open(path)
        .map_err(|e| {
            log::error!("Can't open {}: {e}", path.to_string_lossy());
            e
        })
        .ok()?;
    match json::from_reader::<_, AppState>(r) {
        Err(e) => {
            log::error!(
                "Can't parse state from file {}: {e}",
                path.to_string_lossy()
            );
            None
        }
        Ok(s) => {
            let ts = SystemTime::UNIX_EPOCH + Duration::from_secs(s.ts);
            let elapsed = ts
                .elapsed()
                .map_err(|e| {
                    log::error!("Can't determine state age: {e}");
                    e
                })
                .ok()?;
            // If we can't get the uptime, assume 0, i.e.: don't trust state file
            let uptime = sysinfo().map(|si| si.uptime()).unwrap_or_default();
            if elapsed > max_age {
                log::warn!(
                    "Discarding stale app state {}: elapsed={}s, max-age={}s",
                    path.to_string_lossy(),
                    elapsed.as_secs(),
                    max_age.as_secs(),
                );
                None
            } else if elapsed > uptime {
                log::error!(
                    "Discarding stale app state {}: elapsed={}s, uptime={}s",
                    path.to_string_lossy(),
                    elapsed.as_secs(),
                    uptime.as_secs(),
                );
                None
            } else {
                log::info!(
                    "Successfully read state file (#inflight={}, #done={} #proc={}, #pid={})",
                    s.state.inflight.len(),
                    s.state.done.len(),
                    s.state.processes.processes.len(),
                    s.state.processes.current.len(),
                );
                Some(s.state)
            }
        }
    }
}

fn write_state(path: &Path, state: &coalesce::State) {
    log::info!(
        "Writing state (#inflight={}, #done={} #proc={}, #pid={})",
        state.inflight.len(),
        state.done.len(),
        state.processes.processes.len(),
        state.processes.current.len(),
    );
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    if let Err(e) = fs::remove_file(&tmp)
        .or_else(|e| match e.kind() {
            io::ErrorKind::NotFound => Ok(()),
            _ => Err(e),
        })
        .and_then(|_| {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)
        })
        .and_then(|f| {
            let acl = [
                AclEntry::allow_user("", Perm::from_bits_truncate(6), None),
                AclEntry::allow_group("", Perm::from_bits_truncate(4), None),
                AclEntry::allow_other(Perm::empty(), None),
            ];
            setfacl(&[&tmp], &acl, None).map_err(|e| io::Error::new(e.kind(), e))?;
            let mut w = BufWriter::new(f);
            json::to_writer(
                &mut w,
                &AppState {
                    ts: SystemTime::UNIX_EPOCH
                        .elapsed()
                        .unwrap_or_default()
                        .as_secs(),
                    state: state.clone(),
                },
            )
            .map_err(|e| e.into())
            .and_then(|_| w.flush())
        })
        .and_then(|_| fs::rename(&tmp, path))
    {
        log::error!("Error writing state file {}: {e}", path.to_string_lossy());
    }
}

/// Feed the rest of `input` to `coalesce`. If `input` does not
/// contain a full line at the end, an attempt is made to read the
/// rest of the line by reading single bytes from the underlying
/// reader.
fn feed_input_buffer<R: Read>(
    input: &mut BufReader<R>,
    coalesce: &mut Coalesce,
    error_logger: &mut Option<FileRotate>,
) {
    let mut pending = input.buffer().to_vec();
    input.consume(pending.len());
    if pending.last().is_some_and(|c| *c != b'\n') {
        let raw = input.get_mut();
        let mut c = [0u8];
        while let Ok(1) = raw.read(&mut c) {
            pending.push(c[0]);
            if c[0] == b'\n' {
                break;
            }
        }
    }
    for line in pending.split_inclusive(|c| *c == b'\n') {
        if let Err(e) = coalesce.process_line(line) {
            if let Some(ref mut l) = error_logger {
                let _ = l.write_all(line).and_then(|_| l.flush());
            }
            let line = String::from_utf8_lossy(line).replace('\n', "");
            log::warn!("Error {e} processing msg: {line}");
        }
    }
    coalesce.flush();
}

fn re_exec() -> ! {
    use std::os::unix::process::CommandExt;

    log::info!("Restarting...");
    let args = env::args_os().collect::<Vec<_>>();
    let capabilities = [Capability::CAP_SYS_PTRACE, Capability::CAP_DAC_READ_SEARCH].into();
    if let Err(e) = caps::set(None, CapSet::Ambient, &capabilities) {
        log::warn!("could not set ambient capabilities: {e}");
    }
    let e = std::process::Command::new(&args[0])
        .args(&args[1..])
        .envs(env::vars_os())
        .exec();
    log::error!("Failed to re-exec {}: {e}", args[0].to_string_lossy());
    std::process::exit(1);
}

fn run_app() -> Result<(), anyhow::Error> {
    let args: Vec<String> = env::args().collect();

    let mut opts = Options::new();
    opts.optopt("c", "config", "Configuration file", "FILE");
    opts.optflag("d", "dry-run", "Only parse configuration and exit");
    opts.optflag("h", "help", "Print short help text and exit");
    opts.optflag("v", "version", "Print version and exit");

    let matches = opts.parse(&args[1..])?;
    if matches.opt_present("h") {
        println!("{}", opts.usage(&args[0]));
        return Ok(());
    }

    if matches.opt_present("v") {
        println!("{} ({})", laurel::VERSION, build_id());
        return Ok(());
    }

    let config: Config = match matches.opt_str("c") {
        Some(f) => {
            if fs::metadata(&f)
                .with_context(|| format!("stat {f}"))?
                .permissions()
                .mode()
                & 0o002
                != 0
            {
                return Err(anyhow!("Config file {f} must not be world-writable"));
            }
            let lines = fs::read(&f).with_context(|| format!("Error reading {f}"))?;
            toml::from_str(&String::from_utf8(lines).with_context(|| format!("Error parsing {f}"))?)
                .with_context(|| format!("Error parsing {f}"))?
        }
        None => Config::default(),
    };

    // Set up input before dropping privileges.
    let raw_input: Box<dyn Read> = match &config.input {
        // safety: File descriptor 0 is readable. (If it isn't, the
        // first read will cause the appropriate error.) We don't use
        // file descriptor 0 anywhere else.
        Input::Stdin => Box::new(unsafe { std::fs::File::from_raw_fd(0) }),
        Input::Unix(path) => Box::new(
            UnixStream::connect(path)
                .with_context(|| format!("Error connecting to {}", path.to_string_lossy()))?,
        ),
    };

    // std::io::Stdin's buffer is only 8KB, so we construct our own.
    // 1MB ought to be enough for anybody.
    let mut input = BufReader::with_capacity(1 << 20, raw_input);

    let runas_user = match config.user {
        Some(ref username) => {
            User::from_name(username)?.ok_or_else(|| anyhow!("user {username} not found"))?
        }
        None => {
            let uid = Uid::effective();
            User::from_uid(uid)?.ok_or_else(|| anyhow!("uid {uid} not found"))?
        }
    };

    if matches.opt_present("d") {
        println!("Laurel {} ({}): Config ok.", laurel::VERSION, build_id());
        return Ok(());
    }

    let dir = config
        .directory
        .clone()
        .unwrap_or_else(|| Path::new(".").to_path_buf());
    if dir.exists() {
        if !dir.is_dir() {
            return Err(anyhow!("{} is not a directory", dir.to_string_lossy()));
        }
        if dir
            .metadata()
            .with_context(|| format!("stat {}", dir.to_string_lossy()))?
            .permissions()
            .mode()
            & 0o002
            != 0
        {
            log::warn!(
                "Base directory {} must not be world-writable",
                dir.to_string_lossy()
            );
        }
    } else {
        fs::create_dir_all(&dir)
            .with_context(|| format!("create_dir: {}", dir.to_string_lossy()))?;
    }
    chown(&dir, Some(runas_user.uid), Some(runas_user.gid))
        .with_context(|| format!("chown: {}", dir.to_string_lossy()))?;
    fs::set_permissions(&dir, PermissionsExt::from_mode(config.dir_permissions))
        .with_context(|| format!("chmod: {}", dir.to_string_lossy()))?;

    let statefile_path = config.state.file.as_ref().map(|f| dir.join(f));

    let mut error_logger = if let Some(def) = &config.debug.parse_error_log {
        let mut filename = dir.clone();
        filename.push(&def.file);
        let mut rot = FileRotate::new(filename);
        for user in &def.clone().users.unwrap_or_default() {
            _ = User::from_name(user)?.ok_or_else(|| anyhow!("user {user} not found"))?;
            rot = rot.with_user(user);
        }
        if let Some(generations) = &def.generations {
            rot = rot.with_generations(*generations);
        }
        if let Some(filesize) = &def.size {
            rot = rot.with_filesize(*filesize);
        }
        Some(rot)
    } else {
        None
    };

    if !Uid::effective().is_root() {
        log::warn!("Not dropping privileges -- not running as root");
    } else if runas_user.uid.is_root() {
        log::warn!("Not dropping privileges -- no user configured");
    } else {
        drop_privileges(&runas_user)?;
    }
    if let Err(e) = caps::clear(None, CapSet::Ambient) {
        log::warn!("could not set ambient capabilities: {e}");
    }

    // Initial setup is done at this point.

    log::info!(
        "Started {} running version {} ({})",
        args[0],
        laurel::VERSION,
        build_id()
    );
    log::info!(
        "Running with EUID {} using config {}",
        Uid::effective().as_raw(),
        config
    );

    let mut coalesce;

    // The two variants produce different types, presumably because
    // they capture different environments.
    let emit_fn_drop;
    let emit_fn_log;

    let mut logger = Logger::new(&config.auditlog, &dir).context("can't create audit logger")?;

    if let laurel::config::FilterAction::Log = config.filter.filter_action {
        log::info!("Logging filtered audit records");
        let mut filter_logger =
            Logger::new(&config.filterlog, &dir).context("can't create filterlog logger")?;
        emit_fn_log = move |e: &Event| {
            if e.is_filtered {
                filter_logger
                    .log(e)
                    .map_err(|e| anyhow!("Error writing to filter log: {e}"))
                    .unwrap();
            } else {
                logger
                    .log(e)
                    .map_err(|e| anyhow!("Error writing to audit log: {e}"))
                    .unwrap();
            }
        };
        coalesce = Coalesce::new(emit_fn_log);
    } else {
        log::info!("Dropping filtered audit records");
        emit_fn_drop = move |e: &Event| {
            if !e.is_filtered {
                logger
                    .log(e)
                    .map_err(|e| anyhow!("Error writing to audit log: {e}"))
                    .unwrap();
            }
        };
        coalesce = Coalesce::new(emit_fn_drop);
    }

    let mut inputlog = if let Some(ref w) = config.debug.inputlog {
        Some(Logger::new(w, &dir).context("can't create inputlog logger")?)
    } else {
        None
    };

    coalesce = coalesce.with_settings(config.make_coalesce_settings());

    if let Some(state) = statefile_path
        .as_ref()
        .and_then(|p| read_state(p, Duration::from_secs(config.state.max_age)))
    {
        log::info!("Importing state...");
        coalesce = coalesce.with_state(state);
    } else {
        log::info!("Starting with blank state...");
        coalesce.initialize().context("Failed to initialize")?;
    }

    let mut line: Vec<u8> = Vec::new();

    let write_state_period = config.state.write_state_period.map(Duration::from_secs);
    let mut write_state_last_t = SystemTime::now();
    let mut report = StatsReport::default();

    sigprocmask(SIG_UNBLOCK, Some(&SigSet::from_iter([SIGHUP])), None)?;
    let hup = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGHUP, Arc::clone(&hup))?;

    loop {
        if hup.load(Ordering::Relaxed) {
            log::info!("Got SIGHUP.");
            feed_input_buffer(&mut input, &mut coalesce, &mut error_logger);
            if let Some(p) = statefile_path.as_ref() {
                write_state(p, coalesce.state());
            } else {
                coalesce.flush_all();
            }
            re_exec();
        }

        line.clear();
        if input
            .read_until(b'\n', &mut line)
            .context("read from stdin")?
            == 0
        {
            break;
        }

        if let Some(ref mut l) = inputlog {
            l.output.write_all(&line)?;
            l.output.flush()?;
        }

        report.stats.lines += 1;
        if let Err(e) = coalesce.process_line(&line) {
            report.stats.errors += 1;
            if let Some(ref mut l) = error_logger {
                l.write_all(&line)
                    .and_then(|_| l.flush())
                    .context("write log")?;
            }
            let line = String::from_utf8_lossy(&line).replace('\n', "");
            log::error!("Error {e} processing msg: {line}");
            continue;
        }

        report.log_periodic(&config);

        if let (Some(p), Some(period)) = (statefile_path.as_ref(), &write_state_period) {
            if write_state_last_t.elapsed()? >= *period {
                write_state(p, coalesce.state());
                write_state_last_t = SystemTime::now();
            }
        }
    }

    if let Some(p) = statefile_path.as_ref() {
        coalesce.flush();
        write_state(p, coalesce.state());
    } else {
        coalesce.flush_all();
    }

    report.log_exit(&config, &args[0]);

    Ok(())
}

pub fn main() {
    log::set_boxed_logger(Box::<logger::Logger>::default()).unwrap();

    #[cfg(debug_assertions)]
    log::set_max_level(log::LevelFilter::Debug);
    #[cfg(not(debug_assertions))]
    log::set_max_level(log::LevelFilter::Info);

    {
        std::panic::set_hook(Box::new(move |panic_info| {
            let payload = panic_info.payload();
            let message = if let Some(s) = payload.downcast_ref::<&str>() {
                s
            } else if let Some(s) = payload.downcast_ref::<String>() {
                s
            } else {
                "(unknown error)"
            };
            let location = match panic_info.location() {
                Some(l) => format!("{}:{},{}", l.file(), l.line(), l.column()),
                None => "(unknown)".to_string(),
            };
            log::error!("fatal error '{message}' at {location}");
        }));
    }

    if let Err(e) = run_app() {
        log::error!("{e:#}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use nix::unistd::mkdtemp;
    use std::env::temp_dir;

    #[test]
    fn failed_state_write_keeps_previous_state() {
        let td = mkdtemp(&temp_dir().join("laurel-test-XXXXXXXX")).expect("can't create temp dir");
        let path = td.join("state");
        fs::write(&path, "previous").expect("write");
        fs::create_dir(td.join("state.tmp")).expect("create_dir");
        write_state(&path, &coalesce::State::default());
        assert_eq!(
            fs::read_to_string(&path).ok().as_deref(),
            Some("previous"),
            "previous state should survive a failed write"
        );
        fs::remove_dir_all(td).expect("remove_dir_all");
    }
}
