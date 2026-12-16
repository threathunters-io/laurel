//! Tests that run the laurel binary the way auditd does: audit
//! records are fed through a socket that is passed as standard input.

use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time;

use nix::sys::signal::{kill, Signal};
use nix::unistd::{mkdtemp, Pid};

/// Produce a simple SYSCALL+EOE event
fn event(ts: u64, serial: u64) -> String {
    format!(
        "type=SYSCALL msg=audit({ts}.000:{serial}): arch=c000003e syscall=0 success=yes exit=0 a0=3 a1=7ffd0 a2=1000 a3=0 items=0 ppid=1 pid=4194303 auid=1000 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty=pts0 ses=1 comm=\"cat\" exe=\"/usr/bin/cat\" key=(null)\n\
         type=EOE msg=audit({ts}.000:{serial}): \n"
    )
}

/// Collect event IDs from audit.log
fn logged_ids(path: &Path) -> BTreeSet<String> {
    let Ok(content) = fs::read_to_string(path) else {
        return BTreeSet::new();
    };
    content
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter_map(|v| v.get("ID").and_then(|id| id.as_str()).map(String::from))
        .collect()
}

fn wait_for_ids(path: &Path, expected: &BTreeSet<String>) -> BTreeSet<String> {
    let deadline = time::Instant::now() + time::Duration::from_secs(10);
    loop {
        let ids = logged_ids(path);
        if ids.is_superset(expected) || time::Instant::now() > deadline {
            return ids;
        }
        std::thread::sleep(time::Duration::from_millis(20));
    }
}

/// Collected stderr output of the laurel process
struct Stderr {
    rx: mpsc::Receiver<String>,
    lines: Vec<String>,
}

impl Stderr {
    /// Forward stderr lines from a separate thread
    fn new(h: impl std::io::Read + Send + 'static) -> Self {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(h).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Stderr { rx, lines: vec![] }
    }

    /// Consume lines until one contains `pat`; false on timeout
    fn wait_for(&mut self, pat: &str, timeout: u64) -> bool {
        while let Ok(line) = self.rx.recv_timeout(time::Duration::from_secs(timeout)) {
            let found = line.contains(pat);
            self.lines.push(line);
            if found {
                return true;
            }
        }
        false
    }

    /// Consume all remaining lines, up to EOF
    fn drain(&mut self) {
        self.lines.extend(self.rx.iter());
    }

    fn text(&self) -> String {
        self.lines.join("\n")
    }
}

#[test]
fn reexec_all_events() {
    let dir = mkdtemp(&Path::new(env!("CARGO_TARGET_TMPDIR")).join("laurel-sighup-XXXXXX"))
        .expect("mkdtemp");
    let config = dir.join("config.toml");
    let auditlog = dir.join("audit.log");
    fs::write(
        &config,
        format!(
            "directory = \"{}\"\n\n[auditlog]\nfile = \"audit.log\"\n",
            dir.display()
        ),
    )
    .expect("write config");

    let (mut ours, theirs) = UnixStream::pair().expect("socketpair");
    let mut child = Command::new(env!("CARGO_BIN_EXE_laurel"))
        .arg("-c")
        .arg(&config)
        .stdin(Stdio::from(OwnedFd::from(theirs)))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn laurel");

    let mut stderr = Stderr::new(child.stderr.take().unwrap());

    let pid = Pid::from_raw(child.id() as i32);

    let ts = time::SystemTime::UNIX_EPOCH.elapsed().unwrap().as_secs();
    let id = |serial: u64| format!("{ts}.000:{serial}");
    let mut expected = BTreeSet::new();

    for serial in 1..=5 {
        ours.write_all(event(ts, serial).as_bytes()).unwrap();
        expected.insert(id(serial));
    }
    let ids = wait_for_ids(&auditlog, &expected);
    assert_eq!(ids, expected, "first batch before SIGHUP");

    kill(pid, Signal::SIGHUP).expect("send SIGHUP");

    // Workaround for bug in main loop: Signal does not interrupt
    // buffered read
    ours.write_all(event(ts, 6).as_bytes()).unwrap();
    expected.insert(id(6));

    assert!(
        stderr.wait_for("Restarting", 10),
        "laurel did not restart:\n{}",
        stderr.text()
    );
    assert!(
        stderr.wait_for("Started ", 10),
        "laurel did not start again:\n{}",
        stderr.text()
    );

    // Feed more events after re-exec
    for serial in 7..=10 {
        ours.write_all(event(ts, serial).as_bytes()).unwrap();
        expected.insert(id(serial));
    }
    let ids = wait_for_ids(&auditlog, &expected);

    // EOF on input causes laurel to exit.
    drop(ours);

    assert!(
        stderr.wait_for("Stopped ", 10),
        "laurel did not stop on EOF:\n{}",
        stderr.text()
    );

    let status = child.wait().expect("wait");
    stderr.drain();
    let stderr = stderr.text();

    assert!(status.success(), "laurel exited with {status}:\n{stderr}");
    assert!(
        !stderr.contains("processing msg"),
        "laurel reported parse errors:\n{stderr}"
    );
    assert_eq!(ids, expected, "all events in audit.log\n{stderr}");

    fs::remove_dir_all(&dir).ok();
}
