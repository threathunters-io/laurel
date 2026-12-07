use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::{self, Display};
use std::str::FromStr;

use bstr::ByteSlice;
use faster_hex::hex_decode;
use hmac::{Hmac, Mac};
use linux_audit_parser::*;
use serde::{Deserialize, Serialize};
use serde_with::{DeserializeFromStr, SerializeDisplay};
use sha2::Sha256;
use thiserror::Error;
use uuid::Uuid;

use crate::label_matcher::LabelMatcher;
use crate::procfs;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ContainerInfo {
    #[serde(with = "faster_hex::nopfx_lowercase")]
    pub id: Vec<u8>,
}

/// Host-unique identifier for processes
#[derive(Clone, Copy, Debug, PartialEq, Eq, DeserializeFromStr, SerializeDisplay)]
pub enum ProcessKey {
    Event(EventID),
    Observed { time: u64, pid: u32 },
}

pub struct GuidGenerator {
    mac: Hmac<Sha256>,
    boot_id: Uuid,
}

impl GuidGenerator {
    pub fn from_system() -> Result<Self, Box<dyn std::error::Error>> {
        let machine_id = std::fs::read_to_string("/etc/machine-id")
            .map_err(|e| format!("cannot read /etc/machine-id: {e}"))?;
        let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_err(|e| format!("cannot read boot ID: {e}"))?;
        Self::from_ids(&machine_id, &boot_id)
    }

    fn from_ids(machine_id: &str, boot_id: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let machine_id = Uuid::parse_str(machine_id.trim()).map_err(|_| "invalid machine ID")?;
        let boot_id = Uuid::parse_str(boot_id.trim()).map_err(|_| "invalid boot ID")?;
        if machine_id.is_nil() {
            return Err("machine ID must not be nil".into());
        }
        if boot_id.is_nil() {
            return Err("boot ID must not be nil".into());
        }
        Ok(Self {
            mac: Hmac::<Sha256>::new_from_slice(machine_id.as_bytes())
                .map_err(|_| "failed to initialize GUID HMAC")?,
            boot_id,
        })
    }

    pub fn generate(&self, key: ProcessKey) -> Uuid {
        let mut mac = self.mac.clone();
        mac.update(b"laurel-process-guid-v1\0");
        mac.update(self.boot_id.as_bytes());
        match key {
            ProcessKey::Event(id) => {
                mac.update(b"event\0");
                mac.update(&id.timestamp.to_be_bytes());
                mac.update(&id.sequence.to_be_bytes());
            }
            ProcessKey::Observed { time, pid } => {
                mac.update(b"observed\0");
                mac.update(&time.to_be_bytes());
                mac.update(&pid.to_be_bytes());
            }
        }
        Self::finish(mac)
    }

    pub fn session_guid(&self, session: u32) -> Uuid {
        let mut mac = self.mac.clone();
        mac.update(b"laurel-audit-session-guid-v1\0");
        mac.update(self.boot_id.as_bytes());
        mac.update(&session.to_be_bytes());
        Self::finish(mac)
    }

    fn finish(mac: Hmac<Sha256>) -> Uuid {
        let digest = mac.finalize().into_bytes();
        let mut bytes = [0; 16];
        bytes.copy_from_slice(&digest[..16]);
        Uuid::new_v8(bytes)
    }

    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        Self::from_ids(
            "01010101010101010101010101010101",
            "02020202-0202-0202-0202-020202020202",
        )
        .unwrap()
    }
}

impl Display for ProcessKey {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            ProcessKey::Event(id) => {
                write!(f, "id[{id}]")
            }
            ProcessKey::Observed { time: t, pid: p } => {
                write!(f, "ob[{t},{p}]")
            }
        }
    }
}

#[derive(Debug, Error)]
pub enum ParseProcessKeyError {
    #[error("invalid tag")]
    Tag,
    #[error("invalid format")]
    Format,
    #[error("id")]
    ID(ParseEventIDError),
    #[error("int")]
    Int(std::num::ParseIntError),
}

impl FromStr for ProcessKey {
    type Err = ParseProcessKeyError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Some(s) = s.strip_prefix("id[") {
            let s = s.strip_suffix(']').ok_or(ParseProcessKeyError::Format)?;
            Ok(ProcessKey::Event(
                s.parse().map_err(ParseProcessKeyError::ID)?,
            ))
        } else if let Some(s) = s.strip_prefix("ob[") {
            let s = s.strip_suffix(']').ok_or(ParseProcessKeyError::Format)?;
            let (msec, pid) = s.split_once(',').ok_or(ParseProcessKeyError::Format)?;
            let time = msec.parse().map_err(ParseProcessKeyError::Int)?;
            let pid = pid.parse().map_err(ParseProcessKeyError::Int)?;
            Ok(ProcessKey::Observed { time, pid })
        } else {
            Err(ParseProcessKeyError::Tag)
        }
    }
}

impl Default for ProcessKey {
    fn default() -> Self {
        ProcessKey::Observed { time: 0, pid: 0 }
    }
}

impl Ord for ProcessKey {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Event(s), Self::Event(o)) => s
                .timestamp
                .cmp(&o.timestamp)
                .then_with(|| s.sequence.cmp(&o.sequence)),
            (Self::Observed { time: s, pid: _ }, Self::Event(o)) => {
                s.cmp(&o.timestamp).then(Ordering::Less)
            }
            (Self::Event(s), Self::Observed { time: o, pid: _ }) => {
                s.timestamp.cmp(o).then(Ordering::Greater)
            }
            (Self::Observed { time: st, pid: sp }, Self::Observed { time: ot, pid: op }) => {
                st.cmp(ot).then_with(|| sp.cmp(op))
            }
        }
    }
}

impl PartialOrd for ProcessKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Process {
    /// "primary key", unique per host
    pub key: ProcessKey,
    /// parent's key, if known, at of time of process creation.
    pub parent: Option<ProcessKey>,
    /// previous process instance; set if process has been created
    /// through execve.
    pub previous_self: Option<ProcessKey>,
    /// process ID
    pub pid: u32,
    /// true if the process has the "init" (pid=1) role in its namespace
    pub is_init: bool,
    /// parent's porocess ID
    pub ppid: u32,
    /// path to binary
    #[serde(with = "serde_bytes")]
    pub exe: Option<Vec<u8>>,
    /// process-settable argv[0]
    #[serde(with = "serde_bytes")]
    pub comm: Option<Vec<u8>>,
    /// Labels assigned to process
    pub labels: HashSet<Vec<u8>>,
    pub container_info: Option<ContainerInfo>,
    pub systemd_service: Option<Vec<Vec<u8>>>,
}

impl From<procfs::ProcPidInfo> for Process {
    fn from(p: procfs::ProcPidInfo) -> Self {
        Self {
            key: ProcessKey::Observed {
                time: p.starttime,
                pid: p.pid,
            },
            pid: p.pid,
            is_init: p.is_pid1,
            ppid: p.ppid,
            labels: HashSet::new(),
            exe: p.exe,
            comm: Some(p.comm),
            container_info: p
                .cgroup
                .as_deref()
                .and_then(try_extract_container_id)
                .map(|id| ContainerInfo { id }),
            systemd_service: p.cgroup.as_deref().and_then(try_extract_systemd_service),
            ..Default::default()
        }
    }
}

fn extract_sha256(buf: &[u8]) -> Option<Vec<u8>> {
    let mut dec = [0u8; 32];
    match buf.len() {
        n if n < 64 => None,
        _ if hex_decode(&buf[buf.len() - 64..], &mut dec).is_ok() => Some(Vec::from(dec)),
        _ if hex_decode(&buf[..64], &mut dec).is_ok() => Some(Vec::from(dec)),
        _ => None,
    }
}

/// Try to determine container ID from cgroup path
pub(crate) fn try_extract_container_id(path: &[u8]) -> Option<Vec<u8>> {
    for fragment in path.split_str(b"/") {
        let fragment = if fragment.ends_with(&b".scope"[..]) {
            &fragment[..fragment.len() - 6]
        } else {
            fragment
        };
        if let Some(id) = extract_sha256(fragment) {
            return Some(id);
        }
    }
    None
}

/// Try to extract "something.service" fragments from cgroup path
pub(crate) fn try_extract_systemd_service(path: &[u8]) -> Option<Vec<Vec<u8>>> {
    let svc: Vec<_> = path
        .split(|&c| c == b'/')
        .filter_map(|f| f.strip_suffix(&b".service"[..]))
        .map(Vec::from)
        .collect();
    if svc.is_empty() {
        None
    } else {
        Some(svc)
    }
}

impl Process {
    /// Generate a shadow process table entry from /proc/$PID for a given PID
    pub fn parse_proc(pid: u32) -> Result<Process, ProcError> {
        procfs::parse_proc_pid(pid)
            .map(|p| p.into())
            .map_err(ProcError::ProcFSError)
    }
}

#[derive(Debug, Error)]
pub enum ProcError {
    #[error("{0}")]
    ProcFSError(procfs::ProcFSError),
}

/// Shadow process table
///
/// This process table replica can be fed with EXECVE-based events or
/// from /proc entries.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ProcTable {
    pub processes: BTreeMap<ProcessKey, Process>,
    pub current: BTreeMap<u32, ProcessKey>,
}

impl ProcTable {
    /// Constructs process table from /proc entries
    ///
    /// If label_exe and propagate_labels are supplied, Process labels
    /// based on executable are applied and propagated to children.
    pub fn from_proc(
        label_exe: Option<LabelMatcher>,
        propagate_labels: &HashSet<Vec<u8>>,
    ) -> Result<ProcTable, ProcError> {
        let mut pt = ProcTable {
            processes: BTreeMap::new(),
            current: BTreeMap::new(),
        };

        {
            for pid in procfs::get_pids().map_err(ProcError::ProcFSError)? {
                // /proc/<pid> access is racy. Ignore errors here.
                if let Ok(mut proc) = Process::parse_proc(pid) {
                    if let (Some(label_exe), Some(exe)) = (&label_exe, &proc.exe) {
                        proc.labels.extend(label_exe.matches(exe).map(Vec::from));
                    }
                    pt.insert(proc);
                }
            }
            pt.link_observed_parents();
        }

        if let Some(label_exe) = &label_exe {
            for proc in pt.processes.values_mut() {
                if let Some(exe) = &proc.exe {
                    proc.labels.extend(label_exe.matches(exe).map(Vec::from))
                }
            }
            if !propagate_labels.is_empty() { /* TODO */ }
        }

        Ok(pt)
    }

    fn link_observed_parents(&mut self) {
        for proc in self.processes.values_mut() {
            if proc.parent.is_none() && proc.pid != proc.ppid {
                proc.parent = self.current.get(&proc.ppid).copied().filter(|parent| {
                    match (parent, proc.key) {
                        (
                            ProcessKey::Observed { time: p, .. },
                            ProcessKey::Observed { time, .. },
                        ) => *p <= time,
                        _ => *parent < proc.key,
                    }
                });
            }
        }
    }

    pub fn insert(&mut self, proc: Process) {
        let (pid, key) = (proc.pid, proc.key);
        self.processes.insert(proc.key, proc);
        self.current.insert(pid, key);
    }

    /// Retrieves a process by key.
    pub fn get_key(&self, key: &ProcessKey) -> Option<&Process> {
        self.processes.get(key)
    }

    /// Retrieves a mutable process by key.
    pub fn get_key_mut(&mut self, key: &ProcessKey) -> Option<&mut Process> {
        self.processes.get_mut(key)
    }

    /// Retrieves a process by pid.
    pub fn get_pid(&self, pid: u32) -> Option<&Process> {
        self.current.get(&pid).and_then(|pk| self.get_key(pk))
    }

    /// Retrieves a process by pid. If the process is not found in the
    /// shadow process table, an attempt is made to fetch the
    /// information from another source, i.e. /proc.
    pub fn get_or_retrieve(&mut self, pid: u32) -> Option<&Process> {
        if self.get_pid(pid).is_none() {
            self.insert_from_procfs(pid);
        }
        self.get_pid(pid)
    }

    pub fn keys(&self) -> std::collections::btree_map::Keys<'_, ProcessKey, Process> {
        self.processes.keys()
    }

    /// Fetch process information from procfs, insert into shadow
    /// process table.
    pub fn insert_from_procfs(&mut self, pid: u32) -> Option<&Process> {
        if let Ok(p) = Process::parse_proc(pid) {
            let key = p.key;
            self.insert(p);
            self.processes.get(&key)
        } else {
            None
        }
    }

    /// Remove processes that are no longer running and that were not
    /// parents of currently running processes.
    ///
    /// It should be possible to run this every few seconds without
    /// incurring load.
    pub fn expire(&mut self) {
        let Ok(live_pids) = procfs::get_pids().map(BTreeSet::from_iter) else {
            return;
        };

        let mut pid_prune: Vec<u32> = self
            .current
            .keys()
            .filter(|pid| !live_pids.contains(pid))
            .copied()
            .collect();
        let mut proc_prune: BTreeSet<ProcessKey> = self.processes.keys().copied().collect();

        // unmark latest instance in by_pids and all its parents
        for seed_pid in live_pids {
            let Some(mut key) = self.current.get(&seed_pid).copied() else {
                continue;
            };

            // keep all ancestors of live processes => remove them
            // from the prune list.
            loop {
                if !proc_prune.remove(&key) {
                    break;
                }
                let Some(ancestor_key) = self
                    .processes
                    .get(&key)
                    .and_then(|p| p.previous_self.or(p.parent))
                else {
                    break;
                };
                key = ancestor_key;
            }
        }
        // remove entries from primary process list
        for key in &proc_prune {
            self.processes.remove(key);
        }
        // remove pidi entries for processes that have disappeared
        for (pid, pk) in &self.current {
            if proc_prune.contains(pk) {
                pid_prune.push(*pid);
            }
        }
        for pid in &pid_prune {
            self.current.remove(pid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;
    #[test]
    fn process_guid_identity() {
        let generator = GuidGenerator::for_test();
        let original = ProcessKey::Observed { time: 100, pid: 7 };
        let reused = ProcessKey::Observed { time: 101, pid: 7 };
        let exec = ProcessKey::Event(EventID {
            timestamp: 100,
            sequence: 7,
        });
        let guid = generator.generate(original);
        assert_eq!(guid.get_version_num(), 8);
        assert_eq!(guid.to_string(), "9bd1f464-4346-82c7-bca8-4a5162f7e7b3");
        assert_eq!(generator.generate(original), guid);
        assert_ne!(generator.generate(reused), guid);
        assert_ne!(generator.generate(exec), guid);
        let mut other_boot = GuidGenerator::for_test();
        other_boot.boot_id = Uuid::from_bytes([3; 16]);
        assert_ne!(other_boot.generate(original), guid);
        let other_host = GuidGenerator::from_ids(
            "03030303030303030303030303030303",
            "02020202-0202-0202-0202-020202020202",
        )
        .unwrap();
        assert_ne!(other_host.generate(original), guid);
    }

    #[test]
    fn session_guid_identity() {
        let generator = GuidGenerator::for_test();
        let guid = generator.session_guid(42);
        assert_eq!(guid.get_version_num(), 8);
        assert_eq!(GuidGenerator::for_test().session_guid(42), guid);
        assert_ne!(generator.session_guid(43), guid);
        assert_ne!(
            generator.generate(ProcessKey::Observed { time: 0, pid: 42 }),
            guid
        );
        let mut other_boot = GuidGenerator::for_test();
        other_boot.boot_id = Uuid::from_bytes([3; 16]);
        assert_ne!(other_boot.session_guid(42), guid);
        let other_host = GuidGenerator::from_ids(
            "03030303030303030303030303030303",
            "02020202-0202-0202-0202-020202020202",
        )
        .unwrap();
        assert_ne!(other_host.session_guid(42), guid);
    }

    #[test]
    fn process_guid_rejects_invalid_system_ids() {
        let machine_id = "01010101010101010101010101010101";
        let boot_id = "68d1489a-e389-4c40-b87b-cf465d41bd53";
        assert!(GuidGenerator::from_ids("", boot_id).is_err());
        assert!(GuidGenerator::from_ids(machine_id, "invalid").is_err());
        assert!(GuidGenerator::from_ids("00000000000000000000000000000000", boot_id).is_err());
        assert!(
            GuidGenerator::from_ids(machine_id, "00000000-0000-0000-0000-000000000000").is_err()
        );
    }

    #[test]
    fn process_guid_parses_linux_system_ids() {
        let generator = GuidGenerator::from_ids(
            "01010101010101010101010101010101\n",
            "68d1489a-e389-4c40-b87b-cf465d41bd53\n",
        )
        .unwrap();
        assert_eq!(
            generator.boot_id.to_string(),
            "68d1489a-e389-4c40-b87b-cf465d41bd53"
        );
    }

    #[test]
    fn observed_parent_links() {
        let mut table = ProcTable::default();
        let parent = Process {
            key: ProcessKey::Observed { time: 10, pid: 5 },
            pid: 5,
            ppid: 0,
            ..Default::default()
        };
        let child = Process {
            key: ProcessKey::Observed { time: 10, pid: 4 },
            pid: 4,
            ppid: 5,
            ..Default::default()
        };
        let older_child = Process {
            key: ProcessKey::Observed { time: 9, pid: 6 },
            pid: 6,
            ppid: 5,
            ..Default::default()
        };
        table.insert(parent.clone());
        table.insert(child.clone());
        table.insert(older_child.clone());
        table.link_observed_parents();
        assert_eq!(table.get_key(&child.key).unwrap().parent, Some(parent.key));
        assert_eq!(table.get_key(&parent.key).unwrap().parent, None);
        assert_eq!(table.get_key(&older_child.key).unwrap().parent, None);
    }

    #[test]
    fn show_processes() -> Result<(), Box<dyn Error>> {
        let pt = ProcTable::from_proc(None, &HashSet::new())?;
        for p in pt.processes {
            println!("{:?}", &p);
        }
        Ok(())
    }

    #[test]
    fn proc_key_ord() {
        let e1 = ProcessKey::Event(EventID {
            timestamp: 1700000000000,
            sequence: 1000,
        });
        let e2 = ProcessKey::Event(EventID {
            timestamp: 1700000000000,
            sequence: 1001,
        });
        let e3 = ProcessKey::Event(EventID {
            timestamp: 1700000000001,
            sequence: 1002,
        });
        let o1 = ProcessKey::Observed {
            time: 1700000000000,
            pid: 1000,
        };
        let o2 = ProcessKey::Observed {
            time: 1700000000000,
            pid: 1001,
        };
        let o3 = ProcessKey::Observed {
            time: 1700000000001,
            pid: 1002,
        };

        for e in [e1, e2, e3] {
            for o in [o1, o2, o3] {
                assert!(e.cmp(&o).is_ne(), "{e} should not be equal to {o}");
                assert!(o.cmp(&e).is_ne(), "{o} should not be equal to {e}");
            }
        }

        assert!(e1.cmp(&e2).is_lt());
        assert!(e1.cmp(&e3).is_lt());
        assert!(e2.cmp(&e3).is_lt());

        assert!(o1.cmp(&o2).is_lt());
        assert!(o1.cmp(&o3).is_lt());
        assert!(o2.cmp(&o3).is_lt());

        assert!(e1.cmp(&o1).is_gt());
        assert!(e1.cmp(&o2).is_gt());
        assert!(e1.cmp(&o3).is_lt());

        assert!(e2.cmp(&o1).is_gt());
        assert!(e2.cmp(&o2).is_gt());
        assert!(e2.cmp(&o3).is_lt());

        assert!(e3.cmp(&o1).is_gt());
        assert!(e3.cmp(&o2).is_gt());
        assert!(e3.cmp(&o3).is_gt());
    }

    #[test]
    fn extract_container_id() {
        for (raw, expected) in &[
            (&b""[..], None),
            (&b"0::/init.scope"[..], None),
            (&b"0::/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-f13b567f07e025055fa9fa2793f44695036e3d412d82d16ee03d72e8b4eb8387.scope/container"[..],
             Some(Vec::from(&b"\xf1\x3b\x56\x7f\x07\xe0\x25\x05\x5f\xa9\xfa\x27\x93\xf4\x46\x95\x03\x6e\x3d\x41\x2d\x82\xd1\x6e\xe0\x3d\x72\xe8\xb4\xeb\x83\x87"[..]))),
            (&b"0::/system.slice/docker-2b45249a1a21d3806efd98e2eb93c7dc319c645a27e7cd85362227becc68ca44.scope"[..],
             Some(Vec::from(&b"\x2b\x45\x24\x9a\x1a\x21\xd3\x80\x6e\xfd\x98\xe2\xeb\x93\xc7\xdc\x31\x9c\x64\x5a\x27\xe7\xcd\x85\x36\x22\x27\xbe\xcc\x68\xca\x44"[..]))),
        ] {
            let got = try_extract_container_id(raw);
            assert_eq!(*expected, got);
        }
    }

    #[test]
    fn extract_systemd_service() {
        for (raw, expected) in &[
            (&b""[..], None),
            (&b"0::/init.scope"[..], None),
            (
                &b"0::/system.slice/nginx.service"[..],
                Some(vec![b"nginx".to_vec()]),
            ),
            (
                &b"0::/user.slice/user-1000.slice/user@1000.service/app.slice/emacs.service"[..],
                Some(vec![b"user@1000".to_vec(), b"emacs".to_vec()]),
            ),
        ] {
            let got = try_extract_systemd_service(raw);
            assert_eq!(*expected, got);
        }
    }
}
