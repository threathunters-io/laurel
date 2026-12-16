use std::collections::{BTreeMap, HashSet};
use std::ffi::OsStr;
use std::fmt::{self, Display};
use std::fs::{File, Metadata};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::str::FromStr;

use bstr::ByteSlice;
use faster_hex::hex_string;
use linux_audit_parser::*;
use serde::{Deserialize, Serialize};
use serde_with::{DeserializeFromStr, SerializeDisplay};
use thiserror::Error;
use tinyvec::TinyVec;

use crate::constants::{ARCH_NAMES, SYSCALL_NAMES, URING_OPS};
use crate::env_matcher::EnvMatcher;
use crate::hash::Sha256Writer;
use crate::label_matcher::LabelMatcher;
use crate::proc::{self, ContainerInfo, GuidGenerator, ProcTable, Process, ProcessKey};
use crate::procfs;
use crate::sockaddr::{SocketAddr, SocketAddrMatcher};
use crate::types::*;
use crate::userdb::UserDB;

#[derive(
    PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Clone, SerializeDisplay, DeserializeFromStr,
)]
pub struct EventKey(Option<Vec<u8>>, EventID);

impl Display for EventKey {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            EventKey(Some(node), event_id) => {
                let node = String::from_utf8_lossy(node);
                write!(f, "{node}::{event_id}")
            }
            EventKey(None, event_id) => {
                write!(f, "{event_id}")
            }
        }
    }
}

impl FromStr for EventKey {
    type Err = ParseEventIDError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.split_once("::") {
            Some((node, event_id)) => {
                Ok(EventKey(Some(node.as_bytes().to_vec()), event_id.parse()?))
            }
            _ => Ok(EventKey(None, s.parse()?)),
        }
    }
}

#[derive(Clone)]
pub struct Settings {
    /// Generate ARGV and ARGV_STR from EXECVE
    pub execve_argv_list: bool,
    pub execve_argv_string: bool,

    pub env_matcher: Option<EnvMatcher>,

    pub execve_argv_limit_bytes: Option<usize>,
    pub enrich_container: bool,
    pub enrich_container_info: bool,
    pub enrich_systemd: bool,
    pub enrich_pid: bool,
    pub enrich_process_guid: bool,
    pub enrich_session_guid: bool,
    pub enrich_ppid_verbose: bool,
    pub enrich_spawned_by: bool,
    pub enrich_script: bool,
    pub enrich_uid_groups: bool,
    pub enrich_exe_hash: bool,
    pub enrich_exe_hash_size_limit: u64,
    pub enrich_exe_hash_cache_entries: usize,
    pub enrich_prefix: Option<String>,

    pub proc_label_keys: HashSet<Vec<u8>>,
    pub proc_propagate_labels: HashSet<Vec<u8>>,

    pub translate_universal: bool,
    pub translate_userdb: bool,
    pub drop_translated: bool,

    pub label_exe: Option<LabelMatcher>,
    pub unlabel_exe: Option<LabelMatcher>,
    pub label_argv: Option<LabelMatcher>,
    pub unlabel_argv: Option<LabelMatcher>,
    pub label_argv_bytes: usize,
    pub label_argv_count: usize,
    pub label_script: Option<LabelMatcher>,
    pub unlabel_script: Option<LabelMatcher>,

    pub filter_keys: HashSet<Vec<u8>>,
    pub filter_labels: HashSet<Vec<u8>>,
    pub filter_null_keys: bool,
    pub filter_sockaddr: Vec<SocketAddrMatcher>,
    pub filter_raw_lines: regex::bytes::RegexSet,
    pub filter_first_per_process: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            execve_argv_list: true,
            execve_argv_string: false,
            env_matcher: None,
            execve_argv_limit_bytes: None,
            enrich_container: false,
            enrich_container_info: false,
            enrich_systemd: false,
            enrich_pid: true,
            enrich_process_guid: false,
            enrich_session_guid: false,
            enrich_ppid_verbose: false,
            enrich_spawned_by: true,
            enrich_script: true,
            enrich_uid_groups: true,
            enrich_exe_hash: false,
            enrich_exe_hash_size_limit: 10_000_000,
            enrich_exe_hash_cache_entries: 1024,
            enrich_prefix: None,
            proc_label_keys: HashSet::new(),
            proc_propagate_labels: HashSet::new(),
            translate_universal: false,
            translate_userdb: false,
            drop_translated: false,
            label_exe: None,
            unlabel_exe: None,
            label_argv: None,
            unlabel_argv: None,
            label_argv_bytes: 4096,
            label_argv_count: 32,
            label_script: None,
            unlabel_script: None,
            filter_keys: HashSet::new(),
            filter_labels: HashSet::new(),
            filter_null_keys: false,
            filter_sockaddr: vec![],
            filter_raw_lines: regex::bytes::RegexSet::empty(),
            filter_first_per_process: false,
        }
    }
}

#[derive(Debug, Error)]
pub enum CoalesceError {
    #[error("{0}")]
    Parse(ParseError),
    #[error("duplicate event id {0}")]
    DuplicateEvent(EventID),
    #[error("Event id {0} for EOE marker not found")]
    SpuriousEOE(EventID),
}

#[derive(Default, Clone, Serialize, Deserialize)]
pub struct State<'ev> {
    /// Events that are being collected/processed
    pub inflight: BTreeMap<EventKey, Event<'ev>>,
    /// Event IDs that have been recently processed
    pub done: HashSet<EventKey>,
    /// Process table built from observing process-related events
    pub processes: ProcTable,
    /// Creadential cache
    userdb: UserDB,
}

/// LRU cache for exe hashes, keyed by (dev, inode, mtime_nsec)
struct ExeHashCache {
    max_entries: usize,
    entries: indexmap::IndexMap<(u64, u64, i64), [u8; 32]>,
}

impl ExeHashCache {
    fn new(max_entries: usize) -> Self {
        ExeHashCache {
            max_entries,
            entries: indexmap::IndexMap::new(),
        }
    }

    fn get(&mut self, key: &(u64, u64, i64)) -> Option<[u8; 32]> {
        let idx = self.entries.get_index_of(key)?;
        let (k, v) = self.entries.shift_remove_index(idx).unwrap();
        let hash = v;
        self.entries.insert(k, v);
        Some(hash)
    }

    fn insert(&mut self, key: (u64, u64, i64), hash: [u8; 32]) {
        if self.max_entries == 0 {
            return;
        }
        if self.entries.len() >= self.max_entries {
            self.entries.shift_remove_index(0);
        }
        self.entries.insert(key, hash);
    }
}

/// Coalesce collects Audit Records from individual lines and assembles them to Events
pub struct Coalesce<'a, 'ev> {
    /// Serializable state
    state: State<'ev>,
    /// Timestamp for next regular cleanup
    next_expire: Option<u64>,
    /// Latest event timestamp processed
    last_ts: Option<u64>,
    /// Output function
    emit_fn: Box<dyn 'a + FnMut(&Event<'ev>)>,
    /// Cache for exe hashes
    exe_hash_cache: Option<ExeHashCache>,
    guid_generator: Option<GuidGenerator>,

    pub settings: Settings,
}

const EXPIRE_PERIOD: u64 = 1_000;
const EXPIRE_INFLIGHT_TIMEOUT: u64 = 5_000;
const EXPIRE_DONE_TIMEOUT: u64 = 120_000;

/// generate translation of SocketAddr enum to a format similar to
/// what auditd log_format=ENRICHED produces
fn add_translated_socketaddr(rv: &mut Body, sa: SocketAddr) {
    let mut m: Vec<(Key, Value)> = Vec::with_capacity(5);
    match sa {
        SocketAddr::Local(sa) => {
            m.push(("saddr_fam".into(), "local".into()));
            m.push(("path".into(), sa.path.into()));
        }
        SocketAddr::Inet(sa) => {
            m.push(("saddr_fam".into(), "inet".into()));
            m.push(("addr".into(), format!("{}", sa.ip()).into()));
            m.push(("port".into(), (sa.port() as i64).into()));
        }
        SocketAddr::AX25(sa) => {
            m.push(("saddr_fam".into(), "ax25".into()));
            m.push(("call".into(), Vec::from(sa.call).into()));
        }
        SocketAddr::ATMPVC(sa) => {
            m.push(("saddr_fam".into(), "atmpvc".into()));
            m.push(("itf".into(), (sa.itf as i64).into()));
            m.push(("vpi".into(), (sa.vpi as i64).into()));
            m.push(("vci".into(), (sa.vci as i64).into()));
        }
        SocketAddr::X25(sa) => {
            m.push(("saddr_fam".into(), "x25".into()));
            m.push(("addr".into(), Vec::from(sa.address).into()));
        }
        SocketAddr::IPX(sa) => {
            m.push(("saddr_fam".into(), "ipx".into()));
            m.push((
                "network".into(),
                Value::Number(Number::Hex(sa.network.into())),
            ));
            m.push((
                "node".into(),
                format!(
                    "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                    sa.node[0], sa.node[1], sa.node[2], sa.node[3], sa.node[4], sa.node[5]
                )
                .into(),
            ));
            m.push(("port".into(), (sa.port as i64).into()));
            m.push(("type".into(), (sa.typ as i64).into()));
        }
        SocketAddr::Inet6(sa) => {
            m.push(("saddr_fam".into(), "inet6".into()));
            m.push(("addr".into(), format!("{}", sa.ip()).into()));
            m.push(("port".into(), (sa.port() as i64).into()));
            m.push(("flowinfo".into(), (sa.flowinfo() as i64).into()));
            m.push(("scope_id".into(), (sa.scope_id() as i64).into()));
        }
        SocketAddr::Netlink(sa) => {
            m.push(("saddr_fam".into(), "netlink".into()));
            m.push(("pid".into(), (sa.pid as i64).into()));
            m.push((
                "groups".into(),
                Value::Number(Number::Hex(sa.groups.into())),
            ));
        }
        SocketAddr::VM(sa) => {
            m.push(("saddr_fam".into(), "vsock".into()));
            m.push(("cid".into(), (sa.cid as i64).into()));
            m.push(("port".into(), (sa.port as i64).into()));
        }
    };
    rv.push(("SADDR".into(), Value::Map(m)));
}

#[derive(Default)]
struct UserGroupIDs {
    uid: Option<u32>, // should not need this
    ids: TinyVec<[(TinyVec<[u8; 8]>, u32); 8]>,
}

impl UserGroupIDs {
    fn push(&mut self, name: &[u8], id: u32) {
        if name == b"uid" {
            self.uid = Some(id);
        } else {
            self.ids.push((name.into(), id));
        }
    }
    fn get_translated<'a>(
        &'a self,
        userdb: &'a mut UserDB,
    ) -> impl Iterator<Item = (&'a [u8], String)> {
        let uid = self.uid.iter().map(|id| (b"uid".as_slice(), *id));
        let ids = self.ids.iter().map(|(name, id)| (name.as_slice(), *id));

        uid.chain(ids).map(move |(name, id)| {
            let translated = if id == 0xffffffff {
                "unset".to_string()
            } else {
                if name.ends_with(b"uid") {
                    userdb.get_user(id)
                } else if name.ends_with(b"gid") {
                    userdb.get_group(id)
                } else {
                    None
                }
                .unwrap_or(format!("unknown({id})"))
            };
            (name, translated)
        })
    }
}

/// Parses the `dev` field of an audit PATH record ("maj:min", hex)
fn parse_audit_dev(s: &[u8]) -> Option<u64> {
    use nix::sys::stat::makedev;
    String::from_utf8_lossy(s)
        .split_once(':')
        .and_then(|(maj, min)| {
            Some(makedev(
                u64::from_str_radix(maj, 16).ok()?,
                u64::from_str_radix(min, 16).ok()?,
            ))
        })
}

/// Returns the (dev, inode) of the file recorded by a PATH record
fn path_record_file_id(path: &Body) -> Option<(u64, u64)> {
    let mut dev = None;
    let mut inode = None;
    for (k, v) in path {
        match (k, v) {
            (k, Value::Str(r, _)) if k == "dev" => dev = parse_audit_dev(r),
            (k, Value::Number(Number::Dec(i))) if k == "inode" => inode = Some(*i as u64),
            _ => {}
        }
    }
    Some((dev?, inode?))
}

/// Opens the executable of `pid` for hashing.
///
/// The live `/proc/<pid>/exe` link is preferred. If the process has
/// already exited, the audit event's exe path is opened through its
/// parent's root. The opened file must match the dev / inode of a
/// PATH record, since the parent may have a different filesystem view.
fn open_exe_for_hash(
    pid: u32,
    ppid: u32,
    exe: &[u8],
    exe_file_ids: &[(u64, u64)],
) -> Option<(File, Metadata)> {
    if let Ok(fd) = procfs::open_pid_exe_meta(pid) {
        let path = procfs::get_pid_exe_link(pid).ok()?;
        if path.as_os_str().as_bytes() != exe {
            return None;
        }
        let meta = fd.metadata().ok()?;
        return Some((fd, meta));
    }
    if ppid == 0 || !exe.starts_with(b"/") || exe_file_ids.is_empty() {
        return None;
    }
    let mut path = format!("/proc/{ppid}/root").into_bytes();
    path.extend_from_slice(exe);
    let fd = File::open(OsStr::from_bytes(&path)).ok()?;
    let meta = fd.metadata().ok()?;
    exe_file_ids
        .contains(&(meta.dev(), meta.ino()))
        .then_some((fd, meta))
}

/// Returns a script name from path if exe's dev / inode don't match
///
/// The executable's device and inode are inspected throguh the
/// /proc/<pid>/root/ symlink. This may fail for
///
/// - very short-lived processes
/// - container setups where the container's filesystem is constructed
///   using fuse-overlayfs (observed with
///   podman+fuse-overlayfs/1.4.0-1 on Debian/buster).
///
/// Some container setups construct filesystem mappings where
/// major(dev) = 0: "Unnamed devices (e.g. non-device mounts)". In
/// this case, no script is returned if exe is found on a device with
/// major(dev) != 0.
///
/// As an extra sanity check, exe is compared with normalized
/// PATH.name. If they are equal, no script is returned.
fn path_script_name(path: &Body, pid: u32, ppid: u32, cwd: &[u8], exe: &[u8]) -> Option<NVec> {
    use nix::sys::stat::major;
    use std::path::{Component, Path, PathBuf};

    let meta = procfs::pid_path_metadata(pid, exe)
        .or_else(|_| procfs::pid_path_metadata(ppid, exe))
        .ok()?;

    let (e_dev, e_inode) = (meta.dev(), meta.ino());

    let mut p_dev: Option<u64> = None;
    let mut p_inode: Option<u64> = None;
    let mut p_name = None;
    for (k, v) in path {
        if k == "item" && *v != Value::Number(Number::Dec(0)) {
            // Can't determine a script if the first PATH record is
            // missing from the audit log.
            break;
        }
        if k == "name" {
            if let Value::Str(r, _) = v {
                if r.is_empty() {
                    p_name = None;
                    continue;
                }
                let mut pb = PathBuf::new();
                let s = Path::new(OsStr::from_bytes(r));
                if !s.is_absolute() {
                    pb.push(OsStr::from_bytes(cwd));
                }
                pb.push(s);
                let mut tpb = PathBuf::new();
                // We can't just use PathBuf::canonicalize here
                // because we don't want symlinks to be rersolved.
                for c in pb.components() {
                    match c {
                        Component::RootDir if tpb.has_root() => {}
                        Component::CurDir => {}
                        Component::ParentDir => {
                            tpb.pop();
                        }
                        _ => tpb.push(c),
                    }
                }
                p_name = Some(NVec::from(tpb.as_os_str().as_bytes()))
            }
        } else if k == "inode" {
            if let Value::Number(Number::Dec(i)) = v {
                p_inode = Some(*i as _);
            }
        } else if k == "dev" {
            if let Value::Str(r, _) = v {
                p_dev = parse_audit_dev(r);
            }
            break;
        }
    }
    match (p_dev, p_inode, p_name) {
        (Some(p_dev), _, _) if major(p_dev) == 0 && major(e_dev) != 0 => None,
        (Some(p_dev), Some(p_inode), _) if (p_dev, p_inode) == (e_dev, e_inode) => None,
        (Some(_), Some(_), Some(p_name)) if p_name != exe => Some(p_name),
        _ => None,
    }
}

impl<'a, 'ev> Coalesce<'a, 'ev> {
    /// Creates a `Coalsesce`. `emit_fn` is the function that takes
    /// completed events.
    pub fn new<F: 'a + FnMut(&Event<'ev>)>(emit_fn: F) -> Self {
        Coalesce {
            state: State::default(),
            next_expire: None,
            last_ts: None,
            emit_fn: Box::new(emit_fn),
            exe_hash_cache: None,
            guid_generator: None,
            // let max = self.settings.enrich_exe_hash_cache_entries;
            settings: Settings::default(),
        }
    }

    pub fn with_settings(mut self, settings: Settings) -> Self {
        self.settings = settings;
        self.guid_generator =
            if self.settings.enrich_process_guid || self.settings.enrich_session_guid {
                match GuidGenerator::from_system() {
                    Ok(generator) => Some(generator),
                    Err(err) => {
                        log::error!("GUID enrichment disabled: {err}");
                        None
                    }
                }
            } else {
                None
            };
        self.exe_hash_cache = Some(ExeHashCache::new(
            self.settings.enrich_exe_hash_cache_entries,
        ));
        self
    }

    /// Apply
    fn label_exe(&self, exe: &[u8], labels: &mut HashSet<Vec<u8>>) {
        if let Some(label_exe) = &self.settings.label_exe {
            for label in label_exe.matches(exe) {
                labels.insert(label.into());
            }
        }
        if let Some(unlabel_exe) = &self.settings.unlabel_exe {
            for label in unlabel_exe.matches(exe) {
                labels.remove(label);
            }
        }
    }

    /// Add labels from `proc` to `labels`, according to
    /// `self.settings.proc_propagate_labels`.
    fn propagate_labels(&self, proc: &Process, labels: &mut HashSet<Vec<u8>>) {
        labels.extend(
            proc.labels
                .intersection(&self.settings.proc_propagate_labels)
                .cloned(),
        );
    }

    /// Apply exe-specific labels to all processes in the process table
    ///
    /// This means applying `self.settings.proc_propagate_labels`,
    /// `self.settings.label_exe`, `self.settings.unlabel_exe`.
    fn label_processes(&mut self) {
        use std::collections::BTreeSet;
        // Create an ordering of processes such that every process
        // precedes all its childen
        let mut unseen: BTreeSet<ProcessKey> = self.state.processes.keys().cloned().collect();
        for pk in &unseen.clone() {
            let mut chain = vec![];
            let mut key = *pk;
            // walk up the tree
            loop {
                chain.push(key);
                unseen.remove(&key);
                match self
                    .state
                    .processes
                    .get_key(&key)
                    .and_then(|proc| proc.parent)
                    .and_then(|pk| unseen.contains(&pk).then_some(pk))
                {
                    Some(k) => key = k,
                    None => break,
                }
            }
            for pk in chain.iter().rev() {
                let Some(proc) = self.state.processes.get_key(pk) else {
                    return;
                };
                // inherit
                let mut labels = proc.labels.clone();

                if let Some(parent) = proc.parent.and_then(|pk| self.state.processes.get_key(&pk)) {
                    self.propagate_labels(parent, &mut labels);
                }

                if let Some(exe) = &proc.exe {
                    self.label_exe(exe, &mut labels);
                }
                self.state.processes.get_key_mut(pk).unwrap().labels = labels;
            }
        }
    }

    pub fn with_state(mut self, state: State<'ev>) -> Self {
        self.state = state;
        self.label_processes();
        self
    }

    pub fn state(&self) -> &State<'_> {
        &self.state
    }

    pub fn initialize(&mut self) -> Result<(), proc::ProcError> {
        if self.settings.translate_userdb {
            self.state.userdb.populate();
        }
        self.state.processes = ProcTable::from_proc(
            self.settings.label_exe.clone(),
            &self.settings.proc_propagate_labels,
        )?;
        self.label_processes();

        Ok(())
    }

    /// Emit events older than `EXPIRE_INFLIGHT_TIMEOUT`
    ///
    /// Called every `EXPIRE_PERIOD` ms and when `flush` is called.
    fn expire_inflight(&mut self, now: u64) {
        let mut events = vec![];
        self.state.inflight.retain(|EventKey(_, id), event| {
            let emit = id.timestamp + EXPIRE_INFLIGHT_TIMEOUT < now;
            emit.then(|| events.push(event.clone()));
            !emit
        });
        events.into_iter().for_each(|event| self.emit_event(event));
    }

    fn expire_done(&mut self, now: u64) {
        self.state
            .done
            .retain(|EventKey(_, id)| id.timestamp + EXPIRE_DONE_TIMEOUT >= now);
    }

    /// Create an enriched pid entry in rv.
    fn add_record_procinfo(&self, rec: &mut Body, name: &[u8], proc: &Process) {
        let mut m: Vec<(Key, Value)> = Vec::with_capacity(4);
        match &proc.key {
            ProcessKey::Event(id) => {
                m.push(("EVENT_ID".into(), format!("{id}").into()));
            }
            ProcessKey::Observed { time, pid: _ } => {
                let (sec, msec) = (time / 1000, time % 1000);
                m.push(("START_TIME".into(), format!("{sec}.{msec:03}").into()));
            }
        }
        if let (true, Some(generator)) = (self.settings.enrich_process_guid, &self.guid_generator) {
            m.push((
                "GUID".into(),
                generator
                    .generate(proc.guid_key.unwrap_or(proc.key))
                    .to_string()
                    .into(),
            ));
        }
        if name == b"pid" {
            if let (true, Some(container_info)) =
                (self.settings.enrich_container, &proc.container_info)
            {
                let id = hex_string(&container_info.id);
                m.push((
                    "container".into(),
                    Value::Map(vec![("id".into(), id.into())]),
                ));
            }
            if let (true, Some(systemd_service)) =
                (self.settings.enrich_systemd, &proc.systemd_service)
            {
                m.push((
                    "systemd_service".into(),
                    Value::List(
                        systemd_service
                            .iter()
                            .map(|v| Value::from(v.as_slice()))
                            .collect(),
                    ),
                ));
            }
        } else if name != b"ppid" || self.settings.enrich_ppid_verbose {
            if let Some(comm) = &proc.comm {
                m.push(("comm".into(), Value::from(comm.as_slice())));
            }
            if let Some(exe) = &proc.exe {
                m.push(("exe".into(), Value::from(exe.as_slice())));
            }
            if proc.ppid != 0 {
                m.push(("ppid".into(), Value::from(proc.ppid as i64)));
            }
        }

        let key = match &self.settings.enrich_prefix {
            Some(s) => Key::Name(NVec::from_iter(s.bytes().chain(name.iter().cloned()))),
            None => Key::NameTranslated(name.into()),
        };
        rec.push((key, Value::Map(m)));
    }

    /// Translates UID, GID and variants, e.g.:
    /// - auid=1000 -> AUID="user"
    /// - ogid=1000 -> OGID="user"
    ///
    /// IDs that can't be resolved are translated into "unknown(n)".
    /// `(uint32)-1` is translated into "unset".
    fn add_record_userdb(&mut self, body: &mut Body, ids: &UserGroupIDs) {
        for (name, translated) in ids.get_translated(&mut self.state.userdb) {
            let key = match &self.settings.enrich_prefix {
                Some(s) => Key::Name(NVec::from_iter(s.bytes().chain((*name).iter().cloned()))),
                None => Key::NameTranslated((*name).into()),
            };
            body.push((key, Value::from(translated.as_bytes())));
        }
    }

    /// Enrich "pid" entries using `ppid`, `exe`, `ID` (generating
    /// event id) from the shadow process table
    fn enrich_pid(&mut self, rv: &mut Body, k: &Key, v: &Value) {
        if !self.settings.enrich_pid {
            return;
        }
        let name = match &k {
            Key::Common(Common::Pid) => &b"pid"[..],
            Key::Common(Common::PPid) => &b"ppid"[..],
            Key::Name(r) if r.ends_with(b"pid") => r.as_ref(),
            _ => return,
        };
        if let Value::Number(Number::Dec(pid)) = v {
            let pid = *pid as u32;
            if let Some(proc) = self.state.processes.get_pid(pid) {
                self.add_record_procinfo(rv, name, proc);
            } else if let Ok(mut proc) = proc::Process::parse_proc(pid) {
                self.label_exe(proc.exe.as_deref().unwrap_or_default(), &mut proc.labels);
                self.state.processes.insert(proc.clone());
                self.add_record_procinfo(rv, name, &proc)
            }
        }
    }

    /// Apply uid, gid, pid enrichment to generic records
    fn enrich_generic(&mut self, body: &mut Body) {
        let mut nrv = Body::default();
        let mut ids = UserGroupIDs::default();
        body.retain(|(k, v)| {
            match (k, v) {
                (Key::NameUID(name), Value::Number(Number::Dec(n)))
                | (Key::NameGID(name), Value::Number(Number::Dec(n))) => {
                    ids.push(name, *n as _);
                    if self.settings.drop_translated {
                        return false;
                    }
                }
                _ => self.enrich_pid(&mut nrv, k, v),
            };
            true
        });
        body.extend(nrv);
        if self.settings.translate_userdb {
            self.add_record_userdb(body, &ids);
        }
    }

    /// Transform PROCTITLE record
    ///
    /// The flat proctitle field is turned into a list.
    fn transform_proctitle(&mut self, rv: &mut Body) {
        let mut argv = vec![];
        rv.retain(|(k, v)| {
            match (k, v) {
                (k, Value::Str(r, _)) if k == "proctitle" => {
                    argv = r
                        .split_str(b"\0")
                        .map(|arg| {
                            // (assumed) safety:
                            // We are adding references to the
                            // same memory regions back to rv.
                            let arg = unsafe {
                                &*std::ptr::slice_from_raw_parts(arg.as_ptr(), arg.len())
                            };
                            Value::Str(arg, Quote::None)
                        })
                        .collect();
                    false
                }
                _ => true,
            }
        });
        if !argv.is_empty() {
            rv.push(("ARGV".into(), Value::List(argv)));
        }
    }

    /// Enrich SOCKADDR record
    ///
    /// This function also determines whether the record should be filtered
    fn enrich_sockaddr(&mut self, rv: &mut Body, is_filtered: &mut bool) {
        let mut nrv = Body::default();
        rv.retain(|(k, v)| match (k, v) {
            (k, Value::Str(vr, _q)) => {
                if k == "saddr" {
                    if let Ok(sa) = SocketAddr::parse(vr) {
                        // There's no need to enrich saddr entries
                        // that will be dropped, but the raw data
                        // should be kept in case filter.filter-action
                        // is set to "log".
                        if *is_filtered {
                            return true;
                        } else if self.settings.filter_sockaddr.iter().any(|f| f.matches(&sa)) {
                            *is_filtered = true;
                            return true;
                        }
                        if self.settings.translate_universal {
                            add_translated_socketaddr(&mut nrv, sa);
                            return false;
                        } else {
                            return true;
                        }
                    }
                } else if k == "SADDR" && self.settings.translate_universal || *is_filtered {
                    // If we do our own enrichment, drop pre-existing
                    // enriched SOCKADDR.saddr enrichment.
                    return false;
                }
                true
            }
            _ => true,
        });
        rv.extend(nrv);
    }

    /// Enrich URINGOP record
    fn enrich_uringop(&mut self, body: &mut Body) {
        let mut nrv = Body::default();

        let mut ids = UserGroupIDs::default();

        body.retain(|(k, v)| {
            match (k, v) {
                (Key::NameUID(name), Value::Number(Number::Dec(n)))
                | (Key::NameGID(name), Value::Number(Number::Dec(n))) => {
                    ids.push(name, *n as _);
                    if self.settings.drop_translated {
                        return false;
                    }
                }
                (Key::Name(name), Value::Number(Number::Dec(op)))
                    if self.settings.translate_universal && k == "uring_op" =>
                {
                    if let Some(Some(op_name)) = URING_OPS.get(*op as usize) {
                        nrv.push((Key::NameTranslated(name.clone()), Value::from(*op_name)));
                    }
                }
                _ => {}
            }
            true
        });

        body.extend(nrv);

        if self.settings.translate_userdb {
            self.add_record_userdb(body, &ids);
        }
    }

    /// Enrich SYSCALL record
    ///
    /// Add ARCH, SYSCALL, PID, PPID, SCRIPT, LABELS if appropriate
    fn enrich_syscall(
        &mut self,
        rv: &mut Body,
        process_key: Option<ProcessKey>,
        script: &Option<NVec>,
        container_info: &mut Option<Body>,
    ) {
        if let (true, Some(script)) = (self.settings.enrich_script, &script) {
            rv.push((
                Key::Literal("SCRIPT"),
                Value::Str(script.as_slice(), Quote::None),
            ));
        }

        if let Some(proc) = process_key.and_then(|k| self.state.processes.get_key(&k)) {
            if let (true, Some(spawner_key)) = (
                self.settings.enrich_spawned_by,
                proc.previous_self.or(proc.parent),
            ) {
                let mut m = Vec::new();
                match spawner_key {
                    ProcessKey::Event(id) => {
                        m.push(("EVENT_ID".into(), format!("{id}").into()));
                    }
                    ProcessKey::Observed { time, pid: _ } => {
                        let (sec, msec) = (time / 1000, time % 1000);
                        m.push(("START_TIME".into(), format!("{sec}.{msec:03}").into()));
                    }
                }
                if let Some(spawner_proc) = self.state.processes.get_key(&spawner_key) {
                    if let (true, Some(generator)) =
                        (self.settings.enrich_process_guid, &self.guid_generator)
                    {
                        m.push((
                            "GUID".into(),
                            generator
                                .generate(spawner_proc.guid_key.unwrap_or(spawner_key))
                                .to_string()
                                .into(),
                        ));
                    }
                    m.push(("pid".into(), Value::from(spawner_proc.pid as i64)));
                    if let Some(comm) = &spawner_proc.comm {
                        m.push(("comm".into(), Value::from(comm.as_slice())));
                    }
                    if let Some(exe) = &spawner_proc.exe {
                        m.push(("exe".into(), Value::from(exe.as_slice())));
                    }
                }
                rv.push((Key::Literal("SPAWNED_BY"), Value::Map(m)));
            }

            if let (true, Some(c)) = (self.settings.enrich_container, &proc.container_info) {
                let mut ci = Body::default();
                ci.push((
                    Key::Literal("ID"),
                    Value::Str(hex_string(&c.id).as_bytes(), Quote::None),
                ));
                *container_info = Some(ci);
            }

            if !proc.labels.is_empty() {
                let labels = proc
                    .labels
                    .iter()
                    .map(|l| Value::Str(l, Quote::None))
                    .collect::<Vec<_>>();
                rv.push((Key::Literal("LABELS"), Value::List(labels)));
            }
        }
    }

    fn transform_execve(&mut self, rv: &mut Body, process_key: Option<ProcessKey>) {
        let mut argv: Vec<Value> = Vec::with_capacity(rv.len() - 1);
        rv.retain(|(k, v)| {
            match k {
                Key::ArgLen(_) => false,
                Key::Arg(i, None) => {
                    let idx = *i as usize;
                    if argv.len() <= idx {
                        argv.resize(idx + 1, Value::Empty);
                    };
                    argv[idx] = v.clone();
                    false
                }
                Key::Arg(i, Some(f)) => {
                    let idx = *i as usize;
                    if argv.len() <= idx {
                        argv.resize(idx + 1, Value::Empty);
                        argv[idx] = Value::Segments(Vec::new());
                    }
                    if let Some(Value::Segments(vs)) = argv.get_mut(idx) {
                        let frag = *f as usize;
                        let r = match v {
                            Value::Str(r, _) => r,
                            _ => todo!(),
                        };
                        if vs.len() <= frag {
                            vs.resize(frag + 1, &[]);
                            let ptr = std::ptr::slice_from_raw_parts(r.as_ptr(), r.len());
                            // (assumed) safety: vs[frag] is only added back to rv
                            vs[frag] = unsafe { &*ptr };
                        }
                    }
                    false
                }
                _ => true,
            }
        });

        if let Some(process_key) = process_key {
            if self.settings.label_argv_count > 0
                && self.settings.label_argv_bytes > 0
                && (self.settings.label_argv.is_some() || self.settings.unlabel_argv.is_some())
            {
                let mut buf: Vec<u8> = Vec::with_capacity(self.settings.label_argv_bytes);

                for arg in argv.iter().take(self.settings.label_argv_count) {
                    if !buf.is_empty() {
                        buf.push(b' ');
                    }
                    // FIXME TryFrom<&Value> needs to be implemented in linux-audit-parser
                    let b: Vec<u8> = match arg.clone().try_into() {
                        Ok(b) => b,
                        Err(_) => continue,
                    };
                    if buf.len() + b.len() >= self.settings.label_argv_bytes {
                        break;
                    }
                    buf.extend(b);
                }

                if let Some(ref mut proc) = self.state.processes.get_key_mut(&process_key) {
                    if let Some(ref m) = self.settings.label_argv {
                        for label in m.matches(&buf) {
                            proc.labels.insert(label.into());
                        }
                    }

                    if let Some(ref m) = self.settings.unlabel_argv {
                        for label in m.matches(&buf) {
                            proc.labels.remove(label);
                        }
                    }
                }
            }
        }

        // Strip data from the middle of excessively long ARGV
        if let Some(argv_max) = self.settings.execve_argv_limit_bytes {
            let argv_size: usize = argv.iter().map(|v| 1 + v.str_len()).sum();
            if argv_size > argv_max {
                let diff = argv_size - argv_max;
                let skip_range = (argv_size - diff) / 2..(argv_size + diff) / 2;
                argv = {
                    let mut filtered = Vec::new();
                    let mut start = 0;
                    let mut skipped: Option<(usize, usize)> = None;
                    for arg in argv.iter() {
                        let end = start + arg.str_len();
                        if skip_range.contains(&start) || skip_range.contains(&end) {
                            skipped = match skipped {
                                None => Some((1, end - start)),
                                Some((args, bytes)) => Some((args + 1, 1 + bytes + (end - start))),
                            };
                        } else {
                            if let Some((args, bytes)) = skipped {
                                filtered.push(Value::Skipped((args, bytes)));
                                skipped = None;
                            }
                            filtered.push(arg.clone());
                        }
                        start = end + 1;
                    }
                    filtered
                };
            }
        }

        // ARGV
        if self.settings.execve_argv_list {
            rv.push((Key::Literal("ARGV"), Value::List(argv.clone())));
        }
        // ARGV_STR
        if self.settings.execve_argv_string {
            rv.push((
                Key::Literal("ARGV_STR"),
                Value::StringifiedList(argv.clone()),
            ));
        }

        'ENV: {
            let Some(env_matcher) = &self.settings.env_matcher else {
                break 'ENV;
            };
            let Some(proc) = process_key.and_then(|k| self.state.processes.get_key(&k)) else {
                break 'ENV;
            };
            let Ok(block) = procfs::read_environ_block(proc.pid) else {
                break 'ENV;
            };
            let vars = env_matcher.find_in_env_block(&block);
            let env = Value::Map(
                vars.iter()
                    .map(|(k, v)| (Key::Name(NVec::from(*k)), Value::Str(v, Quote::None)))
                    .collect(),
            );
            rv.push((Key::Literal("ENV"), env));
        }
    }

    /// Rewrite event to normal form
    ///
    /// This function
    /// - turns SYSCALL/a* fields into a single an ARGV list
    /// - turns EXECVE/a* and EXECVE/a*[*] fields into an ARGV list
    /// - turns PROCTITLE/proctitle into a (abbreviated) ARGV list
    /// - translates *uid, *gid, syscall, arch, sockaddr if configured to do so.
    /// - enriches PID and container enrichment if configured to do so.
    /// - collects environment variables for EXECVE events
    /// - registers process in shadow process table for EXECVE events
    fn transform_event(&mut self, ev: &mut Event) {
        let mut proc = ev
            .process_key
            .as_ref()
            .and_then(|p| self.state.processes.get_key(p).cloned());

        if let Some(EventValues::Single(rv)) = ev.body.get_mut(&MessageType::EXECVE) {
            self.transform_execve(rv, ev.process_key);
        }

        // Handle script enrichment
        // TODO: Look up process per key.
        let script: Option<NVec> = match (self.settings.enrich_script, &self.settings.label_script)
        {
            (false, None) => None,
            _ => match (&proc, ev.body.get(&MessageType::PATH), ev.is_exec) {
                (Some(proc), Some(EventValues::Multi(paths)), true) => {
                    let mut cwd = &b"/"[..];
                    if let Some(EventValues::Single(r)) = ev.body.get(&MessageType::CWD) {
                        if let Some(Value::Str(rv, _)) = r.get("cwd") {
                            cwd = rv;
                        }
                    };
                    path_script_name(
                        &paths[0],
                        proc.pid,
                        proc.ppid,
                        cwd,
                        &proc.exe.clone().unwrap_or_default(),
                    )
                }
                _ => None,
            },
        };

        if let (Some(ref mut proc), Some(script)) = (&mut proc, &script) {
            if let Some(label_script) = &self.settings.label_script {
                for label in label_script.matches(script.as_ref()) {
                    proc.labels.insert(label.into());
                }
            }
            if let Some(unlabel_script) = &self.settings.unlabel_script {
                for label in unlabel_script.matches(script.as_ref()) {
                    proc.labels.remove(label);
                }
            }
        }

        if let Some(EventValues::Multi(ref mut rvs)) = ev.body.get_mut(&MessageType::SOCKADDR) {
            for rv in rvs {
                self.enrich_sockaddr(rv, &mut ev.is_filtered)
            }
        }

        if ev.is_filtered {
            return;
        }

        if let (true, Some(proc)) = (self.settings.enrich_exe_hash, &proc) {
            let exe_file_ids: Vec<_> = match ev.body.get(&MessageType::PATH) {
                Some(EventValues::Multi(paths)) => {
                    paths.iter().filter_map(path_record_file_id).collect()
                }
                _ => Vec::new(),
            };
            if let (Some(exe), Some(EventValues::Single(rv))) =
                (&proc.exe, ev.body.get_mut(&MessageType::SYSCALL))
            {
                self.enrich_exe_hash(rv, proc.pid, proc.ppid, exe, &exe_file_ids);
            }
        }

        let mut container_info: Option<Body> = None;

        for tv in ev.body.iter_mut() {
            match tv {
                (&MessageType::SYSCALL, EventValues::Single(rv)) => {
                    self.enrich_syscall(rv, ev.process_key, &script, &mut container_info)
                }
                (&MessageType::EXECVE, EventValues::Single(_)) => {}
                (&MessageType::PROCTITLE, EventValues::Single(rv)) => self.transform_proctitle(rv),
                (&MessageType::URINGOP, EventValues::Multi(rvs)) => {
                    rvs.iter_mut().for_each(|rv| self.enrich_uringop(rv))
                }
                (_, EventValues::Single(rv)) => self.enrich_generic(rv),
                (_, EventValues::Multi(rvs)) => {
                    rvs.iter_mut().for_each(|rv| self.enrich_generic(rv))
                }
            }
        }

        if let (true, Some(generator)) = (self.settings.enrich_session_guid, &self.guid_generator) {
            let enrich_session = |body: &mut Body| {
                if let Some(Value::Number(Number::Dec(session))) = body.get("ses") {
                    if let Ok(session) = u32::try_from(*session) {
                        if session != u32::MAX {
                            let key = match &self.settings.enrich_prefix {
                                Some(prefix) => Key::Name(NVec::from_iter(
                                    prefix.bytes().chain(b"ses_guid".iter().copied()),
                                )),
                                None => Key::Literal("SES_GUID"),
                            };
                            body.push((key, generator.session_guid(session).to_string().into()));
                        }
                    }
                }
            };
            for value in ev.body.values_mut() {
                match value {
                    EventValues::Single(body) => enrich_session(body),
                    EventValues::Multi(bodies) => bodies.iter_mut().for_each(&enrich_session),
                }
            }
        }

        if self.settings.enrich_container_info {
            ev.container_info = container_info;
        }
    }

    /// Do bookkeeping on event, transform, emit it via the provided
    /// output function.
    fn emit_event(&mut self, mut ev: Event<'ev>) {
        self.state.done.insert(EventKey(ev.node.clone(), ev.id));

        self.transform_event(&mut ev);
        (self.emit_fn)(&ev)
    }

    /// Early handling of SYSCALL events
    ///
    /// This involves:
    /// - deciding whether the process is known / updating the process table
    ///   - determining a process key for new events
    /// - early handling of process labels based on key, exe
    /// - deciding whether the event should be filtered, avoiding unnecessary
    ///   work for enrichment/transformation
    pub fn handle_syscall(
        &mut self,
        id: EventID,
        body: &mut Body,
        filter_event: &mut bool,
        is_exec: &mut bool,
        process_key: &mut Option<ProcessKey>,
    ) {
        let mut arch: Option<u32> = None;
        let mut syscall: Option<u32> = None;

        let mut pid = 0;
        let mut ppid = 0;

        let mut comm: Option<&[u8]> = None;
        let mut exe: Option<&[u8]> = None;
        let mut key: Option<&[u8]> = None;

        let mut argv = Vec::with_capacity(4);

        let mut ids = UserGroupIDs::default();

        // Filter / collect
        body.retain(|(k, v)| {
            match (k, v) {
                (Key::Arg(_, None), v) => {
                    argv.push(v.clone());
                    return false;
                }
                (Key::ArgLen(_), _) => return false,
                (Key::Common(Common::Arch), Value::Number(Number::Hex(n))) => {
                    arch = Some(*n as u32);
                    return !(self.settings.translate_universal && self.settings.drop_translated);
                }
                (Key::Common(Common::Syscall), Value::Number(Number::Dec(n))) => {
                    syscall = Some(*n as u32);
                    return !(self.settings.translate_universal && self.settings.drop_translated);
                }
                (Key::Common(Common::Pid), Value::Number(Number::Dec(n))) => {
                    pid = *n as u32;
                }
                (Key::Common(Common::PPid), Value::Number(Number::Dec(n))) => {
                    ppid = *n as u32;
                }
                (Key::Common(Common::Comm), Value::Str(s, _)) => comm = Some(*s),
                (Key::Common(Common::Exe), Value::Str(s, _)) => exe = Some(*s),
                (Key::Common(Common::Key), Value::Str(s, _)) => key = Some(*s),
                (Key::NameUID(name), Value::Number(Number::Dec(n)))
                | (Key::NameGID(name), Value::Number(Number::Dec(n))) => {
                    ids.push(name, *n as _);
                    if self.settings.drop_translated {
                        return false;
                    }
                }
                (Key::Name(name), Value::Str(_, _)) => {
                    match name.as_ref() {
                        b"ARCH" | b"SYSCALL" if self.settings.translate_universal => return false,
                        _ => (),
                    };
                }
                _ => {}
            }
            true
        });
        body.push((Key::Literal("ARGV"), Value::List(argv)));

        // Determine syscall.
        let mut arch_name = None;
        let mut syscall_name = None;
        if let (Some(arch), Some(syscall)) = (arch, syscall) {
            arch_name = ARCH_NAMES.get(&arch);
            if let Some(arch_name) = arch_name {
                syscall_name = SYSCALL_NAMES
                    .get(*arch_name)
                    .and_then(|syscall_tbl| syscall_tbl.get(&syscall));
                if let Some(syscall_name) = syscall_name {
                    if syscall_name.starts_with("execve") {
                        *is_exec = true;
                    }
                }
            }
        }

        let mut labels: HashSet<Vec<u8>> = HashSet::default();

        if let Some(key) = key {
            if self.settings.filter_keys.contains(key) {
                *filter_event = true;
            }
            if self.settings.proc_label_keys.contains(key) {
                labels.insert(key.to_vec());
            }
        } else if self.settings.filter_null_keys {
            *filter_event = true;
        }

        // processes from proc table that matches this event
        let mut ppid_proc = self.state.processes.get_pid(ppid).cloned();
        if ppid_proc.is_none() {
            if let Ok(mut proc) = proc::Process::parse_proc(ppid) {
                self.label_exe(proc.exe.as_deref().unwrap_or_default(), &mut proc.labels);
                self.state.processes.insert(proc.clone());
                ppid_proc = Some(proc);
            }
        }

        let ppid_is_init = ppid_proc.as_ref().is_some_and(|p| p.pid == 1 || p.is_init);
        let mut pid_proc = self
            .state
            .processes
            .get_pid(pid)
            .filter(|p| p.ppid == ppid || ppid_is_init)
            .cloned();

        let mut first_per_process = false;

        if let Some(ref mut proc) = pid_proc {
            if !*is_exec && proc.exe.as_deref() == exe && !matches!(proc.key, ProcessKey::Event(_))
            {
                proc.guid_key.get_or_insert(proc.key);
                proc.key = ProcessKey::Event(id);
                self.state.processes.insert(proc.clone());
                first_per_process = true;
            }
        }

        let proc;

        // handle new process: execve call or exe has changed
        if *is_exec
            || pid_proc
                .as_ref()
                .filter(|p| p.exe.as_deref() == exe)
                .is_none()
        {
            let previous_self_proc = pid_proc.as_ref();

            if let Some(ref p) = ppid_proc {
                if !p.is_init {
                    self.propagate_labels(p, &mut labels)
                }
            }
            if *is_exec {
                if let Some(p) = previous_self_proc {
                    self.propagate_labels(p, &mut labels);
                }
            }
            if let Some(exe) = exe {
                self.label_exe(exe, &mut labels)
            }

            let mut container_info = None;
            let mut systemd_service = None;

            if self.settings.enrich_container || self.settings.enrich_systemd {
                let cgroup = procfs::parse_proc_pid_cgroup(pid).ok().flatten();
                if self.settings.enrich_container {
                    container_info = match cgroup {
                        Some(ref path) => {
                            proc::try_extract_container_id(path).map(|id| ContainerInfo { id })
                        }
                        _ => ppid_proc.as_ref().and_then(|p| p.container_info.clone()),
                    };
                }
                if self.settings.enrich_systemd {
                    systemd_service = match cgroup {
                        Some(ref path) => proc::try_extract_systemd_service(path),
                        _ => ppid_proc.as_ref().and_then(|p| p.systemd_service.clone()),
                    };
                }
            }

            let is_init = procfs::is_pid1(pid);

            first_per_process = true;
            proc = Process {
                key: ProcessKey::Event(id),
                guid_key: None,
                parent: ppid_proc.as_ref().map(|p| p.key),
                previous_self: previous_self_proc.map(|p| p.key),
                pid,
                is_init,
                ppid,
                labels,
                exe: exe.map(Vec::from),
                comm: comm.map(Vec::from),
                container_info,
                systemd_service,
            };
            self.state.processes.insert(proc.clone());
        } else {
            proc = pid_proc.unwrap();
        }

        *process_key = Some(proc.key);

        *filter_event |= proc
            .labels
            .intersection(&self.settings.filter_labels)
            .next()
            .is_some();
        *filter_event &= !first_per_process || self.settings.filter_first_per_process;

        // No point in adding translations / enrichments to record if
        // we are going to filter anyway.
        if *filter_event {
            return;
        }

        if let (Some(arch_name), true) = (arch_name, self.settings.translate_universal) {
            let key = match &self.settings.enrich_prefix {
                Some(s) => Key::Name(NVec::from_iter(s.bytes().chain(b"arch".iter().cloned()))),
                None => Key::Literal("ARCH"),
            };
            body.push((key, Value::Literal(arch_name)));
        }
        if let (Some(syscall_name), true) = (syscall_name, self.settings.translate_universal) {
            let key = match &self.settings.enrich_prefix {
                Some(s) => Key::Name(NVec::from_iter(s.bytes().chain(b"syscall".iter().cloned()))),
                None => Key::Literal("SYSCALL"),
            };
            body.push((key, Value::Literal(syscall_name)));
        }

        if self.settings.enrich_pid {
            self.add_record_procinfo(body, b"pid", &proc);
            if let Some(parent_process) = proc
                .parent
                .and_then(|key| self.state.processes.get_key(&key))
            {
                self.add_record_procinfo(body, b"ppid", parent_process);
            }
        }

        if self.settings.translate_userdb {
            self.add_record_userdb(body, &ids);
        }

        if self.settings.enrich_uid_groups {
            if let Some(names) = ids
                .uid
                .and_then(|uid| self.state.userdb.get_user_groups(uid))
            {
                body.push((
                    Key::Literal("UID_GROUPS"),
                    Value::List(names.iter().map(|n| Value::from(n.as_bytes())).collect()),
                ));
            }
        }
    }

    fn enrich_exe_hash(
        &mut self,
        rv: &mut Body,
        pid: u32,
        ppid: u32,
        exe: &[u8],
        exe_file_ids: &[(u64, u64)],
    ) {
        let Some(ref mut cache) = self.exe_hash_cache else {
            return;
        };
        let Some((fd, meta)) = open_exe_for_hash(pid, ppid, exe, exe_file_ids) else {
            return;
        };
        if meta.len() > self.settings.enrich_exe_hash_size_limit {
            return;
        }

        let cache_key = (meta.dev(), meta.ino(), meta.mtime_nsec());
        let hash = match cache.get(&cache_key) {
            Some(h) => h,
            None => {
                let mut hasher = Sha256Writer::default();
                // Ensure that we don't "accidentally" read more than
                // the configured limit allows.
                let mut limited_fd = fd.take(meta.len());
                let Ok(_) = std::io::copy(&mut limited_fd, &mut hasher) else {
                    return;
                };
                let h = hasher.finalize();
                cache.insert(cache_key, h);
                h
            }
        };
        rv.push((Key::Literal("EXE_HASH"), hex_string(&hash).into()));
    }

    /// Ingest a log line and add it to the coalesce object.
    ///
    /// Simple one-liner events are emitted immediately.
    ///
    /// For complex multi-line events (SYSCALL + additional
    /// information), corresponding records are collected. The entire
    /// event is emitted only when an EOE ("end of event") line for
    /// the event is encountered.
    pub fn process_line(&mut self, line: &[u8]) -> Result<(), CoalesceError> {
        let mut do_filter = self.settings.filter_raw_lines.is_match(line);

        let skip_enriched = self.settings.translate_universal && self.settings.translate_userdb;
        let mut msg = parse(line, skip_enriched).map_err(CoalesceError::Parse)?;
        let event_key = EventKey(msg.node.clone(), msg.id);

        if self.last_ts.unwrap_or_default() < msg.id.timestamp {
            self.last_ts = Some(msg.id.timestamp);
        }

        // clean out state every EXPIRE_PERIOD
        match self.next_expire {
            Some(t) if t < msg.id.timestamp => {
                self.expire_inflight(msg.id.timestamp);
                self.expire_done(msg.id.timestamp);
                self.state.processes.expire();
                self.next_expire = Some(msg.id.timestamp + EXPIRE_PERIOD)
            }
            None => self.next_expire = Some(msg.id.timestamp + EXPIRE_PERIOD),
            _ => (),
        };

        let mut is_exec = false;
        let mut process_key = None;
        if msg.ty == MessageType::SYSCALL {
            self.handle_syscall(
                msg.id,
                &mut msg.body,
                &mut do_filter,
                &mut is_exec,
                &mut process_key,
            );
        }

        if msg.ty == MessageType::EOE {
            if self.state.done.contains(&event_key) {
                return Err(CoalesceError::DuplicateEvent(msg.id));
            }
            let ev = self
                .state
                .inflight
                .remove(&event_key)
                .ok_or(CoalesceError::SpuriousEOE(msg.id))?;
            self.emit_event(ev);
        } else if msg.ty.is_multipart() {
            // kernel-level messages
            if !self.state.inflight.contains_key(&event_key) {
                self.state
                    .inflight
                    .insert(event_key.clone(), Event::new(msg.node, msg.id));
            }
            let ev = self.state.inflight.get_mut(&event_key).unwrap();
            ev.is_filtered |= do_filter;
            ev.is_exec |= is_exec;
            if process_key.is_some() {
                ev.process_key = process_key;
            }

            match ev.body.get_mut(&msg.ty) {
                Some(EventValues::Single(v)) => v.extend(msg.body),
                Some(EventValues::Multi(v)) => v.push(msg.body),
                None => match msg.ty {
                    MessageType::SYSCALL => {
                        ev.body.insert(msg.ty, EventValues::Single(msg.body));
                    }
                    MessageType::EXECVE | MessageType::PROCTITLE | MessageType::CWD => {
                        ev.body.insert(msg.ty, EventValues::Single(msg.body));
                    }
                    _ => {
                        ev.body.insert(msg.ty, EventValues::Multi(vec![msg.body]));
                    }
                },
            };
        } else {
            // user-space messages
            if self.state.done.contains(&event_key) {
                return Err(CoalesceError::DuplicateEvent(msg.id));
            }
            let mut ev = Event::new(msg.node, msg.id);
            ev.is_filtered |= do_filter;
            ev.body.insert(msg.ty, EventValues::Single(msg.body));
            self.emit_event(ev);
        }
        Ok(())
    }

    /// Flush in-flight event data and list of recently processed
    /// event IDs.
    pub fn flush(&mut self) {
        if let Some(last_ts) = self.last_ts {
            self.expire_inflight(last_ts);
            self.expire_done(last_ts);
            self.next_expire = Some(last_ts + EXPIRE_PERIOD);
        }
    }

    /// Flush all event data, including all partial events.
    pub fn flush_all(&mut self) {
        self.expire_inflight(u64::MAX);
        self.state.done.clear();
        self.next_expire = None;
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use std::cell::RefCell;
    use std::error::Error;
    use std::io::{BufRead, BufReader};
    use std::rc::Rc;

    fn event_to_json(e: &Event) -> String {
        let mut out = vec![];
        crate::json::to_writer(&mut out, e).unwrap();
        String::from_utf8_lossy(&out).to_string()
    }

    fn find_event<'a>(events: &'a [Event], id: &str) -> Option<Event<'a>> {
        events.iter().find(|e| &e.id == id).cloned()
    }

    fn strip_enriched<T>(text: T) -> Vec<u8>
    where
        T: AsRef<[u8]>,
    {
        let mut out = vec![];
        for line in BufReader::new(text.as_ref()).lines() {
            let line = line.unwrap().clone();
            if let Some((raw, _enriched)) = line.split_once("\x1d") {
                out.extend(raw.as_bytes());
            } else {
                out.extend(line.as_bytes());
            }
            out.push(b'\n');
        }
        out
    }

    fn process_record<T>(c: &mut Coalesce, text: T) -> Result<(), Box<dyn Error>>
    where
        T: AsRef<[u8]>,
    {
        for line in BufReader::new(text.as_ref())
            .lines()
            .filter(|line| match line {
                Ok(l) if l.is_empty() => false,
                Ok(l) if l.starts_with("#") => false,
                _ => true,
            })
        {
            let mut line = line.unwrap().clone();
            line.push('\n');
            c.process_line(line.as_bytes())?;
        }
        Ok(())
    }

    #[test]
    fn process_guid_correlates_parent_exec_and_restart() -> Result<(), Box<dyn Error>> {
        let parent_key = ProcessKey::Event(EventID {
            timestamp: 1_699_999_999_000,
            sequence: 10,
        });
        let parent = Process {
            key: parent_key,
            pid: 7001,
            ppid: 1,
            exe: Some(b"/bin/parent".to_vec()),
            ..Default::default()
        };
        let settings = Settings {
            enrich_script: false,
            enrich_uid_groups: false,
            enrich_process_guid: true,
            ..Settings::default()
        };
        let generator = GuidGenerator::for_test();
        let parent_guid = generator.generate(parent_key).to_string();
        let events: Rc<RefCell<Vec<Event>>> = Rc::new(RefCell::new(vec![]));
        let mut c = Coalesce::new(mk_emit_vec(&events));
        c.settings = settings.clone();
        c.guid_generator = Some(generator);
        c.state.processes.insert(parent);

        let record = |id: &str, syscall: u32| {
            format!(
                "type=SYSCALL msg=audit({id}): arch=c000003e syscall={syscall} success=yes exit=0 a0=0 a1=0 a2=0 a3=0 items=0 ppid=7001 pid=7002 comm=\"child\" exe=\"/bin/child\" key=(null)\n\
                 type=EOE msg=audit({id}):\n"
            )
        };
        process_record(&mut c, record("1700000000.001:11", 59))?;
        let first: serde_json::Value =
            serde_json::from_str(&event_to_json(events.borrow().last().expect("first event")))?;
        let first_guid = first["SYSCALL"]["PID"]["GUID"].as_str().unwrap().to_owned();
        assert_eq!(first["SYSCALL"]["PPID"]["GUID"], parent_guid);
        assert_eq!(first["SYSCALL"]["SPAWNED_BY"]["GUID"], parent_guid);

        let mut saved = Vec::new();
        crate::json::to_writer(&mut saved, c.state())?;
        drop(c);
        let mut restarted = Coalesce::new(mk_emit_vec(&events))
            .with_state(crate::json::from_reader(std::io::Cursor::new(saved))?);
        restarted.settings = settings;
        restarted.guid_generator = Some(GuidGenerator::for_test());
        process_record(&mut restarted, record("1700000000.002:12", 1))?;
        let second: serde_json::Value = serde_json::from_str(&event_to_json(
            events.borrow().last().expect("second event"),
        ))?;
        assert_eq!(second["SYSCALL"]["PID"]["GUID"], first_guid);
        assert_eq!(second["SYSCALL"]["PPID"]["GUID"], parent_guid);

        process_record(&mut restarted, record("1700000000.003:13", 59))?;
        let third: serde_json::Value =
            serde_json::from_str(&event_to_json(events.borrow().last().expect("third event")))?;
        assert_ne!(third["SYSCALL"]["PID"]["GUID"], first_guid);
        assert_eq!(third["SYSCALL"]["PPID"]["GUID"], parent_guid);
        assert_eq!(third["SYSCALL"]["SPAWNED_BY"]["GUID"], first_guid);
        Ok(())
    }

    #[test]
    fn observed_process_guid_survives_first_event() -> Result<(), Box<dyn Error>> {
        let events: Rc<RefCell<Vec<Event>>> = Rc::new(RefCell::new(vec![]));
        let mut c = Coalesce::new(mk_emit_vec(&events));
        c.settings.enrich_process_guid = true;
        c.settings.enrich_script = false;
        c.settings.enrich_uid_groups = false;
        c.guid_generator = Some(GuidGenerator::for_test());
        let observed_key = ProcessKey::Observed {
            time: 1_699_999_999_000,
            pid: 7701,
        };
        c.state.processes.insert(Process {
            key: observed_key,
            pid: 7701,
            ppid: 1,
            exe: Some(b"/bin/parent".to_vec()),
            ..Default::default()
        });
        let record = |id: &str, pid: u32, ppid: u32, syscall: u32, exe: &str| {
            format!(
                "type=SYSCALL msg=audit({id}): arch=c000003e syscall={syscall} success=yes exit=0 a0=0 a1=0 a2=0 a3=0 items=0 ppid={ppid} pid={pid} comm=\"test\" exe=\"{exe}\" key=(null)\n\
                 type=EOE msg=audit({id}):\n"
            )
        };
        process_record(
            &mut c,
            record("1700000000.001:11", 7702, 7701, 1, "/bin/child"),
        )?;
        let child: serde_json::Value =
            serde_json::from_str(&event_to_json(events.borrow().last().unwrap()))?;
        let parent_guid = child["SYSCALL"]["PPID"]["GUID"]
            .as_str()
            .unwrap()
            .to_owned();

        process_record(
            &mut c,
            record("1700000000.002:12", 7701, 1, 1, "/bin/parent"),
        )?;
        let parent: serde_json::Value =
            serde_json::from_str(&event_to_json(events.borrow().last().unwrap()))?;
        assert_eq!(parent["SYSCALL"]["PID"]["GUID"], parent_guid);

        let mut saved = Vec::new();
        crate::json::to_writer(&mut saved, c.state())?;
        drop(c);
        let mut c = Coalesce::new(mk_emit_vec(&events))
            .with_state(crate::json::from_reader(std::io::Cursor::new(saved))?);
        c.settings.enrich_process_guid = true;
        c.settings.enrich_script = false;
        c.settings.enrich_uid_groups = false;
        c.guid_generator = Some(GuidGenerator::for_test());

        process_record(&mut c, record("1700000000.003:13", 7701, 1, 59, "/bin/new"))?;
        let exec: serde_json::Value =
            serde_json::from_str(&event_to_json(events.borrow().last().unwrap()))?;
        assert_ne!(exec["SYSCALL"]["PID"]["GUID"], parent_guid);
        assert_eq!(exec["SYSCALL"]["SPAWNED_BY"]["GUID"], parent_guid);
        Ok(())
    }

    #[test]
    fn observed_process_first_event_exec_spawner_guid() -> Result<(), Box<dyn Error>> {
        let events: Rc<RefCell<Vec<Event>>> = Rc::new(RefCell::new(vec![]));
        let mut c = Coalesce::new(mk_emit_vec(&events));
        c.settings.enrich_process_guid = true;
        c.settings.enrich_script = false;
        c.settings.enrich_uid_groups = false;
        c.guid_generator = Some(GuidGenerator::for_test());
        let key = ProcessKey::Observed {
            time: 1_699_999_999_000,
            pid: 7801,
        };
        c.state.processes.insert(Process {
            key,
            pid: 7801,
            ppid: 1,
            exe: Some(b"/bin/old".to_vec()),
            ..Default::default()
        });
        process_record(&mut c, br#"type=SYSCALL msg=audit(1700000000.001:11): arch=c000003e syscall=59 success=yes exit=0 a0=0 a1=0 a2=0 a3=0 items=0 ppid=1 pid=7801 comm="test" exe="/bin/new" key=(null)
type=EOE msg=audit(1700000000.001:11):
"#)?;
        let event: serde_json::Value =
            serde_json::from_str(&event_to_json(events.borrow().last().unwrap()))?;
        let previous = GuidGenerator::for_test().generate(key).to_string();
        assert_eq!(event["SYSCALL"]["SPAWNED_BY"]["GUID"], previous);
        assert_ne!(event["SYSCALL"]["PID"]["GUID"], previous);
        Ok(())
    }

    #[test]
    fn audit_session_guid_enrichment() -> Result<(), Box<dyn Error>> {
        let events: Rc<RefCell<Vec<Event>>> = Rc::new(RefCell::new(vec![]));
        let mut c = Coalesce::new(mk_emit_vec(&events));
        c.settings.enrich_session_guid = true;
        c.guid_generator = Some(GuidGenerator::for_test());
        process_record(&mut c, include_bytes!("testdata/record-login.txt"))?;
        let event: serde_json::Value =
            serde_json::from_str(&event_to_json(events.borrow().last().unwrap()))?;
        let expected = GuidGenerator::for_test().session_guid(325).to_string();
        assert_eq!(event["LOGIN"][0]["SES_GUID"], expected);
        assert_eq!(event["SYSCALL"]["SES_GUID"], expected);
        assert!(event["SYSCALL"]["PID"]["GUID"].is_null());

        c.settings.enrich_prefix = Some("enriched_".to_string());
        process_record(&mut c, include_bytes!("testdata/line-user-acct.txt"))?;
        let event: serde_json::Value =
            serde_json::from_str(&event_to_json(events.borrow().last().unwrap()))?;
        assert_eq!(
            event["USER_ACCT"]["enriched_ses_guid"],
            GuidGenerator::for_test().session_guid(1).to_string()
        );
        assert!(event["USER_ACCT"]["SES_GUID"].is_null());

        c.settings.enrich_prefix = None;
        process_record(&mut c, include_bytes!("testdata/record-adjntpval.txt"))?;
        let event: serde_json::Value =
            serde_json::from_str(&event_to_json(events.borrow().last().unwrap()))?;
        assert!(event["SYSCALL"]["SES_GUID"].is_null());
        Ok(())
    }

    #[test]
    fn coalesce() -> Result<(), Box<dyn Error>> {
        let ec: Rc<RefCell<Vec<Event>>> = Rc::new(RefCell::new(Vec::new()));
        let mut c = Coalesce::new(mk_emit_vec(&ec));

        process_record(&mut c, include_bytes!("testdata/line-user-acct.txt"))?;
        assert_eq!(
            ec.borrow().last().unwrap().id,
            EventID {
                timestamp: 1615113648981,
                sequence: 15220
            }
        );

        if process_record(&mut c, include_bytes!("testdata/line-user-acct.txt")).is_ok() {
            panic!("failed to detect duplicate entries");
        };

        process_record(&mut c, include_bytes!("testdata/record-execve.txt"))?;
        assert_eq!(
            ec.borrow().last().unwrap().id,
            EventID {
                timestamp: 1615114232375,
                sequence: 15558
            }
        );

        process_record(&mut c, include_bytes!("testdata/record-execve-long.txt"))?;
        assert_eq!(
            ec.borrow().last().unwrap().id,
            EventID {
                timestamp: 1615150974493,
                sequence: 21028
            }
        );

        process_record(
            &mut c,
            include_bytes!("testdata/record-anom-promiscuous.txt"),
        )?;
        let output = event_to_json(ec.borrow().last().unwrap());
        assert!(
            output.contains(r#""saddr":"%10%00%00%00%00%00%00%00%00%00%00%00""#),
            "SOCKADDR.saddr blob is encoded correctly"
        );

        // recordds do not begin with SYSCALL.
        process_record(&mut c, include_bytes!("testdata/record-login.txt"))?;
        process_record(&mut c, include_bytes!("testdata/record-adjntpval.txt"))?;
        process_record(&mut c, include_bytes!("testdata/record-avc-apparmor.txt"))?;

        let mut c = Coalesce::new(mk_emit_vec(&ec));
        c.settings.translate_userdb = true;
        c.settings.drop_translated = true;
        process_record(
            &mut c,
            strip_enriched(include_bytes!("testdata/record-execve.txt")),
        )?;
        let gid0name = nix::unistd::Group::from_gid(0.into())
            .unwrap()
            .unwrap()
            .name;
        let output = event_to_json(ec.borrow().last().unwrap());
        println!("{output}");
        assert!(
            output.contains(r#""UID":"root","#),
            "output contains translated UID"
        );
        assert!(
            output.contains(&format!(r#""EGID":"{gid0name}","#)),
            "output contains translated EGID"
        );
        assert!(
            !output.contains(r#""uid":0,"#),
            "output does not contain raw uid"
        );
        assert!(
            !output.contains(r#""egid":0,"#),
            "output does not contain raw egid"
        );
        assert!(
            output.contains(r#"NODE":"work","#),
            "node name is encoded correctly."
        );

        Ok(())
    }

    #[test]
    fn duplicate_uids() {
        let ec = Rc::new(RefCell::new(None));

        let mut c = Coalesce::new(mk_emit(&ec));
        c.settings.enrich_uid_groups = false;
        c.settings.enrich_pid = false;
        c.settings.translate_userdb = true;
        c.settings.translate_universal = true;
        process_record(&mut c, include_bytes!("testdata/record-login.txt")).unwrap();
        if let EventValues::Multi(records) =
            &ec.borrow().as_ref().unwrap().body[&MessageType::LOGIN]
        {
            // Check for: pid uid subj old-auid auid tty old-ses ses res UID OLD-AUID AUID
            let l = records[0].len();
            assert!(
                l == 12,
                "expected 12 fields, got {l}: {:?}",
                records[0].clone().into_iter().collect::<Vec<_>>()
            );
        } else {
            panic!("expected EventValues::Multi");
        };
    }

    #[test]
    fn keep_enriched_syscalls() {
        let ec = Rc::new(RefCell::new(None));

        let mut c = Coalesce::new(mk_emit(&ec));
        process_record(&mut c, include_bytes!("testdata/record-execve.txt")).unwrap();
        assert!(event_to_json(ec.borrow().as_ref().unwrap()).contains(r#""ARCH":"x86_64""#));
        assert!(event_to_json(ec.borrow().as_ref().unwrap()).contains(r#""SYSCALL":"execve""#));
    }

    #[test]
    fn translate_uids() {
        let ec = Rc::new(RefCell::new(None));

        let gid0name = nix::unistd::Group::from_gid(0.into())
            .unwrap()
            .unwrap()
            .name;

        let mut c = Coalesce::new(|e: &Event| *ec.borrow_mut() = Some(e.clone()));
        c.settings.translate_userdb = true;
        c.settings.translate_universal = true;
        process_record(
            &mut c,
            strip_enriched(include_bytes!("testdata/record-login.txt")),
        )
        .unwrap();

        if let EventValues::Single(record) =
            &ec.borrow().as_ref().unwrap().body[&MessageType::SYSCALL]
        {
            let mut uids = 0;
            let mut gids = 0;
            for (k, v) in record {
                if k.to_string().ends_with("UID") {
                    uids += 1;
                    assert!(v == "root", "Got {k}={v:?}, expected root");
                }
                if k.to_string().ends_with("GID") {
                    gids += 1;
                    assert!(v == gid0name.as_str(), "Got {k}={v:?}, expected root");
                }
            }
            assert!(
                uids == 5 && gids == 4,
                "Got {uids} uids/{gids} gids, expected 5/4",
            );
        }

        if let EventValues::Multi(records) =
            &ec.borrow().as_ref().unwrap().body[&MessageType::LOGIN]
        {
            let mut uid = false;
            let mut old_auid = false;
            let mut auid = false;
            // UID="root" OLD-AUID="unset" AUID="root"
            for (k, v) in &records[0] {
                if k == "UID" && v == "root" {
                    uid = true;
                }
                if k == "OLD-AUID" && v == "unset" {
                    old_auid = true;
                }
                if k == "AUID" && v == "root" {
                    auid = true;
                }
            }
            assert!(
                uid,
                "missing UID: {:?}",
                records[0].clone().into_iter().collect::<Vec<_>>()
            );
            assert!(
                old_auid,
                "missing OLD-AUID: {:?}",
                records[0].clone().into_iter().collect::<Vec<_>>()
            );
            assert!(
                auid,
                "missing AUID: {:?}",
                records[0].clone().into_iter().collect::<Vec<_>>()
            );
        } else {
            panic!("expected EventValues::Multi");
        };
    }

    #[test]
    fn translate_userdb_execve() {
        let ec = Rc::new(RefCell::new(None));

        let gid0name = nix::unistd::Group::from_gid(0.into())
            .unwrap()
            .unwrap()
            .name;

        let mut c = Coalesce::new(|e: &Event| *ec.borrow_mut() = Some(e.clone()));
        c.settings.translate_userdb = true;
        c.settings.translate_universal = true;

        process_record(
            &mut c,
            strip_enriched(include_bytes!("testdata/record-execve.txt")),
        )
        .unwrap();

        let j = event_to_json(ec.borrow().as_ref().unwrap());
        println!("{j}");
        assert!(j.contains(r#""OUID":"root""#));
        assert!(j.contains(&format!(r#""OGID":"{gid0name}""#)));
    }

    #[test]
    fn translate_userdb_ptrace() {
        let ec = Rc::new(RefCell::new(None));

        let mut c = Coalesce::new(|e: &Event| *ec.borrow_mut() = Some(e.clone()));
        c.settings.translate_userdb = true;
        c.settings.translate_universal = true;

        process_record(
            &mut c,
            strip_enriched(include_bytes!("testdata/record-ptrace.txt")),
        )
        .unwrap();

        let j = event_to_json(ec.borrow().as_ref().unwrap());
        println!("{j}");
        for u in &[
            "AUID", "UID", "UID", "EUID", "SUID", "FSUID", "EUID", "SUID", "FSUID", "OAUID", "OUID",
        ] {
            assert!(
                j.contains(&format!(r#""{u}":"root"#)),
                "record does not contain {u}"
            );
        }
    }

    #[test]
    fn enrich_uid_groups() {
        let ec: Rc<RefCell<Option<Event>>> = Rc::new(RefCell::new(None));

        let mut c = Coalesce::new(mk_emit(&ec));
        c.settings.translate_userdb = false;
        c.settings.enrich_uid_groups = true;

        process_record(&mut c, include_bytes!("testdata/record-execve.txt")).unwrap();

        assert!(
            event_to_json(ec.borrow().as_ref().unwrap()).contains(r#""UID_GROUPS":["#),
            "enrich.uid_groups is performed regardless of translate.userdb"
        );
    }

    #[test]
    fn enrich_uringop() {
        let ec: Rc<RefCell<Option<Event>>> = Rc::new(RefCell::new(None));

        let mut c = Coalesce::new(mk_emit(&ec));
        c.settings.translate_userdb = true;
        c.settings.translate_universal = true;

        process_record(&mut c, include_bytes!("testdata/record-uringop.txt")).unwrap();

        let output = event_to_json(ec.borrow().as_ref().unwrap());
        println!("{output}");

        assert!(
            output.contains(r#""URING_OP":"openat""#),
            "uring operations should be translated."
        );
        assert!(
            output.contains(r#""UID":"root""#)
                && output.contains(r#""GID":"root""#)
                && output.contains(r#""EUID":"root""#)
                && output.contains(r#""SUID":"root""#)
                && output.contains(r#""FSUID":"root""#)
                && output.contains(r#""EGID":"root""#)
                && output.contains(r#""SGID":"root""#)
                && output.contains(r#""FSGID":"root""#),
            "*uid, *gid should be translated"
        );

        // todo: pid, ppid
    }

    #[test]
    fn key_label() -> Result<(), Box<dyn Error>> {
        let ec: Rc<RefCell<Option<Event>>> = Rc::new(RefCell::new(None));

        let mut c = Coalesce::new(mk_emit(&ec));
        c.settings
            .proc_label_keys
            .insert(Vec::from(&b"software_mgmt"[..]));
        c.settings
            .proc_propagate_labels
            .insert(Vec::from(&b"software_mgmt"[..]));
        process_record(&mut c, include_bytes!("testdata/tree/00.txt"))?;
        {
            assert!(
                event_to_json(ec.borrow().as_ref().unwrap())
                    .contains(r#""LABELS":["software_mgmt"]"#),
                "process gets 'software_mgmt' label from key"
            );
        }

        process_record(&mut c, include_bytes!("testdata/tree/01.txt"))?;
        {
            assert!(
                event_to_json(ec.borrow().as_ref().unwrap())
                    .contains(r#""LABELS":["software_mgmt"]"#),
                "child process inherits 'software_mgmt' label"
            );
        }

        Ok(())
    }

    #[test]
    fn label_exe() -> Result<(), Box<dyn Error>> {
        let ec: Rc<RefCell<Option<Event>>> = Rc::new(RefCell::new(None));
        let lm = LabelMatcher::new(&[("whoami", "recon")])?;

        let mut c = Coalesce::new(mk_emit(&ec));
        c.settings.label_exe = Some(lm.clone());
        process_record(&mut c, include_bytes!("testdata/record-execve.txt"))?;
        drop(c);
        assert!(event_to_json(ec.borrow().as_ref().unwrap()).contains(r#"LABELS":["recon"]"#));

        let mut c = Coalesce::new(mk_emit(&ec));
        c.settings.label_exe = Some(lm);
        process_record(
            &mut c,
            strip_enriched(include_bytes!("testdata/record-execve.txt")),
        )?;
        drop(c);
        assert!(event_to_json(ec.borrow().as_ref().unwrap()).contains(r#"LABELS":["recon"]"#));

        // A process that is first seen on a syscall other than execve
        let mut c = Coalesce::new(mk_emit(&ec));
        c.settings.label_exe = Some(LabelMatcher::new(&[("strace", "tracer")])?);
        process_record(
            &mut c,
            strip_enriched(include_bytes!("testdata/record-ptrace.txt")),
        )?;
        drop(c);
        assert!(event_to_json(ec.borrow().as_ref().unwrap()).contains(r#"LABELS":["tracer"]"#));

        Ok(())
    }

    #[test]
    fn label_argv() -> Result<(), Box<dyn Error>> {
        let ec: Rc<RefCell<Option<Event>>> = Rc::new(RefCell::new(None));

        let mut c = Coalesce::new(mk_emit(&ec));
        c.settings.label_argv = Some(LabelMatcher::new(&[(
            r#"^\S*java .* -Dweblogic"#,
            "weblogic",
        )])?);

        process_record(&mut c, include_bytes!("testdata/record-weblogic.txt"))?;

        assert!(event_to_json(ec.borrow().as_ref().unwrap()).contains(r#"LABELS":["weblogic"]"#));

        // Ensure this does not crash with long command lines
        // TODO: check matcher behavior
        let mut c = Coalesce::new(mk_emit(&ec));
        c.settings.label_argv = Some(LabelMatcher::new(&[(
            r#"/opt/app/redacted/to/protect/the/guilty/"#,
            "protect-the-guilty",
        )])?);
        let buf = gen_long_find_execve();
        process_record(&mut c, buf)?;
        assert!(event_to_json(ec.borrow().as_ref().unwrap())
            .contains(r#"LABELS":["protect-the-guilty"]"#));

        let mut c = Coalesce::new(mk_emit(&ec));
        c.settings.label_argv = Some(LabelMatcher::new(&[
            (r#"^/bin/echo "#, "echo"), // this should match.
            (r#"aaaaaaaaaa"#, "aaaa"),  // this shouldn't. argv[1] is too long for the buffer.
        ])?);
        process_record(&mut c, include_bytes!("testdata/record-execve-long.txt"))?;
        assert!(event_to_json(ec.borrow().as_ref().unwrap()).contains(r#"LABELS":["echo"]"#));

        Ok(())
    }

    // Returns an emitter function that puts the event into an Option
    fn mk_emit<'c, 'ev: 'c>(
        ec: &'c Rc<RefCell<Option<Event<'ev>>>>,
    ) -> impl FnMut(&Event<'ev>) + 'c {
        |ev: &Event| {
            if !ev.is_filtered {
                *ec.borrow_mut() = Some(ev.clone());
            }
        }
    }

    // Returns an emitter function that appends the event onto a Vec
    fn mk_emit_vec<'c, 'ev>(ec: &'c Rc<RefCell<Vec<Event<'ev>>>>) -> impl FnMut(&Event<'ev>) + 'c {
        |ev: &Event| {
            if !ev.is_filtered {
                ec.borrow_mut().push(ev.clone());
            }
        }
    }

    #[test]
    fn filter_key() -> Result<(), Box<dyn Error>> {
        let events: Rc<RefCell<Vec<Event>>> = Rc::new(RefCell::new(vec![]));

        let mut c = Coalesce::new(mk_emit_vec(&events));
        c.settings
            .filter_keys
            .insert(Vec::from(&b"filter-this"[..]));
        c.settings.filter_keys.insert(Vec::from(&b"this-too"[..]));
        process_record(&mut c, include_bytes!("testdata/record-syscall-key.txt"))?;
        drop(c);
        // fist event for process -> don't filter
        assert!(events
            .borrow()
            .iter()
            .any(|e| &e.id == "1628602815.266:2365"));
        assert!(!events
            .borrow()
            .iter()
            .any(|e| &e.id == "1628602815.266:2366"));
        assert!(!events
            .borrow()
            .iter()
            .any(|e| &e.id == "1628602815.266:2367"));

        let mut c = Coalesce::new(mk_emit_vec(&events));
        c.settings.filter_null_keys = true;
        process_record(
            &mut c,
            include_bytes!("testdata/record-syscall-nullkey.txt"),
        )?;
        drop(c);

        // not first event for process -> filter
        assert!(!events
            .borrow()
            .iter()
            .any(|e| &e.id == "1678282381.452:102337"));
        // fist event for process -> don't filter
        assert!(events
            .borrow()
            .iter()
            .any(|e| &e.id == "1678283440.683:225"));

        let mut c = Coalesce::new(mk_emit_vec(&events));
        c.settings
            .filter_keys
            .insert(Vec::from(&b"random-filter"[..]));
        process_record(&mut c, include_bytes!("testdata/record-login.txt"))?;
        drop(c);
        assert!(!events.borrow().is_empty());

        Ok(())
    }

    #[test]
    fn filter_label() -> Result<(), Box<dyn Error>> {
        let ec: Rc<RefCell<Option<Event>>> = Rc::new(RefCell::new(None));

        let mut c = Coalesce::new(mk_emit(&ec));
        c.settings.filter_first_per_process = true;
        c.settings
            .proc_label_keys
            .insert(Vec::from(&b"software_mgmt"[..]));
        c.settings
            .filter_labels
            .insert(Vec::from(&b"software_mgmt"[..]));
        c.settings
            .proc_propagate_labels
            .insert(Vec::from(&b"software_mgmt"[..]));

        process_record(&mut c, include_bytes!("testdata/tree/00.txt"))?;
        {
            assert!(ec.borrow().as_ref().is_none());
        }

        process_record(&mut c, include_bytes!("testdata/tree/01.txt"))?;
        {
            assert!(ec.borrow().as_ref().is_none());
        }

        process_record(&mut c, include_bytes!("testdata/record-login.txt"))?;
        {
            assert!(event_to_json(ec.borrow().as_ref().unwrap()).contains(r#"/usr/sbin/cron"#));
        }

        drop(c);

        Ok(())
    }

    #[test]
    fn filter_raw() {
        for (name, filter) in &[
            ("sockaddr", "^type=SOCKADDR (?:node=\\$*? )?msg=audit\\(\\S*?\\): saddr=01002F7661722F72756E2F6E7363642F736F636B657400"),
            ("syscall", "^type=SYSCALL (?:node=\\$*? )?msg=audit\\(.*?\\): arch=c000003e syscall=42 success=no"),
        ] {
            let events: Rc<RefCell<Vec<Event>>> = Rc::new(RefCell::new(vec![]));
            let mut c = Coalesce::new(mk_emit_vec(&events));
            c.settings.filter_raw_lines = regex::bytes::RegexSet::new([
                filter
            ])
                .expect("failed to compile regex");
            c.settings.filter_first_per_process = true;
            process_record(&mut c, include_bytes!("testdata/record-nscd.txt")).unwrap();
            assert!(
                !events
                    .borrow()
                    .iter()
                    .any(|e| &e.id == "1705071450.879:29498378"),
                "nscd connect event should be filtered using {name}"
            )
        }
    }

    #[test]
    #[cfg(target_endian = "little")]
    fn filter_sockaddr() {
        for filter in &[
            &["127.0.0.1", "::1"][..],
            &["127.0.0.0/8", "::/64"],
            &["127.0.0.1:11211", "[::1]:11211"],
            &["127.0.0.0/8:11211", "[::/64]:11211"],
            &["*:11211"],
        ] {
            {
                let events: Rc<RefCell<Vec<Event>>> = Rc::new(RefCell::new(vec![]));
                let mut c = Coalesce::new(mk_emit_vec(&events));
                c.settings.filter_first_per_process = true;
                c.settings.filter_sockaddr = filter.iter().map(|s| s.parse().unwrap()).collect();
                process_record(&mut c, include_bytes!("testdata/record-connect.txt")).unwrap();
                let events = events.borrow();
                println!("{events:?}");
                assert!(!events.iter().any(|e| &e.id == "1723819442.459:2482681"));
                assert!(!events.iter().any(|e| &e.id == "1723819442.459:2482682"));
            }
        }
    }

    fn gen_long_find_execve() -> Vec<u8> {
        let mut buf = vec![];
        let msgid = "1663143990.204:2148478";
        let npath = 40000;

        buf.extend(
            format!(r#"type=SYSCALL msg=audit({msgid}): arch=c000003e syscall=59 success=yes exit=0 a0=1468e584be18 a1=1468e57f5078 a2=1468e584bd68 a3=7ffc3e352220 items=2 ppid=9264 pid=9279 auid=4294967295 uid=995 gid=992 euid=995 suid=995 fsuid=995 egid=992 sgid=992 fsgid=992 tty=(none) ses=4294967295 comm="find" exe="/usr/bin/find" key=(null)
"#).bytes());
        buf.extend(
            format!(
                r#"type=EXECVE msg=audit({msgid}): argc={} a0="/usr/bin/find" "#,
                npath + 9
            )
            .bytes(),
        );
        for i in 1..npath {
            if i % 70 == 0 {
                buf.extend(format!("\ntype=EXECVE msg=audit({msgid}): ").bytes());
            } else {
                buf.push(b' ');
            }
            buf.extend(format!(r#"a{i}="/opt/app/redacted/to/protect/the/guilty/output_processing.2022-09-06.{i:05}.garbage""#).bytes());
        }
        for (i, param) in [
            "-type",
            "f",
            "-mtime",
            "+7",
            "-exec",
            "/usr/bin/rm",
            "-f",
            "{}",
            ";",
        ]
        .iter()
        .enumerate()
        {
            buf.extend(format!(r#" a{}="{param}""#, npath + i).bytes());
        }
        buf.extend(format!("\ntype=EOE msg=audit({msgid}): \n").bytes());
        buf
    }

    #[test]
    fn strip_long_argv() -> Result<(), Box<dyn Error>> {
        let ec: Rc<RefCell<Option<Event>>> = Rc::new(RefCell::new(None));

        let mut c = Coalesce::new(mk_emit(&ec));

        c.settings.execve_argv_limit_bytes = Some(10000);
        let buf = gen_long_find_execve();

        process_record(&mut c, &buf)?;
        {
            let output = event_to_json(ec.borrow().as_ref().unwrap());
            assert!(output.len() < 15000);
            assert!(
                output.contains(".00020.garbage"),
                "Can't find start of argv"
            );
            assert!(output.contains(".39980.garbage"), "Can't find end of argv");
            assert!(
                !output.contains(".20000.garbage"),
                "Should not see middle of argv"
            );
        }

        Ok(())
    }

    #[test]
    fn shell_proc_trace() {
        let s1 = Settings {
            proc_label_keys: [b"test-script".to_vec()].into(),
            proc_propagate_labels: [b"test-script".to_vec()].into(),
            ..Settings::default()
        };
        let s2 = Settings {
            filter_keys: [b"fork".to_vec()].into(),
            filter_first_per_process: true,
            ..s1.clone()
        };
        let s3 = Settings {
            filter_first_per_process: false, // default in 0.6.2+
            ..s2.clone()
        };

        for (n, s) in [s1, s2, s3].iter().enumerate() {
            let events: Rc<RefCell<Vec<Event>>> = Rc::new(RefCell::new(vec![]));

            println!("Using configuration #{n}");
            for (tn, text) in [
                &include_bytes!("testdata/shell-proc-trace.txt")[..],
                &include_bytes!("testdata/shell-proc-trace-reordered.txt")[..],
            ]
            .iter()
            .enumerate()
            {
                let mut c = Coalesce::new(mk_emit_vec(&events));
                c.settings = s.clone();

                process_record(&mut c, text).unwrap();

                let events = events.borrow();

                let mut present_and_label = vec![
                    "1682609045.526:29238",
                    "1682609045.530:29242",
                    "1682609045.530:29244",
                    "1682609045.534:29245",
                ];
                let mut absent = vec![];
                match n {
                    0 => {
                        present_and_label.extend([
                            "1682609045.530:29239",
                            "1682609045.530:29240",
                            "1682609045.530:29241",
                            "1682609045.530:29243",
                        ]);
                    }
                    1 => {
                        absent.extend([
                            "1682609045.526:29237",
                            "1682609045.530:29239",
                            "1682609045.530:29240",
                            "1682609045.530:29241",
                            "1682609045.530:29243",
                        ]);
                    }
                    2 => {
                        // fork = first event in pid=71506
                        present_and_label.extend(["1682609045.530:29241"]);

                        absent.extend([
                            "1682609045.530:29239",
                            "1682609045.530:29240",
                            "1682609045.530:29243",
                        ]);
                    }
                    _ => {}
                };

                for id in present_and_label {
                    let event =
                        find_event(&events, id).unwrap_or_else(|| panic!("Did not find {id}"));
                    assert!(
                        event_to_json(&event).contains(r#""LABELS":["test-script"]"#),
                        "{id} was not labelled correctly (config {n} test {tn})."
                    );
                }
                for id in absent {
                    if find_event(&events, id).is_some() {
                        panic!("Found {id} though it should have been filtered (config {n} test {tn}).");
                    }
                }
            }
        }
    }

    /// Running a simple "dpkg -l" causes dpkg to exec (without fork)
    /// dpkg-query. dpkg-query and the pager should inherit the
    /// pkg_mgmt label.
    #[test]
    fn proc_trace_exec_without_fork() {
        let s = Settings {
            label_exe: LabelMatcher::new(&[("^/usr/bin/dpkg$", "pkg_mgmt")]).ok(),
            proc_propagate_labels: [b"pkg_mgmt".to_vec()].into(),
            ..Settings::default()
        };

        let events: Rc<RefCell<Vec<Event>>> = Rc::new(RefCell::new(vec![]));
        let mut c = Coalesce::new(mk_emit_vec(&events));
        c.settings = s;

        process_record(&mut c, include_bytes!("testdata/proc-trace-dpkg-l.txt")).unwrap();
        c.flush_all();

        let events = events.borrow();

        for id in [
            "1778355636.725:2322552", // dpkg -l
            "1778355636.728:2322553", // dpkg-query --list --
            "1778355636.752:2322555", // sh -c -- pager
            "1778355636.754:2322557", // pager
        ] {
            let event = find_event(&events, id).unwrap_or_else(|| panic!("did not find {id}"));
            let j = event_to_json(&event);
            println!("{j}");
            assert!(
                j.contains(r#","LABELS":["pkg_mgmt"]},"#),
                "{id} should inherit label"
            )
        }
    }

    #[test]
    fn fork_sleep_exec() {
        let s = Settings {
            label_exe: LabelMatcher::new(&[("/uncaring-parent$", "uncaring-parent")]).ok(),
            proc_propagate_labels: [b"uncaring-parent".to_vec()].into(),
            ..Settings::default()
        };
        let events: Rc<RefCell<Vec<Event>>> = Rc::new(RefCell::new(vec![]));
        let mut c = Coalesce::new(mk_emit_vec(&events));
        c.settings = s;

        use crate::procfs;

        procfs::PROCTABLE.insert(1, 0);
        procfs::PROCTABLE.insert(3822680, 2342);
        procfs::PROCTABLE.insert(1578539, 3822680);
        procfs::PROCTABLE.insert(1578540, 1578539);

        process_record(&mut c, include_bytes!("testdata/fork-sleep-exec.txt")).unwrap();
        c.flush_all();

        let events = events.borrow();

        let id = "1783860945.368:6104008";
        let event = find_event(&events, id).unwrap_or_else(|| panic!("did not find {id}"));
        let j = event_to_json(&event);
        println!("{j}");
        assert!(
            j.contains(r#""SPAWNED_BY":{"EVENT_ID":"#),
            "{id} should have a previous event id"
        );
        assert!(
            j.contains(r#""LABELS":["uncaring-parent"]}"#),
            "{id} should have 'uncaring-parente' label applied"
        );
    }

    #[test]
    fn shell_proc_trace_confusion() {
        let s1 = Settings {
            proc_label_keys: [b"test-script".to_vec()].into(),
            proc_propagate_labels: [b"test-script".to_vec()].into(),
            enrich_ppid_verbose: true,
            ..Settings::default()
        };
        let s2 = Settings {
            filter_keys: [b"fork".to_vec()].into(),
            enrich_ppid_verbose: true,
            ..s1.clone()
        };

        for (n, s) in [s1, s2].iter().enumerate() {
            let events: Rc<RefCell<Vec<Event>>> = Rc::new(RefCell::new(vec![]));
            let mut c = Coalesce::new(mk_emit_vec(&events));

            c.settings = s.clone();

            println!("Using configuration #{n}");
            process_record(
                &mut c,
                include_bytes!("testdata/shell-proc-trace-confusion.txt"),
            )
            .unwrap();

            let events = events.borrow();

            for id in ["1697091525.582:2588684", "1697091526.357:2638035"] {
                let event = find_event(&events, id).unwrap_or_else(|| panic!("Did not find {id}"));
                println!("{}", event_to_json(&event));
            }

            let id = "1697091526.357:2638035";
            let event = find_event(&events, id).unwrap_or_else(|| panic!("Did not find {id}"));
            assert!(
                event_to_json(&event).contains(
                    r#""PPID":{"EVENT_ID":"1697091526.357:2638033","comm":"csh","exe":"/bin/tcsh","ppid":2542}"#),
                "Did not get correct parent for {id}\n\n{}", event_to_json(&event));
            println!("{}", event_to_json(&event));
        }
    }
    /// Simulate restart + reading state
    ///
    /// After the process table has been primed with a parent process
    /// entry, half an event is read. The state is saved and
    /// transferred into a second Coalesce which reads the second half
    /// of the event. We expect ppid enrichment to work properly.
    #[test]
    fn state() {
        let settings = Settings {
            enrich_script: false,
            enrich_uid_groups: false,
            ..Settings::default()
        };

        let mut saved_state = vec![];

        {
            // coalesce 1 gets half an event
            let events: Rc<RefCell<Vec<Event>>> = Rc::new(RefCell::new(vec![]));
            let event_id = EventID::from_str("1740869913.604:3976").expect("Can't parse event ID");
            let mut c = Coalesce::new(mk_emit_vec(&events)).with_state(State {
                processes: ProcTable {
                    current: { [(127727, ProcessKey::Event(event_id))].into() },
                    processes: {
                        [(
                            ProcessKey::Event(event_id),
                            Process {
                                key: ProcessKey::Event(event_id),
                                pid: 127727,
                                ppid: 3432,
                                ..Default::default()
                            },
                        )]
                        .into()
                    },
                },
                ..State::default()
            });
            c.settings = settings.clone();

            process_record(
                &mut c,
                br#"type=SYSCALL msg=audit(1740992884.191:7058722): arch=c000003e syscall=59 success="yes" exit=0 a0=56037c8a09b0 a1=7ffe40c717e0 a2=560380740450 a3=fffffffffffffa68 items=3 ppid=127727 pid=1780659 auid=1000 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty="pts10" ses=3 comm="bash" exe="/usr/bin/bash" subj="unconfined" key=null
type=EXECVE msg=audit(1740992884.191:7058722): argc=3 a0="/bin/bash" a1="--noediting" a2="-i"
type=CWD msg=audit(1740992884.191:7058722): cwd="/home/user"
type=PATH msg=audit(1740992884.191:7058722): item=0 name="/bin/bash" inode=393229 dev="fd:01" mode=100755 ouid=0 ogid=0 rdev="00:00" nametype="NORMAL" cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid="0"
"#).expect("Error in parsing first half of event");

            crate::json::to_writer(&mut saved_state, c.state()).expect("cant't serialize state");
        }

        {
            let events: Rc<RefCell<Vec<Event>>> = Rc::new(RefCell::new(vec![]));
            let mut c = Coalesce::new(mk_emit_vec(&events)).with_state(
                crate::json::from_reader(std::io::Cursor::new(&saved_state))
                    .expect("can't deserialize state"),
            );

            c.settings = settings;

            process_record(
                &mut c,
                br#"type=PATH msg=audit(1740992884.191:7058722): item=1 name="/bin/bash" inode=393229 dev="fd:01" mode=100755 ouid=0 ogid=0 rdev="00:00" nametype="NORMAL" cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid="0"
type=PATH msg=audit(1740992884.191:7058722): item=2 name="/lib64/ld-linux-x86-64.so.2" inode=401532 dev="fd:01" mode=100755 ouid=0 ogid=0 rdev="00:00" nametype="NORMAL" cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid="0"
type=EOE msg=audit(1740992884.191:7058722):
"#).expect("Error in parsing second half of event");

            let events = events.borrow();
            for event in events.iter() {
                println!("{}", event_to_json(event));
            }

            let id = "1740992884.191:7058722";
            let event = find_event(&events, id).unwrap_or_else(|| panic!("Did not find {id}"));
            assert!(event_to_json(&event).contains(r#"PPID":{"EVENT_ID":"1740869913.604:3976""#));
        }
    }

    #[test]
    fn prelabel() {
        let settings = Settings {
            enrich_script: false,
            enrich_uid_groups: false,
            label_exe: LabelMatcher::new(&[("^/usr/bin/emacs(?:-nox|-pgtk)?", "emacs")]).ok(),
            proc_propagate_labels: [b"emacs".to_vec()].into(),
            ..Settings::default()
        };

        let events: Rc<RefCell<Vec<Event>>> = Rc::new(RefCell::new(vec![]));

        let event_id = EventID::from_str("1740869913.604:3976").expect("Can't parse event ID");
        let mut c = Coalesce::new(mk_emit_vec(&events))
            .with_settings(settings)
            .with_state(State {
                processes: ProcTable {
                    current: { [(127727, ProcessKey::Event(event_id))].into() },
                    processes: {
                        [(
                            ProcessKey::Event(event_id),
                            Process {
                                key: ProcessKey::Event(event_id),
                                exe: Some(b"/usr/bin/emacs"[..].into()),
                                comm: Some(b"emacs"[..].into()),
                                pid: 127727,
                                ppid: 3432,
                                ..Default::default()
                            },
                        )]
                        .into()
                    },
                },
                ..State::default()
            });

        process_record(
            &mut c,
            br#"type=SYSCALL msg=audit(1740992884.191:7058722): arch=c000003e syscall=59 success="yes" exit=0 a0=56037c8a09b0 a1=7ffe40c717e0 a2=560380740450 a3=fffffffffffffa68 items=3 ppid=127727 pid=1780659 auid=1000 uid=1000 gid=1000 euid=1000 suid=1000 fsuid=1000 egid=1000 sgid=1000 fsgid=1000 tty="pts10" ses=3 comm="bash" exe="/usr/bin/bash" subj="unconfined" key=null
type=EXECVE msg=audit(1740992884.191:7058722): argc=3 a0="/bin/bash" a1="--noediting" a2="-i"
type=CWD msg=audit(1740992884.191:7058722): cwd="/home/user"
type=PATH msg=audit(1740992884.191:7058722): item=0 name="/bin/bash" inode=393229 dev="fd:01" mode=100755 ouid=0 ogid=0 rdev="00:00" nametype="NORMAL" cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid="0"
type=PATH msg=audit(1740992884.191:7058722): item=1 name="/bin/bash" inode=393229 dev="fd:01" mode=100755 ouid=0 ogid=0 rdev="00:00" nametype="NORMAL" cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid="0"
type=PATH msg=audit(1740992884.191:7058722): item=2 name="/lib64/ld-linux-x86-64.so.2" inode=401532 dev="fd:01" mode=100755 ouid=0 ogid=0 rdev="00:00" nametype="NORMAL" cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid="0"
type=EOE msg=audit(1740992884.191:7058722):
"#
        ).expect("Error in parsing second half of event");

        let id = "1740992884.191:7058722";
        let events = events.borrow();
        let event = find_event(&events, id).unwrap_or_else(|| panic!("Did not find {id}"));
        println!("{}", event_to_json(&event));
        assert!(event_to_json(&event).contains(r#"LABELS":["emacs"]"#));
    }

    /// If a process that has been observed from /proc before
    /// processing its first event has its events filtered,
    /// `filter.keep-first-per-process` (i.s.
    /// `Settings::filter_first_per_process`) should still be honored.
    ///
    /// See discussion in #309.
    #[test]
    fn keep_first_seen_in_procfs() {
        use crate::procfs;

        let bogus_event_id = "1791187988.570:3040";
        let event_id = "1791187988.571:3046";
        let extra_event_id = "1791187988.580:3240";

        let exe = "/var/lib/rancher/rke2/data/v1.35.7-rke2r1-74310658583d/bin/runc";
        let ppid = 3242;
        let pid = 170854;

        let events = Rc::new(RefCell::new(vec![]));
        let mut c = Coalesce::new(mk_emit_vec(&events));
        c.settings.label_exe = Some(LabelMatcher::new(&[("/bin/runc$", "runc")]).unwrap());
        c.settings.filter_labels.insert(b"runc".to_vec());
        c.settings.filter_first_per_process = false;
        c.initialize().expect("failed to initialize");

        procfs::PROCTABLE.insert(pid, ppid);
        procfs::PROCTABLE.set_exe(pid, exe.as_bytes());

        // Force pid into shadow process table by mentioning the pid in another event
        c.process_line(format!(r#"type=SYSCALL msg=audit({bogus_event_id}): arch=c000003e syscall=321 success=yes exit=22 a0=5 a1=c00019c210 a2=98 a3=0 items=0 ppid={pid} pid=300000 comm="foo" exe="bar"
"#).as_bytes()
        ).expect("error while processing bogus message");

        c.process_line(format!(
            r#"type=SYSCALL msg=audit({event_id}): arch=c000003e syscall=321 success=yes exit=22 a0=5 a1=c00019c210 a2=98 a3=0 items=0 ppid={ppid} pid={pid} auid=4294967295 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=4294967295 comm="runc" exe="{exe}" subj=kernel key=(null)
"#
        ).as_bytes())
            .expect("wrror while processing real message");

        c.process_line(format!(
            r#"type=SYSCALL msg=audit({extra_event_id}): arch=c000003e syscall=321 success=yes exit=22 a0=5 a1=c00019c210 a2=98 a3=0 items=0 ppid={ppid} pid={pid} auid=4294967295 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=4294967295 comm="runc" exe="{exe}" subj=kernel key=(null)
"#
        ).as_bytes()).expect("error while processing extra message");

        c.flush_all();

        let events = events.borrow().clone();

        assert!(
            find_event(&events, bogus_event_id).is_some(),
            "{extra_event_id} should be filtered but isn't."
        );
        let event =
            find_event(&events, event_id).unwrap_or_else(|| panic!("Did not find {event_id}"));
        let output = event_to_json(&event);
        println!("{output}");
        assert!(
            output.contains(&format!(r#""PID":{{"EVENT_ID":"{event_id}""#)),
            "PID enrichment does not contain event IDa"
        );
        assert!(
            output.contains(r#"LABELS":["runc"]"#),
            "Process has no label"
        );
        assert!(
            find_event(&events, extra_event_id).is_none(),
            "{extra_event_id} should be filtered but isn't."
        );
    }

    #[test]
    fn exe_hash() -> Result<(), Box<dyn Error>> {
        let binary_str = "/dev/null";
        let expected_hash =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string();
        println!("expected hash of {binary_str}: {expected_hash}");

        use crate::procfs;
        procfs::PROCTABLE.insert(1, 0);
        procfs::PROCTABLE.insert(12345678, 38191);
        procfs::PROCTABLE.set_exe(12345678, binary_str.as_bytes());

        let record = format!(
            r#"type=SYSCALL msg=audit(1615114232.375:99999): arch=c000003e syscall=59 success=yes exit=0 a0=0 a1=0 a2=0 a3=0 items=1 ppid=1 pid=12345678 auid=0 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=1 comm="test" exe="{binary_str}" key=(null)
type=EXECVE msg=audit(1615114232.375:99999): argc=2 a0="sleep" a1="5"
type=EOE msg=audit(1615114232.375:99999):
"#
        );

        let ec = Rc::new(RefCell::new(None));
        let mut c = Coalesce::new(mk_emit(&ec)).with_settings(Settings {
            enrich_exe_hash: true,
            enrich_exe_hash_size_limit: 20_000_000,
            enrich_uid_groups: false,
            enrich_pid: false,
            ..Settings::default()
        });

        process_record(&mut c, record.as_bytes())?;

        let output = event_to_json(ec.borrow().as_ref().expect("no event emitted"));
        println!("{output}");
        assert!(
            output.contains(&format!(r#""EXE_HASH":"{expected_hash}""#)),
            "output should contain EXE_HASH with correct SHA256"
        );
        Ok(())
    }

    #[test]
    fn exe_hash_cache() {
        let mut cache = ExeHashCache::new(3);
        assert_eq!(cache.entries.len(), 0);
        cache.insert((0, 0, 0), [0; 32]);
        assert_eq!(cache.entries.len(), 1);
        cache.insert((1, 1, 1), [1; 32]);
        assert_eq!(cache.entries.len(), 2);
        cache.insert((2, 2, 2), [2; 32]);
        assert_eq!(cache.entries.len(), 3);
        // Overflow the table,
        cache.insert((3, 3, 3), [3; 32]);
        assert_eq!(cache.entries.len(), 3);
        assert_eq!(
            cache.get(&(0, 0, 0)),
            None,
            "(0,0,0) should have been evicted"
        );
        assert_ne!(
            cache.get(&(1, 1, 1)),
            None,
            "(1,1,1) should NOT have been evicted"
        );
        // insert another, evict another, testing LRU mechanism.
        cache.insert((4, 4, 4), [4; 32]);
        assert_ne!(
            cache.get(&(1, 1, 1)),
            None,
            "(1,1,1) should still NOT have been evicted"
        );
        assert_ne!(cache.get(&(4, 4, 4)), None);
        assert_ne!(cache.get(&(3, 3, 3)), None);
        assert_eq!(cache.get(&(2, 2, 2)), None);
    }

    #[test]
    fn exe_hash_no_cache() -> Result<(), Box<dyn Error>> {
        use crate::procfs;
        procfs::PROCTABLE.insert(1, 0);
        procfs::PROCTABLE.insert(12345679, 38191);
        procfs::PROCTABLE.set_exe(12345679, b"/dev/null");

        let record = r#"type=SYSCALL msg=audit(1615114232.375:99998): arch=c000003e syscall=59 success=yes exit=0 a0=0 a1=0 a2=0 a3=0 items=1 ppid=1 pid=12345679 auid=0 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=1 comm="test" exe="/dev/null" key=(null)
type=EXECVE msg=audit(1615114232.375:99998): argc=2 a0="sleep" a1="5"
type=EOE msg=audit(1615114232.375:99998):
"#;

        let ec = Rc::new(RefCell::new(None));
        let mut c = Coalesce::new(mk_emit(&ec)).with_settings(Settings {
            enrich_exe_hash: true,
            enrich_exe_hash_cache_entries: 0,
            enrich_uid_groups: false,
            enrich_pid: false,
            ..Settings::default()
        });
        process_record(&mut c, record.as_bytes())?;

        let output = event_to_json(ec.borrow().as_ref().expect("no event emitted"));
        assert!(output.contains(
            r#""EXE_HASH":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855""#
        ));
        Ok(())
    }

    #[test]
    fn exe_hash_exited_process() -> Result<(), Box<dyn Error>> {
        // The process is not in the proc table, so /proc/<pid>/exe is
        // unavailable. Use this test process as the parent so that the
        // fallback opens a real /proc/<ppid>/root entry.
        let dev_null = std::fs::metadata("/dev/null")?;
        let make_record = |ppid: u32, dev: u64, inode: u64| {
            format!(
                r#"type=SYSCALL msg=audit(1615114232.375:99997): arch=c000003e syscall=59 success=yes exit=0 a0=0 a1=0 a2=0 a3=0 items=2 ppid={ppid} pid=12345680 auid=0 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=1 comm="test" exe="/dev/null" key=(null)
type=PATH msg=audit(1615114232.375:99997): item=0 name="/original-program" inode=0 dev="00:00" mode=0100755 nametype="NORMAL"
type=PATH msg=audit(1615114232.375:99997): item=1 name="/dev/null" inode={inode} dev="{:02x}:{:02x}" mode=020666 ouid=0 ogid=0 rdev="00:00" nametype="NORMAL" cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid="0"
type=EXECVE msg=audit(1615114232.375:99997): argc=2 a0="sleep" a1="5"
type=EOE msg=audit(1615114232.375:99997):
"#,
                nix::sys::stat::major(dev),
                nix::sys::stat::minor(dev),
            )
        };
        let settings = Settings {
            enrich_exe_hash: true,
            enrich_uid_groups: false,
            enrich_pid: false,
            ..Settings::default()
        };

        let ppid = std::process::id();
        let dev = dev_null.dev();
        let inode = dev_null.ino();
        for (case, parent, dev, inode, expect_hash) in [
            ("matching second PATH", ppid, dev, inode, true),
            ("different inode", ppid, dev, inode + 1, false),
            ("different device", ppid, 0, inode, false),
            ("missing parent", u32::MAX, dev, inode, false),
        ] {
            let ec = Rc::new(RefCell::new(None));
            let mut c = Coalesce::new(mk_emit(&ec)).with_settings(settings.clone());
            process_record(&mut c, make_record(parent, dev, inode).as_bytes())?;
            let output = event_to_json(ec.borrow().as_ref().expect("no event emitted"));
            if expect_hash {
                assert!(output.contains(
                    r#""EXE_HASH":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855""#
                ), "{case}");
            } else {
                assert!(!output.contains("EXE_HASH"), "{case}");
            }
        }
        assert!(open_exe_for_hash(12345680, ppid, b"/dev/null", &[]).is_none());
        Ok(())
    }
}
