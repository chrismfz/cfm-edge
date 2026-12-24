//! What the two stores in shared memory share (`certs.rs`, `geo.rs`): which
//! file they accept and from whom, who a reader slot belongs to, the clock and
//! what a log line may show. Moved out of `certs.rs` unchanged but for its
//! arguments.

use core::ffi::{CStr, c_int};
use core::sync::atomic::{AtomicU64, Ordering};
use std::ffi::{CString, OsStr};
use std::fs::{File, Metadata, OpenOptions};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::Path;

use cfm_certs::readers as rd;
use ngx::ffi::{O_CLOEXEC, O_DIRECTORY, O_PATH, ngx_current_msec, ngx_str_t, openat};

// open(2) flags and errnos std has no name for (the same on x86_64 and
// aarch64 but O_NOFOLLOW; another architecture does not build). A FIFO or a
// symlink in the snapshot's directory must neither block the worker nor be
// followed: the daemon opens it the same way (cfm internal/sslcollector
// snapshot.go, openSnapshotFile).
#[cfg(target_arch = "x86_64")]
const O_NOFOLLOW: i32 = 0o400000;
#[cfg(target_arch = "aarch64")]
const O_NOFOLLOW: i32 = 0o100000;
const O_NONBLOCK: i32 = 0o4000;
const ELOOP: i32 = 40;
const ENXIO: i32 = 6;
const ENOENT: i32 = 2;
const ESRCH: i32 = 3;

/// What says that a file is another one: dev, ino, size, mtime and ctime (s, ns).
pub const ID_LEN: usize = 7;

/// The system's monotonic clock in seconds (nginx's cached CLOCK_MONOTONIC).
pub fn mono_secs() -> u64 {
    // SAFETY: nginx's cached time, updated by this process's event loop
    (unsafe { ngx_current_msec } as u64) / 1000
}

pub fn str_of(s: &ngx_str_t) -> &[u8] {
    if s.data.is_null() || s.len == 0 {
        return &[];
    }
    // SAFETY: an nginx string of the configuration, alive with the cycle
    unsafe { core::slice::from_raw_parts(s.data, s.len) }
}

/// A value from the dump, for a log line: printable ASCII only, at most 128
/// bytes (a version could hold a newline and forge a line).
pub fn safe(b: &[u8]) -> String {
    let mut s: String = b.escape_ascii().to_string();
    if s.len() > 128 {
        s.truncate(128);
        s.push_str("...");
    }
    s
}

pub fn file_id(m: &std::fs::Metadata) -> [u64; ID_LEN] {
    [
        m.dev(),
        m.ino(),
        m.size(),
        m.mtime() as u64,
        m.mtime_nsec() as u64,
        m.ctime() as u64,
        m.ctime_nsec() as u64,
    ]
}

pub fn read_id(a: &[AtomicU64; ID_LEN]) -> [u64; ID_LEN] {
    core::array::from_fn(|i| a[i].load(Ordering::Acquire))
}

pub fn write_id(a: &[AtomicU64; ID_LEN], v: [u64; ID_LEN]) {
    for (x, y) in a.iter().zip(v) {
        x.store(y, Ordering::Release);
    }
}

/// A process's start time, in clock ticks since boot (`/proc/<pid>/stat`,
/// field 22), and whether it is a zombie. `Ok(None)`: no such process.
/// `Err`: it could not be read (a process that may be alive).
pub fn proc_start(pid: u32) -> Result<Option<(u64, bool)>, ()> {
    let path = format!("/proc/{pid}/stat");
    match std::fs::read(&path) {
        Ok(t) => rd::parse_stat(&t).map(Some).ok_or(()),
        Err(e) if e.raw_os_error() == Some(ENOENT) || e.raw_os_error() == Some(ESRCH) => Ok(None),
        Err(_) => Err(()),
    }
}

/// This process's name in a reader slot, 0 when its start time cannot be
/// read (it then takes no slot, and its lookups answer BUSY).
pub fn own_owner() -> u64 {
    let pid = std::process::id();
    match proc_start(pid) {
        Ok(Some((start, _))) => rd::owner_word(pid, start),
        _ => 0,
    }
}

unsafe extern "C" {
    fn kill(pid: c_int, sig: c_int) -> c_int;
}

/// Whether the process a slot names is gone: no such pid, a zombie, or a
/// pid the kernel has given to another process since (its start time
/// differs). Whether the pid exists is kill(pid, 0)'s answer, not /proc's:
/// the unit's ProtectProc=invisible hides another user's processes there
/// (old workers draining after a reload that changed `user`), which must
/// never read as gone. A process that exists but whose /proc entry cannot be
/// read (hidden, or unreadable) counts as alive, the start time unchecked.
pub fn owner_dead(owner: u64) -> bool {
    let pid = rd::owner_pid(owner);
    let Ok(p) = c_int::try_from(pid) else {
        return false;
    };
    if p <= 0 {
        return false;
    }
    // SAFETY: signal 0 sends nothing; it only asks whether the pid exists
    if unsafe { kill(p, 0) } != 0 && std::io::Error::last_os_error().raw_os_error() == Some(ESRCH) {
        return true;
    }
    match proc_start(pid) {
        Ok(Some((start, zombie))) => zombie || start as u32 != rd::owner_start(owner),
        // it exists (kill said so) but /proc does not show it: alive
        Ok(None) | Err(()) => false,
    }
}

/// Why a file was not read. `Refused`: the file itself (marked tried with
/// the id given, not read again until it changes). `Io`: may pass (a
/// permission fixed, a descriptor free again, a symlink that goes away):
/// tried again next tick. `Moved`: the file was replaced between the stat
/// and the open: read next tick, nothing said.
pub enum ReadErr {
    Refused([u64; ID_LEN], String),
    Io(String),
    Moved,
    /// no such file (ENOENT): for the configured file an I/O error like any
    /// other; for the manifest, "no manifest"
    Absent,
}

/// The configured file's directory, opened `O_PATH` and checked (owner root
/// or `owner=`, writable by its owner only), and the file's name in it.
pub fn open_dir(path: &Path, owner: u32) -> Result<(File, CString), ReadErr> {
    let raw = path.as_os_str().as_bytes();
    // an absolute path (the directive refuses any other): "/" at least
    let cut = raw.iter().rposition(|&c| c == b'/').unwrap_or(0);
    let (dir, name) = (if cut == 0 { &b"/"[..] } else { &raw[..cut] }, &raw[cut + 1..]);
    if name.is_empty() {
        return Err(ReadErr::Io("names a directory, not a file".into()));
    }
    // the directory itself may be reached through a symlink, as before:
    // what is checked is the directory the descriptor holds
    let d = OpenOptions::new()
        .read(true)
        .custom_flags((O_PATH | O_DIRECTORY) as i32)
        .open(OsStr::from_bytes(dir))
        .map_err(|e| ReadErr::Io(format!("its directory: {e}")))?;
    let dm = d.metadata().map_err(|e| ReadErr::Io(format!("its directory: {e}")))?;
    if dm.uid() != 0 && dm.uid() != owner {
        return Err(ReadErr::Io(format!(
            "its directory is owned by uid {}, not root or uid {}",
            dm.uid(),
            owner
        )));
    }
    if dm.mode() & 0o022 != 0 {
        return Err(ReadErr::Io(format!(
            "its directory has mode {:o}: writable by others than its owner",
            dm.mode() & 0o7777
        )));
    }
    let name = CString::new(name).map_err(|_| ReadErr::Io("a NUL in its name".into()))?;
    Ok((d, name))
}

/// Opens `cname` in the checked directory `d` without following a symlink
/// or blocking on a FIFO, if it is a regular file of `owner=` that only its
/// owner can write, of at most `max` bytes, and (with `seen`) the file stat
/// saw.
pub fn open_at(
    owner: u32,
    d: &File,
    cname: &CStr,
    seen: Option<[u64; ID_LEN]>,
    max: u64,
) -> Result<(File, Metadata), ReadErr> {
    // SAFETY: a valid descriptor and a NUL-terminated name; the descriptor
    // returned is owned by the File below
    let fd = unsafe {
        openat(
            d.as_raw_fd(),
            cname.as_ptr(),
            O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC as i32,
        )
    };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        return Err(match e.raw_os_error() {
            Some(ELOOP) => ReadErr::Io("a symlink, not followed".into()),
            Some(ENOENT) => ReadErr::Absent,
            Some(ENXIO) => ReadErr::Refused(seen.unwrap_or_default(), "a socket".into()),
            _ => ReadErr::Io(e.to_string()),
        });
    }
    // SAFETY: a descriptor openat just returned, owned by nothing else
    let f = unsafe { File::from_raw_fd(fd) };
    let m = f.metadata().map_err(|e| ReadErr::Io(e.to_string()))?;
    let id = file_id(&m);
    if seen.is_some_and(|s| s != id) {
        return Err(ReadErr::Moved);
    }
    if !m.is_file() {
        return Err(ReadErr::Refused(id, "not a regular file".into()));
    }
    if m.uid() != owner || m.mode() & 0o022 != 0 {
        return Err(ReadErr::Refused(
            id,
            format!(
                "owned by uid {} mode {:o}, not uid {} and writable by its owner only",
                m.uid(),
                m.mode() & 0o7777,
                owner
            ),
        ));
    }
    if m.len() > max {
        return Err(ReadErr::Refused(id, format!("{} bytes, over {}", m.len(), max)));
    }
    Ok((f, m))
}

/// `open_at`, and the whole file.
pub fn read_at(
    owner: u32,
    d: &File,
    cname: &CStr,
    seen: Option<[u64; ID_LEN]>,
    max: u64,
) -> Result<Vec<u8>, ReadErr> {
    let (mut f, m) = open_at(owner, d, cname, seen, max)?;
    let id = file_id(&m);
    let mut bytes = Vec::with_capacity(m.len() as usize);
    (&mut f)
        .take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| ReadErr::Io(e.to_string()))?;
    if bytes.len() as u64 > max {
        return Err(ReadErr::Refused(id, format!("grew past {} bytes while read", max)));
    }
    Ok(bytes)
}

unsafe extern "C" {
    /// OpenSSL's one-shot SHA-256, from the static libcrypto nginx links
    /// (not deprecated in 3.x). It can fail (a provider fetch, an
    /// allocation): NULL then.
    fn SHA256(d: *const u8, n: usize, md: *mut u8) -> *mut u8;
}

pub fn sha256(b: &[u8]) -> Option<[u8; 32]> {
    let mut md = [0u8; 32];
    // SAFETY: `b` is readable for its length and `md` holds the 32 bytes
    // SHA256 writes
    let r = unsafe { SHA256(b.as_ptr(), b.len(), md.as_mut_ptr()) };
    (!r.is_null()).then_some(md)
}
