//! `cfm_upload_v1`: hands a request's upload to the cfm daemon for its ClamAV scan. CFM's
//! Lua calls it where the WAF is done with a request, with what the WAF made of it.
//!
//! ```c
//! int cfm_upload_v1(void *r, const cfm_upload_t *in);
//! typedef struct { const unsigned char *data; size_t len; } cfm_upload_str_t;
//! typedef struct {
//!     uint32_t size;         /* sizeof of this struct */
//!     uint32_t reserved;     /* 0 */
//!     cfm_upload_str_t ip;   /* the client's address */
//!     cfm_upload_str_t waf;  /* what the WAF did with the request, ... */
//!     cfm_upload_str_t rule; /* ... by which rule, ... */
//!     cfm_upload_str_t tag;  /* ... and its reason; data NULL: none */
//! } cfm_upload_t;
//! ```
//!
//! 0 there is nothing to scan (no multipart POST or PUT, no file in it, a site whose uploads are not
//! scanned); 1 handed over; 2 this site's uploads wait for their verdict, which this does not
//! do (a panel's account transfer, `/acctxfer*`, never waits: it is handed over); 3 the body is not read yet: read it and ask again. Less, and nothing was handed over: -1 there is no policy
//! (the daemon's file is not there, is not to be used, or is older than 3 minutes: no daemon to take
//! anything), -2 not a call this engine knows, -5 it could not be written, or too much waits there already (a line at
//! warn says why).
//!
//! **How.** The daemon's file (`cfm_uploads`, by default `/var/lib/cfm/nginx/uploads.conf`) says which sites and into which
//! directory. A body that nginx wrote to a file of its own is linked there, not copied: nginx removes its
//! own name when the request ends, and the daemon has the other. One in memory is written there. A second file, `<name>.note`, says
//! whose it is; it is put in place last, and is what the daemon looks for. Nothing waits for the
//! daemon, and nothing here says anything of a file.
//!
//! A body over the policy's `max` is not handed over: its note says its size, for the daemon's log. Whatever becomes of the
//! daemon, no more wait there than `WAITING` bodies, and next to them `LARGE_WAITING` of over 1 MB, `LARGE_BYTES` together.
//! The large ones have a queue of their own in the daemon, a slow one: they must not take the small ones' place here.
//!
//! What was not handed over is not scanned, so it is counted (`log.rs`'s counts): the native status has `uploads`.
//!
//! The policy is read again for each multipart request: they are few, and it is small.

use core::ffi::{c_int, c_void};
use std::cell::Cell;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cfm_tables::uploads::{LABEL_IN, Mode, after_filename, json, label, policy};
use ngx::ffi::{NGX_HTTP_POST, NGX_HTTP_PUT, NGX_LOG_WARN, ngx_http_request_t, ngx_str_t};
use ngx::http::HttpModuleMainConf;
use ngx::ngx_log_error;

use crate::shared::str_of;
use crate::{Module, content_type};

const NONE: c_int = 0;
const HANDED: c_int = 1;
pub const INLINE: c_int = 2;
pub const UNREAD: c_int = 3;
const NO_POLICY: c_int = -1;
const BAD_CALL: c_int = -2;
const FAILED: c_int = -5;

/// The policy without `cfm_uploads`.
const POLICY: &str = "/var/lib/cfm/nginx/uploads.conf";
/// The daemon writes it every minute; one older than this has no daemon behind it.
const STALE: Duration = Duration::from_secs(180);
/// What may wait for the daemon, which takes it every second.
const WAITING: usize = 1000;
/// The daemon's own line between the two (CFM `internal/clam/queue.go`).
const LARGE: u64 = 1 << 20;
const LARGE_WAITING: usize = 500;
const LARGE_BYTES: u64 = 2 << 30;
const POLICY_MAX: u64 = 4 << 20;
const URI_MAX: usize = 4096;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Str {
    data: *const u8,
    len: usize,
}

#[repr(C)]
pub struct In {
    size: u32,
    reserved: u32,
    ip: Str,
    waf: Str,
    rule: Str,
    tag: Str,
}

impl Str {
    /// # Safety
    /// `data` is null or points to `len` bytes that outlive `'a`.
    unsafe fn get<'a>(self) -> &'a [u8] {
        // SAFETY: as above
        if self.data.is_null() { &[] } else { unsafe { core::slice::from_raw_parts(self.data, self.len) } }
    }
}

fn read_policy(path: &Path) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let m = f.metadata().ok()?;
    if !m.is_file() || m.len() > POLICY_MAX {
        return None;
    }
    // (a time in the future is a clock that was set: the daemon is there)
    if SystemTime::now().duration_since(m.modified().ok()?).is_ok_and(|age| age > STALE) {
        return None;
    }
    let mut s = String::with_capacity(m.len() as usize);
    f.read_to_string(&mut s).ok()?;
    Some(s)
}

enum Body {
    Memory(Vec<u8>),
    File(PathBuf, RawFd),
}

/// The whole body that was read. None: none was.
///
/// # Safety
/// `r` is a live main request.
unsafe fn body(r: *mut ngx_http_request_t) -> Option<Body> {
    // SAFETY: nginx's own body, alive with the request; `name` is the file that nginx made for it
    unsafe {
        let rb = (*r).request_body;
        // (a request whose body nginx threw away has none here. Never ask `discard_body()`: CLAUDE.md, "a request's bits")
        if rb.is_null() {
            return None;
        }
        let tf = (*rb).temp_file;
        if !tf.is_null() {
            let name = str_of(&(*tf).file.name);
            return (!name.is_empty()).then(|| Body::File(PathBuf::from(OsStr::from_bytes(name)), (*tf).file.fd));
        }
        let mut all = Vec::new();
        let mut cl = (*rb).bufs;
        while !cl.is_null() {
            let b = (*cl).buf;
            if !b.is_null() && !(*b).pos.is_null() && (*b).last > (*b).pos {
                all.extend_from_slice(core::slice::from_raw_parts((*b).pos, (*b).last.offset_from((*b).pos) as usize));
            }
            cl = (*cl).next;
        }
        (!all.is_empty()).then_some(Body::Memory(all))
    }
}

/// A name no other upload has: the time first, so that names sort by it.
fn name() -> String {
    thread_local!(static N: Cell<u32> = const { Cell::new(0) });
    let n = N.replace(N.get().wrapping_add(1));
    let ms = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis());
    let mut s = String::new();
    let _ = write!(s, "{ms:014}-{}-{n}", std::process::id());
    s
}

fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    // (one that is there is somebody's, and stays)
    let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    f.write_all(bytes).inspect_err(|_| {
        let _ = fs::remove_file(path);
    })
}

/// A panel's account transfer: no verdict holds it up, whatever the site's mode. `path` as nginx routes it (decoded, no
/// `..`), so that no other upload passes for one.
fn never_waits(path: &[u8]) -> bool {
    path.starts_with(b"/acctxfer")
}

/// Whether a body of `size` may wait in `dir` with what is there.
fn room(dir: &Path, size: u64) -> io::Result<bool> {
    let (mut large, mut bytes, mut rest) = (0, size, 0);
    for e in fs::read_dir(dir)? {
        // (one that the daemon takes meanwhile counts as a small one)
        match e?.metadata().map_or(0, |m| m.len()) {
            n if n > LARGE => {
                large += 1;
                bytes = bytes.saturating_add(n);
            }
            _ => rest += 1,
        }
    }
    // (`rest` has the notes too, those of the large ones among them)
    Ok(if size > LARGE { large < LARGE_WAITING && bytes <= LARGE_BYTES } else { rest < 2 * WAITING + LARGE_WAITING })
}

/// Puts the body, then its note, into `dir`; on a failure neither stays. Without a body, the note alone.
fn hand_over(dir: &Path, body: Option<&Body>, size: u64, note: &[u8]) -> io::Result<()> {
    if !room(dir, if body.is_some() { size } else { 0 })? {
        return Err(io::Error::other("too much waits for the daemon"));
    }
    let name = name();
    let to = |end: &str| dir.join(format!("{name}{end}"));
    let (file, part, last) = (to(".body"), to(".part"), to(".note"));
    let done = match body {
        None => Ok(()),
        Some(Body::File(from, _)) => fs::hard_link(from, &file),
        Some(Body::Memory(b)) => write_new(&file, b),
    }
    .and_then(|()| write_new(&part, note))
    .and_then(|()| fs::rename(&part, &last));
    if done.is_err() {
        let _ = fs::remove_file(&part);
        let _ = fs::remove_file(&file);
    }
    done
}

/// What goes with an upload: whose it is, and what the WAF made of its request.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Seen {
    pub ip: Vec<u8>,
    pub waf: Vec<u8>,
    pub rule: Vec<u8>,
    pub tag: Vec<u8>,
}

impl Seen {
    /// Nothing hit; `partial`: not all of the rules ran.
    pub fn clean(ip: &[u8], partial: bool) -> Seen {
        Seen { ip: ip.to_vec(), waf: if partial { b"partial".to_vec() } else { b"none".to_vec() }, ..Seen::default() }
    }
}

/// See the module's text.
///
/// # Safety
/// `r` is the live request the caller runs for; `in` is its struct, and what it points to is there for the length of
/// the call. To be called in a worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_upload_v1(r: *mut c_void, input: *const In) -> c_int {
    if r.is_null() || input.is_null() {
        return BAD_CALL;
    }
    // SAFETY: the caller's word (above); `size` is read before anything behind it
    unsafe {
        if ((*input).size as usize) < size_of::<In>() {
            return BAD_CALL;
        }
        let input = &*input;
        let of = |s: Str| s.get().to_vec();
        let seen = Seen { ip: of(input.ip), waf: of(input.waf), rule: of(input.rule), tag: of(input.tag) };
        let r = (*(r as *mut ngx_http_request_t)).main;
        crate::hit::compare_upload(r, &seen);
        hand(r, &seen)
    }
}

const FORM: &[u8] = b"multipart/form-data";

/// Might it have a file to scan?
///
/// # Safety
/// `r` is live.
pub unsafe fn is_form(r: *mut ngx_http_request_t) -> bool {
    // SAFETY: as above
    unsafe { content_type((*r).headers_in.content_type).windows(FORM.len()).any(|w| w.eq_ignore_ascii_case(FORM)) }
}

/// The body of `cfm_upload_v1`, for cfm-edge itself too.
///
/// # Safety
/// `r` is live, in its worker's thread.
pub unsafe fn hand(r: *mut ngx_http_request_t, seen: &Seen) -> c_int {
    // SAFETY: as above
    unsafe {
        let method = (*r).method as u32;
        if method != NGX_HTTP_POST && method != NGX_HTTP_PUT {
            return NONE;
        }
        if !is_form(r) {
            return NONE;
        }
        // nginx has it in lower case, without port and last dot; empty: the request names none
        let host = str_of(&(*r).headers_in.server);
        let set = Module::main_conf(&*r).map(|c| str_of(&c.uploads)).filter(|p| !p.is_empty());
        let Some(text) = read_policy(Path::new(OsStr::from_bytes(set.unwrap_or(POLICY.as_bytes())))) else {
            crate::log::upload_lost(false);
            return NO_POLICY;
        };
        let (dir, max) = match policy(&text, host) {
            None => {
                crate::log::upload_lost(false);
                return NO_POLICY;
            }
            Some((Mode::Off, ..)) => return NONE,
            Some((Mode::Inline, ..)) if !never_waits(str_of(&(*r).uri)) => return INLINE,
            Some((Mode::Inline | Mode::Scan, dir, max)) => (Path::new(dir), max),
        };
        if (*r).request_body.is_null() {
            return UNREAD;
        }
        let Some(body) = body(r) else { return NONE };
        let Some(mut note) = note(r, host, &body, seen) else { return NONE };
        let size = match &body {
            Body::Memory(b) => b.len() as u64,
            Body::File(path, _) => fs::metadata(path).map_or(0, |m| m.len()),
        };
        json(&mut note, "size", size.to_string().as_bytes());
        note.extend_from_slice(if note.is_empty() { b"{}" } else { b"}" });
        match hand_over(dir, (size <= max).then_some(&body), size, &note) {
            Ok(()) => HANDED,
            Err(e) => {
                ngx_log_error!(
                    NGX_LOG_WARN,
                    (*(*r).connection).log,
                    "ngx_cfm: cfm_uploads: an upload could not be handed over: {}",
                    e
                );
                crate::log::upload_lost(true);
                FAILED
            }
        }
    }
}

/// What is said of an upload, as the beginning of a JSON object. None: there is no file in it.
///
/// # Safety
/// As [`hand`]'s.
unsafe fn note(r: *mut ngx_http_request_t, host: &[u8], body: &Body, seen: &Seen) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    let shown = match body {
        Body::Memory(b) => after_filename(b).map(|_| &b[..])?,
        // One in a file is over nginx's buffer: it goes as it is, a file part may be anywhere in it.
        Body::File(_, fd) if *fd >= 0 => {
            head.resize(LABEL_IN, 0);
            // SAFETY: nginx's own descriptor: it stays open
            let f = std::mem::ManuallyDrop::new(unsafe { File::from_raw_fd(*fd) });
            let n = f.read_at(&mut head, 0).unwrap_or(0);
            &head[..n]
        }
        Body::File(..) => &[],
    };
    // SAFETY: as above; the request's own strings
    let (uri, method) = unsafe { (str_of(&(*r).unparsed_uri), str_of(&(*r).method_name)) };
    let mut note = Vec::with_capacity(512);
    json(&mut note, "ip", &seen.ip);
    json(&mut note, "host", host);
    json(&mut note, "uri", &uri[..uri.len().min(URI_MAX)]);
    json(&mut note, "method", method);
    json(&mut note, "filename", label(shown));
    json(&mut note, "reason", &seen.tag);
    json(&mut note, "waf", &seen.waf);
    json(&mut note, "waf_rule_id", &seen.rule);
    Some(note)
}

/// What becomes of an upload of this request's site, if it has one: None, nothing. Some(true): its visitor waits for the scan.
///
/// # Safety
/// `r` is live.
pub unsafe fn due(r: *mut ngx_http_request_t) -> Option<bool> {
    // SAFETY: as above
    unsafe {
        if !matches!((*r).method as u32, NGX_HTTP_POST | NGX_HTTP_PUT) || !is_form(r) {
            return None;
        }
        here(r)
    }
}

/// The same for whatever upload there may be, at this address of this site.
///
/// # Safety
/// As [`due`]'s.
pub unsafe fn here(r: *mut ngx_http_request_t) -> Option<bool> {
    // SAFETY: as above
    unsafe {
        let set = Module::main_conf(&*r).map(|c| str_of(&c.uploads)).filter(|p| !p.is_empty());
        let text = read_policy(Path::new(OsStr::from_bytes(set.unwrap_or(POLICY.as_bytes()))))?;
        match policy(&text, str_of(&(*r).headers_in.server))?.0 {
            Mode::Off => None,
            Mode::Scan => Some(false),
            Mode::Inline => Some(!never_waits(str_of(&(*r).uri))),
        }
    }
}

/// Where a body that is in memory lies for a scan that its visitor waits for; the daemon removes it after that, or sweeps it ten minutes later
/// (CFM's `cfm_clamav.lua` wrote it there too, and the daemon takes one from nowhere else).
const PENDING: &str = "/var/lib/cfm/scanner/pending";
/// The daemon's word on that wait, in the Lua it writes for `cfm_clamav.lua`.
const WAIT: &str = "/var/lib/cfm/lua/cfm_clamav_config.lua";

/// How long a visitor waits for a scan at the most; None: nobody does.
pub fn wait() -> Option<u32> {
    cfm_tables::uploads::wait(&fs::read_to_string(WAIT).unwrap_or_default())
}

/// A question to the daemon: has this upload something in it?
pub struct Question {
    pub text: Vec<u8>,
    /// a file of ours, which is the daemon's once it was asked
    pub copied: Option<PathBuf>,
}

/// Of an upload that [`hand`] said [`INLINE`] of, its body read. None: it has no file, or cannot be shown to the daemon (a line says why, and it counts as lost).
///
/// # Safety
/// As [`hand`]'s.
pub unsafe fn question(r: *mut ngx_http_request_t, seen: &Seen) -> Option<Question> {
    // SAFETY: as above
    unsafe {
        let body = body(r)?;
        let mut text = note(r, str_of(&(*r).headers_in.server), &body, seen)?;
        let (path, copied) = match body {
            Body::File(path, _) => (path, None),
            Body::Memory(b) => {
                let id = crate::flow::var(r, "request_id");
                let who: String = seen.ip.iter().map(|&c| if c.is_ascii_alphanumeric() { c as char } else { '_' }).collect();
                let ms = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis());
                let path = Path::new(PENDING).join(format!("upload_{ms}_{who}_{}", String::from_utf8_lossy(&id[..id.len().min(8)])));
                if let Err(e) = write_new(&path, &b) {
                    ngx_log_error!(NGX_LOG_WARN, (*(*r).connection).log, "ngx_cfm: cfm_uploads: an upload could not be written for its scan: {}", e);
                    crate::log::upload_lost(true);
                    return None;
                }
                (path.clone(), Some(path))
            }
        };
        json(&mut text, "body_file", path.as_os_str().as_bytes());
        text.extend_from_slice(if copied.is_some() { b",\"already_copied\":true}" } else { b"}" });
        Some(Question { text, copied })
    }
}

/// `cfm_uploads`'s value, as the configuration has it.
pub const fn unset() -> ngx_str_t {
    ngx_str_t { len: 0, data: core::ptr::null_mut() }
}
