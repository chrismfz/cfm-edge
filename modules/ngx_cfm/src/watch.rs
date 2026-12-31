//! A file the cfm daemon writes, watched by each worker: `cfm_tables` (tables.rs) and
//! `cfm_cache_policy` (cache.rs). Moved out of `tables.rs`, whose text says why a copy per worker.
//!
//! Each worker looks at the file every `interval`, and when it is another one reads it, checks all
//! of it and has it from then on. A file that is not there or is refused leaves what the worker
//! has.

use core::ffi::{c_char, c_void};
use core::fmt::Write;
use core::ptr;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use ngx::ffi::{
    NGX_LOG_INFO, NGX_LOG_WARN, ngx_add_timer, ngx_conf_t, ngx_cycle_t, ngx_event_t, ngx_int_t, ngx_log_t,
    ngx_msec_t, ngx_parse_size, ngx_parse_time, ngx_str_t, ngx_worker,
};
use ngx::ngx_log_error;

use crate::shared::{ID_LEN, ReadErr, file_id, mono_secs, open_dir, read_at, safe, str_of};

/// Default and bounds of `max=`: 200,000 bans, CFM's most, are 1.6 MB (4.8 if all are IPv6).
const MAX_DEFAULT: usize = 8 << 20;
const MAX_MIN: usize = 64 << 10;
const MAX_MAX: usize = 64 << 20;
/// Default and lower bound of `interval=`, in ms.
const INTERVAL_DEFAULT: ngx_msec_t = 1_000;
const INTERVAL_MIN: ngx_msec_t = 100;
/// The same trouble is said again this often.
const SAY_AGAIN_SECS: u64 = 3600;

/// A directive's part of the module's main conf.
#[repr(C)]
pub struct Conf {
    path: ngx_str_t,
    /// `spare=`; null: none
    spare: ngx_str_t,
    max: usize,
    interval: ngx_msec_t,
    owner: u32,
}

impl Conf {
    /// A file that another directive names, looked at every second.
    pub fn of(path: ngx_str_t) -> Self {
        Conf { path, max: MAX_MIN, interval: INTERVAL_DEFAULT, ..Default::default() }
    }

    pub fn configured(&self) -> bool {
        !self.path.data.is_null()
    }
}

impl Default for Conf {
    fn default() -> Self {
        let none = || ngx_str_t { len: 0, data: ptr::null_mut() };
        Conf { path: none(), spare: none(), max: 0, interval: 0, owner: 0 }
    }
}

const _: () = assert!(core::mem::align_of::<Conf>() <= 8);

/// `<directive> <path> [spare=<path>] [max=<size>] [interval=<time>] [owner=<uid>];`
///
/// # Safety
/// nginx calls the directive with the configuration being parsed.
pub unsafe fn directive(cf: *mut ngx_conf_t, c: &mut Conf) -> *mut c_char {
    fn no(why: &'static core::ffi::CStr) -> *mut c_char {
        why.as_ptr() as *mut c_char
    }
    // SAFETY: as above
    unsafe {
        if !c.path.data.is_null() {
            return no(c"is duplicate");
        }
        let args = (*cf).args;
        let v = (*args).elts as *mut ngx_str_t;
        let path = *v.add(1);
        if str_of(&path).first() != Some(&b'/') {
            return no(c"needs an absolute path");
        }
        let (mut max, mut interval, mut owner) = (MAX_DEFAULT, INTERVAL_DEFAULT, 0);
        let mut spare = Conf::default().spare;
        for i in 2..(*args).nelts {
            let a = *v.add(i);
            let s = str_of(&a);
            let text = |rest: &[u8]| ngx_str_t { len: rest.len(), data: rest.as_ptr() as *mut u8 };
            if let Some(rest) = s.strip_prefix(b"max=") {
                let n = ngx_parse_size(&mut text(rest));
                if n < MAX_MIN as isize || n > MAX_MAX as isize {
                    return no(c"has an invalid max= (64k to 64m)");
                }
                max = n as usize;
            } else if let Some(rest) = s.strip_prefix(b"interval=") {
                let ms = ngx_parse_time(&mut text(rest), 0);
                if ms < INTERVAL_MIN as ngx_int_t {
                    return no(c"has an invalid interval= (100ms or more)");
                }
                interval = ms as ngx_msec_t;
            } else if let Some(rest) = s.strip_prefix(b"spare=") {
                if rest.first() != Some(&b'/') || rest == str_of(&path) {
                    return no(c"has an invalid spare= (another absolute path)");
                }
                spare = text(rest);
            } else if let Some(rest) = s.strip_prefix(b"owner=") {
                match core::str::from_utf8(rest).ok().and_then(|x| x.parse().ok()) {
                    Some(u) => owner = u,
                    None => return no(c"has an invalid owner= (a numeric uid)"),
                }
            } else {
                return no(c"has an unknown parameter (spare=, max=, interval=, owner=)");
            }
        }
        *c = Conf { path, spare, max, interval, owner };
        ptr::null_mut()
    }
}

/// What a file holds.
pub trait Held: Sized {
    /// the directive, for the log
    const NAME: &'static str;
    /// The one before stays too, for what began under it.
    const KEEPS: bool = false;
    fn open(file: Vec<u8>) -> Result<Self, String>;
    /// Is `file` what this holds, written again? Then it is not opened, and only its time is new.
    fn renew(&mut self, _file: &[u8]) -> bool {
        false
    }
    /// the content number
    fn seq(&self) -> u64;
    /// when the daemon wrote it
    fn written(&self) -> i64;
    /// its counts, as members of a JSON object, each with a comma in front
    fn counts(&self, o: &mut String);
}

/// A worker's own copy. A worker is one thread.
pub struct Watch<T> {
    ev: ngx_event_t,
    interval: ngx_msec_t,
    owner: u32,
    max: usize,
    /// the daemon's file, then `spare=`
    files: Vec<Source>,
    held: Option<T>,
    before: Option<T>,
    /// which of them it is from
    from: usize,
    loaded_at: i64,
    /// how often there was something new
    loads: u64,
}

/// A look at a file.
enum Looked<T> {
    /// nothing to take: as before, not there, or refused
    Same,
    /// what it had, written again
    Renewed,
    New(T),
}

struct Source {
    /// the directive's, for the log
    name: &'static str,
    path: PathBuf,
    shown: String,
    /// not being there is no trouble
    spare: bool,
    /// the last file dealt with, whether it was taken or refused
    tried: [u64; ID_LEN],
    /// the trouble that stands, and when it was last said
    trouble: String,
    said_at: u64,
}

impl Source {
    fn new(name: &'static str, path: &ngx_str_t, spare: bool) -> Self {
        let raw = str_of(path);
        Source {
            name,
            path: PathBuf::from(OsStr::from_bytes(raw)),
            shown: safe(raw),
            spare,
            tried: [0; ID_LEN],
            trouble: String::new(),
            said_at: 0,
        }
    }

    /// What the file holds, if it is another one than last time and a good one. `had`: what was taken from it before.
    fn look<T: Held>(&mut self, log: *mut ngx_log_t, owner: u32, max: usize, had: Option<&mut T>) -> Looked<T> {
        // lstat: a link is another file, and is refused at the open
        let id = match std::fs::symlink_metadata(&self.path) {
            Ok(m) => file_id(&m),
            Err(e) => {
                self.tried = [0; ID_LEN]; // whatever comes back is read
                // (the daemon's start makes /run/cfm, and lets the workers in a moment later)
                use std::io::ErrorKind::{NotFound, PermissionDenied};
                if self.spare && matches!(e.kind(), NotFound | PermissionDenied) {
                    self.trouble.clear();
                } else {
                    self.say(log, &e.to_string());
                }
                return Looked::Same;
            }
        };
        if id == self.tried {
            if !self.trouble.is_empty() {
                let still = self.trouble.clone();
                self.say(log, &still);
            }
            return Looked::Same;
        }
        let read = open_dir(&self.path, owner)
            .and_then(|(d, name)| read_at(owner, &d, &name, Some(id), max as u64));
        if let (Ok(file), Some(had)) = (&read, had)
            && had.renew(file)
        {
            self.tried = id;
            self.trouble.clear();
            return Looked::Renewed;
        }
        match read.map(T::open) {
            Ok(Ok(t)) => {
                self.tried = id;
                self.trouble.clear();
                return Looked::New(t);
            }
            Ok(Err(why)) => {
                self.tried = id;
                self.say(log, &why);
            }
            Err(ReadErr::Refused(id, why)) => {
                self.tried = id;
                self.say(log, &why);
            }
            Err(ReadErr::Io(why)) => self.say(log, &why),
            // replaced meanwhile: read at the next tick
            Err(ReadErr::Moved | ReadErr::Absent) => (),
        }
        Looked::Same
    }

    /// Trouble with the file: when it is new, then hourly. Every worker meets it; the first
    /// one says it where a node logs, the others at info.
    fn say(&mut self, log: *mut ngx_log_t, why: &str) {
        let now = mono_secs();
        if self.trouble == why && now.saturating_sub(self.said_at) < SAY_AGAIN_SECS {
            return;
        }
        if self.trouble != why {
            self.trouble = why.to_owned();
        }
        self.said_at = now;
        // SAFETY: nginx's number of this worker, set before init_process
        let level = if unsafe { ngx_worker } == 0 { NGX_LOG_WARN } else { NGX_LOG_INFO };
        ngx_log_error!(level, log, "ngx_cfm: {}: {} not loaded: {} (kept what is loaded)", self.name, self.shown, why);
    }
}

fn unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

impl<T: Held> Watch<T> {
    /// From init_process, in a worker: reads the file before the first connection, and watches
    /// it. It lives as long as the process.
    ///
    /// # Safety
    /// A new worker with its live cycle.
    pub unsafe fn start(cycle: *mut ngx_cycle_t, c: &Conf) -> *mut Watch<T> {
        // SAFETY: as above
        unsafe {
            let log = (*cycle).log;
            let mut files = vec![Source::new(T::NAME, &c.path, false)];
            if !c.spare.data.is_null() {
                files.push(Source::new(T::NAME, &c.spare, true));
            }
            ngx_log_error!(NGX_LOG_INFO, log, "ngx_cfm: {}: watching {} every {}ms", T::NAME, files[0].shown, c.interval);
            let w = Box::into_raw(Box::new(Watch {
                ev: core::mem::zeroed(),
                interval: c.interval,
                owner: c.owner,
                max: c.max,
                files,
                held: None,
                before: None,
                from: 0,
                loaded_at: 0,
                loads: 0,
            }));
            (*w).ev.handler = Some(tick::<T>);
            (*w).ev.data = w as *mut c_void;
            (*w).ev.log = log;
            // a pending tick never keeps a worker that is shutting down alive
            (*w).ev.set_cancelable(1);
            (*w).look(log);
            // the workers one after the other, not all in one millisecond
            ngx_add_timer(ptr::addr_of_mut!((*w).ev), (*w).interval + (ngx_worker as ngx_msec_t % 64));
            w
        }
    }

    /// Looks at the files now.
    pub fn look_now(&mut self, log: *mut ngx_log_t) {
        self.look(log);
    }

    /// How often there was something new: another number, another content.
    pub fn loads(&self) -> u64 {
        self.loads
    }

    pub fn held(&self) -> Option<&T> {
        self.held.as_ref()
    }

    /// The one before (`KEEPS`).
    pub fn before(&self) -> Option<&T> {
        self.before.as_ref()
    }

    /// Reads each file that is another one than before. The spare counts only while it is the
    /// newer: the daemon writes there what it cannot write to the first (a full disk).
    fn look(&mut self, log: *mut ngx_log_t) {
        for i in 0..self.files.len() {
            let f = &mut self.files[i];
            let had = if i == self.from { self.held.as_mut() } else { None };
            let t = match f.look::<T>(log, self.owner, self.max, had) {
                Looked::Same => continue,
                Looked::Renewed => {
                    self.loaded_at = unix_secs();
                    continue;
                }
                Looked::New(t) => t,
            };
            // (its own file always goes on, even if the clock went back)
            // At a tie the first file: the daemon goes back to it.
            if i != self.from && self.held.as_ref().is_some_and(|had| t.written() < had.written() + i as i64) {
                continue;
            }
            if self.held.is_none() || i != self.from {
                ngx_log_error!(NGX_LOG_INFO, log, "ngx_cfm: {}: loaded, content {} of {}", T::NAME, t.seq(), f.shown);
            }
            self.from = i;
            self.loaded_at = unix_secs();
            self.loads += 1;
            let had = self.held.replace(t);
            if T::KEEPS {
                self.before = had;
            }
        }
    }

    pub fn status(&self, o: &mut String) {
        o.push_str(r#"{"state":"on","path":"#);
        crate::status::text(o, &self.files[0].shown);
        o.push_str(r#","loaded":"#);
        match &self.held {
            None => o.push_str("null"),
            Some(t) => {
                let _ = write!(o, r#"{{"seq":{},"written":{},"at":{},"spare":{}"#, t.seq(), t.written(), self.loaded_at, self.from > 0);
                t.counts(o);
                o.push('}');
            }
        }
        o.push_str(r#","trouble":"#);
        match self.files.iter().find(|f| !f.trouble.is_empty()) {
            None => o.push_str("null"),
            Some(f) => crate::status::text(o, &f.trouble),
        }
        o.push('}');
    }
}

/// A worker that drains goes on: its requests are asked about too.
unsafe extern "C" fn tick<T: Held>(ev: *mut ngx_event_t) {
    // SAFETY: our event, its data our Watch, in the worker's own thread; no lookup is on the way
    unsafe {
        let w = &mut *((*ev).data as *mut Watch<T>);
        w.look((*ev).log);
        ngx_add_timer(ev, w.interval);
    }
}
