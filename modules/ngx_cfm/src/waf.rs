//! `cfm_waf_rules <path>;`: the native WAF engine (NATIVE-WAF.md).
//!
//! The directive reads CFM's rules file once, at configuration load, in the
//! master: the workers inherit the loaded set, and a reload loads the file
//! again (the old workers keep their set until they drain). The set lives
//! until its cycle's pool is destroyed (a pool cleanup drops it).
//!
//! What it never does: fail `-t`, or decide. A file that is missing, not
//! JSON, of an unknown `version` or of a newer `engine_min` loads no rule (a
//! warn line says why); a rule this engine cannot run is left out
//! (`not_loaded=` in the load line). The Lua asks `cfm_waf_loaded_v1` before it trusts a
//! hit: of a rule left out nobody says anything. The load line is at warn (nginx copies only warn and above to the
//! stderr of `cfm-edge -t`, where CFM reads it), once per configuration load.
//!
//! Per request it keeps the body's first bytes ([`Capture`], in ngx_cfm's body
//! filter), as many as the rules its method and Content-Type let run read, and
//! answers `$cfm_waf_hits` once the body was read whole: `v=1 set=<12 hex>
//! done=1 [nr=<id>,…] <id>:<tag>;t=…`. The whole body goes by the rules that
//! search it (`"scope": "whole"`, [`Whole`]) and is not kept for them. `nr=` names the rules whose input it did
//! not have (a part, with `cfm_body` off). A body not read, or cut short, gives
//! no line ("not found"): not reported, never clean. The rules of
//! `phase: request` are asked by the Lua (`waf_request.rs`).

use core::ffi::{c_char, c_int, c_void};
use core::ptr;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use crate::shared::str_of;
use cfm_body::Tap;
use cfm_waf::{Body, BodyStatus, Needs, Part, Request, RuleSet, Whole};
use ngx::ffi::{
    NGX_LOG_WARN, ngx_command_t, ngx_conf_t, ngx_http_request_t, ngx_pool_cleanup_add, ngx_str_t,
    ngx_table_elt_t,
};
use ngx::ngx_log_error;

/// The rules file's largest size this reads (the JSON reader's own bound).
const MAX_FILE: u64 = 8 << 20;

/// Whether the configuration being read has `cfm_waf_rules` (cleared by
/// preconfiguration, set by the directive, read by postconfiguration).
pub static ANY: AtomicBool = AtomicBool::new(false);

/// This worker's set, for `cfm_waf_loaded_v1` (set by init_process from the
/// worker's own cycle; null outside a worker or without the directive).
pub(crate) static WORKER_SET: AtomicPtr<RuleSet> = AtomicPtr::new(ptr::null_mut());

unsafe extern "C" fn set_drop(data: *mut c_void) {
    if !data.is_null() {
        // SAFETY: the Box the directive leaked, dropped once by its pool
        drop(unsafe { Box::from_raw(data as *mut RuleSet) });
    }
}

/// `cfm_waf_rules <absolute path>;` (http block).
///
/// # Safety
/// nginx calls it with the configuration being parsed and this module's
/// main conf.
pub unsafe extern "C" fn directive(
    cf: *mut ngx_conf_t,
    _cmd: *mut ngx_command_t,
    conf: *mut c_void,
) -> *mut c_char {
    // SAFETY: as above
    unsafe {
        let mcf = &mut *(conf as *mut crate::certs::MainConf);
        if !mcf.waf.is_null() {
            return c"is duplicate".as_ptr() as *mut c_char;
        }
        let v = (*(*cf).args).elts as *mut ngx_str_t;
        let path = str_of(&*v.add(1)).to_vec();
        if path.first() != Some(&b'/') {
            return c"needs an absolute path".as_ptr() as *mut c_char;
        }
        let p = String::from_utf8_lossy(&path).into_owned();
        let set = match std::fs::metadata(&p) {
            Ok(m) if m.len() > MAX_FILE => RuleSet::failed(format!("larger than {MAX_FILE} bytes")),
            Ok(_) => match std::fs::read(&p) {
                Ok(b) => RuleSet::load(&b),
                Err(e) => RuleSet::failed(format!("unreadable: {e}")),
            },
            Err(e) => RuleSet::failed(format!("unreadable: {e}")),
        };
        // warn, always: nginx copies only warn and above to the stderr of
        // `cfm-edge -t`, where CFM's `cfm edge waf on` reads this line; one
        // line per configuration load
        let level = NGX_LOG_WARN;
        ngx_log_error!(
            level,
            (*cf).log,
            "ngx_cfm: cfm_waf_rules {}: {}",
            cfm_waf::escape(&path),
            set.summary()
        );
        let cln = ngx_pool_cleanup_add((*cf).pool, 0);
        if cln.is_null() {
            return c"out of memory".as_ptr() as *mut c_char;
        }
        let b = Box::into_raw(Box::new(set));
        (*cln).data = b as *mut c_void;
        (*cln).handler = Some(set_drop);
        mcf.waf = b;
        mcf.waf_rates = crate::waf_rate::add(cf, &crate::waf_rate::WAF);
        mcf.waf_pushed = crate::waf_rate::add(cf, &crate::waf_rate::PUSHED);
        ANY.store(true, Ordering::Relaxed);
        ptr::null_mut()
    }
}

/// How many rules a configuration loaded, on a body and on a request, and the
/// set's id; None without one.
pub fn loaded(mcf: Option<&crate::certs::MainConf>) -> Option<(usize, String)> {
    // SAFETY: as in `active`
    let s = unsafe { mcf?.waf.as_ref() }?;
    let n = s.loaded();
    (n > 0).then(|| (n, s.set_id().to_string()))
}

/// The set of a configuration, if it has the directive and loaded a rule on a
/// body.
pub fn active(mcf: Option<&crate::certs::MainConf>) -> Option<&'static RuleSet> {
    let m = mcf?;
    if m.waf.is_null() {
        return None;
    }
    // SAFETY: the set lives with its cycle's pool, which outlives every
    // request and worker of that cycle
    let s = unsafe { &*m.waf };
    if s.rules.is_empty() { None } else { Some(s) }
}

/// In a worker: remember its own set for `cfm_waf_loaded_v1`, and its counts.
pub fn init_worker(mcf: Option<&crate::certs::MainConf>) {
    let p = mcf.map(|m| m.waf).unwrap_or(ptr::null_mut());
    WORKER_SET.store(p, Ordering::Relaxed);
    // SAFETY: the zone of this configuration, the worker's own
    unsafe {
        crate::waf_rate::init_worker(mcf.map_or(ptr::null_mut(), |m| m.waf_rates), &crate::waf_rate::WAF);
        crate::waf_rate::init_worker(mcf.map_or(ptr::null_mut(), |m| m.waf_pushed), &crate::waf_rate::PUSHED);
    }
}

/// The status of a body for the `body_status` target.
pub fn status_of(facts: Option<&cfm_body::Facts>) -> BodyStatus {
    match facts {
        None => BodyStatus::Unparsed,
        Some(f) if f.no_boundary || f.garbled => BodyStatus::Malformed,
        Some(_) => BodyStatus::Ok,
    }
}

/// What a body is to PHP, once it was read whole.
pub enum Read {
    /// not parsed (`cfm_body` off), or its parts were not asked for
    No,
    Other,
    Form,
    /// and whether PHP may read others (`Facts::glued`)
    Parts(Vec<cfm_body::Range>, bool),
}

/// What is kept of one request's body for the rules.
pub struct Capture {
    needs: Needs,
    raw: Vec<u8>,
    len: u64,
    /// The Content-Type the body was read under.
    ct: Vec<u8>,
    read: Read,
    status: BodyStatus,
    /// The search of the whole body, when a rule asks for one. The scanner's tap
    /// ([`Self::tap`]) holds it too; neither is called from within the other.
    whole: Option<Rc<RefCell<Whole<'static>>>>,
}

impl Capture {
    /// # Safety
    /// `r` is a live main request.
    pub unsafe fn new(set: &'static RuleSet, r: *mut ngx_http_request_t) -> Capture {
        // SAFETY: as above
        unsafe { Capture::of(set, r, str_of(&(*r).method_name)) }
    }

    /// The same, as if the request had this method.
    ///
    /// # Safety
    /// `r` is a live main request.
    pub unsafe fn of(set: &'static RuleSet, r: *mut ngx_http_request_t, method: &[u8]) -> Capture {
        // SAFETY: the request's headers, alive with it
        let (hs, ct) = unsafe {
            (
                headers(r),
                crate::content_type((*r).headers_in.content_type).into_owned(),
            )
        };
        let needs = set.needs(method, &hs);
        let whole = Whole::new(set, method, &hs);
        Capture {
            needs,
            raw: Vec::new(),
            len: 0,
            ct,
            read: Read::No,
            status: BodyStatus::Unparsed,
            whole: whole.map(|w| Rc::new(RefCell::new(w))),
        }
    }

    /// The scanner says what the parts hold as it reads them, when a rule
    /// searches them whole.
    pub fn tap(&self) -> Option<impl FnMut(Tap) + use<>> {
        let w = self.whole.as_ref().filter(|w| w.borrow().parts())?.clone();
        Some(move |t: Tap| match t {
            Tap::Part {
                inside,
                file,
                name,
                class,
            } => w.borrow_mut().part(inside, file, name, class.name()),
            Tap::Bytes { inside, at, bytes } => w.borrow_mut().bytes(inside, at, bytes),
        })
    }

    /// The scanner reports the parts that start in the first this many bytes.
    pub fn ranges(&self) -> u64 {
        if self.needs.parts {
            self.needs.capture as u64
        } else {
            0
        }
    }

    pub fn feed(&mut self, data: &[u8]) {
        self.len += data.len() as u64;
        if let Some(w) = &self.whole {
            w.borrow_mut().raw(data);
        }
        let cap = self.needs.capture;
        let take = (cap - self.raw.len()).min(data.len());
        if take == 0 {
            return;
        }
        // grows with the body, never past what the rules read
        if self.raw.capacity() - self.raw.len() < take {
            let want = (self.raw.len() * 2).clamp(self.raw.len() + take, cap);
            self.raw.reserve_exact(want - self.raw.len());
        }
        self.raw.extend_from_slice(&data[..take]);
    }

    /// The scanner read the whole body.
    pub fn facts(&mut self, facts: &mut cfm_body::Facts) {
        self.status = status_of(Some(facts));
        self.read = match facts.enc {
            cfm_body::Encoding::Urlencoded => Read::Form,
            cfm_body::Encoding::Multipart if self.needs.parts => {
                Read::Parts(core::mem::take(&mut facts.ranges), facts.glued)
            }
            cfm_body::Encoding::Multipart => Read::No,
            _ => Read::Other,
        };
    }

    /// `$cfm_waf_hits` for a request whose body was read whole.
    ///
    /// # Safety
    /// `r` is a live main request.
    pub unsafe fn line(&self, set: &RuleSet, r: *mut ngx_http_request_t) -> Vec<u8> {
        // SAFETY: as above
        unsafe { self.line_of(set, r, str_of(&(*r).method_name)) }
    }

    /// The same, as if the request had this method.
    ///
    /// # Safety
    /// `r` is a live main request.
    pub unsafe fn line_of(&self, set: &RuleSet, r: *mut ngx_http_request_t, method: &[u8]) -> Vec<u8> {
        let parts: Vec<Part> = match &self.read {
            Read::Parts(v, _) => v
                .iter()
                .map(|p| Part {
                    file: p.file,
                    name: &p.name,
                    filename: &p.filename,
                    ct: &p.ct,
                    class: p.class.name(),
                    start: p.start as usize,
                    end: p.end as usize,
                })
                .collect(),
            _ => Vec::new(),
        };
        // SAFETY: as above
        let (hs, ct) = unsafe {
            (
                headers(r),
                crate::content_type((*r).headers_in.content_type),
            )
        };
        // the Lua changed it since: the origin reads another body than the
        // scanner did
        let same = *ct == *self.ct;
        if let Some(w) = &self.whole {
            w.borrow_mut().finish();
        }
        let whole = self.whole.as_ref().map(|w| w.borrow());
        let req = Request {
            method,
            headers: &hs,
            raw: &self.raw,
            body_len: self.len,
            body: match self.read {
                _ if !same => Body::Unread,
                Read::No => Body::Unread,
                Read::Other => Body::Other,
                Read::Form => Body::Form,
                Read::Parts(_, true) => Body::SomeParts(&parts),
                Read::Parts(_, false) => Body::Parts(&parts),
            },
            body_status: if same {
                self.status
            } else {
                BodyStatus::Unread
            },
            whole: whole.as_deref(),
        };
        set.line(&req).into_bytes()
    }
}

/// The request's header lines, in order, as CFM's Lua gets them
/// (`ngx.req.get_headers`): over HTTP/3 nginx keeps `:authority` and Host out of
/// or beside the list, so both read the host it took from them, first, and no
/// Host line of the list.
///
/// # Safety
/// `r` is a live request, and the slices are used only while it is.
pub(crate) unsafe fn headers<'a>(r: *mut ngx_http_request_t) -> Vec<(&'a [u8], &'a [u8])> {
    let mut hs = Vec::new();
    // SAFETY: the request's header list, alive with it
    unsafe {
        let of = |s: &ngx_str_t| -> &'a [u8] {
            if s.data.is_null() || s.len == 0 {
                return &[];
            }
            core::slice::from_raw_parts(s.data, s.len)
        };
        let server = &(*r).headers_in.server;
        let h3 = (*r).http_version == ngx::ffi::NGX_HTTP_VERSION_30 as ngx::ffi::ngx_uint_t
            && !server.data.is_null();
        if h3 {
            hs.push((&b"host"[..], of(server)));
        }
        let mut part = &raw const (*r).headers_in.headers.part;
        while !part.is_null() {
            let elts = (*part).elts as *const ngx_table_elt_t;
            for i in 0..(*part).nelts {
                let h = &*elts.add(i);
                if h.hash == 0 {
                    continue; // a header nginx removed
                }
                let key = of(&h.key);
                if h3 && key.eq_ignore_ascii_case(b"host") {
                    continue;
                }
                hs.push((key, of(&h.value)));
            }
            part = (*part).next;
        }
    }
    hs
}

/// The engine's version: a binary that has this symbol runs the native WAF
/// engine (CFM's guards read it with `debug/elf`, the Lua through its FFI).
/// Exported (`-Wl,-E`); `smoke.sh` and `%check` check it.
#[unsafe(no_mangle)]
pub extern "C" fn cfm_waf_v1() -> c_int {
    cfm_waf::ENGINE as c_int
}

/// Whether this worker's own set is `set` (the 12 hex digits of a
/// `$cfm_waf_hits` line) and runs rule `id`: 1 yes; 2 it has the rule and does
/// not run it, for its mode is `disabled` (since engine 16); 0 no, another set,
/// without `cfm_waf_rules`, or outside a worker. An answer is trusted, a hit or none, only
/// for a rule this answers 1 for; of any other nobody says anything.
///
/// `set` null: whichever set this worker has. `cfm_waf_request_v1` names none,
/// and its "none hit" is of the rules that loaded: the Lua asks this once per
/// worker for each of its rules. (An engine 7 without this answers 0.)
///
/// # Safety
/// `set` is null, or points to `set_len` readable bytes. To be called in a
/// worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_waf_loaded_v1(set: *const u8, set_len: usize, id: u32) -> c_int {
    let w = WORKER_SET.load(Ordering::Relaxed);
    if w.is_null() {
        return 0;
    }
    // SAFETY: the worker's set lives with its cycle
    let s = unsafe { &*w };
    if !set.is_null() {
        // SAFETY: the caller's bytes
        let want = unsafe { core::slice::from_raw_parts(set, set_len) };
        if s.set_id().as_bytes() != want {
            return 0;
        }
    }
    match s.is_disabled(id) {
        true => 2,
        false => c_int::from(s.is_loaded(id)),
    }
}
