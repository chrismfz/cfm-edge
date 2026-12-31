//! `cfm_waf_excludes`: what CFM excludes from its WAF for a request (NATIVE-WAF-EXCLUDES.md; the file and its
//! reading are the `cfm_waf` crate's `excludes.rs`).
//!
//! With `cfm_waf_excludes <path> [spare=<path>] [max=<size>] [interval=<time>] [owner=<uid>];` in the http block
//! each worker has the list the cfm daemon writes (`/var/lib/cfm/waf-excludes.policy`; `watch.rs`), and CFM's Lua
//! asks. Without the directive, or before there is a file, the answer is "not reported": every rule runs.
//!
//! ```c
//! typedef struct {
//!     uint32_t size;        /* sizeof of this struct */
//!     uint32_t flags;       /* 1: the request's own client is asked about, and cfm_geo_table decides */
//!     cfm_waf_str_t host;   /* $host */
//!     cfm_waf_str_t uri;    /* $uri */
//! } cfm_waf_excluded_in_t;
//! typedef struct {
//!     uint32_t size;        /* sizeof of this struct */
//!     uint32_t critical;    /* only the kept families count */
//!     uint32_t n;           /* how many ids */
//!     uint32_t reserved;    /* 0 */
//!     uint64_t seq;         /* the content number of the list this is from */
//!     uint32_t ids[2048];   /* rules, ascending, each in 16 bits, and above them what it does here: 0: it does not
//!                              count; else a mode, as cfm_waf_decide_v1's `action` has it (engine 24). The number
//!                              0 is for all rules that are not named */
//! } cfm_waf_excluded_t;
//! int cfm_waf_excluded_v1(void *r, const cfm_waf_excluded_in_t *in, cfm_waf_excluded_t *out);
//! ```
//!
//! An entry on a path counts where `uri` is the request's own path as it was sent, for the site gets it as sent.
//!
//! 1: the whole WAF is off for it; 0: it runs, but for what `out` says; -1: not reported; -2: a bad call.
//! Nothing of the answer is this module's memory: between this question and the WAF's the request's body is read,
//! and other requests of the worker ask.

use core::ffi::{c_char, c_int, c_void};
use core::fmt::Write;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::panic::{AssertUnwindSafe, catch_unwind};

use cfm_waf::excludes::{Client, Excludes, Said, plain};
use cfm_waf::judge::Site;
use ngx::ffi::{NGX_LOG_CRIT, ngx_command_t, ngx_conf_t, ngx_cycle_t, ngx_http_request_t, ngx_time};
use ngx::ngx_log_error;

use crate::certs::MainConf;
use crate::waf_request::Str;
use crate::watch::{self, Conf, Held, Watch};

const NOT_REPORTED: c_int = -1;
const BAD_CALL: c_int = -2;
const OUR_CLIENT: u32 = 1;
/// More than CFM has numbers for: 100 to 999 and the CVEs' 1,000.
const IDS: usize = 2048;
/// How many panics are said.
const SAID: u32 = 5;

#[repr(C)]
pub struct In {
    size: u32,
    flags: u32,
    host: Str,
    uri: Str,
}

#[repr(C)]
pub struct Out {
    size: u32,
    critical: u32,
    n: u32,
    reserved: u32,
    seq: u64,
    ids: [u32; IDS],
}

/// # Safety
/// nginx calls it with the configuration being parsed and this module's main conf.
pub unsafe extern "C" fn directive(cf: *mut ngx_conf_t, _cmd: *mut ngx_command_t, conf: *mut c_void) -> *mut c_char {
    // SAFETY: as above
    unsafe { watch::directive(cf, &mut (*(conf as *mut MainConf)).waf_excludes) }
}

impl Held for Excludes {
    const NAME: &'static str = "cfm_waf_excludes";

    fn open(file: Vec<u8>) -> Result<Self, String> {
        // a file is the daemon's, but a worker must not end for one
        catch_unwind(|| Excludes::open(&file)).unwrap_or_else(|_| Err("its reader panicked".into()))
    }

    fn renew(&mut self, file: &[u8]) -> bool {
        catch_unwind(AssertUnwindSafe(|| self.renew(file))).unwrap_or(false)
    }

    fn seq(&self) -> u64 {
        self.seq()
    }

    fn written(&self) -> i64 {
        self.written()
    }

    fn counts(&self, o: &mut String) {
        for (name, n) in ["all", "critical", "rules", "modes", "left_out"].iter().zip(self.counts()) {
            let _ = write!(o, r#","{name}":{n}"#);
        }
    }
}

static mut WORKER: *mut Watch<Excludes> = ptr::null_mut();
/// The directive is there (a worker's, for the status).
static ON: AtomicBool = AtomicBool::new(false);
static PANICS: AtomicU32 = AtomicU32::new(0);

/// # Safety
/// A new worker with its live cycle.
pub unsafe fn init_worker(cycle: *mut ngx_cycle_t, c: &Conf) {
    // SAFETY: as above
    unsafe { WORKER = Watch::start(cycle, c) };
    ON.store(true, Ordering::Relaxed);
}

/// The part of the module's status: of the worker that is asked.
pub fn status(o: &mut String) {
    match worker() {
        Some(w) => w.status(o),
        None if ON.load(Ordering::Relaxed) => o.push_str(r#"{"state":"failed"}"#),
        None => o.push_str(r#"{"state":"off"}"#),
    }
    if o.pop() == Some('}') {
        let _ = write!(o, r#","panics":{}}}"#, PANICS.load(Ordering::Relaxed));
    }
}

fn worker() -> Option<&'static Watch<Excludes>> {
    // SAFETY: as in tables.rs
    unsafe { ptr::addr_of!(WORKER).read().as_ref() }
}

/// The request's client, as cfm_geo_table has it.
struct Asks {
    r: *mut ngx_http_request_t,
    ours: bool,
    known: Option<(Option<[u8; 2]>, Option<u32>)>,
}

impl Asks {
    fn known(&mut self) -> (Option<[u8; 2]>, Option<u32>) {
        if !self.ours {
            return (None, None);
        }
        let r = self.r;
        // SAFETY: a live request, for as long as the call that made this
        *self.known.get_or_insert_with(|| unsafe { crate::geo::of_client(r) })
    }
}

impl Client for Asks {
    fn country(&mut self) -> Option<[u8; 2]> {
        self.known().0
    }

    fn network(&mut self) -> Option<u32> {
        self.known().1
    }
}

/// The same for cfm-edge itself; None: not reported.
///
/// # Safety
/// `r` is a live request, in its worker's thread; `ours`: cfm_geo_table decides.
pub unsafe fn said(r: *mut ngx_http_request_t, host: &[u8], uri: &[u8], ours: bool) -> Option<Said> {
    let x = worker().and_then(Watch::held)?;
    let said = catch_unwind(AssertUnwindSafe(|| {
        let mut who = Asks { r, ours, known: None };
        // SAFETY: as above
        let plain = plain(crate::shared::str_of(unsafe { &(*r).unparsed_uri }), uri);
        x.ask(host, uri, plain, ngx_time() as i64, &mut who)
    }));
    match said {
        Ok(Said::Runs { rules, .. }) if rules.len() > IDS => None,
        said => said.ok(),
    }
}

/// See the module's text.
///
/// # Safety
/// `r` is a live request, `input` and `out` are the caller's, each as large as its `size` says, and the strings live
/// through the call. In the worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_waf_excluded_v1(r: *mut c_void, input: *const In, out: *mut Out) -> c_int {
    if r.is_null() || input.is_null() || out.is_null() {
        return BAD_CALL;
    }
    // SAFETY: as above
    unsafe {
        if ((*input).size as usize) < size_of::<In>() || ((*out).size as usize) < size_of::<Out>() {
            return BAD_CALL;
        }
        let out = &mut *out;
        (out.critical, out.n, out.reserved, out.seq) = (0, 0, 0, 0);
        let Some(x) = worker().and_then(Watch::held) else {
            return NOT_REPORTED;
        };
        out.seq = x.seq();
        let r = r as *mut ngx_http_request_t;
        let input = &*input;
        let said = catch_unwind(AssertUnwindSafe(|| {
            let (host, uri) = (input.host.get().unwrap_or_default(), input.uri.get().unwrap_or_default());
            let mut who = Asks { r, ours: input.flags & OUR_CLIENT != 0, known: None };
            let plain = plain(crate::shared::str_of(&(*r).unparsed_uri), uri);
            x.ask(host, uri, plain, ngx_time() as i64, &mut who)
        }));
        match said {
            Ok(Said::All) => 1,
            // (more than there are numbers: then every rule runs)
            Ok(Said::Runs { rules, .. }) if rules.len() > IDS => NOT_REPORTED,
            Ok(Said::Runs { critical, rules }) => {
                out.critical = critical.into();
                out.n = rules.len() as u32;
                for (to, (id, mode)) in out.ids.iter_mut().zip(rules) {
                    *to = Site::entry(id, mode);
                }
                0
            }
            Err(_) => {
                if PANICS.fetch_add(1, Ordering::Relaxed) < SAID {
                    let log = (*(*r).connection).log;
                    ngx_log_error!(NGX_LOG_CRIT, log, "ngx_cfm: cfm_waf_excludes: a question panicked: every rule runs for this request");
                }
                NOT_REPORTED
            }
        }
    }
}
