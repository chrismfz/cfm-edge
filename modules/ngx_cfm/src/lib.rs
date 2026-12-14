//! ngx_http_cfm_module: cfm-edge's own nginx module, in Rust on nginx's
//! bindings (ngx-rust).
//!
//! What it does today, and only this: with `cfm_body on;` it reads each
//! request body as nginx receives it (a request body filter: every chunk, any
//! size, HTTP/1.1 chunked, HTTP/2 and HTTP/3 alike, before it is buffered or
//! written to a temp file) through the `cfm_body` scanner, and puts its
//! summary line in `$cfm_body_facts`. It decides nothing: the variable is for
//! the access log (shadow) until the facts are trusted.
//!
//! - A body nothing reads (a request refused before its body) is never seen:
//!   `$cfm_body_facts` is then empty ("-" in a log).
//! - A body cut short (the client went away) is finished at the log phase,
//!   with `partial=1` in front.
//! - Each line ends with `us=<n>`: the scanner's own time for that body, in
//!   microseconds. A summary over 4 KB is cut and marked `cut=1`.
//!
//! Safety: everything here that touches nginx is `unsafe` FFI. The scanner
//! itself (`cfm_body`) is safe Rust that does not panic on any input; the
//! release profile aborts on a panic, so a bug kills one worker (the master
//! starts another) and never unwinds through nginx.

use core::ffi::c_void;
use core::ptr;
use std::sync::OnceLock;
use std::time::Instant;

use cfm_body::markers::Needles;
use cfm_body::{Limits, Policy, Scanner};
use ngx::core::Status;
use ngx::ffi::{
    NGX_CONF_FLAG, NGX_HTTP_LOC_CONF, NGX_HTTP_LOC_CONF_OFFSET, NGX_HTTP_MAIN_CONF,
    NGX_HTTP_MODULE, NGX_HTTP_SRV_CONF, NGX_HTTP_VAR_NOCACHEABLE, ngx_array_push, ngx_chain_t,
    ngx_command_t, ngx_conf_set_flag_slot, ngx_conf_t, ngx_flag_t, ngx_http_add_variable,
    ngx_http_core_main_conf_t, ngx_http_handler_pt, ngx_http_module_t,
    ngx_http_phases_NGX_HTTP_LOG_PHASE, ngx_http_request_body_filter_pt, ngx_http_request_t,
    ngx_http_top_request_body_filter, ngx_http_variable_value_t, ngx_int_t, ngx_module_t,
    ngx_str_t, ngx_uint_t,
};
use ngx::http::{
    HttpModule, HttpModuleLocationConf, HttpModuleMainConf as _, Merge, MergeConfigError,
    NgxHttpCoreModule,
};
use ngx::ngx_string;

/// `NGX_CONF_UNSET` for an `ngx_flag_t`.
const UNSET: ngx_flag_t = -1;

#[repr(C)]
pub struct LocConf {
    /// `cfm_body on|off`, default off.
    body: ngx_flag_t,
}

impl Default for LocConf {
    fn default() -> Self {
        LocConf { body: UNSET }
    }
}

impl Merge for LocConf {
    fn merge(&mut self, prev: &LocConf) -> Result<(), MergeConfigError> {
        if self.body == UNSET {
            self.body = if prev.body == UNSET { 0 } else { prev.body };
        }
        Ok(())
    }
}

struct Module;

impl HttpModule for Module {
    fn module() -> &'static ngx_module_t {
        // SAFETY: the module's static, only ever read through this reference
        unsafe { &*ptr::addr_of!(ngx_http_cfm_module) }
    }

    unsafe extern "C" fn preconfiguration(cf: *mut ngx_conf_t) -> ngx_int_t {
        let mut name: ngx_str_t = ngx_string!("cfm_body_facts");
        // SAFETY: cf is nginx's configuration being parsed
        let var =
            unsafe { ngx_http_add_variable(cf, &mut name, NGX_HTTP_VAR_NOCACHEABLE as ngx_uint_t) };
        if var.is_null() {
            return Status::NGX_ERROR.into();
        }
        // SAFETY: ngx_http_add_variable returned a live variable
        unsafe { (*var).get_handler = Some(facts_variable) };
        Status::NGX_OK.into()
    }

    unsafe extern "C" fn postconfiguration(cf: *mut ngx_conf_t) -> ngx_int_t {
        // Compile the marker automaton once, in the master: the workers
        // inherit it.
        needles();
        // SAFETY: the configuration of the http block being finished
        unsafe {
            NEXT_BODY_FILTER = ngx_http_top_request_body_filter;
            ngx_http_top_request_body_filter = Some(body_filter);
            let Some(cmcf) = NgxHttpCoreModule::main_conf_mut(&*cf) else {
                return Status::NGX_ERROR.into();
            };
            let cmcf: &mut ngx_http_core_main_conf_t = cmcf;
            // ngx_http_log_request runs the log-phase handlers in the order
            // they were added, and the access log's came first: put ours in
            // front, so a cut body is finished before the line is written.
            let a = &mut cmcf.phases[ngx_http_phases_NGX_HTTP_LOG_PHASE as usize].handlers;
            if ngx_array_push(a).is_null() {
                return Status::NGX_ERROR.into();
            }
            let hs = a.elts as *mut ngx_http_handler_pt;
            ptr::copy(hs, hs.add(1), a.nelts - 1);
            *hs = Some(log_phase);
        }
        Status::NGX_OK.into()
    }
}

// SAFETY: LocConf is the type create_loc_conf allocates for this module
unsafe impl HttpModuleLocationConf for Module {
    type LocationConf = LocConf;
}

static NGX_HTTP_CFM_MODULE_CTX: ngx_http_module_t = ngx_http_module_t {
    preconfiguration: Some(Module::preconfiguration),
    postconfiguration: Some(Module::postconfiguration),
    create_main_conf: None,
    init_main_conf: None,
    create_srv_conf: None,
    merge_srv_conf: None,
    create_loc_conf: Some(Module::create_loc_conf),
    merge_loc_conf: Some(Module::merge_loc_conf),
};

static mut NGX_HTTP_CFM_COMMANDS: [ngx_command_t; 2] = [
    ngx_command_t {
        name: ngx_string!("cfm_body"),
        type_: (NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_CONF_FLAG)
            as ngx_uint_t,
        set: Some(ngx_conf_set_flag_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET as ngx_uint_t,
        offset: core::mem::offset_of!(LocConf, body),
        post: ptr::null_mut(),
    },
    ngx_command_t::empty(),
];

#[used]
#[allow(non_upper_case_globals)]
#[unsafe(no_mangle)]
pub static mut ngx_http_cfm_module: ngx_module_t = ngx_module_t {
    ctx: &raw const NGX_HTTP_CFM_MODULE_CTX as _,
    // SAFETY: a static nginx reads at configuration time only
    commands: unsafe { &raw mut NGX_HTTP_CFM_COMMANDS[0] },
    type_: NGX_HTTP_MODULE as ngx_uint_t,
    ..ngx_module_t::default()
};

static mut NEXT_BODY_FILTER: ngx_http_request_body_filter_pt = None;

fn needles() -> &'static Needles {
    static N: OnceLock<Needles> = OnceLock::new();
    N.get_or_init(Needles::new)
}

/// The longest summary put in `$cfm_body_facts`, in bytes.
const LINE_MAX: usize = 4096;

/// One request body being read. Lives in the request's pool; nginx drops it
/// (and the scan) when the request ends, however it ends.
struct Ctx {
    scan: Option<Box<Scanner<'static>>>,
    line: Vec<u8>,
    us: u64,
}

// The request pool aligns to NGX_ALIGNMENT (8 on x86_64) and ngx-rust's
// Pool::allocate does not check it: a 16-aligned Ctx (a u128 here once) was
// written with an aligned SSE store and crashed the worker on some
// addresses. Keep the ctx at 8 or less.
const _: () = assert!(core::mem::align_of::<Ctx>() <= 8);

impl Ctx {
    fn finish(&mut self, partial: bool) {
        let Some(s) = self.scan.take() else { return };
        let t = Instant::now();
        let facts = s.finish();
        self.us += t.elapsed().as_micros() as u64;
        let mut line = String::new();
        if partial {
            line.push_str("partial=1 ");
        }
        line.push_str(&facts.summary());
        // a body of many parts would make a log line of tens of KB: keep the
        // head (encoding, counts, the first parts) and say it was cut
        if line.len() > LINE_MAX {
            let mut cut = LINE_MAX;
            while !line.is_char_boundary(cut) {
                cut -= 1;
            }
            line.truncate(cut);
            line.push_str(" cut=1");
        }
        line.push_str(&format!(" us={}", self.us));
        self.line = line.into_bytes();
    }
}

/// The ctx of the request whose body this is (the main request).
unsafe fn ctx_of(r: *mut ngx_http_request_t) -> *mut Ctx {
    // SAFETY: r is a live request; ctx is indexed by this module's ctx_index
    unsafe {
        let r = (*r).main;
        *(*r).ctx.add(Module::module().ctx_index) as *mut Ctx
    }
}

unsafe extern "C" fn body_filter(r: *mut ngx_http_request_t, cl: *mut ngx_chain_t) -> ngx_int_t {
    // SAFETY: nginx calls the filter with a live request and its chain; the
    // chain's buffers are read, never changed, and handed on unchanged
    unsafe {
        let main = (*r).main;
        let on = Module::location_conf(&*main).is_some_and(|c| c.body == 1);
        if on {
            let mut ctx = ctx_of(main);
            if ctx.is_null() {
                let ct_h = (*main).headers_in.content_type;
                let ct: &[u8] = if ct_h.is_null() || (*ct_h).value.data.is_null() {
                    &[]
                } else {
                    core::slice::from_raw_parts((*ct_h).value.data, (*ct_h).value.len)
                };
                let t = Instant::now();
                let scan = Scanner::new(needles(), ct, Limits::default(), Policy::default());
                let c = Ctx {
                    scan: Some(Box::new(scan)),
                    line: Vec::new(),
                    us: 0,
                };
                let pool = ngx::core::Pool::from_ngx_pool((*main).pool);
                ctx = pool.allocate(c);
                if ctx.is_null() {
                    return Status::NGX_ERROR.into();
                }
                (*ctx).us += t.elapsed().as_micros() as u64;
                *(*main).ctx.add(Module::module().ctx_index) = ctx as *mut c_void;
            }
            let c = &mut *ctx;
            if c.scan.is_some() {
                let t = Instant::now();
                let mut last = false;
                let mut p = cl;
                while !p.is_null() {
                    let b = (*p).buf;
                    if !b.is_null() {
                        let in_memory =
                            (*b).temporary() != 0 || (*b).memory() != 0 || (*b).mmap() != 0;
                        if in_memory && !(*b).pos.is_null() && (*b).last > (*b).pos {
                            let n = (*b).last.offset_from((*b).pos) as usize;
                            if let Some(s) = c.scan.as_mut() {
                                s.feed(core::slice::from_raw_parts((*b).pos, n));
                            }
                        }
                        if (*b).last_buf() != 0 {
                            last = true;
                        }
                    }
                    p = (*p).next;
                }
                c.us += t.elapsed().as_micros() as u64;
                if last {
                    c.finish(false);
                }
            }
        }
        match NEXT_BODY_FILTER {
            Some(next) => next(r, cl),
            None => Status::NGX_OK.into(),
        }
    }
}

/// A body cut short is finished here, before the access log reads the
/// variable.
unsafe extern "C" fn log_phase(r: *mut ngx_http_request_t) -> ngx_int_t {
    // SAFETY: a live request in its log phase
    unsafe {
        if (*r).main == r {
            let ctx = ctx_of(r);
            if !ctx.is_null() {
                (*ctx).finish(true);
            }
        }
    }
    Status::NGX_DECLINED.into()
}

unsafe extern "C" fn facts_variable(
    r: *mut ngx_http_request_t,
    v: *mut ngx_http_variable_value_t,
    _data: usize,
) -> ngx_int_t {
    // SAFETY: nginx asks for the variable of a live request
    unsafe {
        let ctx = ctx_of(r);
        let v = &mut *v;
        if ctx.is_null() || (*ctx).line.is_empty() {
            v.set_not_found(1);
            return Status::NGX_OK.into();
        }
        let line = &(*ctx).line;
        v.set_valid(1);
        v.set_no_cacheable(1);
        v.set_not_found(0);
        v.set_len(line.len() as u32);
        v.data = line.as_ptr() as *mut u8;
    }
    Status::NGX_OK.into()
}
