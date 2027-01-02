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
//! The module is in every cfm-edge build, so off must cost nothing: when no
//! location of the configuration has `cfm_body on`, its body filter and log
//! handler are not installed at all: a request never enters them (only a
//! config that reads `$cfm_body_facts` calls the variable's handler, which
//! then answers "not found").
//! `$cfm_body_facts` (and the directive) still exist, so a configuration that
//! names them works either way; the variable is then always empty.
//!
//! - A body nothing reads (a request refused before its body) is never seen:
//!   `$cfm_body_facts` is then empty ("-" in a log).
//! - A body cut short (the client went away) is finished at the log phase,
//!   with `partial=1` in front.
//! - Each line ends with `us=<n>`: the scanner's own time for that body, in
//!   microseconds. A summary over 4 KB drops whole parts, plain fields first,
//!   the files PHP reads with evidence last (`drop=<n> hidden=<n with
//!   evidence not in the line>`; `cfm_body` `Part::rank`).
//!
//! `cfm_certs_shadow <path>;` (http block) is the native certificate store
//! (`certs.rs`, NATIVE-CERTS.md): a loader and a check in a timer, and with
//! `own=on` the certificate of every TLS handshake (`certs/callback.rs`).
//!
//! `cfm_waf_rules <path>;` (http block) is the native WAF engine's phase 1
//! (`waf.rs`, NATIVE-WAF.md): CFM's rules, matched against each request
//! whose body was read, into `$cfm_waf_hits`. It decides nothing either. The
//! body filter is installed for it too (to keep a body's first 256 bytes),
//! and without the directive nothing of it runs.
//!
//! `cfm_geo_table <path>;` (http block) is the country and ASN table
//! (`geo.rs`, NATIVE-GEO.md): the file CFM's daemon builds, in shared memory,
//! behind `$cfm_geo_cc` and `$cfm_asn`. It decides nothing; without the
//! directive there is no zone and no timer, and both variables are not found.
//!
//! `cfm_tables <path>;` (http block) reads CFM's edge bans, client denies, vhost lockdowns and
//! clearances taken back (`tables.rs`, NATIVE-TABLES.md) for CFM's Lua to ask. It decides
//! nothing; without the directive there is no timer, and nothing is reported.
//!
//! `cfm_fp off;` (http block) turns off the TLS ClientHello's fingerprints
//! (`fp.rs`, NATIVE-FP.md): `$cfm_ja4`, `$cfm_ja4n`, `$cfm_qtp` and
//! `$cfm_tls_tuple`, on by default. CFM logs the first three and compares the
//! last with its Lua's; nothing decides from them.
//!
//! `cfm_log <socket>;` (http block) sends CFM's daemon a line of every request (`log.rs`, NATIVE-LOG.md); without it
//! nothing is installed.
//!
//! `cfm_flow static @writes;` (in a location; `flow.rs`, NATIVE-FLOW.md) does what CFM's Lua did for a static file: the edge
//! ban, what is not a read, the Site Cache. Without it no handler is installed.
//!
//! `cfm_clear_guard on;` (`guard.rs`, NATIVE-CLEARANCE.md) takes the challenge's cookies out
//! of a site's own `Set-Cookie` lines. Off, and without a filter, by default.
//!
//! Safety: everything here that touches nginx is `unsafe` FFI. The scanner
//! itself (`cfm_body`) is safe Rust that does not panic on any input. A panic
//! never unwinds through nginx: every function it calls is `extern "C"`, which
//! aborts there, so a bug kills one worker (the master starts another). Only what the
//! WAF answers the Lua is caught before that: the rules of `cfm_waf_request_v1`
//! (`waf_request.rs`), and the body of `cfm_waf_body_v1` (`waf_body.rs`).

use core::ffi::{c_char, c_void};

mod answers;
mod certs;
mod clear;
mod ask;
mod body;
mod flow;
mod fp;
mod geo;
mod get;
mod guard;
mod hit;
mod http3;
mod log;
mod middle;
mod node;
mod origin;
mod panel;
mod shared;
mod stamp;
mod stats;
mod status;
mod uploads;
mod cache;
mod post;
mod tables;
mod watch;
mod verdict;
mod waf;
mod waf_body;
mod waf_excludes;
mod waf_judge;
mod waf_rate;
mod waf_request;
mod waf_settings;
use core::ptr;
use std::borrow::Cow;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use cfm_body::markers::Needles;
use cfm_body::{Limits, Policy, Scanner};
use ngx::core::Status;
use ngx::ffi::{
    NGX_CONF_1MORE, NGX_CONF_FLAG, NGX_CONF_NOARGS, NGX_CONF_TAKE1, NGX_CONF_TAKE123, NGX_HTTP_LOC_CONF, NGX_HTTP_LOC_CONF_OFFSET,
    NGX_HTTP_MAIN_CONF, NGX_HTTP_MAIN_CONF_OFFSET, NGX_HTTP_MODULE, NGX_HTTP_SRV_CONF, NGX_HTTP_UPS_CONF,
    NGX_HTTP_VAR_NOCACHEABLE, NGX_LOG_INFO, ngx_array_push, ngx_chain_t, ngx_command_t,
    ngx_conf_set_flag_slot, ngx_conf_set_str_slot, ngx_conf_t, ngx_cycle_t, ngx_flag_t, ngx_http_add_variable,
    ngx_http_core_main_conf_t, ngx_http_handler_pt, ngx_http_module_t,
    ngx_http_phases_NGX_HTTP_LOG_PHASE, ngx_http_request_body_filter_pt, ngx_http_request_t,
    ngx_http_top_request_body_filter, ngx_http_variable_value_t, ngx_int_t, ngx_module_t,
    ngx_palloc, ngx_pool_cleanup_add, ngx_str_t, ngx_table_elt_t, ngx_uint_t,
};
use ngx::http::{
    HttpModule, HttpModuleLocationConf, HttpModuleMainConf, Merge, MergeConfigError,
    NgxHttpCoreModule,
};
use ngx::{ngx_log_error, ngx_string};

/// `NGX_CONF_UNSET` for an `ngx_flag_t`.
const UNSET: ngx_flag_t = -1;

/// `cfm_body_max_uploads`: not set (0, no value it accepts), every file is
/// read; and the most it accepts. PHP's 20 is no default for it:
/// `max_file_uploads` is PHP_INI_SYSTEM|PHP_INI_PERDIR (php-src main/main.c),
/// so a tenant's `.user.ini` or `.htaccess` raises it for its own directory,
/// and no host-wide value bounds what PHP saves.
const MAX_UPLOADS_ALL: ngx_int_t = 0;
const MAX_UPLOADS_MAX: ngx_int_t = 1000;

#[repr(C)]
pub struct LocConf {
    /// `cfm_body on|off`, default off.
    body: ngx_flag_t,
    /// `cfm_body_max_uploads <n>`: how many files of one body the scanner
    /// reads, default all of them. PHP saves `max_file_uploads` files
    /// (20 by default), and a host's php.ini, a pool, or a directory's
    /// `.user.ini` / `.htaccess` raises it (earth's ea-php82: 50); a file
    /// PHP saves and the scanner skipped would have no facts. Set it only
    /// where no PHP takes more.
    max_uploads: ngx_int_t,
    /// `cfm_clear_guard on|off`, default off (guard.rs).
    guard: guard::Conf,
    /// `cfm_flow` (flow.rs)
    flow: flow::Conf,
    /// `cfm_alt_svc on|off`, default off (http3.rs)
    alt_svc: ngx_flag_t,
}

impl Default for LocConf {
    fn default() -> Self {
        LocConf {
            body: UNSET,
            max_uploads: UNSET as ngx_int_t,
            guard: guard::Conf::default(),
            flow: flow::Conf::default(),
            alt_svc: UNSET,
        }
    }
}

/// `cfm_body_max_uploads <n>`, 1 to 1000; at `-t`, a bad value fails.
unsafe extern "C" fn set_max_uploads(
    cf: *mut ngx_conf_t,
    _cmd: *mut ngx_command_t,
    conf: *mut c_void,
) -> *mut c_char {
    // SAFETY: nginx calls a directive's handler with its configuration being
    // parsed (two arguments: the name and the value) and this module's
    // location conf
    unsafe {
        let lcf = &mut *(conf as *mut LocConf);
        if lcf.max_uploads != UNSET as ngx_int_t {
            return c"is duplicate".as_ptr() as *mut c_char;
        }
        let v = (*(*cf).args).elts as *mut ngx_str_t;
        let a = *v.add(1);
        let b: &[u8] = if a.data.is_null() || a.len == 0 {
            &[]
        } else {
            core::slice::from_raw_parts(a.data, a.len)
        };
        let n = core::str::from_utf8(b)
            .ok()
            .filter(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
            .and_then(|s| s.parse::<ngx_int_t>().ok());
        match n {
            Some(n) if (1..=MAX_UPLOADS_MAX).contains(&n) => {
                lcf.max_uploads = n;
                ptr::null_mut()
            }
            _ => c"needs a number from 1 to 1000".as_ptr() as *mut c_char,
        }
    }
}

/// Whether any location of the configuration being read has `cfm_body on`.
/// Cleared by preconfiguration, set by a merge, read by postconfiguration:
/// nginx merges every server's and location's configuration before any
/// module's postconfiguration (ngx_http_block), all in the master.
static ANY_ON: AtomicBool = AtomicBool::new(false);

/// Whether the body filter and the log handler were installed: set only once
/// both are in place, cleared by every new configuration (preconfiguration,
/// then postconfiguration again), so it says what was done, never what was
/// meant (the master's; a worker inherits it). Said once per process at
/// info, the only way a test can see that off installed nothing: the
/// variable is empty either way.
static INSTALLED: AtomicBool = AtomicBool::new(false);

impl Merge for LocConf {
    fn merge(&mut self, prev: &LocConf) -> Result<(), MergeConfigError> {
        if self.body == UNSET {
            self.body = if prev.body == UNSET { 0 } else { prev.body };
        }
        if self.max_uploads == UNSET as ngx_int_t {
            self.max_uploads = if prev.max_uploads == UNSET as ngx_int_t {
                MAX_UPLOADS_ALL
            } else {
                prev.max_uploads
            };
        }
        if self.body == 1 {
            ANY_ON.store(true, Ordering::Relaxed);
        }
        self.guard.merge(&prev.guard);
        self.flow.merge(&prev.flow);
        http3::merge(&mut self.alt_svc, prev.alt_svc);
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
        // a new configuration (start, reload, a binary upgrade, -t): nothing
        // of the last one counts
        ANY_ON.store(false, Ordering::Relaxed);
        INSTALLED.store(false, Ordering::Relaxed);
        waf::ANY.store(false, Ordering::Relaxed);
        guard::ANY.store(false, Ordering::Relaxed);
        flow::ANY.store(false, Ordering::Relaxed);
        panel::ANY.store(false, Ordering::Relaxed);
        panel::SOLVED.store(false, Ordering::Relaxed);
        http3::ANY.store(false, Ordering::Relaxed);
        stats::ANY.store(false, Ordering::Relaxed);
        type Get = unsafe extern "C" fn(
            *mut ngx_http_request_t,
            *mut ngx_http_variable_value_t,
            usize,
        ) -> ngx_int_t;
        // they always exist, so a configuration that names them works
        // whether the module is on or not ("not found" when off)
        let vars: [(ngx_str_t, Get, usize); 11] = [
            (ngx_string!("cfm_body_facts"), facts_variable, 0),
            (ngx_string!("cfm_waf_hits"), hits_variable, 0),
            (ngx_string!("cfm_geo_cc"), geo::variable, 0),
            (ngx_string!("cfm_asn"), geo::variable, 1),
            (ngx_string!("cfm_ja4"), fp::variable, 0),
            (ngx_string!("cfm_ja4n"), fp::variable, 1),
            (ngx_string!("cfm_qtp"), fp::variable, 2),
            (ngx_string!("cfm_tls_tuple"), fp::variable, 3),
            (ngx_string!("cfm_tls_stamp"), stamp::variable, 0),
            (ngx_string!("cfm_cache_wrote"), cache::variable, 0),
            (ngx_string!("cfm_cache_cookie"), cache::cookie_variable, 0),
        ];
        for (mut name, get, data) in vars {
            // SAFETY: cf is nginx's configuration being parsed
            let var = unsafe {
                ngx_http_add_variable(cf, &mut name, NGX_HTTP_VAR_NOCACHEABLE as ngx_uint_t)
            };
            if var.is_null() {
                return Status::NGX_ERROR.into();
            }
            // SAFETY: ngx_http_add_variable returned a live variable
            unsafe {
                (*var).get_handler = Some(get);
                (*var).data = data;
            }
        }
        Status::NGX_OK.into()
    }

    unsafe extern "C" fn postconfiguration(cf: *mut ngx_conf_t) -> ngx_int_t {
        // cfm_body off everywhere and no cfm_waf_rules: install nothing, so
        // that no request ever reaches this module's code (the variables
        // stay empty)
        INSTALLED.store(false, Ordering::Relaxed);
        // SAFETY: the configuration of the http block being finished: every
        // server's is merged, so its SSL_CTX is made
        unsafe {
            if Module::main_conf(&*cf).is_some_and(|m| !origin::check(cf, &m.origins)) {
                return Status::NGX_ERROR.into();
            }
            if Module::main_conf(&*cf).is_some_and(|m| m.own) {
                certs::callback::take_over(cf);
            }
        }
        // (the first of this module's header filters to go in, so the last of them to run)
        // SAFETY: as above
        unsafe {
            if Module::main_conf(&*cf).is_some_and(|m| m.cache.configured()) {
                let Some(there) = answers::install(cf) else { return Status::NGX_ERROR.into() };
                if let Some(m) = Module::main_conf_mut(&*cf) {
                    m.answers = there;
                }
            }
        }
        if http3::ANY.load(Ordering::Relaxed) {
            // SAFETY: as for cfm_clear_guard, below
            unsafe {
                if let Some(m) = Module::main_conf_mut(&*cf) {
                    m.alt_svc = true;
                }
                http3::install();
            }
        }
        if guard::ANY.load(Ordering::Relaxed) {
            // SAFETY: the configuration being finished: this module's filter goes in once,
            // in front of the ones already there
            unsafe {
                if let Some(m) = Module::main_conf_mut(&*cf) {
                    m.guard = true;
                }
                guard::install();
            }
        }
        // SAFETY: the configuration being finished
        if !unsafe { Module::main_conf(&*cf).is_none_or(|m| log::install(cf, &m.log)) } {
            return Status::NGX_ERROR.into();
        }
        // SAFETY: as above
        if !unsafe { stats::install(cf) } {
            return Status::NGX_ERROR.into();
        }
        // SAFETY: as above
        if flow::ANY.load(Ordering::Relaxed) && !unsafe { flow::install(cf) } {
            return Status::NGX_ERROR.into();
        }
        // SAFETY: as above
        if !unsafe { Module::main_conf(&*cf).is_none_or(|m| !m.middle.is() || middle::install(cf)) } {
            return Status::NGX_ERROR.into();
        }
        // SAFETY: as above
        if panel::SOLVED.load(Ordering::Relaxed) && !unsafe { panel::install(cf) } {
            return Status::NGX_ERROR.into();
        }
        // SAFETY: as above
        if !unsafe { Module::main_conf(&*cf).is_none_or(|m| !m.cache.configured() || cache::install(cf)) } {
            return Status::NGX_ERROR.into();
        }
        if !ANY_ON.load(Ordering::Relaxed) && !waf::ANY.load(Ordering::Relaxed) {
            return Status::NGX_OK.into();
        }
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
        INSTALLED.store(true, Ordering::Relaxed);
        Status::NGX_OK.into()
    }
}

// SAFETY: LocConf is the type create_loc_conf allocates for this module
unsafe impl HttpModuleLocationConf for Module {
    type LocationConf = LocConf;
}

// SAFETY: certs::MainConf is the type create_main_conf allocates for it
unsafe impl HttpModuleMainConf for Module {
    type MainConf = certs::MainConf;
}

static NGX_HTTP_CFM_MODULE_CTX: ngx_http_module_t = ngx_http_module_t {
    preconfiguration: Some(Module::preconfiguration),
    postconfiguration: Some(Module::postconfiguration),
    create_main_conf: Some(Module::create_main_conf),
    init_main_conf: None,
    create_srv_conf: None,
    merge_srv_conf: None,
    create_loc_conf: Some(Module::create_loc_conf),
    merge_loc_conf: Some(Module::merge_loc_conf),
};

static mut NGX_HTTP_CFM_COMMANDS: [ngx_command_t; 25] = [
    ngx_command_t {
        name: ngx_string!("cfm_body"),
        type_: (NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_CONF_FLAG)
            as ngx_uint_t,
        set: Some(ngx_conf_set_flag_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET as ngx_uint_t,
        offset: core::mem::offset_of!(LocConf, body),
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("cfm_body_max_uploads"),
        type_: (NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_CONF_TAKE1)
            as ngx_uint_t,
        set: Some(set_max_uploads),
        conf: NGX_HTTP_LOC_CONF_OFFSET as ngx_uint_t,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("cfm_certs_shadow"),
        // the path and any number of parameters, each checked by the
        // handler (TAKE1234 would allow three)
        type_: (NGX_HTTP_MAIN_CONF | NGX_CONF_1MORE) as ngx_uint_t,
        set: Some(certs::directive),
        conf: NGX_HTTP_MAIN_CONF_OFFSET as ngx_uint_t,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("cfm_waf_rules"),
        type_: (NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1) as ngx_uint_t,
        set: Some(waf::directive),
        conf: NGX_HTTP_MAIN_CONF_OFFSET as ngx_uint_t,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("cfm_geo_table"),
        type_: (NGX_HTTP_MAIN_CONF | NGX_CONF_1MORE) as ngx_uint_t,
        set: Some(geo::directive),
        conf: NGX_HTTP_MAIN_CONF_OFFSET as ngx_uint_t,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("cfm_tables"),
        type_: (NGX_HTTP_MAIN_CONF | NGX_CONF_1MORE) as ngx_uint_t,
        set: Some(tables::directive),
        conf: NGX_HTTP_MAIN_CONF_OFFSET as ngx_uint_t,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("cfm_waf_excludes"),
        type_: (NGX_HTTP_MAIN_CONF | NGX_CONF_1MORE) as ngx_uint_t,
        set: Some(waf_excludes::directive),
        conf: NGX_HTTP_MAIN_CONF_OFFSET as ngx_uint_t,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("cfm_node"),
        type_: (NGX_HTTP_MAIN_CONF | NGX_CONF_1MORE) as ngx_uint_t,
        set: Some(node::directive),
        conf: NGX_HTTP_MAIN_CONF_OFFSET as ngx_uint_t,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("cfm_http3"),
        type_: (NGX_HTTP_MAIN_CONF | NGX_CONF_1MORE) as ngx_uint_t,
        set: Some(http3::directive),
        conf: NGX_HTTP_MAIN_CONF_OFFSET as ngx_uint_t,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("cfm_alt_svc"),
        type_: (NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_CONF_FLAG) as ngx_uint_t,
        set: Some(ngx_conf_set_flag_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET as ngx_uint_t,
        offset: core::mem::offset_of!(LocConf, alt_svc),
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("cfm_cache_policy"),
        type_: (NGX_HTTP_MAIN_CONF | NGX_CONF_1MORE) as ngx_uint_t,
        set: Some(cache::directive),
        conf: NGX_HTTP_MAIN_CONF_OFFSET as ngx_uint_t,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("cfm_cache_keep"),
        type_: (NGX_HTTP_MAIN_CONF | NGX_CONF_FLAG) as ngx_uint_t,
        set: Some(ngx_conf_set_flag_slot),
        conf: NGX_HTTP_MAIN_CONF_OFFSET as ngx_uint_t,
        offset: core::mem::offset_of!(certs::MainConf, cache_keep),
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("cfm_throttle"),
        type_: (NGX_HTTP_MAIN_CONF | NGX_CONF_FLAG) as ngx_uint_t,
        set: Some(waf_rate::directive),
        conf: NGX_HTTP_MAIN_CONF_OFFSET as ngx_uint_t,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("cfm_uploads"),
        type_: (NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1) as ngx_uint_t,
        set: Some(ngx_conf_set_str_slot),
        conf: NGX_HTTP_MAIN_CONF_OFFSET as ngx_uint_t,
        offset: core::mem::offset_of!(certs::MainConf, uploads),
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("cfm_log"),
        type_: (NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1) as ngx_uint_t,
        set: Some(log::directive),
        conf: NGX_HTTP_MAIN_CONF_OFFSET as ngx_uint_t,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("cfm_cache_hide_consent"),
        type_: (NGX_HTTP_MAIN_CONF | NGX_CONF_FLAG) as ngx_uint_t,
        set: Some(ngx_conf_set_flag_slot),
        conf: NGX_HTTP_MAIN_CONF_OFFSET as ngx_uint_t,
        offset: core::mem::offset_of!(certs::MainConf, cache_hide),
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("cfm_fp"),
        type_: (NGX_HTTP_MAIN_CONF | NGX_CONF_FLAG) as ngx_uint_t,
        set: Some(ngx_conf_set_flag_slot),
        conf: NGX_HTTP_MAIN_CONF_OFFSET as ngx_uint_t,
        offset: core::mem::offset_of!(certs::MainConf, fp),
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("cfm_clear_guard"),
        type_: (NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_CONF_FLAG)
            as ngx_uint_t,
        set: Some(guard::directive),
        conf: NGX_HTTP_LOC_CONF_OFFSET as ngx_uint_t,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("cfm_ask"),
        type_: (NGX_HTTP_MAIN_CONF | NGX_CONF_1MORE) as ngx_uint_t,
        set: Some(ask::directive),
        conf: NGX_HTTP_MAIN_CONF_OFFSET as ngx_uint_t,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("cfm_post"),
        type_: (NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1) as ngx_uint_t,
        set: Some(post::directive),
        conf: NGX_HTTP_MAIN_CONF_OFFSET as ngx_uint_t,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("cfm_middle"),
        type_: (NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE1) as ngx_uint_t,
        set: Some(middle::directive),
        conf: NGX_HTTP_MAIN_CONF_OFFSET as ngx_uint_t,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("cfm_flow"),
        type_: (NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_CONF_TAKE123) as ngx_uint_t,
        set: Some(flow::directive),
        conf: NGX_HTTP_LOC_CONF_OFFSET as ngx_uint_t,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("cfm_origin"),
        type_: (NGX_HTTP_UPS_CONF | NGX_CONF_TAKE1) as ngx_uint_t,
        set: Some(origin::directive),
        conf: 0,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string!("cfm_stats"),
        type_: (NGX_HTTP_LOC_CONF | NGX_CONF_NOARGS) as ngx_uint_t,
        set: Some(stats::directive),
        conf: NGX_HTTP_LOC_CONF_OFFSET as ngx_uint_t,
        offset: 0,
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
    init_module: Some(init_module),
    init_process: Some(init_process),
    exit_process: Some(exit_process),
    ..ngx_module_t::default()
};

/// After nginx committed a new cycle, in the master: the two stores' reload
/// decisions (`on_commit` in certs.rs and geo.rs).
unsafe extern "C" fn init_module(cycle: *mut ngx_cycle_t) -> ngx_int_t {
    // SAFETY: the committed cycle's http main conf, if there is an http block
    if let Some(m) = unsafe { Module::main_conf(&*cycle) } {
        // SAFETY: its zones are mapped by this cycle
        unsafe {
            certs::on_commit(m);
            geo::on_commit(&m.geo);
        }
    }
    Status::NGX_OK.into()
}

/// A worker that exits gives its reader slots back, and a load of the geo
/// table it is in the middle of (a slot of a process that died is taken over
/// anyway).
unsafe extern "C" fn exit_process(_cycle: *mut ngx_cycle_t) {
    // SAFETY: nginx calls it in the exiting process's own thread
    unsafe {
        certs::exit_worker();
        geo::exit_worker();
    }
    log::exit_worker();
    ask::exit_worker();
    stats::exit_worker();
}

/// One line per process (workers, the cache manager and loader, a single
/// process) at info (a node logs at warn and never sees it;
/// Test::Nginx logs at debug and checks it).
unsafe extern "C" fn init_process(cycle: *mut ngx_cycle_t) -> ngx_int_t {
    // SAFETY: nginx calls it in a new worker with its live cycle
    let log = unsafe { (*cycle).log };
    if log.is_null() {
        return Status::NGX_OK.into();
    }
    let waf_on = waf::ANY.load(Ordering::Relaxed);
    if INSTALLED.load(Ordering::Relaxed) && ANY_ON.load(Ordering::Relaxed) {
        ngx_log_error!(
            NGX_LOG_INFO,
            log,
            "ngx_cfm: cfm_body on: body filter installed"
        );
    } else if INSTALLED.load(Ordering::Relaxed) {
        ngx_log_error!(
            NGX_LOG_INFO,
            log,
            "ngx_cfm: cfm_body off everywhere: body filter installed for cfm_waf_rules"
        );
    } else {
        ngx_log_error!(
            NGX_LOG_INFO,
            log,
            "ngx_cfm: cfm_body off everywhere: nothing installed"
        );
    }
    // SAFETY: the cycle's http main conf, if there is an http block
    let mcf = unsafe { Module::main_conf(&*cycle) };
    waf::init_worker(mcf);
    match waf::loaded(mcf) {
        Some((n, set)) => {
            ngx_log_error!(
                NGX_LOG_INFO,
                log,
                "ngx_cfm: cfm_waf_rules: {} rules loaded, set={}",
                n,
                set
            );
        }
        None if waf_on => {
            ngx_log_error!(
                NGX_LOG_INFO,
                log,
                "ngx_cfm: cfm_waf_rules: no rule loaded: no WAF engine"
            );
        }
        None => {
            ngx_log_error!(
                NGX_LOG_INFO,
                log,
                "ngx_cfm: cfm_waf_rules not set: no WAF engine"
            );
        }
    }
    // SAFETY: nginx's process type, set before init_process
    // (not a single process: certs.rs says why)
    let worker = unsafe { ngx::ffi::ngx_process == ngx::ffi::NGX_PROCESS_WORKER as ngx_uint_t };
    match mcf {
        Some(m) if certs::configured(Some(m)) => {
            if worker {
                // SAFETY: a worker with its live cycle and its zone
                unsafe { certs::init_worker(cycle, m) };
            } else if unsafe { ngx::ffi::ngx_process == ngx::ffi::NGX_PROCESS_SINGLE as ngx_uint_t }
            {
                ngx_log_error!(
                    ngx::ffi::NGX_LOG_WARN,
                    log,
                    "ngx_cfm: cfm_certs_shadow: not started with master_process off"
                );
            }
        }
        _ => {
            ngx_log_error!(
                NGX_LOG_INFO,
                log,
                "ngx_cfm: cfm_certs_shadow not set: no certificate store"
            );
        }
    }
    match mcf {
        Some(m) if geo::configured(Some(m)) => {
            if worker {
                // SAFETY: a worker with its live cycle and its zone
                unsafe { geo::init_worker(cycle, &m.geo) };
            } else if unsafe { ngx::ffi::ngx_process == ngx::ffi::NGX_PROCESS_SINGLE as ngx_uint_t }
            {
                ngx_log_error!(
                    ngx::ffi::NGX_LOG_WARN,
                    log,
                    "ngx_cfm: cfm_geo_table: not started with master_process off"
                );
            }
        }
        _ => {
            ngx_log_error!(
                NGX_LOG_INFO,
                log,
                "ngx_cfm: cfm_geo_table not set: no country and ASN table"
            );
        }
    }
    match mcf {
        Some(m) if m.tables.configured() => {
            if worker {
                // SAFETY: a worker with its live cycle
                unsafe { tables::init_worker(cycle, &m.tables) };
            } else if unsafe { ngx::ffi::ngx_process == ngx::ffi::NGX_PROCESS_SINGLE as ngx_uint_t }
            {
                // a reload would leave the timer with the old cycle's log
                ngx_log_error!(
                    ngx::ffi::NGX_LOG_WARN,
                    log,
                    "ngx_cfm: cfm_tables: not started with master_process off"
                );
            }
        }
        _ => {
            ngx_log_error!(NGX_LOG_INFO, log, "ngx_cfm: cfm_tables not set: no list of CFM's is answered");
        }
    }
    match mcf {
        // (without a master, cfm_tables says why not)
        Some(m) if m.cache.configured() && worker => {
            // SAFETY: a worker with its live cycle
            unsafe { cache::init_worker(cycle, &m.cache, m.cache_marks) };
        }
        _ => {
            ngx_log_error!(NGX_LOG_INFO, log, "ngx_cfm: cfm_cache_policy not started: nothing is said of the Site Cache");
        }
    }
    if let Some(m) = mcf.filter(|m| m.waf_excludes.configured() && worker) {
        // SAFETY: a worker with its live cycle
        unsafe { waf_excludes::init_worker(cycle, &m.waf_excludes) };
    } else {
        ngx_log_error!(NGX_LOG_INFO, log, "ngx_cfm: cfm_waf_excludes not started: nothing is said of what CFM excludes from its WAF");
    }
    if let Some(m) = mcf.filter(|m| m.node.configured() && worker) {
        // SAFETY: a worker with its live cycle
        unsafe { node::init_worker(cycle, &m.node) };
    }
    if let Some(m) = mcf.filter(|m| m.http3.configured() && worker) {
        // SAFETY: a worker with its live cycle
        unsafe { http3::init_worker(cycle, &m.http3) };
    }
    http3::start(mcf.is_some_and(|m| m.alt_svc), log);
    // on unless the configuration says off; without an http block, nothing
    // SAFETY: init_process, before any connection
    unsafe { fp::init(mcf.is_some_and(|m| m.fp != 0), mcf.is_some_and(|m| m.stats.on()), log) };
    guard::start(mcf.is_some_and(|m| m.guard), log);
    // SAFETY: init_process: the zone of this worker's own cycle
    unsafe { waf_rate::init_worker(mcf.map_or(ptr::null_mut(), |m| m.throttle), &waf_rate::THROTTLE) };
    answers::start(mcf.is_some_and(|m| m.answers));
    cache::start(mcf.is_some_and(|m| m.cache_keep == 1), mcf.is_some_and(|m| m.cache_hide == 1));
    let zone = mcf.map_or(ptr::null_mut(), |m| m.flow);
    // SAFETY: init_process, before any request: this process' own cycle and its zone
    unsafe { flow::init_worker(cycle, zone, mcf.map_or((false, false), |m| (m.flow_static, m.flow_front))) };
    if let Some(m) = mcf.filter(|_| worker) {
        // SAFETY: a worker with its live cycle
        unsafe {
            log::init_worker(cycle, &m.log);
            stats::init_worker(cycle, &m.stats);
            ask::init_worker(cycle, &m.ask);
            post::init_worker(m.post);
            middle::init_worker(&m.middle);
        }
    }
    if worker {
        status::READY.store(true, Ordering::Relaxed);
    }
    Status::NGX_OK.into()
}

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
    /// cfm_waf_rules: what its rules read of the body, only when the
    /// configuration loaded one, and until `hits` is computed
    waf: Option<Box<waf::Capture>>,
    /// the body was read whole (its last buffer came), so the WAF may answer
    complete: bool,
    /// `$cfm_waf_hits`, computed on its first read
    hits: Option<Vec<u8>>,
}

// The request pool aligns to NGX_ALIGNMENT (8 on x86_64), and neither
// ngx_palloc nor ngx-rust's Pool::allocate checks a type's alignment: a
// 16-aligned Ctx (a u128 here once) was written with an aligned SSE store and
// crashed the worker on some addresses. Keep the ctx at 8 or less.
const _: () = assert!(core::mem::align_of::<Ctx>() <= 8);

impl Ctx {
    fn finish(&mut self, partial: bool) {
        if !partial {
            self.complete = true;
        }
        let Some(s) = self.scan.take() else { return };
        let t = Instant::now();
        let mut facts = s.finish();
        if let Some(w) = self.waf.as_mut().filter(|_| !partial) {
            w.facts(&mut facts);
        }
        self.us += t.elapsed().as_micros() as u64;
        self.line = facts_line(&facts, partial, self.us);
    }
}

/// `$cfm_body_facts` of a body, read in `us` microseconds.
fn facts_line(facts: &cfm_body::Facts, partial: bool, us: u64) -> Vec<u8> {
    let mut line = String::new();
    if partial {
        line.push_str("partial=1 ");
    }
    // a body of many parts would make a log line of tens of KB: drop whole
    // parts, plain fields first, the files PHP reads with evidence last
    // (`drop=` / `hidden=` say what went; cfm_body Part::rank). Cutting
    // the line at 4 KB instead let ~100 padding fields push a shell out
    // of the facts CFM's rules read.
    line.push_str(&facts.summary_max(LINE_MAX - line.len()));
    // only a head longer than the whole budget is still cut (cut=1)
    if line.len() > LINE_MAX {
        let mut cut = LINE_MAX;
        while !line.is_char_boundary(cut) {
            cut -= 1;
        }
        line.truncate(cut);
        line.push_str(" cut=1");
    }
    line.push_str(&format!(" us={us}"));
    line.into_bytes()
}

/// The scan of a body of this Content-Type, for a WAF that keeps `waf` of it.
fn scanner(ct: &[u8], max_uploads: Option<ngx_int_t>, waf: Option<&waf::Capture>) -> Box<Scanner<'static>> {
    let limits = Limits {
        php_max_file_uploads: max_uploads
            .filter(|&n| (1..=MAX_UPLOADS_MAX).contains(&n))
            .map_or(Limits::ALL_FILES, |n| n as u32),
        ..Limits::default()
    };
    let s = Scanner::new(needles(), ct, limits, Policy::default());
    let s = s.with_ranges(waf.map_or(0, |w| w.ranges()));
    Box::new(match waf.and_then(|w| w.tap()) {
        Some(tap) => s.with_tap(tap),
        None => s,
    })
}

/// The pool cleanup that drops a Ctx. Its address also marks the Ctx's
/// cleanup entry, so ctx_of can find the Ctx again after an internal
/// redirect.
unsafe extern "C" fn ctx_drop(data: *mut c_void) {
    // SAFETY: data is the Ctx new_ctx wrote, dropped once, by the pool
    unsafe { ptr::drop_in_place(data as *mut Ctx) }
}

/// Puts `c` in the main request's pool, dropped when the pool is.
unsafe fn new_ctx(main: *mut ngx_http_request_t, c: Ctx) -> *mut Ctx {
    // SAFETY: main is a live request; ngx_palloc aligns to NGX_ALIGNMENT,
    // which the assert on Ctx's alignment covers
    unsafe {
        let pool = (*main).pool;
        let cln = ngx_pool_cleanup_add(pool, 0);
        let p = ngx_palloc(pool, core::mem::size_of::<Ctx>()) as *mut Ctx;
        if cln.is_null() || p.is_null() {
            return ptr::null_mut();
        }
        ptr::write(p, c);
        (*cln).data = p as *mut c_void;
        (*cln).handler = Some(ctx_drop);
        *(*main).ctx.add(Module::module().ctx_index) = p as *mut c_void;
        p
    }
}

/// The ctx of the request whose body this is (the main request).
///
/// An internal redirect (error_page, a named location, ngx.exec, try_files)
/// and a filter finalization (an error page after the response started)
/// zero r->ctx, but the Ctx lives on in the pool until the request ends: such
/// a request finds it through its cleanup entry, as ngx_http_realip does, so
/// its facts are neither lost nor restarted mid-body.
unsafe fn ctx_of(r: *mut ngx_http_request_t) -> *mut Ctx {
    // SAFETY: r is a live request; ctx is indexed by this module's ctx_index,
    // and the cleanup list is the main request's own pool's
    unsafe {
        let r = (*r).main;
        let slot = (*r).ctx.add(Module::module().ctx_index);
        if !(*slot).is_null() {
            return *slot as *mut Ctx;
        }
        // (realip asks `internal` and `filter_finalize` first; the bindings place them wrong:
        // CLAUDE.md, "a request's bits". The list is short)
        let mut cln = (*(*r).pool).cleanup;
        while !cln.is_null() {
            let ours: unsafe extern "C" fn(*mut c_void) = ctx_drop;
            if (*cln).handler.is_some_and(|h| ptr::fn_addr_eq(h, ours)) {
                *slot = (*cln).data;
                return (*cln).data as *mut Ctx;
            }
            cln = (*cln).next;
        }
        ptr::null_mut()
    }
}

/// A header value without the spaces and tabs around it (HTTP's optional
/// white space). nginx keeps a tab in HTTP/1, and both in HTTP/2 and HTTP/3.
fn trim_ows(mut v: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = v {
        v = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = v {
        v = rest;
    }
    v
}

/// The Content-Type as PHP sees it behind Apache, which trims each line and
/// joins a repeated header with ", ", in order and the empty lines included
/// (mod_php and PHP-FPM alike, measured). So a boundary with a tab after it,
/// or on a second line, is PHP's boundary, and behind an empty first line PHP
/// parses nothing. nginx keeps the first line and links the others to it; a
/// line the Lua removed (`hash` 0) is not one any more.
///
/// # Safety
/// `h` is null or a live request's `headers_in.content_type`.
unsafe fn content_type<'a>(h: *const ngx_table_elt_t) -> Cow<'a, [u8]> {
    // SAFETY: nginx's own header list, alive with the request
    unsafe {
        if h.is_null() {
            return Cow::Borrowed(&[]);
        }
        let value = |h: *const ngx_table_elt_t| -> &'a [u8] {
            let v = &(*h).value;
            if v.data.is_null() || v.len == 0 {
                &[]
            } else {
                trim_ows(core::slice::from_raw_parts(v.data, v.len))
            }
        };
        let mut out: Option<Cow<'a, [u8]>> = None;
        let mut line = h;
        while !line.is_null() {
            if (*line).hash != 0 {
                match &mut out {
                    None => out = Some(Cow::Borrowed(value(line))),
                    Some(o) => {
                        let o = o.to_mut();
                        o.extend_from_slice(b", ");
                        o.extend_from_slice(value(line));
                    }
                }
            }
            line = (*line).next;
        }
        out.unwrap_or_default()
    }
}

unsafe extern "C" fn body_filter(r: *mut ngx_http_request_t, cl: *mut ngx_chain_t) -> ngx_int_t {
    // SAFETY: nginx calls the filter with a live request and its chain; the
    // chain's buffers are read, never changed, and handed on unchanged
    unsafe {
        let main = (*r).main;
        let lcf = Module::location_conf(&*main);
        let on = lcf.is_some_and(|c| c.body == 1);
        let set = waf::active(Module::main_conf(&*main));
        if on || set.is_some() {
            let mut ctx = ctx_of(main);
            if ctx.is_null() {
                let t = Instant::now();
                let waf = set.map(|s| Box::new(waf::Capture::new(s, main)));
                let scan = on.then(|| {
                    let ct = content_type((*main).headers_in.content_type);
                    scanner(&ct, lcf.map(|c| c.max_uploads), waf.as_deref())
                });
                let c = Ctx {
                    scan,
                    line: Vec::new(),
                    us: 0,
                    waf,
                    complete: false,
                    hits: None,
                };
                ctx = new_ctx(main, c);
                if ctx.is_null() {
                    return Status::NGX_ERROR.into();
                }
                (*ctx).us += t.elapsed().as_micros() as u64;
            }
            let c = &mut *ctx;
            if !c.complete && (c.scan.is_some() || c.waf.is_some()) {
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
                            let data = core::slice::from_raw_parts((*b).pos, n);
                            if let Some(s) = c.scan.as_mut() {
                                s.feed(data);
                            }
                            if let Some(w) = c.waf.as_mut() {
                                w.feed(data);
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

/// `$cfm_waf_hits`: the native WAF engine's hits on this request, once its
/// body was read whole; "not found" before, without a loaded rule, or for a
/// body cut short (waf.rs).
unsafe extern "C" fn hits_variable(
    r: *mut ngx_http_request_t,
    v: *mut ngx_http_variable_value_t,
    _data: usize,
) -> ngx_int_t {
    // SAFETY: nginx asks for the variable of a live request
    unsafe {
        let v = &mut *v;
        let ctx = ctx_of(r);
        let set = waf::active(Module::main_conf(&*r));
        let (Some(set), false) = (set, ctx.is_null()) else {
            v.set_not_found(1);
            return Status::NGX_OK.into();
        };
        let c = &mut *ctx;
        if c.complete && c.hits.is_none() {
            // the bytes kept for it are not needed again
            c.hits = c.waf.take().map(|w| w.line(set, (*r).main));
        }
        let Some(line) = c.hits.as_deref() else {
            v.set_not_found(1);
            return Status::NGX_OK.into();
        };
        v.set_valid(1);
        v.set_no_cacheable(1);
        v.set_not_found(0);
        v.set_len(line.len() as u32);
        v.data = line.as_ptr() as *mut u8;
    }
    Status::NGX_OK.into()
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
                if !(*ctx).complete {
                    (*ctx).waf = None;
                }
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
