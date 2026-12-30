//! `cfm_flow static @writes;`: a request's way through the edge, natively (NATIVE-FLOW.md). So far the location of CFM's
//! configuration for static files, which its `cfm.lua` never saw. In this order:
//!
//! - **A banned client that comes through a trusted proxy is refused** (403): nft, which drops the others, sees only the
//!   proxy's address. The ban is the daemon's (`cfm_tables`); where it is only to be logged, the request goes on.
//! - **What is not a read leaves for `@writes`**, where everything runs: a site that sends unknown files to PHP would get its
//!   body unseen. So does the GET that puts back a challenged POST (`cfm_rt`).
//! - **A site's static files may come from the cache** where its policy says so (`cfm_cache_policy`): `$cfm_cache_skip` is then "0"
//!   and `$cfm_cache_gen` the policy's version. Else both stay as the configuration set them, and nothing is cached.
//!
//! No Lua runs for such a request: this handler is the last of the access phase before the Lua's (`init_worker`), and ends the
//! phase. **If it panics, the Lua does run**: the location inherits the server's `cfm.lua`, all of it, and that is what the
//! request gets. In a location without the directive the handler does nothing, also in one inside a location that has it.
//!
//! The counts of all workers are in shared memory, in the status as `flow`.

use core::ffi::{c_char, c_void};
use core::ptr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering::Relaxed};

use cfm_tables::said::{self, WAYS};
use cfm_tables::{Answer, Mode, address, client};
use ngx::core::Status;
use ngx::ffi::{
    NGX_HTTP_FORBIDDEN, NGX_HTTP_GET, NGX_HTTP_HEAD, NGX_HTTP_OPTIONS, NGX_LOG_ERR, NGX_LOG_WARN, ngx_array_push, ngx_command_t,
    ngx_conf_t, ngx_cycle_t, ngx_http_arg, ngx_http_finalize_request, ngx_http_get_variable, ngx_http_get_variable_index, ngx_http_handler_pt,
    ngx_http_named_location, ngx_http_phases_NGX_HTTP_ACCESS_PHASE, ngx_http_request_t, ngx_int_t, ngx_hash_key, ngx_list_push, ngx_pnalloc,
    ngx_shared_memory_add, ngx_shm_zone_t, ngx_slab_calloc, ngx_slab_pool_t, ngx_str_t, ngx_table_elt_t, ngx_time, ngx_uint_t,
};
use ngx::http::{HttpModuleLocationConf, HttpModuleMainConf, NgxHttpCoreModule};
use ngx::{ngx_log_error, ngx_string};

use crate::shared::str_of;
use crate::{LocConf, Module};

/// A ban is said in the log once in so many seconds.
const LOG_SECS: u32 = 60;
const SAID: usize = 1024;
const MAGIC: u64 = 0x4346_4d46_4c4f_5731; // "CFMFLOW1"
const ZONE: usize = 192 * 1024;

/// A location's.
#[derive(Clone, Copy)]
pub struct Conf {
    on: bool,
    /// where a request goes that is not a read
    writes: ngx_str_t,
    /// `$cfm_upstream`, `$cfm_cache_skip`, `$cfm_cache_gen`
    vars: [ngx_int_t; 3],
}

impl Default for Conf {
    fn default() -> Self {
        Conf { on: false, writes: ngx_str_t { len: 0, data: ptr::null_mut() }, vars: [-1; 3] }
    }
}

/// Whether a location of the configuration being read has it: lib.rs `ANY_ON`.
pub static ANY: AtomicBool = AtomicBool::new(false);
/// Whether this process' configuration does.
static ON: AtomicBool = AtomicBool::new(false);

#[repr(C)]
struct Counts {
    magic: u64,
    refused: AtomicU64,
    would_refuse: AtomicU64,
    /// they left for `@writes`
    writes: AtomicU64,
    /// a panic: the Lua had the request
    failed: AtomicU64,
    /// the bans last said in the log
    said: [[AtomicU64; WAYS]; SAID],
}

static COUNTS: AtomicPtr<Counts> = AtomicPtr::new(ptr::null_mut());

fn counts() -> Option<&'static Counts> {
    // SAFETY: the zone outlives the worker's cycle, and only its atomics change
    unsafe { COUNTS.load(Relaxed).as_ref() }
}

/// `cfm_flow static @writes;`
///
/// # Safety
/// nginx calls it with the configuration being parsed and this module's location conf.
pub unsafe extern "C" fn directive(cf: *mut ngx_conf_t, _cmd: *mut ngx_command_t, conf: *mut c_void) -> *mut c_char {
    // SAFETY: as above; NGX_CONF_TAKE2: two arguments
    unsafe {
        let c = &mut (*(conf as *mut LocConf)).flow;
        if c.on {
            return c"is duplicate".as_ptr() as *mut c_char;
        }
        let args = (*(*cf).args).elts as *const ngx_str_t;
        let (what, writes) = (*args.add(1), *args.add(2));
        if str_of(&what) != b"static" || writes.len < 2 || !str_of(&writes).starts_with(b"@") {
            return c"takes \"static\" and a named location".as_ptr() as *mut c_char;
        }
        // (one that the configuration does not have fails it)
        let names = [&mut ngx_string!("cfm_upstream"), &mut ngx_string!("cfm_cache_skip"), &mut ngx_string!("cfm_cache_gen")];
        for (i, name) in c.vars.iter_mut().zip(names) {
            *i = ngx_http_get_variable_index(cf, name);
            if *i < 0 {
                return c"no room for its variables".as_ptr() as *mut c_char;
            }
        }
        let zone = ngx_shared_memory_add(cf, &mut ngx_string!("cfm_flow"), ZONE, &raw mut crate::ngx_http_cfm_module as *mut c_void);
        if zone.is_null() {
            return c"has no memory".as_ptr() as *mut c_char;
        }
        (*zone).init = Some(init_zone);
        let Some(main) = Module::main_conf_mut(&*cf) else { return c"has no http block".as_ptr() as *mut c_char };
        main.flow = zone;
        (c.on, c.writes) = (true, writes);
        ANY.store(true, Relaxed);
    }
    ptr::null_mut()
}

/// In the master; `data` is the counts when a reload keeps the zone. It never fails: without them nothing is counted, and a
/// ban is said at each request.
unsafe extern "C" fn init_zone(zone: *mut ngx_shm_zone_t, data: *mut c_void) -> ngx_int_t {
    // SAFETY: nginx's zone, mapped; `data` is ours, from an earlier call of this
    unsafe {
        let mut c = data as *mut Counts;
        if c.is_null() || (*c).magic != MAGIC {
            c = ngx_slab_calloc((*zone).shm.addr as *mut ngx_slab_pool_t, size_of::<Counts>()) as *mut Counts;
            if !c.is_null() {
                (*c).magic = MAGIC;
            }
        }
        (*zone).data = c as *mut c_void;
    }
    Status::NGX_OK.into()
}

/// The handler, where the configuration has the directive. False: no memory.
///
/// # Safety
/// `cf` is the http block being finished.
pub unsafe fn install(cf: *mut ngx_conf_t) -> bool {
    // SAFETY: as above
    unsafe {
        let Some(core) = NgxHttpCoreModule::main_conf_mut(&*cf) else { return false };
        let h = ngx_array_push(&mut core.phases[ngx_http_phases_NGX_HTTP_ACCESS_PHASE as usize].handlers) as *mut ngx_http_handler_pt;
        if h.is_null() {
            return false;
        }
        *h = Some(access);
    }
    true
}

fn ours(h: ngx_http_handler_pt) -> bool {
    let f: unsafe extern "C" fn(*mut ngx_http_request_t) -> ngx_int_t = access;
    h.is_some_and(|h| ptr::fn_addr_eq(h, f))
}

/// In a new worker: the counts, and the handler's place. It ends the phase, so it has to come after every other access
/// handler (`deny`, `auth_request`), and before the Lua's, which puts itself last at its first request, as this one does here.
///
/// # Safety
/// The worker's own cycle, before it has a request; `zone` is null or that cycle's.
pub unsafe fn init_worker(cycle: *mut ngx_cycle_t, zone: *mut ngx_shm_zone_t, on: bool) {
    ON.store(on, Relaxed);
    // SAFETY: as above. The engine's handlers end with an empty checker, all there is of the last entry
    unsafe {
        COUNTS.store(if zone.is_null() { ptr::null_mut() } else { (*zone).data as *mut Counts }, Relaxed);
        let Some(core) = NgxHttpCoreModule::main_conf(&*cycle).filter(|_| on) else { return };
        let all = core.phase_engine.handlers;
        let mut i = 0;
        while !all.is_null() && (*all.add(i)).checker.is_some() {
            if ours((*all.add(i)).handler) {
                // `next` is behind the phase's end, which has an entry of its own
                let last = (*all.add(i)).next - 2;
                core::slice::from_raw_parts_mut(all.add(i), last + 1 - i).rotate_left(1);
                return;
            }
            i += 1;
        }
    }
}

/// The part of the module's status.
pub fn status(o: &mut String) {
    use core::fmt::Write;
    let _ = write!(o, r#"{{"static":{}"#, ON.load(Relaxed));
    if let Some(c) = counts() {
        let n = |a: &AtomicU64| a.load(Relaxed);
        let _ = write!(
            o,
            r#","refused":{},"would_refuse":{},"writes":{},"failed":{}"#,
            n(&c.refused),
            n(&c.would_refuse),
            n(&c.writes),
            n(&c.failed)
        );
    }
    o.push('}');
}

enum Verdict {
    Refuse,
    Writes,
    /// the policy's version, where the file may come from the cache
    Serve(Option<u64>),
}

unsafe extern "C" fn access(r: *mut ngx_http_request_t) -> ngx_int_t {
    // SAFETY: nginx calls it with a live request in its access phase
    unsafe {
        let Some(c) = Module::location_conf(&*r).map(|c| c.flow).filter(|c| c.on) else { return Status::NGX_DECLINED.into() };
        let Ok(what) = catch_unwind(AssertUnwindSafe(|| static_file(r))) else {
            if let Some(n) = counts() {
                n.failed.fetch_add(1, Relaxed);
            }
            ngx_log_error!(NGX_LOG_ERR, (*(*r).connection).log, "ngx_cfm: cfm_flow failed on a request, which goes to cfm.lua");
            return Status::NGX_DECLINED.into();
        };
        match what {
            Verdict::Refuse => {
                set(r, c.vars[0], b"cfm_block");
                // a refusal of this client only: no cache in between may keep it for others
                let h = header(r, "Cache-Control", "private, no-store", "cache-control");
                (*r).headers_out.cache_control = h;
                header(r, "X-CFM-Action", "block", "x-cfm-action");
                header(r, "X-CFM-Edge-Ban", "1", "x-cfm-edge-ban");
                NGX_HTTP_FORBIDDEN as ngx_int_t
            }
            Verdict::Writes => {
                let mut to = c.writes;
                ngx_http_named_location(r, &mut to);
                // (its own count of the request, which may be gone after this)
                ngx_http_finalize_request(r, Status::NGX_DONE.into());
                Status::NGX_DONE.into()
            }
            Verdict::Serve(version) => {
                if let Some(v) = version {
                    let text = v.to_string();
                    let to = ngx_pnalloc((*r).pool, text.len()) as *mut u8;
                    if !to.is_null() {
                        ptr::copy_nonoverlapping(text.as_ptr(), to, text.len());
                        set(r, c.vars[2], core::slice::from_raw_parts(to, text.len()));
                        set(r, c.vars[1], b"0");
                    }
                }
                // the phase is over: past the Lua's handler, which is behind this one (nginx adds one)
                let Some(core) = NgxHttpCoreModule::main_conf(&*r) else { return Status::NGX_DECLINED.into() };
                let here = &*core.phase_engine.handlers.add((*r).phase_handler as usize);
                (*r).phase_handler = here.next as ngx_int_t - 1;
                Status::NGX_OK.into()
            }
        }
    }
}

/// # Safety
/// `r` is live, in its worker's thread.
unsafe fn static_file(r: *mut ngx_http_request_t) -> Verdict {
    // SAFETY: as above; the request's own strings, used only in this call
    unsafe {
        if banned(r) {
            return Verdict::Refuse;
        }
        let mut rt = ngx_str_t { len: 0, data: ptr::null_mut() };
        let replay = ngx_http_arg(r, c"cfm_rt".as_ptr() as *mut u8, 6, &mut rt) == Status::NGX_OK.into() && rt.len > 0;
        if replay || !matches!((*r).method as u32, NGX_HTTP_GET | NGX_HTTP_HEAD | NGX_HTTP_OPTIONS) {
            if let Some(n) = counts() {
                n.writes.fetch_add(1, Relaxed);
            }
            return Verdict::Writes;
        }
        Verdict::Serve(crate::cache::asset_version(str_of(&(*r).headers_in.server), str_of(&(*r).uri)))
    }
}

/// Is this a banned client behind a trusted proxy, and to be refused? Without the daemon's list nobody is.
///
/// # Safety
/// As [`static_file`]'s.
unsafe fn banned(r: *mut ngx_http_request_t) -> bool {
    // SAFETY: as above; nginx only reads the name
    let (addr, from, now, log) = unsafe {
        let name = b"realip_remote_addr";
        let data = name.as_ptr() as *mut u8;
        let v = ngx_http_get_variable(r, &mut ngx_str_t { len: name.len(), data }, ngx_hash_key(data, name.len()));
        let from: &[u8] = if v.is_null() || (*v).not_found() != 0 || (*v).data.is_null() {
            &[]
        } else {
            core::slice::from_raw_parts((*v).data, (*v).len() as usize)
        };
        let c = (*r).connection;
        (str_of(&(*c).addr_text), from, ngx_time() as i64, (*c).log)
    };
    if from.is_empty() || from == addr {
        return false;
    }
    let (Some(t), Some(ip)) = (crate::tables::tables(), address(addr)) else { return false };
    let Answer::Yes { mode, wide } = t.banned(ip, now) else { return false };
    let refuse = mode == Mode::Enforce;
    let shown = String::from_utf8_lossy(addr);
    let by = wide.then(|| client(ip, None)).flatten();
    let who = by.as_deref().unwrap_or(&shown);
    let n = counts();
    if let Some(n) = n {
        (if refuse { &n.refused } else { &n.would_refuse }).fetch_add(1, Relaxed);
    }
    if n.is_none_or(|n| said::say(&n.said, who, now as u64, LOG_SECS)) {
        ngx_log_error!(
            NGX_LOG_WARN,
            log,
            "[cfm] {} edge_ban ip={}{} (one line per ban per {}s)",
            if refuse { "block" } else { "would_block" },
            shown,
            by.as_ref().map_or(String::new(), |b| format!(" ban={b}")),
            LOG_SECS
        );
    }
    refuse
}

/// A variable of the configuration, as its `set` would.
///
/// # Safety
/// `r` is live, `index` its configuration's; `to` lives as long as the request.
unsafe fn set(r: *mut ngx_http_request_t, index: ngx_int_t, to: &[u8]) {
    // SAFETY: as above
    unsafe {
        let v = &mut *(*r).variables.add(index as usize);
        v.set_len(to.len() as u32);
        v.set_valid(1);
        v.set_no_cacheable(0);
        v.set_not_found(0);
        v.data = to.as_ptr() as *mut u8;
    }
}

/// A header of the answer; null: no memory, and then there is none.
///
/// # Safety
/// `r` is live, its headers not sent.
unsafe fn header(r: *mut ngx_http_request_t, name: &'static str, value: &'static str, lower: &'static str) -> *mut ngx_table_elt_t {
    let s = |t: &'static str| ngx_str_t { len: t.len(), data: t.as_ptr() as *mut u8 };
    // SAFETY: as above; nginx reads the texts, which are static
    unsafe {
        let h = ngx_list_push(&mut (*r).headers_out.headers) as *mut ngx_table_elt_t;
        if !h.is_null() {
            h.write(ngx_table_elt_t { hash: 1 as ngx_uint_t, key: s(name), value: s(value), lowcase_key: lower.as_ptr() as *mut u8, next: ptr::null_mut() });
        }
        h
    }
}
