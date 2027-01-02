//! `cfm_node <path> [spare=<path>] [max=<size>] [interval=<time>] [owner=<uid>];` (http block): the node's switches that a
//! request's way needs (NATIVE-FLOW.md, step 5.4; the file and its reading are the `cfm_cache` crate's `node.rs`). Without the
//! directive, before there is a file, or with one that has not all of them, [`switches`] is `None`, and requests are `cfm.lua`'s.

use core::ffi::{c_char, c_void};
use core::fmt::Write;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};
use std::panic::catch_unwind;

use cfm_cache::Node;
use ngx::ffi::{ngx_command_t, ngx_conf_t, ngx_cycle_t, ngx_log_t};

use crate::certs::MainConf;
use crate::shared::sha256;
use crate::watch::{self, Conf, Held, Watch};

/// # Safety
/// nginx calls it with the configuration being parsed and this module's main conf.
pub unsafe extern "C" fn directive(cf: *mut ngx_conf_t, _cmd: *mut ngx_command_t, conf: *mut c_void) -> *mut c_char {
    // SAFETY: as above
    unsafe { watch::directive(cf, &mut (*(conf as *mut MainConf)).node) }
}

impl Held for Node {
    const NAME: &'static str = "cfm_node";

    fn open(file: Vec<u8>) -> Result<Self, String> {
        // a file is the daemon's, but a worker must not end for one
        catch_unwind(|| Node::open(&file, sha256)).unwrap_or_else(|_| Err("its reader panicked".into()))
    }

    fn seq(&self) -> u64 {
        self.seq()
    }

    fn written(&self) -> i64 {
        self.written()
    }

    fn counts(&self, o: &mut String) {
        for (name, n) in ["tests", "unknown"].iter().zip(self.counts()) {
            let _ = write!(o, r#","{name}":{n}"#);
        }
        let _ = write!(o, r#","whole":{}"#, self.whole().is_some());
    }
}

static mut WORKER: *mut Watch<Node> = ptr::null_mut();
/// The directive is there (a worker's, for the status).
static ON: AtomicBool = AtomicBool::new(false);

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
}

/// What the file has; None: there is none.
pub fn held() -> Option<&'static Node> {
    worker()?.held()
}

/// How often this worker found something new in it.
pub fn loads() -> u64 {
    worker().map_or(0, Watch::loads)
}

/// Looks at the file now.
///
/// # Safety
/// In a worker's own thread, and nothing of what [`held`] gave is used after it.
pub unsafe fn look_now(log: *mut ngx_log_t) {
    // SAFETY: as above
    unsafe {
        if let Some(w) = ptr::addr_of!(WORKER).read().as_mut() {
            w.look_now(log);
        }
    }
}

fn worker() -> Option<&'static Watch<Node>> {
    // SAFETY: as in tables.rs
    unsafe { ptr::addr_of!(WORKER).read().as_ref() }
}
