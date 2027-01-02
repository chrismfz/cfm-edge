//! What the node sets for its WAF, without Lua: the defaults are this module's (`cfm_flow`'s settings.rs, `cfm_waf`'s judge), and the node's own ones are in
//! the daemon's file of switches (node.rs, its `w` lines; CFM's `[waf]` in `detectors.conf`). A worker knows them from its start, and a change without a reload.
//!
//! A file without `w on` is an older CFM's: then it is as it was, and a worker has them from its first request through the Lua (`cfm_waf_told_v1`,
//! `cfm_waf_budgets_v1`, `cfm_waf_headers_v1`, `cfm_waf_node_v1`, `cfm_hit_told_v1`). Where the file says, what those told counts for nothing. Where there is no
//! file at all, and no Lua told anything, it is as it ships ([`no_file`]): a port of cPanel's that is this module's must not wait for the daemon's first one to have a WAF.
//!
//! The Lua asks, as long as it is there:
//!
//! ```c
//! typedef struct { uint32_t size, enabled, max_headers, more_headers, redirect, push_secs, login_secs,
//!                  other, form, json, xml, multipart, wide; } cfm_waf_settings_t;
//! unsigned int cfm_waf_settings_v1(cfm_waf_settings_t *out);
//! ```
//!
//! 0: the file does not say, and the Lua stays with what it has, at first what it ships; else a number that is another one with every new content. `size` is the caller's; `more_headers`:
//! 0 nobody minds, 1 logged, 2 refused; `login_secs`: in how many seconds rule 501 counts a client's logins.

use core::fmt::Write;
use std::cell::RefCell;
use std::rc::Rc;

use cfm_flow::settings::{Settings, TooMany};
use cfm_waf::judge::Node;
use ngx::ffi::{NGX_LOG_WARN, ngx_cycle};
use ngx::ngx_log_error;

/// So many names of a refused setting are said.
const SAID: usize = 8;

pub struct Own {
    pub settings: Settings,
    pub judge: Rc<Node>,
    /// how many are the node's own, and the names of those that nobody here knows, or with such a value
    own: usize,
    refused: Vec<String>,
}

impl Own {
    fn of(own: &[(String, String)]) -> Own {
        let (mut settings, mut judge, mut refused) = (Settings::default(), Node::default(), Vec::new());
        for (name, value) in own {
            if !settings.set(name, value) && !judge.set(name, value) {
                refused.push(name.clone());
            }
        }
        Own { settings, judge: Rc::new(judge), own: own.len() - refused.len(), refused }
    }
}

thread_local! {
    /// by how often there was something new in the file
    static OWN: RefCell<(u64, Option<Own>)> = const { RefCell::new((0, None)) };
}

/// None: the daemon's file does not say what the node sets for its WAF, or there is none.
pub fn with<T>(f: impl FnOnce(&Own) -> T) -> Option<T> {
    OWN.with_borrow_mut(|(at, own)| {
        let loads = crate::node::loads();
        if *at != loads {
            (*at, *own) = (loads, crate::node::held().and_then(|n| n.waf()).map(Own::of));
            if let Some(o) = own.as_ref().filter(|o| !o.refused.is_empty()) {
                let names = o.refused.iter().take(SAID).map(|n| crate::hit::plain(n.as_bytes())).collect::<Vec<_>>().join(" ");
                // SAFETY: the live cycle, in a worker's own thread
                unsafe {
                    ngx_log_error!(NGX_LOG_WARN, (*ngx_cycle).log, "ngx_cfm: cfm_node: {} of the WAF's settings NOT applied: {}", o.refused.len(), names);
                }
            }
        }
        own.as_ref().map(f)
    })
}

pub fn settings() -> Option<Settings> {
    with(|o| o.settings)
}

/// As it ships, where there is no file of the daemon's that could say otherwise.
pub fn no_file() -> Option<Settings> {
    crate::node::held().is_none().then(Settings::default)
}

pub fn judge() -> Option<Rc<Node>> {
    with(|o| Rc::clone(&o.judge))
}

/// As the Lua is told, and told it: 0 nobody minds how many header lines there are, 1 it is logged, 2 refused.
pub fn more_headers(s: &Settings) -> u32 {
    match s.more_headers() {
        None => 0,
        Some(TooMany::Logged) => 1,
        Some(TooMany::Refused) => 2,
    }
}

/// Its part of the module's status, in the node's.
pub fn status(o: &mut String) {
    let said = with(|own| {
        let _ = write!(o, r#"{{"enabled":{},"own":{},"refused":["#, own.settings.enabled, own.own);
        for (i, name) in own.refused.iter().take(SAID).enumerate() {
            if i > 0 {
                o.push(',');
            }
            crate::status::text(o, name);
        }
        o.push_str("]}");
    });
    if said.is_none() {
        o.push_str("null");
    }
}

#[repr(C)]
pub struct Told {
    size: u32,
    enabled: u32,
    max_headers: u32,
    more_headers: u32,
    redirect: u32,
    push_secs: u32,
    login_secs: u32,
    other: u32,
    form: u32,
    json: u32,
    xml: u32,
    multipart: u32,
    wide: u32,
}

/// See the module's text.
///
/// # Safety
/// `out` is null or a whole one of its `size`. In a worker's own thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cfm_waf_settings_v1(out: *mut Told) -> u32 {
    // SAFETY: as above
    let Some(out) = (unsafe { out.as_mut() }) else { return 0 };
    if out.size != size_of::<Told>() as u32 {
        return 0;
    }
    let said = with(|own| {
        let (s, b) = (&own.settings, &own.settings.budgets);
        *out = Told {
            size: out.size,
            enabled: s.enabled.into(),
            max_headers: s.max_headers(),
            more_headers: more_headers(s),
            redirect: s.redirect.into(),
            push_secs: s.push_secs,
            login_secs: own.judge.logins.0,
            other: b.other,
            form: b.form,
            json: b.json,
            xml: b.xml,
            multipart: b.multipart,
            wide: s.wide,
        };
    });
    // (0 is no number of a content)
    if said.is_some() { (crate::node::loads() as u32).max(1) } else { 0 }
}
