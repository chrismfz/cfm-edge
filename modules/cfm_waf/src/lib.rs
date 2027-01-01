//! cfm-waf: cfm-edge's native WAF engine (NATIVE-WAF.md).
//!
//! CFM ships its rules as data (`/etc/cfm-edge/cfm-waf.rules`, JSON); this
//! crate reads them strictly ([`RuleSet::load`]) and matches them against what
//! the `ngx_cfm` module reads of a request ([`Request`]). It decides nothing:
//! the module writes the hits to `$cfm_waf_hits` ([`RuleSet::line`]) and CFM's
//! Lua decides on them as it does on its own detectors' tags.
//!
//! The rules on a request and the first of its body are asked by the Lua itself
//! ([`RuleSet::ask`], [`request`]).
//!
//! Pure Rust, no `unsafe`, no panic on any input; `fuzz/` runs the loader and
//! the matcher. A panic in a request's rule all the same costs that rule's
//! answer, not the worker.

#![forbid(unsafe_code)]

pub mod args;
mod batch;
mod body;
pub mod checks;
pub mod client;
mod customizer;
pub mod entities;
pub mod excludes;
mod facts;
pub mod fields;
pub mod files;
pub mod form;
mod gate;
mod heads;
pub mod hidden;
pub mod json;
pub mod judge;
mod login;
mod magento;
pub mod marks;
pub mod names;
mod nested;
mod objects;
mod origin;
pub mod php;
mod plugins;
mod posted;
mod present;
mod query;
pub mod rate;
mod req;
pub mod request;
pub mod rules;
pub mod rx;
pub mod score;
pub mod sha256;
mod shell;
mod ssrf;
mod texts;
pub mod tf;
pub mod told;
mod unanswered;
mod unwrap;
mod upload;
pub mod whole;

pub use rules::{
    escape, Body, BodyStatus, Hit, Needs, Part, Request, Rule, RuleSet, BUDGET, CLASSES, ENGINE,
    FILE_VERSION, WINDOW_DEFAULT,
};
/// Which login a POST is to, for CFM's access log (`cfm_log`) too.
pub use login::endpoint as login_endpoint;
pub use request::{Answer, Asked, SHARED};
pub use whole::Whole;

/// How many of a body's first bytes the `raw_head` target reads.
pub const RAW_HEAD: usize = 256;
