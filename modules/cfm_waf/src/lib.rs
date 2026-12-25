//! cfm-waf: cfm-edge's native WAF engine (NATIVE-WAF.md).
//!
//! CFM ships its rules as data (`/etc/cfm-edge/cfm-waf.rules`, JSON); this
//! crate reads them strictly ([`RuleSet::load`]) and matches them against what
//! the `ngx_cfm` module reads of a request ([`Request`]). It decides nothing:
//! the module writes the hits to `$cfm_waf_hits` ([`RuleSet::line`]) and CFM's
//! Lua decides on them as it does on its own detectors' tags.
//!
//! Pure Rust, no `unsafe`, no panic on any input; `fuzz/` runs the loader and
//! the matcher.

#![forbid(unsafe_code)]

pub mod checks;
pub mod entities;
pub mod form;
pub mod hidden;
pub mod json;
pub mod names;
pub mod php;
mod present;
pub mod rules;
pub mod rx;
pub mod score;
pub mod sha256;
pub mod tf;
pub mod whole;

pub use rules::{
    escape, Body, BodyStatus, Hit, Needs, Part, Request, Rule, RuleSet, BUDGET, CLASSES, ENGINE,
    FILE_VERSION, WINDOW_DEFAULT,
};
pub use whole::Whole;

/// How many of a body's first bytes the `raw_head` target reads.
pub const RAW_HEAD: usize = 256;
