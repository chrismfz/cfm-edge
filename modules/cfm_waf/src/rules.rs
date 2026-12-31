//! The rules file's schema (NATIVE-WAF.md "A rule"), read into rules the
//! engine can run, and the matching itself.
//!
//! The whole schema is read; this engine (version [`ENGINE`]) implements a
//! subset. A rule that uses anything it does not implement, or anything it
//! does not know, is **not loaded**, with its reason: where CFM has a Lua
//! twin of it, that decides, and else nobody does. Only a file-level problem (not JSON, an unknown `version`, an
//! `engine_min` above [`ENGINE`], an unknown top-level key) loads no rule at
//! all. Nothing here fails nginx's `-t`: a downgraded edge must still start.
//!
//! A rule's `name` (its nickname, CFM's CFG key) and `description` are
//! read and checked but never matched on: they are for excludes, searches,
//! the CLI and cfm-admin.
//!
//! Implemented since engine 1 (phase 1):
//! - targets `raw_head`, `header` (with `key`), `body_status`;
//! - transforms `php` (as PHP reads it: no change here, every target is
//!   already read that way) and `lowercase` (ASCII);
//! - operators `pm`, `pm_all`, `eq`, `check`, each with `negate`;
//! - `all_of`, `when` (`method`, `ct`), `engine_min`, `head`.
//!
//! Since engine 2 (phase 2):
//! - targets `raw` (needs `head`), `file` (with `class` / `class_not`),
//!   `field` (with `part`: `value` or `name`), `file_name`, `file_ct`, and
//!   `raw_max` for the last four;
//! - `legs`;
//! - `nr=`: a rule whose input the engine did not have is named, never
//!   silently a miss; the per-request budget ([`BUDGET`]);
//! - the transforms of [`crate::tf`];
//! - operators `rx` ([`crate::rx`]), `prefix`, `suffix`, `byte_range`,
//!   `validate_utf8`, `validate_urlenc`, and `multi`;
//! - the checks `php_short_echo` and `php_opener_loose` ([`crate::php`]);
//! - `"scope": "whole"` ([`crate::whole`]).
//!
//! Since engine 3: the checks `php_short_tag` and `php_short_tag_code`
//! ([`crate::php`]).
//!
//! Since engine 4: the checks `php_char_pool` and `php_decode_chain`
//! ([`crate::hidden`]).
//!
//! A check whose rule CFM removed leaves the engine without a new number: a file that
//! still names it has that rule left out. CFM reports that as a
//! fault, so its rule goes first (NATIVE-WAF.md, "Compatibility").
//!
//! Since engine 5:
//! - the checks `php_webshell_score`, `obfuscation_score` and
//!   `php_numeric_xor` ([`crate::score`]), the transforms
//!   `json_doc_unescape_ascii` and `plus_to_space`;
//! - `when.media` / `when.media_not`: the type PHP picks its reader by; a
//!   `when` in a leg; `""` in the lists of `when.ct` (no Content-Type) and of
//!   `when.media` (no type in it);
//! - a leg without a `tag`: the rule's stands, and a check's suffix may replace
//!   it;
//! - `ct` and `ext` of a `file` target: what the part says it is.
//!
//! Since engine 6: the checks `multipart_filenames`, `upload_filename` and
//! `zip_php_entry` ([`crate::names`]).
//!
//! Since engine 7 (phase 3, NATIVE-WAF-REQUEST.md):
//! - `"phase": "request"`: a rule on the request (since engine 10 its body too), answered to
//!   the Lua's own call ([`crate::request`]) and never in `$cfm_waf_hits`. Its
//!   targets: `uri`, `raw_uri`, `query`, `host`, `cookie`, `header`;
//! - `when.header_absent`: only for a request without any of these headers;
//! - `pm`, `eq`, `prefix` and `suffix` with their strings by tag
//!   (`"v": {"GIT": ["/.git/"], "SSH_DIR": ["/.ssh/"]}`): the first string in
//!   the file's order that is there names the hit's tag;
//! - the transforms `cut_query`, `basename` and `trim_tilde`, the checks
//!   `ip_host` and `ua_fetch_metadata` ([`crate::client`]).
//!
//! Since engine 8, of `phase: request` (`lines` and `when.header_present` of a body's
//! rule too):
//! - the targets `method`, `content_type` (every line of it, joined as PHP gets
//!   them) and `request` (all of it, for a check that reads that);
//! - `lines`: the request has at least `v` header lines of the target's name, empty
//!   ones too; `when.header_present`: it has one of each of these;
//! - the checks of [`crate::heads`], and the `lists` of strings some take;
//! - a hit's number, and a value a check makes ([`checks::Said`]).
//!
//! Since engine 9: the texts of [`crate::texts`] made of the path and the query, the
//! checks of [`crate::query`].
//!
//! Since engine 10, of `phase: request`: the target `body`, the texts with the body in
//! them and those without SQL's comments, the checks of [`crate::body`].
//!
//! Since engine 11, of `phase: request`: the checks of a whole request and of its fields as
//! PHP registers them ([`crate::req`], [`crate::fields`]): [`crate::batch`],
//! [`crate::objects`], [`crate::origin`], [`crate::plugins`], [`crate::posted`].
//!
//! Since engine 12, of `phase: request`: the checks of uploads, of a multipart body as a
//! whole and of Magento's web API ([`crate::upload`], [`crate::magento`]).
//!
//! Since engine 13, of `phase: request`: base64 inside base64 ([`crate::nested`]), a shell's
//! redirection in the query and a change of YOOtheme's customizer ([`crate::customizer`]).
//!
//! Since engine 14, of `phase: request`: what a client does at a login and at XML-RPC
//! ([`crate::login`]; [`crate::rate`] counts it), the body as cfm_body read it
//! ([`crate::facts`]), a proxy that names no client.
//!
//! Since engine 15, of `phase: request`: an address a server is made to ask, less what
//! ordinary content carries ([`crate::ssrf`]).
//!
//! Since engine 16, CFM's own fields, one place for what its Lua and its daemon do with a
//! hit. The engine checks their shape and reads one word of them:
//! - `mode`: `disabled` (the rule is known and never run), `logonly`, `challenge_v2`,
//!   `block`;
//! - `modes`: a hit's mode by its tag, where it is not the rule's (`{"SEF": "logonly"}`);
//! - `hold`: a block does not ban;
//! - `cfm`: an object with whatever else CFM keeps there; never read.
//!
//! Since engine 17: `base64` in front of `lowercase` in the `tf` of a search of the whole
//! body, once or twice ([`crate::unwrap`]), and the mode `challenge_click`.
//!
//! Since engine 18: `"phase": "unanswered"` ([`crate::unanswered`]), a rule on what the
//! others could not say. More header lines than the caller reads are no reason to answer
//! nothing any more: the first ones are read, as the Lua's.
//!
//! Since engine 19: `facts_past` says `EARLY_…_FILE` too, `php_object_login` lets WP All Import's
//! upload go, and the caller can ask of a hit's file ([`crate::files`]).
//!
//! Since engine 23, of `phase: request`:
//! - the targets `args`, `args_get`, `args_post` and `cookies`: the request's arguments one by one
//!   ([`crate::args`]), with `key` and `not` (names, or a pattern behind `re:`) and `part`. The operators
//!   must all hold on one of them; without one nothing matches, a negated operator included;
//! - the check `other_method`, and rule 448's second look at a body that no POST sent
//!   ([`crate::judge`]).
//!
//! Which rules on a request are asked at all: [`crate::gate`].
//!
//! Reserved (known, not implemented: the rule is not loaded): the targets
//! `json xml`, the transforms
//! `json_unescape`, the operators `sqli xss`, `phase:
//! headers|response`, `when.class` / `when.class_not`, `rate`,
//! `client`, a non-null `budget`, a non-zero `weight`.

use std::borrow::Cow;
use std::cell::{Cell, OnceCell};
use std::collections::HashMap;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind};

use crate::args::{self, Args, Key, Of};
use crate::checks::{self, Check, Gate, Place, Reads, Said};
use crate::form;
use crate::gate::{self, Gates, Need, Src};
use crate::heads::List;
use crate::json::{self, Value};
use crate::judge::Judge;
use crate::present::{self, Strings};
use crate::req::Req;
use crate::request::{Asked, Dropped};
use crate::rx::{self, Found, Rx};
use crate::sha256;
use crate::texts::{Text, Texts};
use crate::tf::{self, Out, Tf};
use crate::unanswered::{self, Modes, Unanswered};
use crate::whole::{self, Search, Wanted, Whole};

/// This engine's version: what `cfm_waf_v1()` answers and what a rule's
/// `engine_min` is compared with.
pub const ENGINE: i64 = 24;
/// The file `version` this engine reads.
pub const FILE_VERSION: i64 = 1;
/// The default window (CFM's `waf_body_max_len`, 32 KB) when the file says none.
pub const WINDOW_DEFAULT: u64 = 32768;

const MAX_RULES: usize = 4096;
const MAX_TARGETS: usize = 16;
const MAX_OPS: usize = 16;
const MAX_ALL_OF: usize = 8;
const MAX_LEGS: usize = 16;
const MAX_NEEDLES: usize = 1024;
const MAX_NEEDLE: usize = 1024;
/// What one file may cost to load, so that none exhausts the memory of a `-t`:
/// its needles (every string a rule compares with) ...
const MAX_NEEDLE_BYTES: usize = 1 << 20;
/// ... and the automata made of them, which take up to a thousand times their
/// needles' bytes.
const MAX_AUTOMATA: usize = 64 << 20;
/// The part of it for the fast kind (a DFA, 0.1 to 1 KB a needle byte), and the
/// needles one may have; past either, the compact kind.
const MAX_DFA: usize = 16 << 20;
const DFA_NEEDLE_BYTES: usize = 4096;
/// What an automaton takes beside what it says it does.
const AUTOMATON: usize = 2048;
const MAX_TAG: usize = 64;
const MAX_HEADER_NAME: usize = 64;
const MAX_NAME: usize = 64;
const MAX_DESCRIPTION: usize = 512;
use crate::RAW_HEAD;
pub const ID_MAX: i64 = 99_999;
/// The most bytes of a body a rule can ask the module to keep, whatever the
/// file's `window` says.
pub const MAX_CAPTURE: u64 = 1 << 20;
/// The work one request may cost the matcher, in bytes read (a transform's, an
/// operator's), plus [`STEP`] for every value and operator: 2 ns each, 5 at
/// worst. Regular expressions may compute for as much again. Past it no rule is
/// answered: the ones left are named in `nr=`. A rule like 402 reads about
/// 10 KB. Beside it, one look for every rule's strings ([`crate::present`]): the
/// bytes the rules read, once.
pub const BUDGET: usize = 4 << 20;
const STEP: usize = 16;
/// What a look at one argument costs that a target does not name.
const LOOK: usize = 4;
/// And its name, put together, beside its bytes.
const ONE_NAME: usize = 40;
/// How many values made by transforms a request's rules share: each is looked for
/// among them when the file loads, and has its place in every request.
const MAX_MADE: usize = 256;
/// A match of `pm_all`, of which needles inside each other make many a byte.
const PM_ALL_MATCH: usize = 4;
/// The part of what is left for regular expressions that one search may take.
const RX_SHARE: usize = 4;
/// The most bytes of a field's name a hit carries (`k=`).
pub(crate) const MAX_KEY: usize = 64;
/// The most bytes of the value it matched in that a hit carries.
pub(crate) const MAX_VALUE: usize = 128;

/// The classes `class` / `class_not` may name: `cfm_body`'s (`magic::Class`;
/// a test there keeps the two lists equal).
pub const CLASSES: &[&str] = &[
    "zip", "gzip", "bzip2", "xz", "rar", "7z", "pdf", "ole", "rtf", "jpeg", "png", "gif", "webp",
    "tiff", "ico", "heif_mp4", "riff", "mkv", "mp3", "ogg", "flac", "elf", "exe", "php", "xml",
    "svg", "html", "ps", "uu", "text", "bin", "empty",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyStatus {
    Ok,
    Malformed,
    Unparsed,
    Budget,
    /// The scanner read another body than the origin will: not reported.
    Unread,
}

impl BodyStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            BodyStatus::Ok => "ok",
            BodyStatus::Malformed => "malformed",
            BodyStatus::Unparsed => "unparsed",
            BodyStatus::Budget => "budget",
            BodyStatus::Unread => "unread",
        }
    }
}

/// One multipart part PHP registers (`cfm_body::Range`), its content the raw
/// bytes `start..end` of the body.
#[derive(Clone, Copy, Debug)]
pub struct Part<'a> {
    /// a file PHP stores; else a text field
    pub file: bool,
    pub name: &'a [u8],
    pub filename: &'a [u8],
    pub ct: &'a [u8],
    pub class: &'a str,
    pub start: usize,
    pub end: usize,
}

/// What PHP reads the body as.
#[derive(Clone, Copy, Debug)]
pub enum Body<'a> {
    /// Not known (`cfm_body` off): a rule that needs a part or a field is not
    /// reported.
    Unread,
    /// Something PHP registers nothing of.
    Other,
    /// Urlencoded: its pairs are read from `Request::raw`.
    Form,
    /// Multipart: every part that starts in `Request::raw`, by offset.
    Parts(&'a [Part<'a>]),
    /// Multipart that PHP may read otherwise (`cfm_body`'s `glued`): a hit in
    /// a part listed counts, none is not reported.
    SomeParts(&'a [Part<'a>]),
}

/// What the engine reads of one request.
pub struct Request<'a> {
    pub method: &'a [u8],
    /// every request header line in order, names as sent
    pub headers: &'a [(&'a [u8], &'a [u8])],
    /// the raw body's first bytes, before any decoding: as many as
    /// [`RuleSet::needs`] asked for. A target that needs more of a longer body
    /// is one the engine did not read.
    pub raw: &'a [u8],
    /// the raw body's whole length
    pub body_len: u64,
    pub body: Body<'a>,
    pub body_status: BodyStatus,
    /// The body as it streamed past. None: [`Whole::new`] had no use for it, or
    /// nobody made one; a rule that searches the whole body is then not
    /// reported.
    pub whole: Option<&'a Whole<'a>>,
}

/// What a request's rules read of its body ([`RuleSet::needs`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Needs {
    /// the first bytes to keep
    pub capture: usize,
    /// also the multipart parts that start in them (and what PHP reads the body
    /// as, for a rule that searches parts and fields whole)
    pub parts: bool,
}

/// Without the spaces and tabs around it: HTTP's optional white space, which
/// Apache trims (so PHP never sees it), and CFM's Lua. nginx leaves some.
pub(crate) fn trim_ows(mut v: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = v {
        v = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = v {
        v = rest;
    }
    v
}

/// A header's value as the Lua reads it (`waf_request_headers`,
/// `header_string`): trimmed (but for the two lengths, whose shape is what a
/// smuggling rule reads), the first non-empty value of that name (any
/// case); absent = "" (NATIVE-WAF.md: an absent target is the empty string).
pub(crate) fn first_header<'a>(headers: &[(&'a [u8], &'a [u8])], name: &[u8]) -> &'a [u8] {
    let as_sent = [&b"content-length"[..], b"transfer-encoding"]
        .iter()
        .any(|n| n.eq_ignore_ascii_case(name));
    headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| if as_sent { v } else { trim_ows(v) })
        .find(|v| !v.is_empty())
        .unwrap_or(b"")
}

/// How many lines of that name there are, empty ones too.
pub(crate) fn header_lines(headers: &[(&[u8], &[u8])], name: &[u8]) -> usize {
    let named = headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name));
    named.count()
}

/// The Content-Type as PHP gets it: the lines that are not empty, `, ` between them.
pub(crate) fn joined_type<'a>(headers: &[(&'a [u8], &'a [u8])]) -> Cow<'a, [u8]> {
    let named = headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(b"content-type"));
    let mut lines = named.map(|(_, v)| trim_ows(v)).filter(|v| !v.is_empty());
    let first = lines.next().unwrap_or(b"");
    let rest: Vec<&[u8]> = lines.collect();
    match rest.is_empty() {
        true => Cow::Borrowed(first),
        false => Cow::Owned([&[first], &rest[..]].concat().join(&b", "[..])),
    }
}

#[derive(Debug, PartialEq)]
pub(crate) enum Target {
    RawHead,
    Header(Vec<u8>),
    BodyStatus,
    Raw,
    /// The content of a file.
    File(FileOf),
    FileName,
    FileCt,
    Field,
    FieldName,
    /// The rest are a `phase: request` rule's only ([`Asked`]).
    Uri,
    RawUri,
    Query,
    Host,
    Cookie,
    Method,
    ContentType,
    /// The body as it was sent, as much of it as the caller gave.
    Body,
    /// Read by its own checks only ([`Reads::Request`]).
    Request,
    /// The path and the query, the query or the body, decoded ([`crate::texts`]).
    Text(Text),
    /// A list of values: the arguments, or the cookies, one by one ([`crate::args`]).
    Args(Args),
}

impl Target {
    fn name(&self) -> &'static str {
        match self {
            Target::RawHead => "raw_head",
            Target::Header(_) => "header",
            Target::BodyStatus => "body_status",
            Target::Raw => "raw",
            Target::File(..) => "file",
            Target::FileName => "file_name",
            Target::FileCt => "file_ct",
            Target::Field => "field",
            Target::FieldName => "field_name",
            Target::Uri => "uri",
            Target::RawUri => "raw_uri",
            Target::Query => "query",
            Target::Host => "host",
            Target::Cookie => "cookie",
            Target::Method => "method",
            Target::ContentType => "content_type",
            Target::Body => "body",
            Target::Request => "request",
            Target::Text(t) => t.name(),
            Target::Args(a) => a.name(),
        }
    }

    /// Whether a rule of this phase may read it.
    fn of_phase(&self, request: bool) -> bool {
        use Target::*;
        match self {
            Header(_) => true,
            Uri | RawUri | Query | Host | Cookie | Method | ContentType | Body | Request | Text(_) | Args(_) => request,
            _ => !request,
        }
    }

    /// Its values are bytes of the body as it was sent (a form's, the ones
    /// without an escape).
    fn in_place(&self) -> bool {
        use Target::*;
        matches!(self, RawHead | Raw | File(..) | Field)
    }

    /// It is a list of values, one per part or field: the operators must all
    /// hold on one of them, and a body without any matches nothing (a negated
    /// operator included).
    pub(crate) fn parts(&self) -> bool {
        matches!(
            self,
            Target::File(..)
                | Target::FileName
                | Target::FileCt
                | Target::Field
                | Target::FieldName
        )
    }
}

/// Which files a `file` target reads.
#[derive(Debug, PartialEq)]
pub(crate) struct FileOf {
    /// the classes it must be of ...
    class: Option<Vec<String>>,
    /// ... and must not
    class_not: Vec<String>,
    /// the type it declares holds one of these, in any case
    ct: Option<Vec<Vec<u8>>>,
    /// its name ends in one of these, in any case
    ext: Option<Vec<Vec<u8>>>,
}

impl FileOf {
    pub(crate) fn of_class(&self, class: &str) -> bool {
        let is = |l: &[String]| l.iter().any(|x| x == class);
        self.class.as_deref().is_none_or(is) && !is(&self.class_not)
    }

    /// What [`Self::says`] reads of a part.
    fn work(&self, p: &Part) -> usize {
        let n = |l: &Option<Vec<Vec<u8>>>| l.as_ref().map_or(0, Vec::len);
        n(&self.ct) * p.ct.len() + n(&self.ext)
    }

    /// Whether the part says of itself what the rule asks for.
    fn says(&self, p: &Part) -> bool {
        let holds = |n: &Vec<u8>| p.ct.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n));
        let ends = |e: &Vec<u8>| {
            let at = p.filename.len().checked_sub(e.len());
            at.is_some_and(|at| p.filename[at..].eq_ignore_ascii_case(e))
        };
        self.ct.as_ref().is_none_or(|l| l.iter().any(holds))
            && self.ext.as_ref().is_none_or(|l| l.iter().any(ends))
    }
}

/// A media type a `when` names: whole, or with a `*` at either end any that
/// starts, ends or goes on so. `""`: none.
struct Media {
    text: Vec<u8>,
    before: bool,
    after: bool,
}

impl Media {
    fn new(s: &str) -> R<Media> {
        let low = s.to_ascii_lowercase();
        let rest = low.strip_prefix('*');
        let before = rest.is_some();
        let rest = rest.unwrap_or(&low);
        let text = rest.strip_suffix('*');
        let after = text.is_some();
        let text = text.unwrap_or(rest);
        if text.contains('*') || (text.is_empty() && (before || after)) {
            return Err(format!("when.media: {s}: a * only at the ends of a type"));
        }
        if text.contains([';', ',', ' ']) {
            return Err(format!("when.media: {s}: a type ends before that"));
        }
        Ok(Media {
            text: text.as_bytes().to_vec(),
            before,
            after,
        })
    }

    fn is(&self, media: &[u8]) -> bool {
        let t = self.text.as_slice();
        match (self.before, self.after) {
            (false, false) => media == t,
            (false, true) => media.starts_with(t),
            (true, false) => media.ends_with(t),
            (true, true) => media.windows(t.len()).any(|w| w == t),
        }
    }
}

/// `when`: what a request must be for a rule, or for a leg of it.
#[derive(Default)]
struct When {
    methods: Option<Vec<Vec<u8>>>,
    /// lowercased, `""` as the one for a request without a Content-Type
    ct_strings: Option<Vec<Vec<u8>>>,
    /// ... and which of `RuleSet::cts` the others are
    cts: Vec<usize>,
    media: Option<Vec<Media>>,
    media_not: Vec<Media>,
    /// no header of these names, an empty one included
    header_absent: Vec<Vec<u8>>,
    /// a header of each of these names, an empty one included
    header_present: Vec<Vec<u8>>,
}

impl Cond {
    /// What it cannot match without ([`crate::gate`]): one operator is enough to say so.
    fn needs(&self) -> Vec<Need> {
        let [target] = &self.targets[..] else {
            return Vec::new();
        };
        if let Target::Args(a) = target {
            return self.needs_of_args(a);
        }
        let src = match target {
            Target::Uri => Some(Src::Uri),
            Target::RawUri => Some(Src::RawUri),
            Target::Query => Some(Src::Query),
            Target::Host => Some(Src::Host),
            Target::Cookie => Some(Src::Cookie),
            Target::Method => Some(Src::Method),
            Target::Header(n) => Some(Src::Header(n.clone())),
            Target::ContentType => Some(Src::Header(b"content-type".to_vec())),
            Target::Text(t) => Some(Src::Text(*t)),
            Target::Body => Some(Src::Body),
            _ => None,
        };
        // what these leave stood in the value, in some case
        let cut = |t: &Tf| matches!(t, Tf::Php | Tf::Lowercase | Tf::CutQuery | Tf::Basename | Tf::TrimTilde);
        let whole = self.tf.iter().all(cut);
        let mut out = Vec::new();
        let mut words = |l: Vec<Vec<u8>>| {
            // walked for its strings a long body would cost more than the rules on it
            if *target == Target::Body {
                return;
            }
            // a string may stand across two lines of a Content-Type
            let across = |s: &Vec<u8>| *target == Target::ContentType && s.iter().any(|c| b", ".contains(c));
            if let (Some(src), true) = (&src, whole && !l.is_empty() && !l.iter().any(|s| s.is_empty() || across(s))) {
                out.push(Need::Words(src.clone(), l));
            }
        };
        let strings = |l: &[&str]| l.iter().map(|s| s.as_bytes().to_vec()).collect::<Vec<_>>();
        let mut more = Vec::new();
        for o in self.ops.iter().filter(|o| !o.negate) {
            match &o.kind {
                OpKind::Pm(_) => words(o.strings.clone()),
                OpKind::PmAll(..) => o.strings.iter().for_each(|s| words(vec![s.clone()])),
                OpKind::Rx(r) => words(r.strings.clone()),
                OpKind::Eq(l) | OpKind::Prefix(l) | OpKind::Suffix(l) => words(l.clone()),
                OpKind::Lines(n) => {
                    if let Target::Header(h) = target {
                        more.push(if *n > 1 { Need::Twice(h.clone()) } else { Need::Header(h.clone()) });
                    }
                }
                OpKind::Check(c, lists) => {
                    if !c.needs.is_empty() {
                        words(strings(c.needs));
                    }
                    match (c.gate, &src) {
                        (Gate::Words(ls), _) => ls.iter().for_each(|l| words(strings(l))),
                        (Gate::Long(_) | Gate::Address, Some(Src::Text(_))) => {}
                        // several lines of a Content-Type are read as one
                        (Gate::Long(n), Some(s)) if whole && *target != Target::ContentType => more.push(Need::Long(s.clone(), n)),
                        // what an address opens with is looked for where the value opens
                        (Gate::Address, Some(s)) if whole && !self.tf.contains(&Tf::Basename) => more.push(Need::Address(s.clone())),
                        (Gate::Header(h), _) => more.push(Need::Header(h.into())),
                        (Gate::BlankOr(h, n), _) => {
                            let l = lists[n].strings.clone();
                            if !l.iter().any(Vec::is_empty) {
                                more.push(Need::BlankOr(h.into(), l));
                            }
                        }
                        // it decodes the value itself
                        (Gate::Line(l), Some(Src::Query)) if whole => more.push(Need::Words(Src::Text(Text::ArgsWide), strings(l))),
                        (Gate::In(t, l), _) => more.push(Need::Words(Src::Text(t), strings(l))),
                        (Gate::List(n, l), _) => words(lists[n].strings.iter().cloned().chain(strings(l)).collect()),
                        // looked for in the query as it was sent
                        (Gate::Control, Some(Src::Query)) if whole => more.push(Need::Control),
                        (Gate::Lookups, _) => more.push(Need::Lookups),
                        (Gate::Lengths, _) => more.push(Need::Lengths),
                        (Gate::Braces, _) => more.push(Need::Braces),
                        (Gate::Bytes(n), _) => more.push(Need::Bytes(n)),
                        (Gate::All(all), _) => more.extend(all.iter().filter_map(either)),
                        (g, _) => more.extend(either(&g)),
                    }
                }
                _ => {}
            }
        }
        // every rule on it is one on a request that has one
        if *target == Target::Body && self.ops.iter().any(|o| !o.negate) {
            more.push(Need::Long(Src::Body, 1));
        }
        out.extend(more);
        out
    }
}

impl Cond {
    /// No shorter value can match.
    fn least(&self) -> usize {
        if !self.tf.iter().all(|t| matches!(t, Tf::Php | Tf::Lowercase | Tf::CutQuery | Tf::Basename)) {
            return 0;
        }
        let of = |o: &Op| match &o.kind {
            _ if o.negate => 0,
            OpKind::Pm(_) => o.strings.iter().map(Vec::len).min().unwrap_or(0),
            OpKind::Rx(r) => r.strings.iter().map(Vec::len).min().unwrap_or(0),
            _ => 0,
        };
        self.ops.iter().map(of).max().unwrap_or(0)
    }

    /// The same of a list of arguments: a name it asks for and what the value must hold stand somewhere
    /// in the request, in some encoding that the texts undo; where they have not all of it, it is asked.
    fn needs_of_args(&self, a: &Args) -> Vec<Need> {
        let cookies = a.of == Of::Cookies;
        // where nothing is sent there is nothing in it
        let sent = match a.of {
            Of::All => None,
            Of::Get => Some(Src::Query),
            Of::Post => Some(Src::Body),
            Of::Cookies => Some(Src::Cookie),
        };
        let mut out: Vec<Need> = sent.map(|s| Need::Long(s, 1)).into_iter().collect();
        let mut words = |l: Option<Vec<Vec<u8>>>, name: bool| {
            let Some(l) = l.filter(|l| !l.is_empty()) else {
                return;
            };
            if cookies {
                let or = args::encoded(&l);
                out.push(Need::Words(Src::Cookie, [l, or].concat()));
                return;
            }
            let mut any = vec![vec![Need::NotWhole]];
            // a part's name may be written with a `\\` in it
            any.extend(name.then(|| vec![Need::Multipart]));
            any.push(vec![Need::Words(Src::Text(Text::All), l)]);
            out.push(Need::Any(any));
        };
        // each has to have something to look for, or nothing is known
        let each = |l: &[Vec<u8>], of: fn(&[u8]) -> Option<Vec<u8>>| l.iter().map(|s| of(s)).collect::<Option<Vec<_>>>();
        let names: Option<Vec<Vec<Vec<u8>>>> = a.key.iter().map(|k| match k {
            Key::Is(n) => Some(vec![args::telling_name(n)?]),
            Key::Like(_, _, r) if r.strings.is_empty() => None,
            Key::Like(_, _, r) => each(&r.strings, args::telling_name),
        }).collect();
        words(names.map(|n| n.concat()), true);
        // a name tells enough
        if !a.key.is_empty() {
            return out;
        }
        let cut = |t: &Tf| matches!(t, Tf::Php | Tf::Lowercase | Tf::CutQuery | Tf::Basename | Tf::TrimTilde);
        if !self.tf.iter().all(cut) {
            return out;
        }
        let of = if a.names { args::telling_name } else { args::telling };
        for o in self.ops.iter().filter(|o| !o.negate) {
            match &o.kind {
                OpKind::Pm(_) => words(each(&o.strings, of), a.names),
                OpKind::PmAll(..) => o.strings.iter().for_each(|s| words(of(s).map(|s| vec![s]), a.names)),
                OpKind::Rx(r) => words(each(&r.strings, of), a.names),
                OpKind::Eq(l) | OpKind::Prefix(l) | OpKind::Suffix(l) => words(each(l, of), a.names),
                _ => {}
            }
        }
        out
    }
}

/// A gate of a whole request's, as one need.
fn either(g: &Gate) -> Option<Need> {
    let mut all = ways(g);
    match &all[..] {
        _ if all.iter().any(Vec::is_empty) => None,
        [one] if one.len() == 1 => all.pop()?.pop(),
        _ => Some(Need::Any(all)),
    }
}

/// The ways it holds, each a list of needs; one that is empty: nothing is known.
fn ways(g: &Gate) -> Vec<Vec<Need>> {
    let strings = |l: &[&str]| l.iter().map(|s| s.as_bytes().to_vec()).collect::<Vec<_>>();
    let src = |p: Place| match p {
        Place::Uri => Src::Uri,
        Place::RawUri => Src::RawUri,
        Place::Query => Src::Query,
        Place::Cookie => Src::Cookie,
        Place::Body => Src::Body,
        Place::Facts => Src::Facts,
        Place::Header(n) => Src::Header(n.into()),
    };
    match *g {
        Gate::In(t, l) => vec![vec![Need::Words(Src::Text(t), strings(l))]],
        Gate::At(p, l) => vec![vec![Need::Words(src(p), strings(l))]],
        Gate::LongAt(p, n) => vec![vec![Need::Long(src(p), n)]],
        Gate::Pair(n) => vec![vec![Need::Pair(n)]],
        Gate::Multipart => vec![vec![Need::Multipart]],
        Gate::Proxy => vec![vec![Need::Proxy]],
        Gate::NotPosted => vec![vec![Need::NotPosted]],
        Gate::Methods(l) => vec![vec![Need::Method(strings(l))]],
        Gate::Field(l, value) => {
            let mut all = vec![vec![Need::NotWhole]];
            all.extend((!value).then(|| vec![Need::Multipart]));
            all.push(vec![Need::Words(Src::Text(Text::All), strings(l))]);
            all
        }
        Gate::Any(l) => l.iter().flat_map(ways).collect(),
        Gate::All(l) => l.iter().fold(vec![vec![]], |all, g| {
            let more = ways(g);
            let with = |a: &Vec<Need>| more.iter().map(|m| [&a[..], m].concat()).collect::<Vec<_>>();
            all.iter().flat_map(with).collect()
        }),
        _ => vec![vec![]],
    }
}

impl When {
    /// What it cannot hold without.
    fn needs(&self) -> Vec<Need> {
        let methods = self.methods.iter().map(|l| Need::Method(l.clone()));
        let absent = self.header_absent.iter().map(|n| Need::NoHeader(n.clone()));
        let present = self.header_present.iter().map(|n| Need::Header(n.clone()));
        methods.chain(absent).chain(present).collect()
    }

    fn is(&self, seen: &Seen) -> bool {
        let any = |l: &[Media]| l.iter().any(|m| m.is(&seen.ct[..seen.media]));
        let ct = |l: &[Vec<u8>]| {
            self.cts.iter().any(|&c| seen.cts[c])
                || (seen.ct.is_empty() && l.iter().any(Vec::is_empty))
        };
        let method = |l: &[Vec<u8>]| l.iter().any(|m| m == seen.method);
        let there = |n: &Vec<u8>| {
            let is = |(k, _): &(&[u8], &[u8])| k.eq_ignore_ascii_case(n);
            seen.headers.iter().any(is)
        };
        self.methods.as_deref().is_none_or(method)
            && self.ct_strings.as_deref().is_none_or(ct)
            && self.media.as_deref().is_none_or(any)
            && !any(&self.media_not)
            && !self.header_absent.iter().any(there)
            && self.header_present.iter().all(there)
    }
}

/// What the rules' `when` reads of a request.
pub(crate) struct Seen<'a> {
    method: &'a [u8],
    /// which of `RuleSet::cts` its Content-Type holds
    cts: Vec<bool>,
    /// that, lowercased
    ct: Vec<u8>,
    /// how much of it is the type PHP picks its reader by: up to the first `;`,
    /// `,` or space
    media: usize,
    headers: &'a [(&'a [u8], &'a [u8])],
}

/// Which legs of a rule are for a request, a bit each; 0: the rule is not.
type LegsOn = u16;
const _: () = assert!(MAX_LEGS <= LegsOn::BITS as usize);

enum OpKind {
    Pm(AhoCorasick),
    PmAll(AhoCorasick, usize),
    Eq(Vec<Vec<u8>>),
    Prefix(Vec<Vec<u8>>),
    Suffix(Vec<Vec<u8>>),
    Rx(Box<Rx>),
    /// Which bytes the value may hold: it matches on any other.
    ByteRange(Box<[bool; 256]>),
    /// These two match on a value that is not valid.
    Utf8,
    Urlenc,
    /// and the lists it reads, in its own order of them
    Check(Check, Vec<List>),
    /// So many lines of the header.
    Lines(usize),
}

struct Op {
    kind: OpKind,
    negate: bool,
    /// The tag of each of its strings, in their order; none: they name nothing.
    tags: Vec<String>,
    /// what `pm` and `pm_all` look for
    strings: Vec<Vec<u8>>,
}

struct Cond {
    targets: Vec<Target>,
    tf: Vec<Tf>,
    /// The operators run on the value as it is read too, and after each
    /// transform that changes it: the first that all of them hold on counts.
    multi: bool,
    ops: Vec<Op>,
    /// Only the first bytes of each value.
    head: Option<usize>,
    /// How much of the body its `raw` target reads (`head`); 0 without one.
    raw_upto: usize,
    /// How much of the body its parts and fields lie in (`raw_max`, or the
    /// window); 0 without one.
    parts_upto: usize,
    /// `"scope": "whole"`: what it looks for in the whole body; it has no `ops`.
    whole: Option<Wanted>,
    /// The strings a value cut from the body as it was sent needs, to match at
    /// all: of each list, one at least ...
    musts: Vec<Vec<Vec<u8>>>,
    /// ... and its place in [`Strings::needs`], once they are there.
    must: Option<usize>,
    /// In a rule of `phase: request`, a place in [`Run::made`] for each target:
    /// what the transforms leave of its value, made once for every condition
    /// that asks the same. None: made for this condition alone.
    made: Vec<Option<usize>>,
    /// For a request's rules: which of the headers the rules name each target is.
    names: Vec<Option<usize>>,
}

struct Leg {
    /// None: the rule's, which a check's suffix may replace
    tag: Option<String>,
    /// only for a request like this one
    when: Option<When>,
    cond: Cond,
}

pub struct Rule {
    pub id: u32,
    /// The rule's nickname: CFM's name for it (the CFG key, e.g.
    /// `rule_php_file_body`), for excludes, searches, the CLI and cfm-admin.
    /// Never in the hits line (the id is), and never matched on.
    pub name: Option<String>,
    /// What the rule catches, for people; ignored by the engine.
    pub description: Option<String>,
    /// The tag of a hit (with `legs`: of those without their own; the first
    /// leg's when each has one).
    pub tag: String,
    legs: Vec<Leg>,
    all_of: Vec<Cond>,
    when: When,
    /// `phase: request`
    request: bool,
    /// `mode: disabled`
    disabled: bool,
    /// `phase: unanswered`: it looks at no request, and has no leg.
    unanswered: Option<Modes>,
}

/// Every string some rule's `when.ct` looks for, searched once per request.
struct Cts {
    ac: AhoCorasick,
    n: usize,
}

/// One rules file, loaded.
pub struct RuleSet {
    pub sha256: [u8; 32],
    pub window: u64,
    /// The rules on a body, `$cfm_waf_hits`'s.
    pub rules: Vec<Rule>,
    /// The rules on a request ([`RuleSet::ask`]), and which of them faulted.
    pub request: Vec<Rule>,
    /// The rules whose mode is `disabled`: read and checked like the others, and then
    /// not kept, so that they cost a request nothing.
    pub disabled: Vec<u32>,
    /// The rule on what the others could not say.
    pub(crate) unanswered: Option<Unanswered>,
    pub(crate) dropped: Dropped,
    /// how many places [`Run::made`] has
    made: usize,
    /// What is done with the hits; empty where the file loaded no rule.
    pub judge: Judge,
    /// What the rules on a request cannot match without ([`crate::gate`]).
    pub(crate) gates: Gates,
    /// How many headers the rules on a request name.
    names: usize,
    cts: Option<Cts>,
    /// The strings of every [`Cond::musts`]; None without any.
    pub(crate) strings: Option<Strings>,
    pub(crate) search: Option<Search>,
    /// (id or `#<index>` when it has none, reason)
    pub not_loaded: Vec<(String, String)>,
    /// a file-level problem: no rule loaded
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    pub id: u32,
    pub tag: String,
    pub target: &'static str,
    pub key: Option<Vec<u8>>,
    /// In the raw body; for a `header` or `body_status`, in that value. Of a rule
    /// that searches the whole body, where the match ends.
    pub offset: usize,
    /// Its match ended past the window.
    pub past: bool,
    /// The first bytes of the value it matched in, as the operators read it, or
    /// what a check gives in place of it.
    pub value: Vec<u8>,
    /// What a check counted ([`checks::Said`]); 0 of any other.
    pub number: u32,
}

type R<T> = Result<T, String>;

fn obj<'a>(v: &'a Value, what: &str) -> R<&'a [(String, Value)]> {
    match v {
        Value::Obj(m) => Ok(m),
        other => Err(format!("{what}: expected an object, not {}", other.kind())),
    }
}

/// An object's members, refusing a repeated key or one not in `known`.
fn members<'a>(
    m: &'a [(String, Value)],
    known: &[&str],
    what: &str,
) -> R<Vec<(&'a str, &'a Value)>> {
    let mut out: Vec<(&str, &Value)> = Vec::new();
    for (k, v) in m {
        if !known.contains(&k.as_str()) {
            return Err(format!("{what}: unknown field {k}"));
        }
        if out.iter().any(|(x, _)| *x == k) {
            return Err(format!("{what}: repeated field {k}"));
        }
        out.push((k, v));
    }
    Ok(out)
}

fn get<'a>(m: &[(&str, &'a Value)], k: &str) -> Option<&'a Value> {
    m.iter().find(|(x, _)| *x == k).map(|(_, v)| *v)
}

fn int(v: &Value, what: &str) -> R<i64> {
    match v {
        Value::Int(i) => Ok(*i),
        o => Err(format!("{what}: expected an integer, not {}", o.kind())),
    }
}

fn string<'a>(v: &'a Value, what: &str) -> R<&'a str> {
    match v {
        Value::Str(s) => Ok(s),
        o => Err(format!("{what}: expected a string, not {}", o.kind())),
    }
}

fn strings(v: &Value, what: &str, max: usize, max_len: usize) -> R<Vec<Vec<u8>>> {
    let a: Vec<&Value> = match v {
        Value::Arr(a) => a.iter().collect(),
        Value::Str(_) => vec![v],
        o => Err(format!("{what}: expected strings, not {}", o.kind()))?,
    };
    if a.is_empty() || a.len() > max {
        return Err(format!("{what}: 1 to {max} strings"));
    }
    let mut out = Vec::new();
    for x in a {
        let s = string(x, what)?;
        if s.is_empty() || s.len() > max_len {
            return Err(format!("{what}: a string of 1 to {max_len} bytes"));
        }
        out.push(s.as_bytes().to_vec());
    }
    Ok(out)
}

const RESERVED_TARGETS: &[&str] = &["json", "xml"];
/// The targets that are lists of arguments.
const ARGS: [(&str, Of); 4] = [("args", Of::All), ("args_get", Of::Get), ("args_post", Of::Post), ("cookies", Of::Cookies)];
/// How many names a target may give, and how many it may leave out.
const MAX_KEYS: usize = 64;

/// The names of `key` or `not`: strings, a pattern behind `re:`.
fn keys(v: &Value, what: &str, env: &Env) -> R<Vec<Key>> {
    let one = |s: &Vec<u8>| match s.strip_prefix(b"re:") {
        None => Ok(Key::Is(s.clone())),
        Some(p) => {
            let p = String::from_utf8_lossy(p).into_owned();
            let r = regex(&Value::Str(p.clone()), env).map_err(|e| format!("{what}: {e}"))?;
            Ok(Key::like(p, r))
        }
    };
    needles(v, what, MAX_KEYS, MAX_NEEDLE, env)?.iter().map(one).collect()
}

/// A target that is a list of arguments.
fn arguments(m: &[(&str, &Value)], of: Of, names: bool, env: &Env) -> R<Target> {
    if let Some(k) = ["class", "class_not", "ct", "ext"].iter().find(|k| get(m, k).is_some()) {
        return Err(format!("where.{k}: only for a file"));
    }
    let list = |k: &str| get(m, k).map_or(Ok(Vec::new()), |v| keys(v, &format!("where.{k}"), env));
    Ok(Target::Args(Args { of, names, key: list("key")?, not: list("not")? }))
}
const RESERVED_TF: &[&str] = &["json_unescape"];
const RESERVED_OPS: &[&str] = &["sqli", "xss"];

fn classes(v: &Value, what: &str) -> R<Vec<String>> {
    let mut out = Vec::new();
    for c in strings(v, what, CLASSES.len(), 32)? {
        let c = String::from_utf8_lossy(&c).into_owned();
        if !CLASSES.contains(&c.as_str()) {
            return Err(format!("{what}: unknown {c}"));
        }
        out.push(c);
    }
    Ok(out)
}

fn is_header(name: &[u8]) -> bool {
    let of = |c: &u8| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_');
    !name.is_empty() && name.iter().all(of)
}

fn target(v: &Value, env: &Env) -> R<Target> {
    let m = members(
        obj(v, "where")?,
        &["t", "part", "key", "not", "class", "class_not", "ct", "ext"],
        "where",
    )?;
    let t = string(get(&m, "t").ok_or("where: no t")?, "where.t")?;
    let name = match get(&m, "part") {
        None => false,
        Some(p) => match string(p, "where.part")? {
            "value" => false,
            "name" if t == "field" || ARGS.iter().any(|a| a.0 == t) => true,
            "name" => return Err(format!("where.part name: not for {t}")),
            other => return Err(format!("where.part: unknown {other}")),
        },
    };
    if let Some((_, of)) = ARGS.iter().find(|a| a.0 == t) {
        return arguments(&m, *of, name, env);
    }
    if get(&m, "not").is_some() {
        return Err("where.not: not in this engine".into());
    }
    let (class, class_not) = (get(&m, "class"), get(&m, "class_not"));
    if t != "file" && (class.is_some() || class_not.is_some()) {
        return Err(format!("where.class: not for {t}"));
    }
    let of = |k: &str| {
        let what = format!("where.{k}");
        let v = get(&m, k).map(|v| needles(v, &what, 64, 256, env));
        v.transpose()
    };
    let (ct, ext) = (of("ct")?, of("ext")?);
    if t != "file" && (ct.is_some() || ext.is_some()) {
        return Err(format!("where.ct, where.ext: not for {t}"));
    }
    let key = match get(&m, "key") {
        None | Some(Value::Null) => None,
        Some(k) => Some(string(k, "where.key")?),
    };
    if key.is_some() && t != "header" && !RESERVED_TARGETS.contains(&t) {
        return Err(format!("where: {t} takes no key"));
    }
    match t {
        "raw_head" => Ok(Target::RawHead),
        "body_status" => Ok(Target::BodyStatus),
        "raw" => Ok(Target::Raw),
        "file" => Ok(Target::File(FileOf {
            class: class.map(|c| classes(c, "where.class")).transpose()?,
            class_not: class_not
                .map(|c| classes(c, "where.class_not"))
                .transpose()?
                .unwrap_or_default(),
            ct,
            ext,
        })),
        "file_name" => Ok(Target::FileName),
        "file_ct" => Ok(Target::FileCt),
        "field" if name => Ok(Target::FieldName),
        "field" => Ok(Target::Field),
        "uri" => Ok(Target::Uri),
        "raw_uri" => Ok(Target::RawUri),
        "query" => Ok(Target::Query),
        "host" => Ok(Target::Host),
        "cookie" => Ok(Target::Cookie),
        "method" => Ok(Target::Method),
        "content_type" => Ok(Target::ContentType),
        "body" => Ok(Target::Body),
        "request" => Ok(Target::Request),
        t if Text::lookup(t).is_some() => Ok(Target::Text(Text::lookup(t).expect("just seen"))),
        "header" => {
            let k = key.ok_or("where: header needs a key")?;
            if k.len() > MAX_HEADER_NAME || !is_header(k.as_bytes()) {
                return Err("where.key: a header name".into());
            }
            Ok(Target::Header(k.to_ascii_lowercase().into_bytes()))
        }
        r if RESERVED_TARGETS.contains(&r) => Err(format!("where.t {r}: not in this engine")),
        other => Err(format!("where.t: unknown {other}")),
    }
}

fn tfs(v: Option<&Value>) -> R<Vec<Tf>> {
    let Some(v) = v else { return Ok(vec![Tf::Php]) };
    let Value::Arr(a) = v else {
        return Err("tf: expected an array".into());
    };
    if a.len() > MAX_OPS {
        return Err("tf: too many".into());
    }
    let mut out = Vec::new();
    for x in a {
        let name = string(x, "tf")?;
        out.push(match tf::lookup(name) {
            Some(t) => t,
            None if RESERVED_TF.contains(&name) => {
                return Err(format!("tf {name}: not in this engine"))
            }
            None => return Err(format!("tf: unknown {name}")),
        });
    }
    Ok(out)
}

/// What a file's rules share while they load.
struct Env {
    window: u64,
    /// of `MAX_NEEDLE_BYTES`, `MAX_AUTOMATA` and `MAX_DFA`
    needles: Cell<usize>,
    automata: Cell<usize>,
    dfa: Cell<usize>,
}

/// Take `n` of what is left; false, and nothing taken, when there is less.
fn take(left: &Cell<usize>, n: usize) -> bool {
    let l = left.get().checked_sub(n);
    l.map(|l| left.set(l)).is_some()
}

/// Strings a rule compares with, counted.
fn needles(v: &Value, what: &str, max: usize, len: usize, env: &Env) -> R<Vec<Vec<u8>>> {
    let s = strings(v, what, max, len)?;
    if !take(&env.needles, s.iter().map(Vec::len).sum()) {
        return Err(format!(
            "{what}: the file's strings pass {MAX_NEEDLE_BYTES} bytes"
        ));
    }
    Ok(s)
}

/// The same, or by tag: `{"GIT": ["/.git/"], …}`, and the tag of each.
fn tagged(v: &Value, what: &str, env: &Env) -> R<(Vec<Vec<u8>>, Vec<String>)> {
    let Value::Obj(m) = v else {
        return Ok((needles(v, what, MAX_NEEDLES, MAX_NEEDLE, env)?, Vec::new()));
    };
    let few = || format!("{what}: 1 to {MAX_NEEDLES} strings");
    // each tag has a string: not read against each other before they are few
    if m.len() > MAX_NEEDLES {
        return Err(few());
    }
    let (mut ns, mut tags) = (Vec::new(), Vec::new());
    for (i, (t, v)) in m.iter().enumerate() {
        if !is_tag(t) || m[..i].iter().any(|(x, _)| x == t) {
            return Err(format!("{what}: a tag is 1 to 64 of A-Z 0-9 _, each once"));
        }
        ns.extend(needles(v, what, MAX_NEEDLES, MAX_NEEDLE, env)?);
        tags.resize(ns.len(), t.clone());
    }
    if ns.is_empty() || ns.len() > MAX_NEEDLES {
        return Err(few());
    }
    Ok((ns, tags))
}

/// The strings an operator needs in the value: of each list, one at least.
fn musts(o: &Op, ns: &[Vec<u8>]) -> Vec<Vec<Vec<u8>>> {
    // as the pass reads the body: whatever the case
    let low = |s: &[u8]| s.to_ascii_lowercase();
    match &o.kind {
        _ if o.negate => Vec::new(),
        OpKind::Pm(_) => vec![ns.iter().map(|n| low(n)).collect()],
        OpKind::PmAll(..) => ns.iter().map(|n| vec![low(n)]).collect(),
        OpKind::Check(c, _) if !c.needs.is_empty() => {
            vec![c.needs.iter().map(|n| low(n.as_bytes())).collect()]
        }
        _ => Vec::new(),
    }
}

fn automaton(needles: &[Vec<u8>], env: &Env) -> R<AhoCorasick> {
    automaton_of(needles, false, env)
}

/// `nocase`: the case of ASCII letters in the text does not matter.
fn automaton_of(needles: &[Vec<u8>], nocase: bool, env: &Env) -> R<AhoCorasick> {
    let build = |kind| {
        AhoCorasickBuilder::new()
            .kind(kind)
            .ascii_case_insensitive(nocase)
            // one string is found many bytes at a time, on any text; with more of
            // them that is 4 times slower than the walk on a text made against it
            .prefilter(needles.len() == 1)
            .build(needles)
            .map(|a| (a.memory_usage() + AUTOMATON, a))
            .map_err(|e| format!("pm: {e}"))
    };
    if needles.iter().map(Vec::len).sum::<usize>() <= DFA_NEEDLE_BYTES && env.dfa.get() > 0 {
        let (n, a) = build(Some(AhoCorasickKind::DFA))?;
        if n <= env.dfa.get() && take(&env.automata, n) {
            take(&env.dfa, n);
            return Ok(a);
        }
        // the first that does not fit ends it: no more are tried for nothing
        env.dfa.set(0);
    }
    let (n, a) = build(Some(AhoCorasickKind::ContiguousNFA))?;
    if !take(&env.automata, n) {
        return Err(format!(
            "pm: the file's rules pass {MAX_AUTOMATA} bytes of memory"
        ));
    }
    Ok(a)
}

fn regex(v: &Value, env: &Env) -> R<Rx> {
    let p = string(v, "rx")?;
    if !take(&env.needles, p.len()) {
        return Err(format!(
            "rx: the file's strings pass {MAX_NEEDLE_BYTES} bytes"
        ));
    }
    let full = || format!("rx: the file's rules pass {MAX_AUTOMATA} bytes of memory");
    // not compiled only to be left out
    if env.automata.get() < rx::KEPT {
        return Err(full());
    }
    let r = Rx::new(p).map_err(|e| format!("rx: {e}"))?;
    if !take(&env.automata, r.memory()) {
        return Err(full());
    }
    Ok(r)
}

/// `byte_range`'s `v`, as ModSecurity writes it: `"9, 10, 13, 32-126"`.
fn byte_range(v: &Value) -> R<Box<[bool; 256]>> {
    let byte = |s: &str| match s.parse::<u8>() {
        Ok(b) if s.bytes().all(|c| c.is_ascii_digit()) => Ok(b),
        _ => Err(format!("byte_range: {s} is no byte, 0 to 255")),
    };
    let mut ok = Box::new([false; 256]);
    for r in string(v, "byte_range")?.split(',') {
        let (from, to) = match r.trim().split_once('-') {
            Some((a, b)) => (byte(a)?, byte(b)?),
            None => (byte(r.trim())?, byte(r.trim())?),
        };
        if from > to {
            return Err(format!("byte_range: {from}-{to}"));
        }
        ok[usize::from(from)..=usize::from(to)].fill(true);
    }
    Ok(ok)
}

/// The lists a check reads: those it names, and no other.
fn lists(v: Option<&Value>, c: &Check, env: &Env) -> R<Vec<List>> {
    let none = Vec::new();
    let given = match v {
        None => &none[..],
        Some(v) => obj(v, "lists")?,
    };
    if let Some((k, _)) = given.iter().find(|(k, _)| c.lists.iter().all(|l| l.0 != k)) {
        return Err(format!("lists: {k} is none of the check's"));
    }
    let of = |(name, by_tag): &(&str, bool)| {
        let mut named = given.iter().filter(|(k, _)| k == name);
        let (Some((_, v)), None) = (named.next(), named.next()) else {
            return Err(format!("lists: the check reads {name}, once"));
        };
        let (strings, tags) = tagged(v, name, env)?;
        if tags.is_empty() == *by_tag {
            let how = if *by_tag { "by tag" } else { "without tags" };
            return Err(format!("lists: {name} is {how}"));
        }
        // every check reads its value in lower case
        if let Some(s) = strings.iter().find(|s| s.iter().any(u8::is_ascii_uppercase)) {
            return Err(format!("lists: {name}: {} is not in lower case", escape(s)));
        }
        let ac = automaton(&strings, env)?;
        let set = strings.iter().cloned().collect();
        Ok(List { ac, strings, set, tags })
    };
    c.lists.iter().map(of).collect()
}

/// An operator, and the strings it needs in the value ([`musts`]).
fn op(v: &Value, env: &Env) -> R<(Op, Vec<Vec<Vec<u8>>>)> {
    let m = members(obj(v, "match")?, &["op", "v", "negate", "lists"], "match")?;
    let name = string(get(&m, "op").ok_or("match: no op")?, "match.op")?;
    let given = get(&m, "lists");
    if given.is_some() && name != "check" {
        return Err(format!("lists: not for {name}"));
    }
    let negate = match get(&m, "negate") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("match.negate: expected a bool".into()),
    };
    let v = get(&m, "v");
    if matches!(name, "validate_utf8" | "validate_urlenc") {
        if v.is_some() {
            return Err(format!("{name}: takes no v"));
        }
        let kind = match name {
            "validate_utf8" => OpKind::Utf8,
            _ => OpKind::Urlenc,
        };
        let tags = Vec::new();
        let strings = Vec::new();
        return Ok((Op { kind, negate, tags, strings }, Vec::new()));
    }
    let (mut ns, mut tags) = (Vec::new(), Vec::new());
    let val = v.ok_or("match: no v")?;
    let kind = match name {
        "pm" => {
            (ns, tags) = tagged(val, "pm", env)?;
            OpKind::Pm(automaton(&ns, env)?)
        }
        "pm_all" => {
            ns = needles(val, "pm_all", MAX_NEEDLES, MAX_NEEDLE, env)?;
            ns.sort();
            ns.dedup();
            OpKind::PmAll(automaton(&ns, env)?, ns.len())
        }
        "eq" | "prefix" | "suffix" => {
            let vs;
            (vs, tags) = tagged(val, name, env)?;
            match name {
                "eq" => OpKind::Eq(vs),
                "prefix" => OpKind::Prefix(vs),
                _ => OpKind::Suffix(vs),
            }
        }
        "rx" => OpKind::Rx(Box::new(regex(val, env)?)),
        "byte_range" => OpKind::ByteRange(byte_range(val)?),
        "check" => {
            let c = string(val, "check")?;
            let c = checks::lookup(c).ok_or(format!("check: unknown {c}"))?;
            let l = lists(given, &c, env)?;
            OpKind::Check(c, l)
        }
        "lines" => match int(val, "lines")? {
            n @ 1..=1000 => OpKind::Lines(n as usize),
            _ => return Err("lines: 1 to 1000".into()),
        },
        r if RESERVED_OPS.contains(&r) => return Err(format!("op {r}: not in this engine")),
        o => return Err(format!("op: unknown {o}")),
    };
    // a negated check matches when the check does not, and names no suffix
    if negate && !tags.is_empty() {
        return Err(format!("{name}: a string that is not there names no tag"));
    }
    let mut o = Op {
        kind,
        negate,
        tags,
        strings: Vec::new(),
    };
    let musts = musts(&o, &ns);
    o.strings = ns;
    Ok((o, musts))
}

/// `head` / `raw_max`: a count of bytes.
fn count(m: &[(&str, &Value)], k: &str) -> R<Option<usize>> {
    match get(m, k) {
        None | Some(Value::Null) => Ok(None),
        Some(h) => match int(h, k)? {
            h @ 1..=0x10_0000 => Ok(Some(h as usize)),
            _ => Err(format!("{k}: 1 to 1048576")),
        },
    }
}

/// `"scope": "whole"`: what a streaming search can answer, and nothing else.
fn wanted(ms: &[Value], targets: &[Target], tf: &[Tf], env: &Env) -> R<Wanted> {
    if targets
        .iter()
        .any(|t| !matches!(t, Target::Raw | Target::File(..) | Target::Field))
    {
        return Err("scope whole: only for raw, file and field".into());
    }
    if targets
        .iter()
        .any(|t| matches!(t, Target::File(f) if f.ct.is_some() || f.ext.is_some()))
    {
        return Err("scope whole: no where.ct and no where.ext".into());
    }
    let layers = tf.iter().take_while(|t| **t == Tf::Base64).count();
    if layers > whole::LAYERS {
        return Err(format!("scope whole: base64 at most {} times", whole::LAYERS));
    }
    let tf = &tf[layers..];
    if !tf.contains(&Tf::Lowercase) || tf.iter().any(|t| !matches!(t, Tf::Php | Tf::Lowercase)) {
        return Err("scope whole: needs lowercase, and no other transform but base64 before it".into());
    }
    let mut w = Wanted {
        layers,
        ..Wanted::default()
    };
    let mut bits = 0usize;
    for v in ms {
        let m = members(obj(v, "match")?, &["op", "v", "negate"], "match")?;
        let name = string(get(&m, "op").ok_or("match: no op")?, "match.op")?;
        match get(&m, "negate") {
            None | Some(Value::Bool(false)) => {}
            Some(_) => return Err("scope whole: no negate".into()),
        }
        if !matches!(name, "pm" | "pm_all") {
            return Err("scope whole: only pm and pm_all".into());
        }
        let val = get(&m, "v").ok_or("match: no v")?;
        let mut ns = needles(val, name, MAX_NEEDLES, MAX_NEEDLE, env)?;
        ns.sort();
        ns.dedup();
        for n in ns {
            if n.len() < whole::NEEDLE_MIN {
                return Err(format!(
                    "scope whole: a needle has at least {} bytes",
                    whole::NEEDLE_MIN
                ));
            }
            if n.iter().any(u8::is_ascii_uppercase) {
                return Err("scope whole: an upper-case needle finds nothing".into());
            }
            w.needles.push((n, bits.min(63) as u32));
            bits += usize::from(name == "pm_all");
        }
        bits += usize::from(name == "pm");
        if bits > whole::TOGETHER {
            return Err(format!(
                "scope whole: at most {} needles together",
                whole::TOGETHER
            ));
        }
    }
    w.all = u64::MAX >> (64 - bits.clamp(1, 64));
    Ok(w)
}

/// The fields of one condition: a rule's own, a leg's or an `all_of`'s.
const COND_FIELDS: &[&str] = &["where", "tf", "multi", "match", "head", "raw_max", "scope"];

fn cond(m: &[(&str, &Value)], env: &Env) -> R<Cond> {
    let window = env.window;
    let head = count(m, "head")?;
    let raw_max = count(m, "raw_max")?;
    let whole = match get(m, "scope") {
        None => false,
        Some(s) => match string(s, "scope")? {
            "whole" => true,
            o => return Err(format!("scope: unknown {o}")),
        },
    };
    if whole && (head.is_some() || raw_max.is_some()) {
        return Err("scope whole: no head and no raw_max".into());
    }
    let Value::Arr(w) = get(m, "where").ok_or("no where")? else {
        return Err("where: expected an array".into());
    };
    if w.is_empty() || w.len() > MAX_TARGETS {
        return Err(format!("where: 1 to {MAX_TARGETS} targets"));
    }
    let targets = w.iter().map(|t| target(t, env)).collect::<R<Vec<_>>>()?;
    let parts = targets.iter().any(Target::parts);
    if raw_max.is_some() && !parts {
        return Err("raw_max: only for a part or a field".into());
    }
    let (mut raw_upto, mut parts_upto) = (0, 0);
    if !whole && targets.iter().any(|t| matches!(t, Target::Raw)) {
        raw_upto = head.ok_or("where: raw needs a head")?;
        if raw_upto as u64 > window {
            return Err(format!("head {raw_upto}: past the window, {window}"));
        }
    }
    if !whole && parts {
        let n = raw_max.map_or(window, |n| n as u64);
        if n > window {
            return Err(format!("raw_max {n}: past the window, {window}"));
        }
        if n > MAX_CAPTURE {
            return Err(format!("window {n}: a part needs a raw_max"));
        }
        parts_upto = n as usize;
    }
    let tf = tfs(get(m, "tf"))?;
    if !whole && tf.contains(&Tf::Base64) {
        return Err("tf base64: only with scope whole".into());
    }
    let Value::Arr(ms) = get(m, "match").ok_or("no match")? else {
        return Err("match: expected an array".into());
    };
    if ms.is_empty() || ms.len() > MAX_OPS {
        return Err(format!("match: 1 to {MAX_OPS} operators"));
    }
    let (mut ops, mut wants, mut musts) = (Vec::new(), None, Vec::new());
    if whole {
        wants = Some(wanted(ms, &targets, &tf, env)?);
    } else {
        // of the body as it was sent, but for the case of its letters
        let sent = tf.iter().all(|t| matches!(t, Tf::Php | Tf::Lowercase))
            && targets.iter().any(Target::in_place);
        for o in ms {
            let (o, needs) = op(o, env)?;
            ops.push(o);
            // a string of one byte is in every body
            let needs = needs.into_iter().filter(|l| l.iter().all(|n| n.len() > 1));
            musts.extend(needs.filter(|_| sent));
        }
    }
    let multi = match get(m, "multi") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("multi: expected a bool".into()),
    };
    if multi && whole {
        return Err("scope whole: no multi".into());
    }
    if multi && ops.iter().any(|o| o.negate) {
        // "not X" would hold as soon as one of the readings lacks X
        return Err("multi: not with a negated operator".into());
    }
    let of_request = |o: &Op| matches!(&o.kind, OpKind::Check(c, _) if matches!(c.reads, Reads::Request(..) | Reads::Whole(_)));
    match targets.contains(&Target::Request) {
        true if targets.len() > 1 || !ops.iter().all(of_request) => {
            return Err("where.t request: alone, and only for a check that reads it".into());
        }
        true if multi || head.is_some() || get(m, "tf").is_some() => {
            return Err("where.t request: no tf, multi or head".into());
        }
        false if ops.iter().any(of_request) => {
            return Err("check: this one reads the target request".into());
        }
        _ => {}
    }
    let texts = targets.iter().any(|t| matches!(t, Target::Text(_)));
    if texts && (multi || head.is_some() || get(m, "tf").is_some()) {
        return Err("where.t: a text is read as it is: no tf, multi or head".into());
    }
    let counts = |o: &Op| matches!(o.kind, OpKind::Lines(_));
    if ops.iter().any(counts) && !targets.iter().all(|t| matches!(t, Target::Header(_))) {
        return Err("lines: only of a header".into());
    }
    // the first bytes of a value have no end to look for
    let cut = head.is_some() || targets.iter().any(|t| matches!(t, Target::RawHead));
    if cut {
        for o in &ops {
            match &o.kind {
                OpKind::Suffix(_) => return Err("suffix: not with a head".into()),
                OpKind::Rx(r) if r.at_end => return Err("rx: no $ with a head".into()),
                _ => {}
            }
        }
    }
    Ok(Cond {
        targets,
        tf,
        multi,
        ops,
        head,
        raw_upto,
        parts_upto,
        whole: wants,
        musts,
        must: None,
        made: Vec::new(),
        names: Vec::new(),
    })
}

const RULE_FIELDS: &[&str] = &[
    "id",
    "name",
    "description",
    "rev",
    "tag",
    "tags",
    "engine_min",
    "phase",
    "where",
    "tf",
    "multi",
    "match",
    "all_of",
    "legs",
    "when",
    "head",
    "raw_max",
    "scope",
    "budget",
    "weight",
    "mode",
    "modes",
    "hold",
    "cfm",
];
/// What CFM does with a rule's hit. The engine reads one of them: a `disabled` rule
/// is known, and never run.
const MODES: &[&str] = &["logonly", "challenge_v2", "challenge_click", "block"];
const DISABLED: &str = "disabled";
/// At most so many tags have a mode of their own in a rule.
const MAX_MODES: usize = 64;

/// A tag as CFM reads a hit's: with what its Lua adds behind a `+` or a `:`
/// (`NO_REFERER+IN_APP`).
fn is_mode_tag(t: &str) -> bool {
    (1..=MAX_TAG).contains(&t.len()) && t.split(['+', ':']).all(is_tag)
}
/// Fields whose shape is fixed and which no engine reads yet.
const RESERVED_FIELDS: &[&str] = &["rate", "client"];

fn is_tag(t: &str) -> bool {
    let of = |c: u8| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_';
    (1..=MAX_TAG).contains(&t.len()) && t.bytes().all(of)
}

fn tag_of(m: &[(&str, &Value)]) -> R<String> {
    let tag = string(get(m, "tag").ok_or("no tag")?, "tag")?;
    if !is_tag(tag) {
        return Err("tag: 1 to 64 of A-Z 0-9 _".into());
    }
    Ok(tag.to_string())
}

/// The strings of a `when`, one of which may be `""`.
fn or_none(v: &Value, what: &str, env: &Env) -> R<Vec<Vec<u8>>> {
    let none = |v: &Value| matches!(v, Value::Str(s) if s.is_empty());
    match v {
        Value::Arr(a) if a.iter().any(none) => {
            let mut rest = a.clone();
            rest.retain(|v| !none(v));
            let mut out = vec![Vec::new()];
            if !rest.is_empty() {
                out.extend(needles(&Value::Arr(rest), what, 63, 256, env)?);
            }
            Ok(out)
        }
        _ => needles(v, what, 64, 256, env),
    }
}

fn when(w: &Value, env: &Env) -> R<When> {
    let wm = members(
        obj(w, "when")?,
        &[
            "method",
            "ct",
            "media",
            "media_not",
            "header_absent",
            "header_present",
            "class",
            "class_not",
        ],
        "when",
    )?;
    if get(&wm, "class").is_some() || get(&wm, "class_not").is_some() {
        return Err("when.class: not in this engine".into());
    }
    let media = |k: &str| {
        let Some(v) = get(&wm, k) else {
            return Ok(None);
        };
        let l = or_none(v, &format!("when.{k}"), env)?;
        let l = l.iter().map(|s| Media::new(&String::from_utf8_lossy(s)));
        l.collect::<R<Vec<_>>>().map(Some)
    };
    let low = |l: Vec<Vec<u8>>| l.iter().map(|s| s.to_ascii_lowercase()).collect();
    let names = |k: &str| {
        let what = format!("when.{k}");
        let names = match get(&wm, k) {
            None => Vec::new(),
            Some(v) => strings(v, &what, 32, MAX_HEADER_NAME)?,
        };
        match names.iter().all(|n| is_header(n)) {
            true => Ok(names),
            false => Err(format!("{what}: header names")),
        }
    };
    Ok(When {
        methods: get(&wm, "method")
            .map(|x| strings(x, "when.method", 32, 32))
            .transpose()?,
        ct_strings: get(&wm, "ct")
            .map(|x| or_none(x, "when.ct", env).map(low))
            .transpose()?,
        cts: Vec::new(),
        media: media("media")?,
        media_not: media("media_not")?.unwrap_or_default(),
        header_absent: names("header_absent")?,
        header_present: names("header_present")?,
    })
}

fn rule(v: &Value, env: &Env) -> R<Rule> {
    let fields = obj(v, "rule")?;
    // first of all: a rule for a later engine says so, whatever fields or
    // values this one does not know it also has
    if let Some((_, Value::Int(e))) = fields.iter().find(|(k, _)| k == "engine_min") {
        if *e > ENGINE {
            return Err(format!("engine_min {e}: this engine is {ENGINE}"));
        }
    }
    if let Some((k, _)) = fields
        .iter()
        .find(|(k, _)| RESERVED_FIELDS.contains(&k.as_str()))
    {
        return Err(format!("{k}: not in this engine"));
    }
    let m = members(fields, RULE_FIELDS, "rule")?;
    let id = int(get(&m, "id").ok_or("no id")?, "id")?;
    if !(1..=ID_MAX).contains(&id) {
        return Err(format!("id: 1 to {ID_MAX}"));
    }
    if let Some(e) = get(&m, "engine_min") {
        int(e, "engine_min")?;
    }
    if let Some(r) = get(&m, "rev") {
        int(r, "rev")?;
    }
    let name = match get(&m, "name") {
        None => None,
        Some(v) => {
            let n = string(v, "name")?;
            let mut b = n.bytes();
            let ok = n.len() <= MAX_NAME
                && b.next().is_some_and(|c| c.is_ascii_lowercase())
                && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_');
            if !ok {
                return Err(format!(
                    "name: 1 to {MAX_NAME} of a-z 0-9 _, a letter first"
                ));
            }
            Some(n.to_string())
        }
    };
    let description = match get(&m, "description") {
        None => None,
        Some(v) => {
            let d = string(v, "description")?;
            if d.is_empty() || d.len() > MAX_DESCRIPTION || d.chars().any(char::is_control) {
                return Err(format!(
                    "description: 1 to {MAX_DESCRIPTION} bytes, no control character"
                ));
            }
            Some(d.to_string())
        }
    };
    if let Some(t) = get(&m, "tags") {
        let Value::Arr(a) = t else {
            return Err("tags: expected an array".into());
        };
        for x in a {
            string(x, "tags")?;
        }
    }
    let mut alone = false;
    let request = match get(&m, "phase") {
        None => false,
        Some(p) => match string(p, "phase")? {
            "body" => false,
            "request" => true,
            "unanswered" => {
                alone = true;
                false
            }
            "headers" | "response" => return Err("phase: not in this engine".into()),
            o => return Err(format!("phase: unknown {o}")),
        },
    };
    match get(&m, "budget") {
        None | Some(Value::Null) => {}
        Some(_) => return Err("budget: not in this engine".into()),
    }
    match get(&m, "weight") {
        None | Some(Value::Int(0)) => {}
        Some(Value::Int(_)) => return Err("weight: not in this engine".into()),
        Some(_) => return Err("weight: expected an integer".into()),
    }
    let disabled = match get(&m, "mode") {
        None => false,
        Some(v) => match string(v, "mode")? {
            DISABLED => true,
            o if MODES.contains(&o) => false,
            o => return Err(format!("mode: unknown {o}")),
        },
    };
    if let Some(v) = get(&m, "modes") {
        let of = obj(v, "modes")?;
        if get(&m, "mode").is_none() || of.is_empty() || of.len() > MAX_MODES {
            return Err(format!("modes: 1 to {MAX_MODES} tags, next to a mode"));
        }
        let known: Vec<&str> = of.iter().map(|(k, _)| &k[..]).collect();
        for (tag, mode) in members(of, &known, "modes")? {
            if !is_mode_tag(tag) {
                return Err("modes: by the tag of a hit".into());
            }
            // a tag is not switched off here: the leg that finds it would still end the
            // rule in front of the others
            if !MODES.contains(&string(mode, "modes")?) {
                return Err(format!("modes: {tag}: logonly, challenge_v2, challenge_click or block"));
            }
        }
    }
    if get(&m, "cfm").is_some_and(|c| !matches!(c, Value::Obj(_))) {
        return Err("cfm: expected an object".into());
    }
    if get(&m, "hold").is_some_and(|h| !matches!(h, Value::Bool(_))) {
        return Err("hold: expected true or false".into());
    }
    if alone {
        let (mode, by_tag) = modes_of(&m);
        if let Some(k) = COND_FIELDS.iter().chain(&["tag", "legs", "all_of", "when"]).find(|k| get(&m, k).is_some()) {
            return Err(format!("phase unanswered: no {k}: it reads no request"));
        }
        return Ok(Rule {
            id: id as u32,
            name,
            description,
            tag: String::new(),
            legs: Vec::new(),
            all_of: Vec::new(),
            when: When::default(),
            request: false,
            disabled,
            unanswered: Some(Modes::new(mode, &by_tag)?),
        });
    }
    let legs = match get(&m, "legs") {
        None => vec![Leg {
            tag: None,
            when: None,
            cond: cond(&m, env)?,
        }],
        Some(l) => {
            if let Some(k) = COND_FIELDS.iter().find(|k| get(&m, k).is_some()) {
                return Err(format!("legs: the rule itself has no {k}"));
            }
            let Value::Arr(l) = l else {
                return Err("legs: expected an array".into());
            };
            if l.is_empty() || l.len() > MAX_LEGS {
                return Err(format!("legs: 1 to {MAX_LEGS}"));
            }
            let mut legs = Vec::new();
            for x in l {
                let known: Vec<&str> = COND_FIELDS
                    .iter()
                    .chain(&["tag", "when"])
                    .copied()
                    .collect();
                let lm = members(obj(x, "legs")?, &known, "legs")?;
                let leg = Leg {
                    tag: match get(&lm, "tag") {
                        None if get(&m, "tag").is_some() => None,
                        _ => Some(tag_of(&lm)?),
                    },
                    when: get(&lm, "when").map(|w| when(w, env)).transpose()?,
                    cond: cond(&lm, env)?,
                };
                if leg.tag.is_some() && leg.cond.ops.iter().any(|o| !o.tags.is_empty()) {
                    return Err("legs: its strings name the tag, so the leg has none".into());
                }
                if leg.cond.whole.is_some() && leg.when.is_some() {
                    return Err("scope whole: no when in a leg".into());
                }
                legs.push(leg);
            }
            if get(&m, "tag").is_some() && legs.iter().all(|l| l.tag.is_some()) {
                return Err("legs: each has a tag, so the rule itself has none".into());
            }
            legs
        }
    };
    let tag = match &legs[0].tag {
        Some(t) if get(&m, "tag").is_none() => t.clone(),
        _ => tag_of(&m)?,
    };
    let mut all_of = Vec::new();
    if let Some(a) = get(&m, "all_of") {
        let Value::Arr(a) = a else {
            return Err("all_of: expected an array".into());
        };
        if a.len() > MAX_ALL_OF {
            return Err(format!("all_of: at most {MAX_ALL_OF}"));
        }
        for x in a {
            let cm = members(obj(x, "all_of")?, COND_FIELDS, "all_of")?;
            if get(&cm, "scope").is_some() {
                return Err("scope: not in all_of".into());
            }
            all_of.push(cond(&cm, env)?);
        }
    }
    let tagged = |c: &Cond| c.ops.iter().filter(|o| !o.tags.is_empty()).count();
    if all_of.iter().any(|c| tagged(c) > 0) {
        return Err("all_of: names no tag, so its strings have none".into());
    }
    if legs.iter().any(|l| tagged(&l.cond) > 1) {
        return Err("match: strings by tag in one operator, not in two".into());
    }
    for t in legs.iter().map(|l| &l.cond).chain(&all_of).flat_map(|c| &c.targets) {
        if !t.of_phase(request) {
            let phase = if request { "request" } else { "body" };
            return Err(format!("where.t {}: not in phase {phase}", t.name()));
        }
    }
    let conds = legs.iter().map(|l| &l.cond).chain(&all_of);
    let asked = |o: &Op| matches!(&o.kind, OpKind::Check(c, _) if c.asked);
    if !request && conds.flat_map(|c| &c.ops).any(asked) {
        return Err("check: this one is only for phase request".into());
    }
    Ok(Rule {
        id: id as u32,
        name,
        description,
        tag,
        legs,
        all_of,
        when: get(&m, "when").map_or(Ok(When::default()), |w| when(w, env))?,
        request,
        disabled,
        unanswered: None,
    })
}

/// A rule's mode and those of its tags, once their shape was checked.
fn modes_of<'a>(m: &[(&'a str, &'a Value)]) -> (Option<&'a str>, Vec<(&'a str, &'a str)>) {
    let word = |v: &'a Value| match v {
        Value::Str(s) => Some(&s[..]),
        _ => None,
    };
    let by_tag = match get(m, "modes") {
        Some(Value::Obj(o)) => o.iter().filter_map(|(k, v)| Some((&k[..], word(v)?))).collect(),
        _ => Vec::new(),
    };
    (get(m, "mode").and_then(word), by_tag)
}

impl RuleSet {
    fn empty(sha: [u8; 32], error: String) -> RuleSet {
        RuleSet {
            sha256: sha,
            window: WINDOW_DEFAULT,
            rules: Vec::new(),
            request: Vec::new(),
            disabled: Vec::new(),
            unanswered: None,
            judge: Judge::default(),
            dropped: Dropped::default(),
            made: 0,
            names: 0,
            gates: Gates::new(&[]),
            cts: None,
            strings: None,
            search: None,
            not_loaded: Vec::new(),
            error: Some(error),
        }
    }

    /// A file that could not be read: no rule loaded, `error` says why.
    pub fn failed(error: String) -> RuleSet {
        RuleSet::empty(sha256::digest(b""), error)
    }

    /// Reads a rules file. Never fails: a file-level problem gives an empty
    /// set with `error`, a rule's problem leaves that rule in `not_loaded`.
    pub fn load(input: &[u8]) -> RuleSet {
        let sha = sha256::digest(input);
        let doc = match json::parse(input, json::Limits::default()) {
            Ok(d) => d,
            Err(e) => return RuleSet::empty(sha, format!("not JSON: {e}")),
        };
        let top = match obj(&doc, "file")
            .and_then(|m| members(m, &["version", "engine_min", "window", "rules"], "file"))
        {
            Ok(t) => t,
            Err(e) => return RuleSet::empty(sha, e),
        };
        match get(&top, "version").map(|v| int(v, "version")) {
            Some(Ok(FILE_VERSION)) => {}
            Some(Ok(v)) => {
                return RuleSet::empty(
                    sha,
                    format!("version {v}: this engine reads {FILE_VERSION}"),
                )
            }
            Some(Err(e)) => return RuleSet::empty(sha, e),
            None => return RuleSet::empty(sha, "no version".into()),
        }
        if let Some(e) = get(&top, "engine_min") {
            match int(e, "engine_min") {
                Ok(e) if e <= ENGINE => {}
                Ok(e) => {
                    return RuleSet::empty(sha, format!("engine_min {e}: this engine is {ENGINE}"))
                }
                Err(e) => return RuleSet::empty(sha, e),
            }
        }
        let window = match get(&top, "window") {
            None => WINDOW_DEFAULT,
            Some(w) => match int(w, "window") {
                Ok(w) if (1..=1 << 30).contains(&w) => w as u64,
                Ok(_) => return RuleSet::empty(sha, "window: 1 to 1073741824".into()),
                Err(e) => return RuleSet::empty(sha, e),
            },
        };
        let rules = match get(&top, "rules") {
            Some(Value::Arr(a)) if a.len() <= MAX_RULES => a,
            Some(Value::Arr(_)) => {
                return RuleSet::empty(sha, format!("rules: at most {MAX_RULES}"))
            }
            Some(_) => return RuleSet::empty(sha, "rules: expected an array".into()),
            None => return RuleSet::empty(sha, "no rules".into()),
        };
        let mut set = RuleSet {
            sha256: sha,
            window,
            rules: Vec::new(),
            request: Vec::new(),
            disabled: Vec::new(),
            unanswered: None,
            judge: get(&top, "rules").map(Judge::read).unwrap_or_default(),
            dropped: Dropped::default(),
            made: 0,
            names: 0,
            gates: Gates::new(&[]),
            cts: None,
            strings: None,
            search: None,
            not_loaded: Vec::new(),
            error: None,
        };
        let env = Env {
            window,
            needles: Cell::new(MAX_NEEDLE_BYTES),
            automata: Cell::new(MAX_AUTOMATA),
            dfa: Cell::new(MAX_DFA),
        };
        for (i, v) in rules.iter().enumerate() {
            let name = match v {
                Value::Obj(m) => match m.iter().find(|(k, _)| k == "id") {
                    Some((_, Value::Int(id))) if (1..=ID_MAX).contains(id) => id.to_string(),
                    _ => format!("#{i}"),
                },
                _ => format!("#{i}"),
            };
            match rule(v, &env) {
                Ok(r) if set.rules.iter().any(|x| x.id == r.id) => {
                    set.not_loaded.push((name, "repeated id".into()));
                }
                Ok(r) if r.name.is_some() && set.rules.iter().any(|x| x.name == r.name) => {
                    // one name means one rule: an exclude by name must never
                    // reach two
                    set.not_loaded.push((name, "repeated name".into()));
                }
                Ok(r) => {
                    if set.not_loaded.iter().any(|(n, _)| *n == name) {
                        // an earlier rule with this id was refused: refuse
                        // this one too, so one id never means two things
                        set.not_loaded.push((name, "repeated id".into()));
                    } else {
                        set.rules.push(r);
                    }
                }
                Err(e) => {
                    let nid = name.parse::<u32>().ok();
                    if let Some(p) = set.rules.iter().position(|x| Some(x.id) == nid) {
                        set.rules.remove(p);
                    }
                    set.not_loaded.push((name, e));
                }
            }
        }
        set.disabled = set.rules.iter().filter(|r| r.disabled).map(|r| r.id).collect();
        set.rules.retain(|r| !r.disabled);
        // one word for all that was not said: a second one would repeat it
        for r in set.rules.iter().filter(|r| r.unanswered.is_some()) {
            match (&set.unanswered, r.unanswered) {
                (None, Some(modes)) => set.unanswered = Some(Unanswered { id: r.id, modes }),
                _ => set.not_loaded.push((r.id.to_string(), "phase unanswered: one rule at most".into())),
            }
        }
        set.rules.retain(|r| r.unanswered.is_none());
        // only the rules that are left take of what the search of the whole body has for all
        for (id, why) in whole::too_much(&set.rules, env.automata.get()) {
            set.rules.retain(|r| r.id != id);
            set.not_loaded.push((id.to_string(), why));
        }
        if let Err(e) = set.index_cts(&env) {
            return RuleSet::empty(sha, e);
        }
        (set.request, set.rules) = set.rules.into_iter().partition(|r| r.request);
        set.dropped = Dropped::new(set.request.len());
        set.index_made();
        set.gates = Gates::new(&set.request.iter().map(Rule::needs).collect::<Vec<_>>());
        match Search::new(&set) {
            Ok(s) => set.search = s,
            Err(e) => return RuleSet::empty(sha, e),
        }
        set.index_strings(&env);
        set
    }

    /// Which conditions on a request ask for the same: the header; the target and the
    /// transforms.
    fn index_made(&mut self) {
        let mut names: HashMap<Vec<u8>, usize> = HashMap::new();
        for r in &mut self.request {
            for c in r.legs.iter_mut().map(|l| &mut l.cond).chain(&mut r.all_of) {
                let of = |t: &Target| {
                    let Target::Header(n) = t else {
                        return None;
                    };
                    let new = names.len();
                    Some(*names.entry(n.to_ascii_lowercase()).or_insert(new))
                };
                c.names = c.targets.iter().map(of).collect();
            }
        }
        self.names = names.len();
        let mut all: Vec<(&Target, &[Tf])> = Vec::new();
        for r in &mut self.request {
            for c in r.legs.iter_mut().map(|l| &mut l.cond).chain(&mut r.all_of) {
                // a value read at each of its steps, or cut, is a condition's own
                if c.multi || c.head.is_some() || c.tf.is_empty() {
                    continue;
                }
                for t in &c.targets {
                    // made of several lines, or no value at all
                    if matches!(t, Target::ContentType | Target::Request | Target::Text(_) | Target::Args(_)) {
                        c.made.push(None);
                        continue;
                    }
                    let one = (t, &c.tf[..]);
                    let mut i = all.iter().position(|x| *x == one);
                    if i.is_none() && all.len() < MAX_MADE {
                        i = Some(all.len());
                        all.push(one);
                    }
                    c.made.push(i);
                }
            }
        }
        self.made = all.len();
    }

    /// One automaton for the strings the conditions need ([`crate::present`]).
    /// Without the room for it the rules run as they would without it.
    fn index_strings(&mut self, env: &Env) {
        let conds = self.rules.iter_mut().flat_map(|r| {
            let legs = r.legs.iter_mut().map(|l| &mut l.cond);
            legs.chain(&mut r.all_of)
        });
        let mut asks: Vec<_> = conds
            .filter(|c| !c.musts.is_empty())
            .map(|c| (std::mem::take(&mut c.musts), &mut c.must))
            .collect();
        let strings = || asks.iter().flat_map(|(m, _)| m.iter().flatten());
        if asks.is_empty() || strings().map(Vec::len).sum::<usize>() > present::MAX_BYTES {
            return;
        }
        let mut all: Vec<Vec<u8>> = strings().cloned().collect();
        all.sort();
        all.dedup();
        let Ok(ac) = automaton_of(&all, true, env) else {
            return;
        };
        let id = |s: &Vec<u8>| all.binary_search(s).expect("collected above") as u32;
        let mut needs = Vec::new();
        for (lists, must) in &mut asks {
            **must = Some(needs.len());
            needs.push(lists.iter().map(|l| l.iter().map(id).collect()).collect());
        }
        let n = all.len();
        self.strings = Some(Strings { ac, n, needs });
    }

    /// How much of the body to look for the strings in: as far as the values
    /// lie that the rules which run (`on`) would search. 0 when they would
    /// read no more than the look itself: one condition, or parts the body does
    /// not have.
    pub(crate) fn look(&self, req: &Request, on: &[LegsOn]) -> usize {
        if self.strings.is_none() {
            return 0;
        }
        // the values the body has: (file, class, how many, bytes, where they end)
        let mut vals: Vec<(bool, &str, usize, usize, usize)> = Vec::new();
        if let Body::Parts(ps) | Body::SomeParts(ps) = req.body {
            for p in ps {
                let start = p.start.min(req.raw.len());
                let end = p.end.clamp(start, req.raw.len());
                let class = if p.file { p.class } else { "" };
                let at = vals.iter().position(|v| (v.0, v.1) == (p.file, class));
                let at = at.unwrap_or_else(|| {
                    vals.push((p.file, class, 0, 0, 0));
                    vals.len() - 1
                });
                let v = &mut vals[at];
                (v.2, v.3, v.4) = (v.2 + 1, v.3 + end - start, v.4.max(end));
            }
        }
        let (mut upto, mut read) = (0, 0);
        for c in self.conds(on) {
            if c.must.is_none() {
                continue;
            }
            for t in &c.targets {
                let mut add = |end: usize, bytes: usize| {
                    upto = upto.max(end.min(req.raw.len()));
                    read += bytes.min(end).min(req.raw.len());
                };
                match t {
                    Target::RawHead => add(RAW_HEAD, RAW_HEAD),
                    Target::Raw => add(c.raw_upto, c.raw_upto),
                    Target::Field if matches!(req.body, Body::Form) => {
                        add(c.parts_upto, c.parts_upto)
                    }
                    Target::File(..) | Target::Field => {
                        for &(file, class, n, bytes, end) in &vals {
                            let of = match t {
                                Target::File(f) => file && f.of_class(class),
                                _ => !file,
                            };
                            if of {
                                let each = n.saturating_mul(c.head.unwrap_or(usize::MAX));
                                add(end.min(c.parts_upto), bytes.min(each));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        if read > upto {
            upto
        } else {
            0
        }
    }

    /// The same rules, each searching for its strings on its own: for the tests
    /// that hold the two to one answer.
    #[doc(hidden)]
    pub fn each_alone(mut self) -> RuleSet {
        self.strings = None;
        self
    }

    /// Which rules, and which legs of them, are for this request.
    pub(crate) fn applies(&self, method: &[u8], headers: &[(&[u8], &[u8])]) -> Vec<LegsOn> {
        let seen = self.seen(method, headers);
        self.rules.iter().map(|r| r.legs_on(&seen)).collect()
    }

    /// Every condition of those.
    fn conds<'a>(&'a self, on: &'a [LegsOn]) -> impl Iterator<Item = &'a Cond> {
        let rules = self.rules.iter().zip(on).filter(|(_, &on)| on != 0);
        rules.flat_map(|(r, &on)| {
            let legs = r.legs.iter().enumerate();
            let legs = legs.filter(move |(n, _)| on >> n & 1 != 0);
            legs.map(|(_, l)| &l.cond).chain(&r.all_of)
        })
    }

    /// One automaton for every `when.ct`, a rule's or a leg's.
    fn index_cts(&mut self, env: &Env) -> R<()> {
        fn whens(r: &mut Rule) -> impl Iterator<Item = &mut When> {
            std::iter::once(&mut r.when).chain(r.legs.iter_mut().filter_map(|l| l.when.as_mut()))
        }
        let mut all: Vec<Vec<u8>> = Vec::new();
        for w in self.rules.iter_mut().flat_map(whens) {
            all.extend(w.ct_strings.iter().flatten().cloned());
        }
        all.retain(|s| !s.is_empty());
        all.sort();
        all.dedup();
        for w in self.rules.iter_mut().flat_map(whens) {
            let of = |s: &Vec<u8>| all.binary_search(s).ok();
            w.cts = w.ct_strings.iter().flatten().filter_map(of).collect();
        }
        if !all.is_empty() {
            let ac = automaton(&all, env).map_err(|e| format!("when.ct: {e}"))?;
            self.cts = Some(Cts { ac, n: all.len() });
        }
        Ok(())
    }

    /// What every `when` reads of a request.
    pub(crate) fn seen<'a>(&self, method: &'a [u8], headers: &'a [(&'a [u8], &'a [u8])]) -> Seen<'a> {
        #[cfg(test)]
        assert!(method != b"FAULT", "on purpose");
        // the first line that is not empty, as CFM's Lua reads it. The scanner
        // gets every line joined, as PHP does: behind an empty first line it
        // parses nothing, whatever type this names
        let ct = first_header(headers, b"content-type").to_ascii_lowercase();
        let mut cts = vec![false; self.cts.as_ref().map_or(0, |c| c.n)];
        let mut left = cts.len();
        for m in self
            .cts
            .iter()
            .flat_map(|c| c.ac.find_overlapping_iter(&ct))
        {
            let s = &mut cts[m.pattern().as_usize()];
            if !*s {
                *s = true;
                left -= 1;
                if left == 0 {
                    break;
                }
            }
        }
        let end = ct.iter().position(|b| matches!(b, b';' | b',' | b' '));
        Seen {
            method,
            cts,
            media: end.unwrap_or(ct.len()),
            ct,
            headers,
        }
    }

    /// The `set=` identity: the file's sha256, first 12 hex digits.
    pub fn set_id(&self) -> String {
        sha256::hex(&self.sha256[..6])
    }

    /// Whether the engine runs this rule: not one that is disabled.
    pub fn is_loaded(&self, id: u32) -> bool {
        let on = |u: &Unanswered| u.id == id;
        self.rules.iter().chain(&self.request).any(|r| r.id == id) || self.unanswered.as_ref().is_some_and(on)
    }

    pub fn is_disabled(&self, id: u32) -> bool {
        self.disabled.contains(&id)
    }

    /// How many rules of the file it took, the disabled ones with them.
    pub fn loaded(&self) -> usize {
        self.rules.len() + self.request.len() + self.disabled.len() + usize::from(self.unanswered.is_some())
    }

    /// The load line's text (the module logs it at warn, so `-t` prints it):
    /// what `cfm edge waf on` checks. nginx cuts a log line at 2048 bytes, so
    /// a long `not_loaded=` list may be cut; `loaded=` comes first.
    pub fn summary(&self) -> String {
        let mut s = format!(
            "engine={ENGINE} sha256={} set={} window={} loaded={}",
            sha256::hex(&self.sha256),
            self.set_id(),
            self.window,
            self.loaded()
        );
        if !self.disabled.is_empty() {
            let ids: Vec<String> = self.disabled.iter().map(u32::to_string).collect();
            s.push_str(" disabled=");
            s.push_str(&ids.join(","));
        }
        if let Some(e) = &self.error {
            s.push_str(" error=");
            s.push_str(&escape(e.as_bytes()));
        }
        // the first few: one mistake can be in every rule
        for (i, p) in self.judge.problems().iter().take(4).enumerate() {
            s.push_str(if i == 0 { " judge=" } else { "," });
            s.push_str(&escape(p.as_bytes()));
        }
        if !self.not_loaded.is_empty() {
            s.push_str(" not_loaded=");
            for (i, (id, why)) in self.not_loaded.iter().enumerate() {
                if i > 0 {
                    s.push(',');
                }
                s.push_str(id);
                s.push(':');
                s.push_str(&escape(why.as_bytes()));
            }
        }
        s
    }

    /// What to keep of a request's body for the rules its method and
    /// Content-Type let run.
    pub fn needs(&self, method: &[u8], headers: &[(&[u8], &[u8])]) -> Needs {
        let mut n = Needs::default();
        let on = self.applies(method, headers);
        for c in self.conds(&on) {
            n.capture = n.capture.max(c.raw_upto).max(c.parts_upto);
            for t in &c.targets {
                n.parts |= t.parts();
                if matches!(t, Target::RawHead) {
                    n.capture = n.capture.max(RAW_HEAD);
                }
            }
        }
        n
    }

    /// Every rule's hits on one request, and the rules whose input the engine
    /// did not have (`nr=`). A rule has one hit at most; one that searches the
    /// whole body has one more, past the window, which alone may stand next to
    /// its `nr=`.
    pub fn eval(&self, req: &Request) -> (Vec<Hit>, Vec<u32>) {
        self.eval_within(req, BUDGET)
    }

    /// [`Self::eval`] with a budget of the caller's.
    pub fn eval_within(&self, req: &Request, budget: usize) -> (Vec<Hit>, Vec<u32>) {
        let on = self.applies(req.method, req.headers);
        let sent = &req.raw[..self.look(req, &on)];
        let run = Run {
            strings: self.strings.as_ref(),
            sent,
            ..Run::new(req, budget)
        };
        let (mut hits, mut nr) = (Vec::new(), Vec::new());
        let mut why = unanswered::Why::default();
        for (i, r) in self.rules.iter().enumerate() {
            if on[i] == 0 {
                continue;
            }
            // what the whole body was searched for is known by now
            if run.spent.get() && r.whole().next().is_none() {
                nr.push(r.id);
                why.budget.push(r.id);
                continue;
            }
            run.ours.set(false);
            let [near, far] = run.rule(i, r, on[i]);
            // the line may hold a match past the window next to `nr=`, which
            // then speaks of the window: never one inside it. Nothing in the
            // window and something past it that an unread `all_of` leaves open:
            // `nr=` too
            if matches!((&near, &far), (Ans::Unread, _) | (Ans::No, Ans::Unread)) {
                nr.push(r.id);
                match (run.spent.get(), run.ours.get()) {
                    (true, _) => why.budget.push(r.id),
                    (_, false) => why.body.push(r.id),
                    // what cfm-edge did not have says nothing of the sender
                    _ => {}
                }
            }
            for a in [near, far] {
                if let Ans::Hit(h) = a {
                    hits.push(h);
                }
            }
        }
        hits.extend(self.unanswered.as_ref().and_then(|u| u.hit(&why)));
        (hits, nr)
    }

    /// `$cfm_waf_hits` for one request whose body was read completely.
    pub fn line(&self, req: &Request) -> String {
        let (hits, nr) = self.eval(req);
        let mut s = format!("v=1 set={} done=1", self.set_id());
        for (i, id) in nr.iter().enumerate() {
            s.push_str(if i == 0 { " nr=" } else { "," });
            s.push_str(&id.to_string());
        }
        for h in hits {
            s.push_str(&format!(" {}:{};t={}", h.id, h.tag, h.target));
            if let Some(k) = &h.key {
                s.push_str(";k=");
                s.push_str(&escape(k));
            }
            s.push_str(&format!(";o={};past={}", h.offset, u8::from(h.past)));
        }
        s
    }
}

impl RuleSet {
    /// The rules of `phase: request` that are for this one, from the `from`-th
    /// on: `each` gets the rule's place and what it says.
    pub(crate) fn ask_from(
        &self,
        seen: &Seen,
        run: &Run,
        gate: Option<&gate::Seen>,
        from: &Cell<usize>,
        mut each: impl FnMut(&Rule, Ans<Hit>),
    ) {
        while let Some(r) = self.request.get(from.get()) {
            let i = from.get();
            if self.dropped.is(i) {
                each(r, Ans::Unread);
            } else {
                // most requests are none of most rules' business
                let may = gate.map_or(LegsOn::MAX, |g| self.gates.legs(i, g));
                let on = if may == 0 { 0 } else { may & r.legs_on(seen) };
                if on != 0 {
                    let a = match run.spent.get() {
                        true => Ans::Unread,
                        false => {
                            let [a, _] = run.rule(i, r, on);
                            a
                        }
                    };
                    each(r, a);
                }
            }
            from.set(i + 1);
        }
    }
}

impl Rule {
    /// What it cannot match without, and each of its legs.
    fn needs(&self) -> gate::Needs {
        let mut all = self.when.needs();
        all.extend(self.all_of.iter().flat_map(Cond::needs));
        let leg = |l: &Leg| {
            let when = l.when.as_ref().map(When::needs);
            when.into_iter().flatten().chain(l.cond.needs()).collect()
        };
        gate::Needs {
            all,
            legs: self.legs.iter().map(leg).collect(),
        }
    }

    /// Forget what its patterns computed: a fault may have left it half done.
    pub(crate) fn forget(&self) {
        let legs = self.legs.iter().map(|l| &l.cond);
        for o in legs.chain(&self.all_of).flat_map(|c| &c.ops) {
            if let OpKind::Rx(r) = &o.kind {
                r.forget();
            }
        }
    }

    /// Which of its legs are for this request.
    fn legs_on(&self, seen: &Seen) -> LegsOn {
        if !self.when.is(seen) {
            return 0;
        }
        let on = |l: &Leg| l.when.as_ref().is_none_or(|w| w.is(seen));
        let legs = self.legs.iter().enumerate();
        legs.map(|(n, l)| LegsOn::from(on(l)) << n).sum()
    }

    /// Its legs that search the whole body.
    pub(crate) fn whole(&self) -> impl Iterator<Item = (usize, &Wanted, &[Target])> {
        self.legs.iter().enumerate().filter_map(|(i, l)| {
            let w = l.cond.whole.as_ref()?;
            Some((i, w, l.cond.targets.as_slice()))
        })
    }

    pub(crate) fn target(&self, leg: usize, target: usize) -> &Target {
        &self.legs[leg].cond.targets[target]
    }
}

/// What a condition, a leg or a rule says of a request.
pub(crate) enum Ans<T> {
    No,
    /// The engine did not have the bytes to say, and nothing before them hit.
    Unread,
    Hit(T),
}

/// What a check says in place of the rule's tag.
type Suffix = Option<Cow<'static, str>>;

struct Match {
    suffix: Suffix,
    target: &'static str,
    key: Option<Vec<u8>>,
    offset: usize,
    value: Vec<u8>,
    number: u32,
}

/// What a condition's operators say together of a value they all hold on.
#[derive(Default)]
struct Held {
    suffix: Suffix,
    /// where in the value the first that knows matched
    offset: usize,
    /// a check's
    number: u32,
    value: Option<Vec<u8>>,
}

impl Held {
    fn value(&mut self, read: &[u8]) -> Vec<u8> {
        let first = || read[..read.len().min(MAX_VALUE)].to_vec();
        self.value.take().unwrap_or_else(first)
    }
}

/// One value a condition looks at.
struct View<'a> {
    bytes: Cow<'a, [u8]>,
    /// `bytes` are the raw body's, from this offset on: a transform of them is
    /// a view of the whole capture's, made once.
    at: Option<usize>,
    /// The value goes on past the bytes read, or may.
    cut: bool,
}

/// While it lives, a run spends what its conditions on arguments have; then what it had again, also behind a panic.
struct OfArgs<'x, 'r, 'a>(&'x Run<'r, 'a>, usize, usize, bool);

impl<'x, 'r, 'a> OfArgs<'x, 'r, 'a> {
    fn new(run: &'x Run<'r, 'a>) -> OfArgs<'x, 'r, 'a> {
        let (left, rx) = run.of_args.get();
        OfArgs(run, run.left.replace(left), run.rx.replace(rx), run.spent.replace(false))
    }
}

impl Drop for OfArgs<'_, '_, '_> {
    fn drop(&mut self) {
        let run = self.0;
        let left = if run.spent.get() { 0 } else { run.left.get() };
        run.of_args.set((left, run.rx.get()));
        run.left.set(self.1);
        run.rx.set(self.2);
        run.spent.set(self.3);
    }
}

/// One request against the rules.
pub(crate) struct Run<'r, 'a> {
    req: &'r Request<'a>,
    /// None: the rules are a body's.
    asked: Option<&'a Asked<'a>>,
    strings: Option<&'r Strings>,
    /// The bytes of the body `strings` are looked for in ...
    sent: &'a [u8],
    /// ... and which conditions need one that is not there
    unmet: OnceCell<Option<Vec<bool>>>,
    /// `Request::raw`, lowercased
    lower: OnceCell<Vec<u8>>,
    /// how many of its first bytes a rule read as `lua_normalize` leaves them,
    /// and those: several rules read as many, and CFM's read 2 or 32 KB
    normal: [OnceCell<(usize, Out)>; 3],
    left: Cell<usize>,
    /// What the regular expressions may still compute ([`crate::rx`]): their
    /// own, so that an input chosen against one leaves the other rules theirs.
    rx: Cell<usize>,
    spent: Cell<bool>,
    /// What is left to the conditions on arguments ([`args::BUDGET`]), and to their patterns.
    of_args: Cell<(usize, usize)>,
    /// The rule asked now lacks bytes that cfm-edge did not keep or read, whoever sent them.
    ours: Cell<bool>,
    /// [`Cond::made`]'s, and whether each is still the value's own bytes but for
    /// their case; None inside: a transform could not read it
    made: Vec<OnceCell<Option<(Cow<'a, [u8]>, bool)>>>,
    texts: Option<&'r Texts>,
    /// [`Cond::names`]' values, each looked up and paid for once
    named: Vec<Cell<Option<&'a [u8]>>>,
}

impl<'r, 'a> Run<'r, 'a> {
    fn new(req: &'r Request<'a>, budget: usize) -> Run<'r, 'a> {
        Run {
            req,
            asked: None,
            strings: None,
            sent: &[],
            unmet: OnceCell::new(),
            lower: OnceCell::new(),
            normal: [const { OnceCell::new() }; 3],
            left: Cell::new(budget),
            rx: Cell::new(budget),
            spent: Cell::new(false),
            of_args: Cell::new((budget.min(args::BUDGET), budget.min(args::BUDGET))),
            ours: Cell::new(false),
            made: Vec::new(),
            texts: None,
            named: Vec::new(),
        }
    }

    /// For the rules of `phase: request`; `req` holds the same headers.
    pub(crate) fn asked(
        set: &'r RuleSet,
        q: &'a Asked<'a>,
        req: &'r Request<'a>,
        texts: &'r Texts,
        budget: usize,
    ) -> Run<'r, 'a> {
        Run {
            asked: Some(q),
            texts: Some(texts),
            made: (0..set.made).map(|_| OnceCell::new()).collect(),
            named: vec![Cell::new(None); set.names],
            // the patterns' own share stays a body's
            rx: Cell::new(budget.min(BUDGET)),
            ..Run::new(req, budget)
        }
    }

    /// Where the body's first `n` bytes are kept as `lua_normalize` leaves them, or may be.
    fn normal(&self, n: usize) -> Option<&OnceCell<(usize, Out)>> {
        self.normal.iter().find(|k| k.get().is_none_or(|(of, _)| *of == n))
    }

    /// `Unread` for want of bytes: no word on the request.
    fn lacking<T>(&self) -> Ans<T> {
        self.ours.set(true);
        Ans::Unread
    }

    /// Pay for `n` bytes of work; false when the request has used its share.
    fn pay(&self, n: usize) -> bool {
        match self.left.get().checked_sub(n) {
            Some(l) => self.left.set(l),
            None => self.spent.set(true),
        }
        !self.spent.get()
    }

    /// Whether a value, `n` bytes of the body from `at` on, cannot match: a
    /// string the condition needs is nowhere in the body.
    fn missing(&self, c: &Cond, at: Option<usize>, n: usize) -> bool {
        let (Some(strings), Some(must), Some(at)) = (self.strings, c.must, at) else {
            return false;
        };
        if at + n > self.sent.len() {
            return false;
        }
        // beside the budget: a string that is there must not cost another rule
        // its answer
        let unmet = self.unmet.get_or_init(|| strings.unmet(self.sent));
        unmet.as_ref().is_some_and(|u| u[must])
    }

    /// Whether a condition on the body's first bytes cannot match, known without
    /// a look at them.
    fn absent(&self, c: &Cond) -> bool {
        c.targets.iter().all(|t| {
            let n = match t {
                Target::RawHead => RAW_HEAD,
                Target::Raw => c.raw_upto,
                _ => return false,
            };
            self.has(n) && self.missing(c, Some(0), self.req.raw.len().min(n))
        })
    }

    /// What a look for a header costs: every line's name, and the white space
    /// around the values of that name, which only those lose.
    fn pay_header(&self, name: &[u8]) -> bool {
        let blank = |v: &[u8]| v.len() - trim_ows(v).len();
        let cost = |(k, v): &(&[u8], &[u8])| 2 + if k.eq_ignore_ascii_case(name) { blank(v) } else { 0 };
        self.pay(self.req.headers.iter().map(cost).sum())
    }

    /// A header's value ([`first_header`]); `at`: its place in `named`. None: the
    /// budget does not pay for the look.
    fn header(&self, name: &[u8], at: Option<usize>) -> Option<&'a [u8]> {
        let kept = at.and_then(|i| self.named.get(i));
        if let Some(v) = kept.and_then(Cell::get) {
            return Some(v);
        }
        if !self.pay_header(name) {
            return None;
        }
        let v = first_header(self.req.headers, name);
        if let Some(k) = kept {
            k.set(Some(v));
        }
        Some(v)
    }

    /// Whether the body's first `n` bytes are here, or the whole body.
    fn has(&self, n: usize) -> bool {
        self.req.raw.len() as u64 >= self.req.body_len.min(n as u64)
    }

    /// What rule `i` says of the bytes in the window, and of what ends past it,
    /// which only legs that search the whole body can.
    fn rule(&self, i: usize, r: &Rule, on: LegsOn) -> [Ans<Hit>; 2] {
        if r.all_of.iter().any(|c| self.absent(c)) {
            return [Ans::No, Ans::No];
        }
        let leg = |past: bool| {
            for (n, l) in r.legs.iter().enumerate() {
                if on >> n & 1 == 0 {
                    continue;
                }
                let m = match (&l.cond.whole, past) {
                    (Some(_), _) => self.whole(i, n, &l.cond, past),
                    (None, false) => self.cond(&l.cond),
                    (None, true) => continue,
                };
                if matches!(m, Ans::No) {
                    continue;
                }
                return m.map(|m| Hit {
                    id: r.id,
                    tag: match (&l.tag, m.suffix) {
                        (Some(t), _) => t.clone(),
                        (None, Some(s)) => s.clone().into_owned(),
                        (None, None) => r.tag.clone(),
                    },
                    target: m.target,
                    key: m.key,
                    offset: m.offset,
                    past,
                    value: m.value,
                    number: m.number,
                });
            }
            Ans::No
        };
        let past = r.legs.iter().any(|l| l.cond.whole.is_some());
        let mut found = [leg(false), if past { leg(true) } else { Ans::No }];
        if matches!(found, [Ans::No, Ans::No]) {
            return found;
        }
        for c in &r.all_of {
            match self.cond(c) {
                Ans::No => return [Ans::No, Ans::No], // whatever the unread bytes hold
                Ans::Unread => {
                    for f in &mut found {
                        if !matches!(f, Ans::No) {
                            *f = Ans::Unread;
                        }
                    }
                }
                Ans::Hit(_) => {}
            }
        }
        found
    }

    /// What the search of the whole body found for leg `n` of rule `i`: in the
    /// first of its targets that has something there, the match that ends first.
    fn whole(&self, i: usize, n: usize, c: &Cond, past: bool) -> Ans<Match> {
        let Some(w) = self.req.whole.filter(|w| w.read(i, self.req.body_len)) else {
            return self.lacking();
        };
        for (k, t) in c.targets.iter().enumerate() {
            if let (true, Body::Unread) = (t.parts(), self.req.body) {
                return self.lacking();
            }
            if let Some(f) = w.found(i, n, k, past) {
                return Ans::Hit(Match {
                    suffix: None,
                    target: t.name(),
                    key: f.key.clone(),
                    offset: f.end as usize,
                    value: Vec::new(),
                    number: 0,
                });
            }
            if let (true, Body::SomeParts(_)) = (t.parts(), self.req.body) {
                return Ans::Unread;
            }
        }
        Ans::No
    }

    /// The first target, and in it the first value, on which every operator
    /// holds.
    fn cond(&self, c: &Cond) -> Ans<Match> {
        let req = self.req;
        for (i, t) in c.targets.iter().enumerate() {
            let one = |bytes: &'a [u8], at: Option<usize>| {
                if let Some(&Some(m)) = c.made.get(i) {
                    return self.once(c, t, bytes, m);
                }
                let v = View {
                    bytes: Cow::Borrowed(bytes),
                    at,
                    cut: at.is_some() && (bytes.len() as u64) < req.body_len,
                };
                self.test(c, t, v, None)
            };
            let ans = match t {
                Target::RawHead if !self.has(RAW_HEAD) => self.lacking(),
                Target::RawHead => one(&req.raw[..req.raw.len().min(RAW_HEAD)], Some(0)),
                Target::Raw if !self.has(c.raw_upto) => self.lacking(),
                Target::Raw => one(&req.raw[..req.raw.len().min(c.raw_upto)], Some(0)),
                Target::Header(n) => match self.header(n.as_ref(), c.names.get(i).copied().flatten()) {
                    None => Ans::Unread,
                    Some(v) => match one(v, None) {
                        Ans::Hit(mut m) => {
                            m.key = Some(n.clone());
                            Ans::Hit(m)
                        }
                        a => a,
                    },
                },
                Target::BodyStatus if req.body_status == BodyStatus::Unread => self.lacking(),
                Target::BodyStatus => one(req.body_status.as_str().as_bytes(), None),
                Target::Method => one(self.asked.map_or(b"", |q| q.method), None),
                Target::ContentType if !self.pay_header(b"content-type") => Ans::Unread,
                Target::ContentType => match joined_type(req.headers) {
                    Cow::Borrowed(v) => one(v, None),
                    bytes => {
                        let v = View { bytes, at: None, cut: false };
                        self.test(c, t, v, None)
                    }
                },
                Target::Request => self.request(c),
                Target::Text(x) => self.text(c, t, *x),
                Target::Args(a) => self.args(c, t, a),
                Target::Uri | Target::RawUri | Target::Query | Target::Host | Target::Cookie | Target::Body => {
                    let v = self.asked.and_then(|q| match t {
                        Target::Uri => q.uri,
                        Target::RawUri => q.raw_uri,
                        Target::Query => q.query,
                        Target::Host => q.host,
                        Target::Cookie => q.cookie,
                        // as CFM's: an empty one is none
                        _ => q.body.filter(|b| !b.is_empty()),
                    });
                    // what the caller did not give matches nothing, a negated
                    // operator included
                    v.map_or(Ans::No, |v| one(v, None))
                }
                _ => self.parts(c, t),
            };
            if !matches!(ans, Ans::No) {
                return ans;
            }
        }
        Ans::No
    }

    /// The condition's operators on one of the request's texts.
    fn text(&self, c: &Cond, t: &Target, x: Text) -> Ans<Match> {
        let (Some(q), Some(texts)) = (self.asked, self.texts) else {
            return Ans::Unread;
        };
        if !self.pay(STEP + x.work(q, texts)) {
            return Ans::Unread;
        }
        let val = texts.get(x, q);
        self.ops(c, t, val, false, false, true).map(|mut m| Match {
            value: m.value(val),
            suffix: m.suffix,
            target: t.name(),
            key: None,
            offset: m.offset,
            number: m.number,
        })
    }

    /// The condition on each argument that the target names. Without one it matches nothing, a negated
    /// operator included.
    fn args(&self, c: &Cond, t: &Target, a: &Args) -> Ans<Match> {
        let (Some(q), Some(texts)) = (self.asked, self.texts) else {
            return Ans::Unread;
        };
        let _own = OfArgs::new(self);
        let cookies = a.of == Of::Cookies;
        if !self.pay(STEP + texts.args_work(q, cookies)) {
            return Ans::Unread;
        }
        let list = if cookies { texts.cookies(q) } else { texts.args(q) };
        let least = if a.names { 0 } else { c.least() };
        for x in list.all.iter().filter(|x| a.from(x)) {
            if !self.pay(LOOK) {
                return Ans::Unread;
            }
            if x.value.len() < least {
                continue;
            }
            let len = list.name_len(x);
            // a name is put together only where nothing cheaper settles it
            let mut name = None;
            if !a.key.iter().chain(&a.not).all(|k| k.cannot_be(list, x)) {
                if !self.pay(ONE_NAME + len * (1 + (a.key.len() + a.not.len()) / 8)) {
                    return Ans::Unread;
                }
                name = Some(list.name(x));
            }
            let is = |keys: &[Key]| name.as_ref().map_or(Some(false), |n| self.named_so(keys, n));
            let (Some(named), Some(left_out)) = (is(&a.key), is(&a.not)) else {
                return Ans::Unread;
            };
            if left_out || !(named || a.key.is_empty()) {
                continue;
            }
            let name = || name.clone().unwrap_or_else(|| list.name(x));
            let bytes = if a.names { name() } else { Cow::Borrowed(&x.value[..]) };
            if a.names && !self.pay(len) {
                return Ans::Unread;
            }
            match self.test(c, t, View { bytes, at: None, cut: false }, None) {
                Ans::No => {}
                Ans::Hit(m) => {
                    let name = name();
                    return Ans::Hit(Match { key: Some(name[..name.len().min(MAX_KEY)].to_vec()), ..m });
                }
                Ans::Unread => return Ans::Unread,
            }
        }
        Ans::No
    }

    /// Whether a name is one of these; None: a pattern could not say.
    fn named_so(&self, keys: &[Key], name: &[u8]) -> Option<bool> {
        for k in keys {
            let is = match k {
                Key::Is(n) => n == name,
                Key::Like(_, _, r) => {
                    let share = self.rx.get() / RX_SHARE;
                    let mut left = share;
                    let found = r.find(name, false, &mut left);
                    self.rx.set(self.rx.get() - (share - left));
                    match found {
                        Found::At(_) => true,
                        Found::No => false,
                        Found::Unread => return None,
                    }
                }
            };
            if is {
                return Some(true);
            }
        }
        Some(false)
    }

    /// The checks that read a request as it is.
    fn request(&self, c: &Cond) -> Ans<Match> {
        let (Some(q), Some(texts)) = (self.asked, self.texts) else {
            return Ans::Unread;
        };
        let mut said: Option<Said> = None;
        for op in &c.ops {
            let OpKind::Check(check, lists) = &op.kind else {
                return Ans::Unread; // `cond` lets no other in
            };
            let s = match check.reads {
                Reads::Request(run, cost) if self.pay(STEP + cost(q)) => run(q, lists),
                Reads::Whole(run) if self.pay(STEP) => run(&Req { q, texts, pay: &|n| self.pay(n) }, lists),
                _ => return Ans::Unread,
            };
            // what it could not pay for it read as empty
            if self.spent.get() {
                return Ans::Unread;
            }
            if s.is_some() == op.negate {
                return Ans::No;
            }
            said = said.or(s);
        }
        let (suffix, number, value) = match said {
            Some(s) => (Some(s.tag).filter(|t| !t.is_empty()), s.number, s.value),
            None => Default::default(),
        };
        Ans::Hit(Match {
            suffix,
            target: Target::Request.name(),
            key: None,
            offset: 0,
            value: value.map(|mut v| {
                v.truncate(MAX_VALUE);
                v
            }).unwrap_or_default(),
            number,
        })
    }

    /// A target that is a list: the parts or fields that start in the bytes the
    /// condition reads, each cut where those end.
    fn parts(&self, c: &Cond, t: &Target) -> Ans<Match> {
        let raw = &self.req.raw[..self.req.raw.len().min(c.parts_upto)];
        match self.req.body {
            Body::Unread => self.lacking(),
            Body::Other => Ans::No,
            _ if !self.has(c.parts_upto) => self.lacking(),
            Body::Parts(ps) | Body::SomeParts(ps) => {
                for p in ps.iter().filter(|p| p.start < c.parts_upto) {
                    if !self.pay(STEP) {
                        return Ans::Unread;
                    }
                    let content = || {
                        let start = p.start.min(raw.len());
                        let end = p.end.clamp(start, raw.len());
                        (&raw[start..end], Some(start), p.end > raw.len())
                    };
                    let (bytes, at, cut) = match (t, p.file) {
                        (Target::File(f), true) => {
                            if !f.of_class(p.class) {
                                continue;
                            }
                            if !self.pay(f.work(p)) {
                                return Ans::Unread;
                            }
                            if !f.says(p) {
                                continue;
                            }
                            content()
                        }
                        (Target::FileName, true) => (p.filename, None, false),
                        (Target::FileCt, true) => (p.ct, None, false),
                        (Target::Field, false) => content(),
                        (Target::FieldName, false) => (p.name, None, false),
                        _ => continue,
                    };
                    let v = View {
                        bytes: Cow::Borrowed(bytes),
                        at,
                        cut,
                    };
                    match self.test(c, t, v, Some(p.name)) {
                        Ans::No => {}
                        Ans::Hit(mut m) if at.is_none() => {
                            // a name stands in the part's headers, unquoted: say
                            // where the part's content starts
                            m.offset = p.start;
                            return Ans::Hit(m);
                        }
                        a => return a,
                    }
                }
                match self.req.body {
                    Body::SomeParts(_) => Ans::Unread,
                    _ => Ans::No,
                }
            }
            Body::Form => {
                let names = matches!(t, Target::FieldName);
                if !names && !matches!(t, Target::Field) {
                    return Ans::No; // no file in an urlencoded body
                }
                if !self.pay(raw.len()) {
                    return Ans::Unread;
                }
                let cut = (raw.len() as u64) < self.req.body_len;
                let next = self.req.raw.get(raw.len());
                for p in form::pairs(raw) {
                    if !self.pay(STEP + p.name.len() + p.value.len()) {
                        return Ans::Unread;
                    }
                    if cut && p.name_at + p.name.len() == raw.len() {
                        break; // not all of its name is in the bytes read
                    }
                    let name = form::decode(p.name);
                    if !form::registers(&name) {
                        continue;
                    }
                    let (sent, from) = if names {
                        (p.name, p.name_at)
                    } else {
                        (p.value, p.value_at)
                    };
                    // a `&` past the bytes read says it ends there
                    let cut = cut && from + sent.len() == raw.len() && next != Some(&b'&');
                    let sent = if cut { form::whole(sent) } else { sent };
                    let bytes = form::decode(sent);
                    let mapped = matches!(bytes, Cow::Owned(_));
                    let v = View {
                        at: (!mapped).then_some(from),
                        bytes,
                        cut,
                    };
                    match self.test(c, t, v, Some(&name)) {
                        Ans::No => {}
                        Ans::Hit(mut m) if mapped => {
                            m.offset = from + form::encoded_at(sent, m.offset);
                            return Ans::Hit(m);
                        }
                        a => return a,
                    }
                }
                Ans::No
            }
        }
    }

    /// The condition's operators on a value whose transforms another one may have
    /// asked for already ([`Cond::made`]).
    fn once(&self, c: &Cond, t: &Target, bytes: &'a [u8], m: usize) -> Ans<Match> {
        let cell = &self.made[m];
        if cell.get().is_none() {
            let (mut val, mut in_place) = (Cow::Borrowed(bytes), true);
            let mut read = true;
            for tf in &c.tf {
                if val.is_empty() {
                    break; // it stays that
                }
                if !self.pay(STEP + tf.work() * val.len()) {
                    return Ans::Unread;
                }
                match tf.apply(&val, false) {
                    Out::Same => {}
                    Out::New(b) => {
                        val = Cow::Owned(b);
                        in_place &= matches!(tf, Tf::Lowercase);
                    }
                    Out::Undecodable => {
                        read = false;
                        break;
                    }
                }
            }
            let _ = cell.set(read.then_some((val, in_place)));
        }
        let Some(Some((val, in_place))) = cell.get() else {
            return Ans::No;
        };
        self.ops(c, t, val, false, false, true).map(|mut m| Match {
            value: m.value(val),
            suffix: m.suffix,
            target: t.name(),
            key: None,
            offset: if *in_place { m.offset } else { 0 },
            number: m.number,
        })
    }

    /// The condition's transforms and operators on one value.
    fn test(&self, c: &Cond, t: &Target, v: View, key: Option<&[u8]>) -> Ans<Match> {
        let n = v.bytes.len().min(c.head.unwrap_or(usize::MAX));
        if self.missing(c, v.at, n) {
            return if self.pay(STEP) { Ans::No } else { Ans::Unread };
        }
        let mut val: Cow<[u8]> = Cow::Borrowed(&v.bytes[..n]);
        // `val` is still the body's bytes from `v.at` on, but for their case
        let mut in_place = true;
        let done = |mut m: Held, val: &[u8], in_place: bool| {
            Match {
                value: m.value(val),
                number: m.number,
                suffix: m.suffix,
                target: t.name(),
                key: key.map(|k| k[..k.len().min(MAX_KEY)].to_vec()),
                // in bytes a transform made, a match stands nowhere: the
                // value's own place then
                offset: v.at.unwrap_or(0) + if in_place { m.offset } else { 0 },
            }
        };
        // the bytes read are only the value's first ...
        let short = n < v.bytes.len() || v.cut;
        // ... and not because the rule asked for no more
        let asked = matches!(t, Target::RawHead) || c.head == Some(n);
        let more = v.cut && !asked;
        // these bytes are the value's first ones: not after a transform, which
        // may read the last of them otherwise when more follow
        let exact = |n: usize| {
            c.tf[..n]
                .iter()
                .all(|t| matches!(t, Tf::Php | Tf::Lowercase))
        };
        // a reading that could not say, and none that hit
        let mut unread = false;
        for (i, tf) in c.tf.iter().enumerate() {
            let next: Cow<[u8]> = match (tf, v.at) {
                (Tf::Php, _) => continue,
                _ if val.is_empty() => break, // it stays that
                (Tf::Lowercase, Some(at)) if in_place => {
                    let raw = self.req.raw;
                    if self.lower.get().is_none() && !self.pay(raw.len()) {
                        return Ans::Unread;
                    }
                    let low = self.lower.get_or_init(|| raw.to_ascii_lowercase());
                    Cow::Borrowed(&low[at..at + n])
                }
                (Tf::LuaNormalize, Some(0))
                    if let (0, Some(kept)) = (i, self.normal(n)) =>
                {
                    if kept.get().is_none() && !self.pay(STEP + tf.work() * n) {
                        return Ans::Unread;
                    }
                    let (_, out) = kept.get_or_init(|| (n, tf.apply(&val, short)));
                    match out {
                        Out::New(b) => Cow::Borrowed(b),
                        _ => continue, // `Same`: it cannot fail
                    }
                }
                _ => {
                    if !self.pay(STEP + tf.work() * val.len()) {
                        return Ans::Unread;
                    }
                    match tf.apply(&val, short) {
                        Out::Same => continue,
                        Out::New(b) => Cow::Owned(b),
                        Out::Undecodable => {
                            // the rest of the value may make the transforms
                            // before it read these bytes otherwise
                            unread |= more && !exact(i);
                            // `multi` still reads the value as it was before
                            return match c.multi {
                                true => match self.ops(c, t, &val, short, more, exact(i)) {
                                    Ans::No if unread => Ans::Unread,
                                    a => a.map(|m| done(m, &val, in_place)),
                                },
                                false if unread => Ans::Unread,
                                false => Ans::No,
                            };
                        }
                    }
                }
            };
            if c.multi {
                match self.ops(c, t, &val, short, more, exact(i)) {
                    Ans::No => {}
                    Ans::Unread => unread = true,
                    a => return a.map(|m| done(m, &val, in_place)),
                }
            }
            in_place &= matches!(tf, Tf::Lowercase);
            val = next;
        }
        match self.ops(c, t, &val, short, more, exact(c.tf.len())) {
            Ans::No if unread => Ans::Unread,
            a => a.map(|m| done(m, &val, in_place)),
        }
    }

    /// Every operator on one value of `t`'s. `short`: the value goes on
    /// past these bytes, or may. `more`: and the rule did not ask for only
    /// these. `exact`: no transform read them that could read the last of them
    /// otherwise with the rest there.
    ///
    /// Of a value with `more`, a needle found is there and one not found is not
    /// in what was read, as for every rule. But what is said of the whole value
    /// is not: a negation, its end, and equality or a prefix that the rest
    /// decides (`Unread`).
    fn ops(
        &self,
        c: &Cond,
        t: &Target,
        val: &[u8],
        short: bool,
        more: bool,
        exact: bool,
    ) -> Ans<Held> {
        let mut unread = false;
        let mut held = Held::default();
        let mut offset: Option<usize> = None;
        for op in &c.ops {
            if !self.pay(STEP + val.len()) {
                return Ans::Unread;
            }
            // of a value that may go on: a string it can still turn out to be
            let open = |vs: &[Vec<u8>]| more && (!exact || vs.iter().any(|s| s.starts_with(val)));
            // what the bytes read do not say, unless another operator is false
            // on them: then the value is no match whatever follows
            let not_said = (None, None, None);
            let find = |at: Option<usize>| (Some(at.is_some()), None, at);
            // the first string of the file's order, not of the value's
            let named = |i: usize| op.tags.get(i).map(|t| Cow::Owned(t.clone()));
            let (hit, sfx, off) = match &op.kind {
                // most values hold none, which a plain search sees sooner
                OpKind::Pm(ac) if !op.tags.is_empty() && !ac.is_match(val) => find(None),
                OpKind::Pm(ac) if !op.tags.is_empty() => {
                    if !self.pay(val.len()) {
                        return Ans::Unread;
                    }
                    let mut first: Option<(usize, usize)> = None;
                    for m in ac.find_overlapping_iter(val) {
                        if !self.pay(PM_ALL_MATCH) {
                            return Ans::Unread;
                        }
                        let i = m.pattern().as_usize();
                        if first.is_none_or(|(f, _)| i < f) {
                            first = Some((i, m.start()));
                        }
                        if i == 0 {
                            break;
                        }
                    }
                    let (i, at) = first.unzip();
                    (Some(i.is_some()), i.and_then(named), at)
                }
                OpKind::Pm(ac) => find(ac.find(val).map(|m| m.start())),
                OpKind::PmAll(ac, n) => {
                    let mut seen = vec![false; *n];
                    let (mut left, mut first) = (*n, None);
                    for m in ac.find_overlapping_iter(val) {
                        // needles inside each other match many times a byte
                        if !self.pay(PM_ALL_MATCH) {
                            return Ans::Unread;
                        }
                        let i = m.pattern().as_usize();
                        if !seen[i] {
                            seen[i] = true;
                            left -= 1;
                        }
                        first.get_or_insert(m.start());
                        // every needle seen: the rest of a long client
                        // value need not be walked
                        if left == 0 {
                            break;
                        }
                    }
                    (Some(left == 0), None, first)
                }
                OpKind::Eq(vs) | OpKind::Prefix(vs) | OpKind::Suffix(vs) => {
                    // each is compared up to where it differs
                    let n = val.len();
                    if !self.pay(vs.iter().map(|s| 1 + s.len().min(n) / 16).sum()) {
                        return Ans::Unread;
                    }
                    match &op.kind {
                        // its end is not among the bytes read
                        OpKind::Suffix(_) if more => not_said,
                        OpKind::Suffix(_) => {
                            let i = vs.iter().position(|s| val.ends_with(s));
                            let at = i.map(|i| val.len() - vs[i].len());
                            (Some(i.is_some()), i.and_then(named), at)
                        }
                        OpKind::Prefix(_)
                            if (exact || !more) && vs.iter().any(|s| val.starts_with(s)) =>
                        {
                            let i = vs.iter().position(|s| val.starts_with(s));
                            (Some(true), i.and_then(named), Some(0))
                        }
                        OpKind::Eq(_) if !more && vs.iter().any(|s| s == val) => {
                            let i = vs.iter().position(|s| s == val);
                            (Some(true), i.and_then(named), None)
                        }
                        _ if open(vs) => not_said,
                        _ => find(None),
                    }
                }
                OpKind::Rx(r) => {
                    let share = self.rx.get() / RX_SHARE;
                    let mut left = share;
                    let found = r.find(val, short, &mut left);
                    self.rx.set(self.rx.get() - (share - left));
                    match found {
                        Found::At(at) => find(Some(at)),
                        Found::No => find(None),
                        Found::Unread => not_said,
                    }
                }
                OpKind::ByteRange(ok) => find(val.iter().position(|&b| !ok[usize::from(b)])),
                OpKind::Utf8 => find(match std::str::from_utf8(val) {
                    // a character the bytes read end in
                    Err(e) if short && e.error_len().is_none() => None,
                    r => r.err().map(|e| e.valid_up_to()),
                }),
                OpKind::Urlenc => find(bad_escape(val, short)),
                OpKind::Check(c, lists) => {
                    // some look for each of their strings by itself
                    let strings: usize = lists.iter().map(|l| l.strings.len()).sum();
                    if !self.pay((c.work - 1 + strings / 16) * val.len()) {
                        return Ans::Unread;
                    }
                    let said = c.of_asked(val, self.asked, lists);
                    let hit = said.is_some();
                    let tag = said.and_then(|s| {
                        // all of what the first says that says more than yes
                        if !op.negate && held.suffix.is_none() && held.number == 0 && held.value.is_none() {
                            (held.number, held.value) = (s.number, s.value);
                        }
                        Some(s.tag).filter(|t| !t.is_empty())
                    });
                    (Some(hit), tag, None)
                }
                OpKind::Lines(n) => {
                    let lines = match t {
                        Target::Header(name) => header_lines(self.req.headers, name),
                        _ => 0, // `cond` lets no other in
                    };
                    (Some(lines >= *n), None, None)
                }
            };
            // decided by the first bytes, or not said above
            let whole = matches!(op.kind, OpKind::Eq(_) | OpKind::Prefix(_));
            // code in the first bytes may be none with the rest there
            let open = matches!(&op.kind, OpKind::Check(c, _) if !c.settled);
            match hit {
                None => unread = true,
                Some(h) if op.negate && more && (open || !(exact && (h || whole))) => unread = true,
                Some(h) if h == op.negate => return Ans::No,
                Some(_) => {}
            }
            if !op.negate {
                held.suffix = held.suffix.take().or(sfx);
                offset = offset.or(off);
            }
        }
        if unread {
            return Ans::Unread;
        }
        held.offset = offset.unwrap_or(0);
        Ans::Hit(held)
    }
}

impl<T> Ans<T> {
    fn map<U>(self, f: impl FnOnce(T) -> U) -> Ans<U> {
        match self {
            Ans::No => Ans::No,
            Ans::Unread => Ans::Unread,
            Ans::Hit(t) => Ans::Hit(f(t)),
        }
    }
}

/// The first `%` that two hex digits do not follow (`short`: but for one the
/// bytes read end in).
fn bad_escape(s: &[u8], short: bool) -> Option<usize> {
    let mut i = 0;
    while let Some(p) = s[i..].iter().position(|&c| c == b'%') {
        i += p;
        let hex = |k: usize| s.get(i + k).map(u8::is_ascii_hexdigit);
        match (hex(1), hex(2)) {
            (Some(true), Some(true)) => i += 3,
            (None, _) | (Some(true), None) if short => return None,
            _ => return Some(i),
        }
    }
    None
}

/// Percent-escapes everything but `A-Z a-z 0-9 _ . -`, so a client's bytes
/// never put a space, `;` or `,` into a line CFM splits on them.
pub fn escape(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789ABCDEF";
    let mut s = String::with_capacity(b.len());
    for &c in b {
        if c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-') {
            s.push(c as char);
        } else {
            s.push('%');
            s.push(H[(c >> 4) as usize] as char);
            s.push(H[(c & 15) as usize] as char);
        }
    }
    s
}
