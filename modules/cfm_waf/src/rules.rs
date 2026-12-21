//! The rules file's schema (NATIVE-WAF.md "A rule"), read into rules the
//! engine can run, and the matching itself.
//!
//! The whole schema is read; this engine (version [`ENGINE`]) implements a
//! subset. A rule that uses anything it does not implement, or anything it
//! does not know, is **not loaded**, with its reason: its Lua twin keeps
//! deciding. Only a file-level problem (not JSON, an unknown `version`, an
//! `engine_min` above [`ENGINE`], an unknown top-level key) loads no rule at
//! all. Nothing here fails nginx's `-t`: a downgraded edge must still start.
//!
//! A rule's `name` (its nickname, CFM's CFG key) and `description` are
//! read and checked but never matched on: they are for excludes, searches,
//! the CLI and cfm-admin.
//!
//! Implemented in engine 1 (phase 1):
//! - targets `raw_head`, `header` (with `key`), `body_status`;
//! - transforms `php` (as PHP reads it: unchanged for these targets) and
//!   `lowercase` (ASCII);
//! - operators `pm`, `pm_all`, `eq`, `check`, each with `negate`;
//! - `all_of`, `when` (`method`, `ct`), `engine_min`, `head`.
//!
//! Reserved (known, not implemented: the rule is not loaded): the targets
//! `uri query args args_get args_post cookie file field raw json xml`, `part:
//! name`, `not`, the transforms `html_entity remove_nulls compress_ws cmdline
//! base64 json_unescape remove_sql_comments`, the operators `rx prefix suffix
//! validate_utf8 validate_urlenc byte_range sqli xss`, `multi: true`, `phase:
//! headers|response`, `when.class` / `when.class_not`, a non-null `budget`, a
//! non-zero `weight`.

use aho_corasick::AhoCorasick;

use crate::checks::{self, Check};
use crate::json::{self, Value};
use crate::sha256;

/// This engine's version: what `cfm_waf_v1()` answers and what a rule's
/// `engine_min` is compared with.
pub const ENGINE: i64 = 1;
/// The file `version` this engine reads.
pub const FILE_VERSION: i64 = 1;
/// The default window (CFM's `waf_body_max_len`, 32 KB) when the file says none.
pub const WINDOW_DEFAULT: u64 = 32768;

const MAX_RULES: usize = 4096;
const MAX_TARGETS: usize = 16;
const MAX_OPS: usize = 16;
const MAX_ALL_OF: usize = 8;
const MAX_NEEDLES: usize = 1024;
const MAX_NEEDLE: usize = 1024;
const MAX_TAG: usize = 64;
const MAX_HEADER_NAME: usize = 64;
const MAX_NAME: usize = 64;
const MAX_DESCRIPTION: usize = 512;
use crate::RAW_HEAD;
pub const ID_MAX: i64 = 99_999;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyStatus {
    Ok,
    Malformed,
    Unparsed,
    Budget,
}

impl BodyStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            BodyStatus::Ok => "ok",
            BodyStatus::Malformed => "malformed",
            BodyStatus::Unparsed => "unparsed",
            BodyStatus::Budget => "budget",
        }
    }
}

/// What the engine reads of one request.
pub struct Request<'a> {
    pub method: &'a [u8],
    /// every request header line in order, names as sent
    pub headers: &'a [(&'a [u8], &'a [u8])],
    /// the first bytes of the raw body (at most 256), before any decoding
    pub raw_head: &'a [u8],
    pub body_status: BodyStatus,
}

impl Request<'_> {
    /// A header's value as the Lua's `header_string` reads it: the first
    /// non-empty value of that name (any case); absent = "" (NATIVE-WAF.md:
    /// an absent target is the empty string).
    fn header(&self, name: &[u8]) -> &[u8] {
        self.headers
            .iter()
            .find(|(n, v)| n.eq_ignore_ascii_case(name) && !v.is_empty())
            .map(|(_, v)| *v)
            .unwrap_or(b"")
    }
}

#[derive(Debug)]
enum Target {
    RawHead,
    Header(Vec<u8>),
    BodyStatus,
}

impl Target {
    fn name(&self) -> &'static str {
        match self {
            Target::RawHead => "raw_head",
            Target::Header(_) => "header",
            Target::BodyStatus => "body_status",
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Tf {
    Php,
    Lower,
}

enum OpKind {
    Pm(AhoCorasick),
    PmAll(AhoCorasick, usize),
    Eq(Vec<Vec<u8>>),
    Check(Check),
}

struct Op {
    kind: OpKind,
    negate: bool,
}

struct Cond {
    targets: Vec<Target>,
    tf: Vec<Tf>,
    ops: Vec<Op>,
    head: Option<usize>,
}

pub struct Rule {
    pub id: u32,
    /// The rule's nickname: CFM's name for it (the CFG key, e.g.
    /// `rule_php_file_body`), for excludes, searches, the CLI and cfm-admin.
    /// Never in the hits line (the id is), and never matched on.
    pub name: Option<String>,
    /// What the rule catches, for people; ignored by the engine.
    pub description: Option<String>,
    pub tag: String,
    cond: Cond,
    all_of: Vec<Cond>,
    methods: Option<Vec<Vec<u8>>>,
    cts: Option<Vec<Vec<u8>>>,
}

/// One rules file, loaded.
pub struct RuleSet {
    pub sha256: [u8; 32],
    pub window: u64,
    pub rules: Vec<Rule>,
    /// (id or `#<index>` when it has none, reason)
    pub not_loaded: Vec<(String, String)>,
    /// a file-level problem: no rule loaded
    pub error: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Hit {
    pub id: u32,
    pub tag: String,
    pub target: &'static str,
    pub key: Option<Vec<u8>>,
    pub offset: usize,
    pub past: bool,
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

const RESERVED_TARGETS: &[&str] = &[
    "uri",
    "query",
    "args",
    "args_get",
    "args_post",
    "cookie",
    "file",
    "field",
    "raw",
    "json",
    "xml",
];
const RESERVED_TF: &[&str] = &[
    "html_entity",
    "remove_nulls",
    "compress_ws",
    "cmdline",
    "base64",
    "json_unescape",
    "remove_sql_comments",
];
const RESERVED_OPS: &[&str] = &[
    "rx",
    "prefix",
    "suffix",
    "validate_utf8",
    "validate_urlenc",
    "byte_range",
    "sqli",
    "xss",
];

fn target(v: &Value) -> R<Target> {
    let m = members(obj(v, "where")?, &["t", "part", "key", "not"], "where")?;
    let t = string(get(&m, "t").ok_or("where: no t")?, "where.t")?;
    match get(&m, "part") {
        None => {}
        Some(p) => match string(p, "where.part")? {
            "value" => {}
            "name" => return Err("where.part name: not in this engine".into()),
            other => return Err(format!("where.part: unknown {other}")),
        },
    }
    if get(&m, "not").is_some() {
        return Err("where.not: not in this engine".into());
    }
    let key = match get(&m, "key") {
        None | Some(Value::Null) => None,
        Some(k) => Some(string(k, "where.key")?),
    };
    match t {
        "raw_head" | "body_status" if key.is_some() => Err(format!("where: {t} takes no key")),
        "raw_head" => Ok(Target::RawHead),
        "body_status" => Ok(Target::BodyStatus),
        "header" => {
            let k = key.ok_or("where: header needs a key")?;
            if k.is_empty()
                || k.len() > MAX_HEADER_NAME
                || !k
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
            {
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
        out.push(match string(x, "tf")? {
            "php" => Tf::Php,
            "lowercase" => Tf::Lower,
            r if RESERVED_TF.contains(&r) => return Err(format!("tf {r}: not in this engine")),
            o => return Err(format!("tf: unknown {o}")),
        });
    }
    Ok(out)
}

fn automaton(needles: &[Vec<u8>]) -> R<AhoCorasick> {
    AhoCorasick::new(needles).map_err(|e| format!("pm: {e}"))
}

fn op(v: &Value) -> R<Op> {
    let m = members(obj(v, "match")?, &["op", "v", "negate"], "match")?;
    let name = string(get(&m, "op").ok_or("match: no op")?, "match.op")?;
    let negate = match get(&m, "negate") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("match.negate: expected a bool".into()),
    };
    let val = get(&m, "v").ok_or("match: no v")?;
    let kind = match name {
        "pm" => OpKind::Pm(automaton(&strings(val, "pm", MAX_NEEDLES, MAX_NEEDLE)?)?),
        "pm_all" => {
            let n = strings(val, "pm_all", MAX_NEEDLES, MAX_NEEDLE)?;
            let mut d = n.clone();
            d.sort();
            d.dedup();
            OpKind::PmAll(automaton(&d)?, d.len())
        }
        "eq" => OpKind::Eq(strings(val, "eq", MAX_NEEDLES, MAX_NEEDLE)?),
        "check" => {
            let c = string(val, "check")?;
            OpKind::Check(checks::lookup(c).ok_or(format!("check: unknown {c}"))?)
        }
        r if RESERVED_OPS.contains(&r) => return Err(format!("op {r}: not in this engine")),
        o => return Err(format!("op: unknown {o}")),
    };
    // a negated check matches when the check does not, and names no suffix
    Ok(Op { kind, negate })
}

fn cond(m: &[(&str, &Value)], head: Option<usize>) -> R<Cond> {
    let Value::Arr(w) = get(m, "where").ok_or("no where")? else {
        return Err("where: expected an array".into());
    };
    if w.is_empty() || w.len() > MAX_TARGETS {
        return Err(format!("where: 1 to {MAX_TARGETS} targets"));
    }
    let targets = w.iter().map(target).collect::<R<Vec<_>>>()?;
    let tf = tfs(get(m, "tf"))?;
    let Value::Arr(ms) = get(m, "match").ok_or("no match")? else {
        return Err("match: expected an array".into());
    };
    if ms.is_empty() || ms.len() > MAX_OPS {
        return Err(format!("match: 1 to {MAX_OPS} operators"));
    }
    let ops = ms.iter().map(op).collect::<R<Vec<_>>>()?;
    Ok(Cond {
        targets,
        tf,
        ops,
        head,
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
    "when",
    "head",
    "budget",
    "weight",
];

fn rule(v: &Value) -> R<Rule> {
    let m = members(obj(v, "rule")?, RULE_FIELDS, "rule")?;
    let id = int(get(&m, "id").ok_or("no id")?, "id")?;
    if !(1..=ID_MAX).contains(&id) {
        return Err(format!("id: 1 to {ID_MAX}"));
    }
    if let Some(e) = get(&m, "engine_min") {
        let e = int(e, "engine_min")?;
        if e > ENGINE {
            return Err(format!("engine_min {e}: this engine is {ENGINE}"));
        }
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
    let tag = string(get(&m, "tag").ok_or("no tag")?, "tag")?;
    if tag.is_empty()
        || tag.len() > MAX_TAG
        || !tag
            .bytes()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
    {
        return Err("tag: 1 to 64 of A-Z 0-9 _".into());
    }
    if let Some(t) = get(&m, "tags") {
        let Value::Arr(a) = t else {
            return Err("tags: expected an array".into());
        };
        for x in a {
            string(x, "tags")?;
        }
    }
    match get(&m, "phase") {
        None => {}
        Some(p) => match string(p, "phase")? {
            "body" => {}
            "headers" | "response" => return Err("phase: not in this engine".into()),
            o => return Err(format!("phase: unknown {o}")),
        },
    }
    match get(&m, "multi") {
        None | Some(Value::Bool(false)) => {}
        Some(Value::Bool(true)) => return Err("multi: not in this engine".into()),
        Some(_) => return Err("multi: expected a bool".into()),
    }
    match get(&m, "budget") {
        None | Some(Value::Null) => {}
        Some(_) => return Err("budget: not in this engine".into()),
    }
    match get(&m, "weight") {
        None | Some(Value::Int(0)) => {}
        Some(Value::Int(_)) => return Err("weight: not in this engine".into()),
        Some(_) => return Err("weight: expected an integer".into()),
    }
    let head = match get(&m, "head") {
        None | Some(Value::Null) => None,
        Some(h) => {
            let h = int(h, "head")?;
            if !(1..=1 << 20).contains(&h) {
                return Err("head: 1 to 1048576".into());
            }
            Some(h as usize)
        }
    };
    let c = cond(&m, head)?;
    let mut all_of = Vec::new();
    if let Some(a) = get(&m, "all_of") {
        let Value::Arr(a) = a else {
            return Err("all_of: expected an array".into());
        };
        if a.len() > MAX_ALL_OF {
            return Err(format!("all_of: at most {MAX_ALL_OF}"));
        }
        for x in a {
            let cm = members(
                obj(x, "all_of")?,
                &["where", "tf", "match", "head"],
                "all_of",
            )?;
            let h = match get(&cm, "head") {
                None | Some(Value::Null) => None,
                Some(h) => {
                    let h = int(h, "all_of.head")?;
                    if !(1..=1 << 20).contains(&h) {
                        return Err("all_of.head: 1 to 1048576".into());
                    }
                    Some(h as usize)
                }
            };
            all_of.push(cond(&cm, h)?);
        }
    }
    let (mut methods, mut cts) = (None, None);
    if let Some(w) = get(&m, "when") {
        let wm = members(
            obj(w, "when")?,
            &["method", "ct", "class", "class_not"],
            "when",
        )?;
        if get(&wm, "class").is_some() || get(&wm, "class_not").is_some() {
            return Err("when.class: not in this engine".into());
        }
        if let Some(x) = get(&wm, "method") {
            methods = Some(strings(x, "when.method", 32, 32)?);
        }
        if let Some(x) = get(&wm, "ct") {
            cts = Some(
                strings(x, "when.ct", 64, 256)?
                    .into_iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect(),
            );
        }
    }
    Ok(Rule {
        id: id as u32,
        name,
        description,
        tag: tag.to_string(),
        cond: c,
        all_of,
        methods,
        cts,
    })
}

impl RuleSet {
    fn empty(sha: [u8; 32], error: String) -> RuleSet {
        RuleSet {
            sha256: sha,
            window: WINDOW_DEFAULT,
            rules: Vec::new(),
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
            not_loaded: Vec::new(),
            error: None,
        };
        for (i, v) in rules.iter().enumerate() {
            let name = match v {
                Value::Obj(m) => match m.iter().find(|(k, _)| k == "id") {
                    Some((_, Value::Int(id))) if (1..=ID_MAX).contains(id) => id.to_string(),
                    _ => format!("#{i}"),
                },
                _ => format!("#{i}"),
            };
            match rule(v) {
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
        set
    }

    /// The `set=` identity: the file's sha256, first 12 hex digits.
    pub fn set_id(&self) -> String {
        sha256::hex(&self.sha256[..6])
    }

    pub fn is_loaded(&self, id: u32) -> bool {
        self.rules.iter().any(|r| r.id == id)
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
            self.rules.len()
        );
        if let Some(e) = &self.error {
            s.push_str(" error=");
            s.push_str(&escape(e.as_bytes()));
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

    /// Every rule's hits on one request.
    pub fn eval(&self, req: &Request) -> Vec<Hit> {
        let ct_lower: Vec<u8> = req.header(b"content-type").to_ascii_lowercase();
        let mut out = Vec::new();
        for r in &self.rules {
            if let Some(ms) = &r.methods {
                if !ms.iter().any(|m| m.as_slice() == req.method) {
                    continue;
                }
            }
            if let Some(cts) = &r.cts {
                if !cts.iter().any(|c| contains(&ct_lower, c)) {
                    continue;
                }
            }
            let Some(m) = r.cond.matches(req) else {
                continue;
            };
            if !r.all_of.iter().all(|c| c.matches(req).is_some()) {
                continue;
            }
            out.push(Hit {
                id: r.id,
                tag: m
                    .suffix
                    .map(str::to_string)
                    .unwrap_or_else(|| r.tag.clone()),
                target: m.target,
                key: m.key,
                offset: m.offset,
                past: false,
            });
        }
        out
    }

    /// `$cfm_waf_hits` for one request whose body was read completely.
    pub fn line(&self, req: &Request) -> String {
        let mut s = format!("v=1 set={} done=1", self.set_id());
        for h in self.eval(req) {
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

struct Match {
    suffix: Option<&'static str>,
    target: &'static str,
    key: Option<Vec<u8>>,
    offset: usize,
}

fn contains(h: &[u8], n: &[u8]) -> bool {
    n.is_empty() || h.windows(n.len()).any(|w| w == n)
}

impl Cond {
    fn matches(&self, req: &Request) -> Option<Match> {
        for t in &self.targets {
            let raw: &[u8] = match t {
                Target::RawHead => &req.raw_head[..req.raw_head.len().min(RAW_HEAD)],
                Target::Header(n) => req.header(n),
                Target::BodyStatus => req.body_status.as_str().as_bytes(),
            };
            let raw = &raw[..raw.len().min(self.head.unwrap_or(usize::MAX))];
            let mut val = std::borrow::Cow::Borrowed(raw);
            for tf in &self.tf {
                match tf {
                    Tf::Php => {}
                    Tf::Lower => val = std::borrow::Cow::Owned(val.to_ascii_lowercase()),
                }
            }
            let mut suffix = None;
            let mut offset: Option<usize> = None;
            let mut all = true;
            for op in &self.ops {
                let (hit, sfx, off) = match &op.kind {
                    OpKind::Pm(ac) => match ac.find(&*val) {
                        Some(m) => (true, None, Some(m.start())),
                        None => (false, None, None),
                    },
                    OpKind::PmAll(ac, n) => {
                        let mut seen = vec![false; *n];
                        let (mut left, mut first) = (*n, None);
                        for m in ac.find_overlapping_iter(&*val) {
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
                        (left == 0, None, first)
                    }
                    OpKind::Eq(vs) => (vs.iter().any(|v| v.as_slice() == &*val), None, None),
                    OpKind::Check(c) => match c(&val) {
                        Some(s) => (true, Some(s), None),
                        None => (false, None, None),
                    },
                };
                if hit == op.negate {
                    all = false;
                    break;
                }
                if !op.negate {
                    if sfx.is_some() && suffix.is_none() {
                        suffix = sfx;
                    }
                    if offset.is_none() {
                        offset = off;
                    }
                }
            }
            if all {
                return Some(Match {
                    suffix,
                    target: t.name(),
                    key: match t {
                        Target::Header(n) => Some(n.clone()),
                        _ => None,
                    },
                    offset: offset.unwrap_or(0),
                });
            }
        }
        None
    }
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
