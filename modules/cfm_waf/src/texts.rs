//! The texts most rules on a request read, each made once a request, and only when a rule
//! that may match reads it ([`crate::gate`]).
//!
//! They are CFM's (`cfm_waf_util.lua` `scan_str` and `strip_sql_comments_query`,
//! `cfm_waf.lua` `get_norm_args`, `get_norm_ab`, `get_norm_body`, `get_body_lc`,
//! `get_sqli_ua` and `get_sqli_ab`): but for the body of [`Text::Marks`], `%XX` decoded
//! twice, lowercase, so many bytes of the path, of the query and of the body each.

use std::cell::OnceCell;

use crate::args;
use crate::fields::{From, Posted};
use crate::magento::Call;
use crate::req::Named;
use crate::request::Asked;
use crate::tf::{find, json_doc, json_unescape_ascii, lua_normalize, lua_space, remove_sql_comments};

/// How much of the path, and of the query, is read: CFM's `uri_scan_len` as it ships
/// (at another one the Lua does not ask).
pub const LINE_READ: usize = 8192;
/// And of the query or of the body, by the rules that read less: CFM's `max_scan_len`.
pub const ARGS_READ: usize = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Text {
    /// the path, `?`, the query
    Query,
    /// the same, the path up to a `data:` URI in it
    QueryNoData,
    /// the same as the first, a `+` in the query a space where a `;` or a `|` stands
    /// in it (rule 320's)
    QueryPlus,
    /// the query, [`ARGS_READ`] of it
    Args,
    /// the query, [`LINE_READ`] of it
    ArgsWide,
    /// the query, as much of it as of the body where that is more
    ArgsAll,
    /// the body, as much of it as CFM reads of its type, a JSON one without its escapes
    Body,
    /// `ArgsAll`, `&`, `Body`
    All,
    /// the same of a POST with a body; of any other request nothing
    Post,
    /// `Query`, and behind a space [`ARGS_READ`] of the body, if there is one, only in
    /// lowercase
    Marks,
    /// `Query` without SQL's comments, as CFM reads them in a query ...
    SqlQuery,
    /// ... and each run of blanks and `+` one space
    SqlQueryWs,
    /// `Post` without SQL's comments ...
    SqlPost,
    /// ... and each run of blanks and `+` one space
    SqlPostWs,
    /// where a comment of SQL's may be sent, every field alone ([`sql_fields`])
    SqlFields,
}

pub(crate) const TEXTS: usize = Text::ALL.len();

/// What was made of one request.
#[derive(Default)]
pub(crate) struct Texts {
    made: [OnceCell<Kept>; TEXTS],
    path: OnceCell<Vec<u8>>,
    posted: OnceCell<Posted>,
    named: OnceCell<Vec<Named>>,
    call: OnceCell<Option<Call>>,
    session: OnceCell<Option<&'static str>>,
    /// the arguments one by one
    args: OnceCell<args::List>,
    cookies: OnceCell<args::List>,
}

enum Kept {
    Own(Vec<u8>),
    /// it is another one
    Is(Text),
}

/// Where the strings a text may hold are looked for.
pub(crate) enum Look<'a> {
    /// in that text: it holds every string this one does, a space read as a `+` too
    In(Text),
    /// in both of these: this one is the two with a `&` between them
    Both(Text, Text),
    /// in these bytes, one behind the other, whatever the case of their letters
    Of([&'a [u8]; 5]),
    /// it is empty
    Nowhere,
}

fn up_to(s: &[u8], n: usize) -> &[u8] {
    &s[..s.len().min(n)]
}

/// Nothing in it may be encoded.
fn plain(s: &[u8]) -> bool {
    memchr::memchr2(b'%', b'\\', s).is_none()
}

/// It holds no comment of SQL's.
fn no_comment(s: &[u8]) -> bool {
    find(s, b"/*", 0).is_none() && find(s, b"--", 0).is_none()
}

fn blank(c: u8) -> bool {
    lua_space(c) || c == b'+'
}

/// Without comments, and no two blanks in a row or one that is no space or `+`: taking
/// both out leaves it as it is, but for a `+` that turns into a space.
fn simple(s: &[u8]) -> bool {
    let odd = |w: &[u8]| matches!(w[0], b'\t'..=b'\r') || blank(w[0]) && blank(w[1]);
    no_comment(s) && !s.windows(2).any(odd) && !matches!(s.last(), Some(b'\t'..=b'\r'))
}

/// Each run of blanks and `+` as one space; None: that is what it is.
fn one_space(s: &[u8]) -> Option<Vec<u8>> {
    if !s.contains(&b'+') && simple_blanks(s) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len());
    let mut was = false;
    for &c in s {
        let is = blank(c);
        if !(is && was) {
            out.push(if is { b' ' } else { c });
        }
        was = is;
    }
    Some(out)
}

fn simple_blanks(s: &[u8]) -> bool {
    let mut was = false;
    s.iter().all(|&c| {
        let is = blank(c);
        let fine = !(is && (was || c != b' '));
        was = is;
        fine
    })
}

impl Asked<'_> {
    fn the_body(&self) -> &[u8] {
        self.body.unwrap_or(b"")
    }

    /// CFM's `body_inspect_ok`.
    fn posted(&self) -> bool {
        self.method.eq_ignore_ascii_case(b"post") && !self.the_body().is_empty()
    }

    fn args_read(&self) -> usize {
        self.body_budget.max(LINE_READ)
    }
}

impl Text {
    /// By their numbers.
    pub(crate) const ALL: [Text; 15] = [
        Text::Query,
        Text::QueryNoData,
        Text::QueryPlus,
        Text::Args,
        Text::ArgsWide,
        Text::ArgsAll,
        Text::Body,
        Text::All,
        Text::Post,
        Text::Marks,
        Text::SqlQuery,
        Text::SqlQueryWs,
        Text::SqlPost,
        Text::SqlPostWs,
        Text::SqlFields,
    ];

    /// It is made of two values with a `&` between them, which no string is looked for
    /// across ([`Look::Both`]).
    pub(crate) fn joined(self) -> bool {
        matches!(self, Text::All | Text::Post | Text::SqlPost | Text::SqlPostWs)
    }

    /// Where to look for a string of it. Nothing is made for it that can be done without.
    pub(crate) fn look<'a>(self, q: &'a Asked<'a>, texts: &'a Texts) -> Look<'a> {
        let (path, query, body) = (q.uri.unwrap_or(b""), q.query.unwrap_or(b""), q.the_body());
        let made = |t: Text| Look::Of([texts.get(t, q), b"", b"", b"", b""]);
        let one = |s: &'a [u8]| if plain(s) { Look::Of([s, b"", b"", b"", b""]) } else { made(self) };
        // `%XX` reaches over no `?` and no `&`
        let line = || -> [&'a [u8]; 3] {
            let sent = [up_to(path, LINE_READ), b"?", up_to(query, LINE_READ)];
            if sent.iter().all(|s| memchr::memchr(b'%', s).is_none()) {
                return sent;
            }
            [texts.get(Text::Query, q), b"", b""]
        };
        match self {
            Text::Args | Text::ArgsWide | Text::ArgsAll if query.is_empty() => Look::Nowhere,
            Text::Body if body.is_empty() => Look::Nowhere,
            Text::Post | Text::SqlPost | Text::SqlPostWs if !q.posted() => Look::Nowhere,
            Text::SqlFields if !may_have_comment(q, texts) => Look::Nowhere,
            Text::SqlFields => made(self),
            Text::Query => {
                let [a, b, c] = line();
                Look::Of([a, b, c, b"", b""])
            }
            Text::ArgsWide | Text::QueryPlus => Look::In(Text::Query),
            Text::Args if query.len() <= ARGS_READ => Look::In(Text::Query),
            Text::Args => one(up_to(query, ARGS_READ)),
            Text::ArgsAll if query.len() <= LINE_READ => Look::In(Text::Query),
            Text::ArgsAll => one(up_to(query, q.args_read())),
            Text::QueryNoData if data_uri_at(path).is_none() => Look::In(Text::Query),
            Text::QueryNoData => made(self),
            Text::Body => one(up_to(body, q.body_budget)),
            Text::All => Look::Both(Text::ArgsAll, Text::Body),
            Text::Post => Look::In(Text::All),
            Text::Marks if body.is_empty() => Look::In(Text::Query),
            Text::Marks => {
                let [a, b, c] = line();
                Look::Of([a, b, c, b" ", up_to(body, ARGS_READ)])
            }
            Text::SqlQuery | Text::SqlQueryWs => match line().iter().all(|s| simple(s)) {
                true => Look::In(Text::Query),
                false => made(self),
            },
            Text::SqlPost | Text::SqlPostWs => {
                let args = up_to(query, q.args_read());
                let args = if plain(args) { args } else { texts.get(Text::ArgsAll, q) };
                let body = up_to(body, q.body_budget);
                let body = if plain(body) { body } else { texts.get(Text::Body, q) };
                match simple(args) && simple(body) {
                    true => Look::In(Text::All),
                    false => made(self),
                }
            }
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Text::Query => "scan_query",
            Text::QueryNoData => "scan_query_nodata",
            Text::QueryPlus => "scan_query_plus",
            Text::Args => "scan_args",
            Text::ArgsWide => "scan_args_wide",
            Text::ArgsAll => "scan_args_all",
            Text::Body => "scan_body",
            Text::All => "scan_all",
            Text::Post => "scan_post",
            Text::Marks => "scan_marks",
            Text::SqlQuery => "sql_query",
            Text::SqlQueryWs => "sql_query_ws",
            Text::SqlPost => "sql_post",
            Text::SqlPostWs => "sql_post_ws",
            Text::SqlFields => "sql_fields",
        }
    }

    pub(crate) fn lookup(name: &str) -> Option<Text> {
        Text::ALL.into_iter().find(|t| t.name() == name)
    }

    /// The text it is made from, if it is made from one.
    fn from(self) -> &'static [Text] {
        match self {
            Text::Marks | Text::SqlQuery => &[Text::Query],
            Text::All => &[Text::ArgsAll, Text::Body],
            Text::Post => &[Text::All],
            Text::SqlQueryWs => &[Text::SqlQuery],
            Text::SqlPost => &[Text::Post],
            Text::SqlPostWs => &[Text::SqlPost],
            Text::SqlFields => &[Text::Query, Text::Post],
            _ => &[],
        }
    }

    /// The most bytes it is long, or made of.
    fn reads(self, q: &Asked) -> usize {
        let of = |s: Option<&[u8]>, n| s.map_or(0, |s| s.len().min(n));
        match self {
            Text::Args => of(q.query, ARGS_READ),
            Text::ArgsWide => of(q.query, LINE_READ),
            Text::QueryNoData => q.uri.map_or(0, <[u8]>::len) + of(q.query, LINE_READ),
            Text::Query | Text::QueryPlus => of(q.uri, LINE_READ) + of(q.query, LINE_READ),
            Text::ArgsAll => of(q.query, q.args_read()),
            Text::Body => of(q.body, q.body_budget),
            Text::Marks => Text::Query.reads(q) + of(q.body, ARGS_READ),
            // a query is read up to four times: each parameter and all of it, and again
            Text::SqlQuery | Text::SqlQueryWs => 4 * Text::Query.reads(q),
            Text::All => Text::ArgsAll.reads(q) + Text::Body.reads(q),
            Text::Post | Text::SqlPost | Text::SqlPostWs if !q.posted() => 0,
            // all that is held of a query and a body: cut into its fields, and each read up to five times
            Text::SqlFields => 5 * (of(q.uri, LINE_READ) + q.query.map_or(0, <[u8]>::len) + if q.posted() { q.the_body().len() } else { 0 }),
            Text::Post | Text::SqlPost | Text::SqlPostWs => Text::All.reads(q),
        }
    }

    /// What making it costs, in the budget's units, with what it is made from: twice
    /// decoded, once lowercased.
    pub(crate) fn work(self, q: &Asked, texts: &Texts) -> usize {
        if texts.made(self) {
            return 0;
        }
        3 * self.reads(q) + self.from().iter().map(|t| t.work(q, texts)).sum::<usize>()
    }

    fn make(self, q: &Asked, texts: &Texts) -> Kept {
        let (path, query) = (q.uri.unwrap_or(b""), q.query.unwrap_or(b""));
        let line = |path: &[u8], query: &[u8]| {
            let all = [up_to(path, LINE_READ), b"?", up_to(query, LINE_READ)].concat();
            Kept::Own(lua_normalize(&all))
        };
        let ws = |of: Text| match one_space(texts.get(of, q)) {
            Some(v) => Kept::Own(v),
            None => Kept::Is(of),
        };
        match self {
            Text::Query => line(path, query),
            Text::QueryNoData => match data_uri_at(path) {
                Some(n) => line(&path[..n], query),
                None => Kept::Is(Text::Query),
            },
            Text::QueryPlus if !query.contains(&b'+') => Kept::Is(Text::Query),
            // what the rule on it looks for holds a space only next to one of these
            Text::QueryPlus if !texts.get(Text::Query, q).iter().any(|c| b";|".contains(c)) => {
                Kept::Is(Text::Query)
            }
            Text::QueryPlus => {
                let spaced = |c: &u8| if *c == b'+' { b' ' } else { *c };
                let query: Vec<u8> = up_to(query, LINE_READ).iter().map(spaced).collect();
                line(path, &query)
            }
            Text::Args => Kept::Own(lua_normalize(up_to(query, ARGS_READ))),
            Text::ArgsWide if query.len() <= ARGS_READ => Kept::Is(Text::Args),
            Text::ArgsWide => Kept::Own(lua_normalize(up_to(query, LINE_READ))),
            Text::ArgsAll if query.len() <= LINE_READ => Kept::Is(Text::ArgsWide),
            Text::ArgsAll => Kept::Own(lua_normalize(up_to(query, q.args_read()))),
            Text::Body => Kept::Own(match up_to(q.the_body(), q.body_budget) {
                // JSON by its type, or by how it opens
                b if b.contains(&b'\\') && (args::is_json(q) || json_doc(b)) => lua_normalize(&json_unescape_ascii(b)),
                b => lua_normalize(b),
            }),
            Text::All => Kept::Own([texts.get(Text::ArgsAll, q), b"&", texts.get(Text::Body, q)].concat()),
            Text::Post | Text::SqlPost | Text::SqlPostWs if !q.posted() => Kept::Own(Vec::new()),
            Text::Post => Kept::Is(Text::All),
            Text::Marks if q.the_body().is_empty() => Kept::Is(Text::Query),
            Text::Marks => {
                let mut v = [texts.get(Text::Query, q), b" ", up_to(q.the_body(), ARGS_READ)].concat();
                v.make_ascii_lowercase();
                Kept::Own(v)
            }
            Text::SqlQuery => match texts.get(Text::Query, q) {
                s if no_comment(s) => Kept::Is(Text::Query),
                s => Kept::Own(sql_query(s)),
            },
            Text::SqlPost => match texts.get(Text::Post, q) {
                s if no_comment(s) => Kept::Is(Text::Post),
                s => Kept::Own(remove_sql_comments(s)),
            },
            Text::SqlQueryWs => ws(Text::SqlQuery),
            Text::SqlPostWs => ws(Text::SqlPost),
            Text::SqlFields if !may_have_comment(q, texts) => Kept::Own(Vec::new()),
            Text::SqlFields => Kept::Own(sql_fields(q, texts)),
        }
    }
}

impl Texts {
    /// Whether it is there already: then it costs nothing.
    fn made(&self, t: Text) -> bool {
        self.made[t as usize].get().is_some()
    }

    pub(crate) fn get(&self, t: Text, q: &Asked) -> &[u8] {
        match self.made[t as usize].get_or_init(|| t.make(q, self)) {
            Kept::Own(v) => v,
            Kept::Is(t) => self.get(*t, q),
        }
    }

    /// The path in lowercase.
    pub(crate) fn path(&self, q: &Asked) -> &[u8] {
        self.path.get_or_init(|| q.uri.unwrap_or(b"").to_ascii_lowercase())
    }

    /// How PHP reads the body ([`crate::req`] pays for it once).
    pub(crate) fn posted(&self, q: &Asked) -> &Posted {
        self.posted.get_or_init(|| Posted::of(q))
    }

    /// Every argument ([`crate::args`]).
    pub(crate) fn args(&self, q: &Asked) -> &args::List {
        self.args.get_or_init(|| args::of(q, self.posted(q)))
    }

    pub(crate) fn cookies(&self, q: &Asked) -> &args::List {
        self.cookies.get_or_init(|| args::cookies(q.cookie.unwrap_or(b"")))
    }

    /// What either costs, once.
    pub(crate) fn args_work(&self, q: &Asked, cookies: bool) -> usize {
        match cookies {
            true if self.cookies.get().is_none() => args::cookie_work(q.cookie.unwrap_or(b"")),
            false if self.args.get().is_none() => args::work(q),
            _ => 0,
        }
    }

    pub(crate) fn has_posted(&self) -> bool {
        self.posted.get().is_some()
    }

    /// The fields several rules read.
    pub(crate) fn named(&self) -> Option<&[Named]> {
        self.named.get().map(|n| &n[..])
    }

    /// The call of Magento's web API it is ([`crate::magento`]).
    pub(crate) fn call(&self, make: impl FnOnce() -> Option<Call>) -> Option<&Call> {
        self.call.get_or_init(make).as_ref()
    }

    /// What the file it uploads is to rules 10039 to 10041.
    pub(crate) fn session(&self, make: impl FnOnce() -> Option<&'static str>) -> Option<&'static str> {
        *self.session.get_or_init(make)
    }

    pub(crate) fn keep_named(&self, named: Vec<Named>) -> &[Named] {
        self.named.get_or_init(|| named)
    }
}

/// Where what stands behind a `/*` and the number of an executable comment (`!`, `m!`,
/// MariaDB's) starts.
fn executable(inner: &[u8]) -> Option<&[u8]> {
    let s = inner.strip_prefix(b"m").or(inner.strip_prefix(b"M")).unwrap_or(inner);
    let s = s.strip_prefix(b"!")?;
    Some(&s[s.iter().take_while(|c| c.is_ascii_digit()).count()..])
}

/// `strip_sql_comment_part`: without `/* … */`, of an executable one what the server
/// runs, `glued` to what is around it or a space at both ends; then without each `--` and
/// the rest of its line, ` --` where that was the last.
fn sql_part(s: &[u8], glued: bool, out: &mut Vec<u8>) {
    let mut v: Vec<u8> = Vec::new();
    let mut s = s;
    if let Some(first) = find(s, b"/*", 0) {
        v.reserve(s.len());
        let (mut i, mut next) = (0, Some(first));
        while let Some(a) = next {
            v.extend(&s[i..a]);
            let Some(b) = find(s, b"*/", a + 2) else {
                i = a;
                break;
            };
            if let Some(run) = executable(&s[a + 2..b]).filter(|r| !r.is_empty()) {
                let pad: &[u8] = if glued { b"" } else { b" " };
                [pad, run, pad].iter().for_each(|p| v.extend(*p));
            }
            i = b + 2;
            next = find(s, b"/*", i);
        }
        v.extend(&s[i..]);
        s = &v;
    }
    while let Some(a) = find(s, b"--", 0) {
        out.extend(&s[..a]);
        let Some(n) = memchr::memchr(b'\n', &s[a + 2..]) else {
            out.extend(b" --");
            return;
        };
        out.push(b'\n');
        s = &s[a + 2 + n + 1..];
    }
    out.extend(s);
}

/// `strip_sql_query_reading`: each parameter alone, and behind a `&` all of them.
fn sql_reading(s: &[u8], glued: bool, out: &mut Vec<u8>) {
    if memchr::memchr2(b'&', b'?', s).is_some() {
        let mut from = 0;
        for i in memchr::memchr2_iter(b'&', b'?', s) {
            sql_part(&s[from..i], glued, out);
            out.push(s[i]);
            from = i + 1;
        }
        sql_part(&s[from..], glued, out);
        out.push(b'&');
    }
    sql_part(s, glued, out);
}

/// `strip_sql_comments_query`, of one with a comment in it.
fn sql_query(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 * s.len() + 8);
    sql_reading(s, false, &mut out);
    let runs = |i: usize| executable(&s[i + 2..]).is_some();
    if memchr::memmem::find_iter(s, b"/*").any(runs) {
        out.push(b'&');
        sql_reading(s, true, &mut out);
    }
    out
}

/// What a comment of SQL's opens with: also MySQL's `#`.
fn no_opener(s: &[u8]) -> bool {
    no_comment(s) && memchr::memchr(b'#', s).is_none()
}

/// Whether a comment of SQL's may stand in the path, the query or the body of a POST. Every multipart body has a `--`.
fn may_have_comment(q: &Asked, texts: &Texts) -> bool {
    let has = |sent: &[u8], t: Text| if plain(sent) { !no_opener(sent) } else { !no_opener(texts.get(t, q)) };
    let long = |s: &[u8], n: usize| s.len() > n;
    let (path, query) = (q.uri.unwrap_or(b""), q.query.unwrap_or(b""));
    has(up_to(path, LINE_READ), Text::Query)
        || has(up_to(query, LINE_READ), Text::Query)
        || q.posted() && (has(q.the_body(), Text::Body) || long(q.the_body(), q.body_budget) || long(query, LINE_READ))
}

/// The path, and each field's name and value alone, a `&` between them and each run of blanks one space, read as SQL with
/// comments may be ([`sql_alone`]); empty where none holds one. A value that is JSON gives its strings too, for programs send
/// one in a field, or in a string of another.
fn sql_fields(q: &Asked, texts: &Texts) -> Vec<u8> {
    fn put(v: &[u8], deep: usize, all: &mut Vec<Vec<u8>>) {
        all.push(lua_normalize(v));
        if deep > 0 && json_doc(v) {
            args::strings(v).iter().for_each(|s| put(s, deep - 1, all));
        }
    }
    let mut all = vec![lua_normalize(up_to(q.uri.unwrap_or(b""), LINE_READ))];
    let body = if q.posted() { q.the_body() } else { b"" };
    let query_read = if q.posted() { q.args_read() } else { LINE_READ };
    let posted = texts.posted(q);
    for f in posted.each(q) {
        if f.from == From::Query && f.at.start >= query_read {
            continue;
        }
        // (a name of a few bytes is only a name)
        if f.name.len() > 8 {
            all.push(lua_normalize(&f.name));
        }
        put(&f.value(), 2, &mut all);
    }
    if let Posted::Multipart(p) = posted {
        all.extend(p.parts.iter().filter_map(|p| p.filename.as_ref()).map(|n| lua_normalize(n)));
    }
    if args::is_json(q) || json_doc(body) {
        args::strings(body).iter().for_each(|s| put(s, 1, &mut all));
    } else if matches!(posted, Posted::Nothing) {
        // text, XML, or a type that says nothing: what a program may take for a field
        all.extend(lua_normalize(body).split(|c| b"&<".contains(c)).map(<[u8]>::to_vec));
    }
    if all.iter().all(|s| no_opener(s)) {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(all.iter().map(|s| s.len() + 1).sum());
    for s in &all {
        out.extend(s);
        out.push(b'&');
        let block = find(s, b"/*", 0).is_some();
        let how: &[As] = match (block, block && s.windows(3).any(|w| w == b"/*!" || w == b"/*m")) {
            (_, true) => &[As::Blank, As::Nothing, As::Skipped],
            (true, _) => &[As::Blank, As::Nothing],
            _ if find(s, b"--", 0).is_some() => &[As::Blank],
            _ => &[],
        };
        for how in how {
            sql_alone(s, *how, false, &mut out);
            out.push(b'&');
        }
        // (a colour has one too: only where a line goes on after it)
        if memchr::memchr(b'#', s).is_some_and(|a| s[a..].contains(&b'\n')) {
            sql_alone(s, As::Blank, true, &mut out);
            out.push(b'&');
        }
    }
    one_space(&out).unwrap_or(out)
}

/// What a `/* … */` is read as.
#[derive(Clone, Copy, PartialEq)]
enum As {
    /// a blank, but in front of a `(`; of an executable one its content is read on
    Blank,
    /// nothing, and an executable one's content with nothing around it
    Nothing,
    /// a blank, an executable one too: its number may be one that the server does not run
    Skipped,
}

/// One field without its comments. A `--` opens one only in front of a blank or at the end (`1--1` is a sum);
/// `hash`: a `#` does too.
fn sql_alone(s: &[u8], how: As, hash: bool, out: &mut Vec<u8>) {
    let blank = |out: &mut Vec<u8>| if how != As::Nothing { out.push(b' ') };
    let line = |a: usize| memchr::memchr(b'\n', &s[a..]).map_or(s.len(), |n| a + n);
    let (mut i, mut running) = (0, false);
    while let Some(n) = s[i..].iter().position(|c| matches!(c, b'/' | b'-' | b'*' | b'#')) {
        let a = i + n;
        out.extend(&s[i..a]);
        i = match s[a..] {
            [b'*', b'/', ..] if running => {
                running = false;
                blank(out);
                a + 2
            }
            [b'/', b'*', ref inner @ ..] => match executable(inner).filter(|_| how != As::Skipped) {
                Some(run) => {
                    running = true;
                    blank(out);
                    s.len() - run.len()
                }
                None => match find(s, b"*/", a + 2) {
                    Some(b) => {
                        if s.get(b + 2) != Some(&b'(') {
                            blank(out);
                        }
                        b + 2
                    }
                    // no other ends either
                    None => {
                        out.extend(&s[a..]);
                        return;
                    }
                },
            },
            [b'-', b'-'] => return,
            [b'-', b'-', c, ..] if c <= b' ' => line(a),
            [b'#', ..] if hash => line(a),
            _ => {
                out.push(s[a]);
                a + 1
            }
        };
    }
    out.extend(&s[i..]);
}

/// `strip_data_uri`: where a `data:` URI starts in a path: `data:`, a media type of 59
/// bytes at most, `,`.
fn data_uri_at(path: &[u8]) -> Option<usize> {
    let of = |c: &u8| c.is_ascii_alphanumeric() || b"-+./;= ".contains(c);
    let named = |s: &[u8]| {
        let n = s.iter().take(60).position(|c| *c == b',')?;
        s[..n].iter().all(of).then_some(())
    };
    let at = path.windows(5).enumerate().filter(|(_, w)| *w == b"data:");
    at.map(|(i, _)| i).find(|i| named(&path[i + 5..]).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sql_comments_of_a_query() {
        let of = |s: &str| String::from_utf8(sql_query(s.as_bytes())).unwrap();
        assert_eq!(of("/a--b"), "/a --");
        assert_eq!(of("/?a=1/**/x&b=2--c"), "/?a=1x&b=2 --&/?a=1x&b=2 --");
        assert_eq!(of("1--a\nb--"), "1\nb --");
        assert_eq!(of("1/*!50000union*/2"), "1 union 2&1union2");
        assert_eq!(of("a/*b&c*/d/*"), "a/*b&c*/d/*&ad/*");
        assert_eq!(one_space(b"a b"), None);
        assert_eq!(one_space(b"a+ \tb+").unwrap(), b"a b ");
        for (s, is) in [("a b+c", true), ("a  b", false), ("a\tb", false), ("a-b/c", true), ("a--", false), ("a\n", false), ("", true)] {
            assert_eq!(simple(s.as_bytes()), is, "{s:?}");
        }
    }

    #[test]
    fn a_field_alone() {
        let of = |s: &str, how, hash| {
            let mut out = Vec::new();
            sql_alone(s.as_bytes(), how, hash, &mut out);
            String::from_utf8(out).unwrap()
        };
        for (s, want) in [
            ("1--1 a", "1--1 a"), ("1-- a", "1"), ("1--\na", "1\na"), ("1--", "1"), ("a/**/b/*c*/d", "a b d"), ("a/**/(b", "a(b"),
            ("a/*b", "a/*b"), ("a/b-c*d#e", "a/b-c*d#e"), ("---- a", "--"), ("a/*!1b/*c*/d*/e", "a b d e"), ("a/*!b", "a b"), ("a*/b", "a*/b"), ("", ""),
        ] {
            assert_eq!(of(s, As::Blank, false), want, "{s:?}");
        }
        assert_eq!(of("a/*!50000b*/c/**/d", As::Nothing, false), "abcd");
        assert_eq!(of("a/*!50000b*/c", As::Skipped, false), "a c");
        assert_eq!(of("a#b\nc", As::Blank, true), "a\nc");
    }

    #[test]
    fn a_data_uri_in_a_path() {
        let at = |s: &str| data_uri_at(s.as_bytes());
        assert_eq!(at("/a/data:image/png;base64,AAAA"), Some(3));
        assert_eq!(at("/a/data:,x"), Some(3));
        assert_eq!(at("/a/data:b"), None);
        assert_eq!(at("/a/Data:text/html,x"), None);
        // a second one, behind one that is none
        assert_eq!(at("/data:<,data:text/html,x"), Some(8));
        // the `,` is the 64th byte from its `d` on, or one more
        assert_eq!(at(&format!("/data:{},", "a".repeat(59))), Some(1));
        assert_eq!(at(&format!("/data:{},", "a".repeat(60))), None);
    }
}
