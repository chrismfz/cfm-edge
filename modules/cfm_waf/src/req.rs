//! A request as the checks of whole requests read it: its values, its fields as PHP
//! registers them, what is made of them, each made once and paid for when it is read.

use std::borrow::Cow;
use std::ops::Range;

use crate::fields::{self, php_name, Field, From, Part, Parts, Posted, READS};
use crate::request::Asked;
use crate::rules::{first_header, trim_ows};
use crate::texts::{Text, Texts, ARGS_READ};
use crate::tf::lua_space;

/// How much of a body the caller reads when it does not say: CFM's `waf_body_max_len`.
const BODY_READ: usize = 32768;

pub(crate) fn has(s: &[u8], n: &str) -> bool {
    memchr::memmem::find(s, n.as_bytes()).is_some()
}

/// The fields several rules read, by their lowercase names: CFM's `PHP_FIELDS_WANT`.
/// (`ACTION` is another field to PHP. That reads more, not less.)
const NAMES: [&str; 28] = [
    "pagename",
    "action",
    "string_ids",
    "trp-edit-translation",
    "user_login",
    "wc_reset_password",
    "woocommerce-lost-password-nonce",
    "changeit",
    "changeit2",
    "rest_route",
    "_method",
    "option_page",
    "tab",
    "results",
    "callback",
    "services",
    "customizer",
    "customizer_session",
    "p",
    "option",
    "route",
    "_format",
    "pwd",
    "pass",
    "passwd",
    "password",
    "login",
    "pma_password",
];

/// One of them, where it stands.
pub(crate) struct Named {
    name: u8,
    from: From,
    at: Range<usize>,
}

pub struct Req<'r, 'a> {
    pub q: &'a Asked<'a>,
    pub(crate) texts: &'r Texts,
    /// Whether so much work can be paid for. Where it cannot, what costs it is empty, and
    /// the rule is not reported ([`crate::rules`]).
    pub pay: &'r dyn Fn(usize) -> bool,
}

impl<'r, 'a> Req<'r, 'a> {
    pub fn pay(&self, n: usize) -> bool {
        (self.pay)(n)
    }

    pub fn sent_path(&self) -> &'a [u8] {
        self.q.uri.unwrap_or(b"")
    }

    /// The path in lowercase.
    pub fn path(&self) -> &'r [u8] {
        self.texts.path(self.q)
    }

    pub fn query(&self) -> &'a [u8] {
        self.q.query.unwrap_or(b"")
    }

    pub fn body(&self) -> &'a [u8] {
        self.q.body.unwrap_or(b"")
    }

    pub fn cookie(&self) -> &'a [u8] {
        self.q.cookie.unwrap_or(b"")
    }

    pub fn is_post(&self) -> bool {
        self.q.method.eq_ignore_ascii_case(b"post")
    }

    /// CFM's `body_inspect_ok`.
    pub fn posted_body(&self) -> bool {
        self.is_post() && !self.body().is_empty()
    }

    /// The first line of that name with something in it, as CFM reads most headers.
    pub fn header(&self, name: &str) -> &'a [u8] {
        first_header(self.q.headers, name.as_bytes())
    }

    /// Whether there is a line of that name, an empty one too.
    pub fn sent(&self, name: &str) -> bool {
        self.q.headers.iter().any(|h| h.0.eq_ignore_ascii_case(name.as_bytes()))
    }

    /// `header_variants`: every way a header sent more than once can reach PHP: `first`
    /// (as nginx joins it), each line, and the lines as Apache joins them.
    pub fn lines(&self, name: &str, first: Option<&'a [u8]>) -> Vec<Cow<'a, [u8]>> {
        let named = self.q.headers.iter().filter(|h| h.0.eq_ignore_ascii_case(name.as_bytes()));
        let lines: Vec<&'a [u8]> = named.map(|h| trim_ows(h.1)).collect();
        let joined = (lines.len() > 1).then(|| Cow::Owned(lines.join(&b", "[..])));
        let first = first.filter(|v| !v.is_empty());
        let one = lines.len() == 1 && first == Some(lines[0]);
        let each = lines.into_iter().filter(|_| !one);
        first.into_iter().chain(each).map(Cow::Borrowed).chain(joined).collect()
    }

    /// WordPress's login cookie, by its name anywhere in the header, as CFM looks for it.
    pub fn logged_in(&self) -> bool {
        has(&self.cookie().to_ascii_lowercase(), "wordpress_logged_in_")
    }

    /// The first [`ARGS_READ`] bytes of the query and of the body, in lowercase.
    pub fn heads(&self) -> (Vec<u8>, Vec<u8>) {
        let low = |s: &[u8]| s[..s.len().min(ARGS_READ)].to_ascii_lowercase();
        (low(self.query()), low(self.body()))
    }

    pub(crate) fn text(&self, t: Text) -> &'r [u8] {
        match self.pay(t.work(self.q, self.texts)) {
            true => self.texts.get(t, self.q),
            false => b"",
        }
    }

    /// CFM's `get_norm_ab`.
    pub fn all(&self) -> &'r [u8] {
        self.text(Text::All)
    }

    /// Whether [`Self::all`] holds all of the query and of the body.
    pub fn whole(&self) -> bool {
        self.query().len().max(self.body().len()) <= self.q.body_budget
    }

    /// The media type PHP reads the body by, in lowercase.
    pub fn media(&self) -> Vec<u8> {
        fields::media(&fields::content_type(self.q.headers))
    }

    pub fn multipart(&self) -> bool {
        self.posted_body() && self.media() == b"multipart/form-data"
    }

    /// `field_gate_open`: whether the request may have a field of this name (`value`: with
    /// this in its value).
    pub fn may_have(&self, word: &str, value: bool) -> bool {
        !self.whole() || !value && self.multipart() || has(self.all(), word)
    }

    /// The body of an upload, as CFM's rules on uploaded files know one: by the first line
    /// of the Content-Type.
    pub fn upload(&self) -> Option<&'a [u8]> {
        let of_parts = || has(&self.header("content-type").to_ascii_lowercase(), "multipart/form-data");
        (self.posted_body() && of_parts()).then(|| self.body())
    }

    /// The parts of a multipart body.
    pub fn parts(&self) -> Option<&'r Parts> {
        match self.posted() {
            Posted::Multipart(p) => Some(p),
            _ => None,
        }
    }

    /// The parts of an [`Self::upload`], where PHP reads a body of its type as none too.
    pub fn sent_as_parts(&self) -> Cow<'r, [Part]> {
        if let Some(p) = self.parts() {
            return Cow::Borrowed(&p.parts);
        }
        match self.upload() {
            Some(b) if !self.multipart() && self.pay(READS * b.len()) => {
                Cow::Owned(fields::parts(b, &fields::content_type(self.q.headers)).parts)
            }
            _ => Cow::Borrowed(&[]),
        }
    }

    pub fn posted(&self) -> &'r Posted {
        const NONE: &Posted = &Posted::Nothing;
        if self.texts.has_posted() {
            return self.texts.posted(self.q);
        }
        let cost = if self.multipart() { READS * self.body().len() } else { 0 };
        match self.pay(cost) {
            true => self.texts.posted(self.q),
            false => NONE,
        }
    }

    /// Every field PHP registers, in the order they were sent.
    pub fn each(&self, mut f: impl FnMut(Field<'_>)) {
        let posted = self.posted();
        if self.pay(4 * (self.query().len() + self.body().len())) {
            posted.each(self.q).for_each(&mut f);
        }
    }

    /// The same of the query alone.
    pub fn each_of(&self, from: From, mut f: impl FnMut(Field<'_>)) {
        if from == From::Query && !self.pay(4 * self.query().len()) {
            return;
        }
        let q = Asked { body: None, ..*self.q };
        match from {
            From::Query => Posted::Nothing.each(&q).for_each(f),
            From::Body => self.each(|x| if x.from == From::Body { f(x) }),
        }
    }

    /// Every value of one of [`NAMES`].
    pub fn field(&self, name: &str) -> impl Iterator<Item = (From, Cow<'a, [u8]>)> + use<'r, 'a> {
        let named: &'r [Named] = self.texts.named().unwrap_or_else(|| {
            let mut all = Vec::new();
            self.each(|f| {
                let mut name = php_name(&f.name);
                if name.iter().any(u8::is_ascii_uppercase) {
                    name.to_mut().make_ascii_lowercase();
                }
                if let Some(n) = NAMES.iter().position(|n| n.as_bytes() == &*name) {
                    all.push(Named { name: n as u8, from: f.from, at: f.at.clone() });
                }
            });
            self.texts.keep_named(all)
        });
        let n = NAMES.iter().position(|n| *n == name).map_or(u8::MAX, |n| n as u8);
        debug_assert!(n != u8::MAX, "{name}");
        let form = !matches!(self.posted(), Posted::Multipart(_));
        let (query, body) = (self.query(), self.body());
        named.iter().filter(move |f| f.name == n).map(move |f| {
            let v = if f.from == From::Query { &query[f.at.clone()] } else { &body[f.at.clone()] };
            (f.from, if form || f.from == From::Query { crate::form::decode(v) } else { Cow::Borrowed(v) })
        })
    }

    /// `tonumber` of a Content-Length: nginx takes no other than digits.
    pub fn length(&self) -> Option<u64> {
        let v = self.header("content-length");
        let v = &v[v.iter().take_while(|&&c| lua_space(c)).count()..];
        let v = &v[..v.len() - v.iter().rev().take_while(|&&c| lua_space(c)).count()];
        let digits = !v.is_empty() && v.iter().all(u8::is_ascii_digit);
        digits.then(|| v.iter().fold(0u64, |n, c| n.saturating_mul(10).saturating_add(u64::from(c - b'0'))))
    }

    /// How much of a body the caller reads.
    pub fn body_read(&self) -> usize {
        match self.q.body_read {
            0 => BODY_READ,
            n => n,
        }
    }

    /// `body_was_cut`: the caller did not have all of the body.
    pub fn body_cut(&self) -> bool {
        let n = self.body().len();
        n >= self.body_read()
            || self.length().unwrap_or(0) > n as u64
            || n == 0 && !self.sent("content-length")
    }
}
