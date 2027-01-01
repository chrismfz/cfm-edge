//! A rule on a request that is not asked, because the request lacks something the rule
//! cannot match without, could have said nothing: random rules of every operator, transform
//! and check, on random requests made of the bytes they look for, asked with and without
//! that look (`src/gate.rs`).

use cfm_waf::{request::BUDGET, Asked, RuleSet};

const SMALL: [&str; 40] = [
    "a", "B", "b", "A", "é", "É", "\0", "\x7f", "-", "=", ":", "[", "1", "0", "9", ".", "/", "\\", "~", "?",
    "#", ",", " ", "\t", "\x0b", "\x0c", "\"", "'", "%", "&", "+", "(", ")", "{", "$", "<", ">", ";", "@", "_",
];
const WORDS: [&str; 68] = [
    "%2e", "%2E", "%252e", "..", "/../", "/..", "/1.2.3.4", "1.2.3.4", "::1", "[::1]:80", "chrome/120", "Chrome/80",
    "firefox/99", "boundary=", "boundary", "php2shell", "poc", "nphp618", "charset=", "charset=\"x\"", "charset", "utf-7",
    "utf-8", "() {", "()", "%28%29", "<?php", "<?=", "<?", " echo ", "<script language=php>", "<title>c99", " include $x",
    " require $y", "$_get", "eval(", "EVAL(", "system(", "base64_decode(", "gzinflate(", "str_rot13(", "chr(", "\\x41\\x41",
    "new function(", "preg_replace", "a^b", "filename", "filename=\"a.php\"", "\r\n", "PK\x03\x04", "call_user_func(",
    "$p[1].$p[2].$p[3]", "curl", "CURL/7", "sqlmap", "python", "1,2,3,4,5,6,7,8,9", "basic ", "GET", "post", "file.php",
    ".php", ".htaccess", "application/json", "5", "chunked, x", "chunked", "/api",
];
const NAMES: [&str; 12] = [
    "X-A", "x-b", "Host", "Content-Type", "User-Agent", "Range", "Content-Length", "Transfer-Encoding", "Authorization",
    "Referer", "Cookie", "X_A",
];
const CUT: [&str; 5] = ["php", "lowercase", "cut_query", "basename", "trim_tilde"];
const TFS: [&str; 11] = [
    "lua_normalize", "lua_base64", "json_unescape_ascii", "json_doc_unescape_ascii", "plus_to_space", "remove_sql_comments",
    "html_entity", "remove_nulls", "compress_ws", "cmdline", "escape_seq",
];
const RX: [&str; 14] = [
    r"(?i)a+[/.]|php", r"^/api", r"(?:a|b)=1$", r"(?i)Sqlmap|curl", r"(?:^|[^a-z])on(?:load|error)\s*=", r"\.php$|\.\./",
    r"^(?:file|a)\.(?:php|1)$", r"(?i)^basic +|boundary", r"[0-9]+\.[0-9]+", r"(?:php2shell|nphp[0-9]+)", r"\bphp\b",
    r"^(?:(?:file|curl)\.php|chrome/[89])(?:\.[cm]?1)?$", r"(?:utf|UTF)-[78]", r"(?s:.)*\.htaccess",
];
const CHECKS: [&str; 19] = [
    "php_file_start", "php_short_echo", "php_opener_loose", "php_short_tag", "php_short_tag_code", "php_char_pool",
    "php_decode_chain", "php_webshell_score", "obfuscation_score", "php_numeric_xor",
    "upload_filename", "multipart_filenames", "zip_php_entry", "ip_host", "ua_fetch_metadata", "long_path_segment",
    "raw_path_dotdot", "content_type_anomaly", "php2shell_boundary",
];
/// Those of a text made of the path and the query.
const QUERY: [&str; 26] = [
    "cmd_param", "path_no_data_uri", "cmd_payload_semi", "cmd_payload_pipe_wget", "cmd_payload_pipe_curl", "cmd_payload_pipe_bash",
    "cmd_payload_pipe_sh", "cmd_payload_backtick", "debug_toggles", "php_code_args", "oast_host", "lfi_abs", "ip_host",
    "string_tautology", "number_tautology", "union_operand", "superglobal_key", "lookup_strong", "lookup_weak", "dword_address",
    "tunnel_host", "ssrf_address", "xss_body", "shell_write", "request_line", "query_shell_redirect",
];
/// Those of the body, or of the query as it was sent.
const BODY: [&str; 7] = [
    "b64_injection", "xxe", "java_text", "java_body", "control_query", "control_body", "request_line",
];
const TEXTS: [&str; 15] = [
    "scan_query", "scan_query_nodata", "scan_query_plus", "scan_args", "scan_args_wide", "scan_args_all", "scan_body", "scan_all",
    "scan_post", "scan_marks", "sql_query", "sql_query_ws", "sql_post", "sql_post_ws", "sql_fields",
];
/// What stands around their strings.
const NEAR: [&str; 86] = [
    "%25", "%2527", "%27", "%3b", "%253B", "%7c", "%60", "%", "+", "+", " ", "&", "=", "a=", "?", ";wget", ";sh ", "|sh+", "|curl", "`id`", "cmd=",
    "exec=", "system=", ";ls", "debug=1", "trace=true", "xdebug_session_start=1", "=/etc/passwd", "\\windows\\win.ini", "bxss.me", "data:", "data:a/b,",
    "fopen(", "<?php", "$_get", "$a=1", "var_dump(md5(31337", "'sys'.'tem'", "require 'a'", "${",
    "' or 'a'='a", "and 123=123", "union select null", "_get[", "globals=", "${jndi:", "${env:", "%24%7bjndi:", "://2130706433", "http://2130706433", "tel://2102345678", "https://0x7f000001 ", "bxss.me/", "<b onload=1", "\"onload=",
    "<script>", ";wget a.php", "touch -t 1", "|tee a.inc", "get / http/1.1", "=PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==", "<!ENTITY a SYSTEM 'x'", "rO0AB",
    "ACED0005", "\x01", "\x1e", "\u{c0}", "%c0%af", "%0d%0aset-cookie:", "\r\nlocation:", "/**/", "/*", "*/", "\\u003c", "{\"",
    "p=customizer", "%70=customizer", "customizer=eyJ4Ijp7ImRpcmVjdGl2ZXMiOlt7Im5hbWUiOiJjYWxsIn1dfX0", "&customizer_session=a_0_b", "c%75stomizer", "option=com_ajax",
    "2>&1", "2>+/dev/null", "=eyJhIjoiUEQ5d2FIQWdaWFpoYkNna1gxQlBVMVJiTVYwcE93PT0ifQ", "\"O3dnZXQgLU8gYS5waHAgaHR0cDovL2EuZ3IveA==\"",
    "%%%%%%%%%%%%%%%%%%%%%%%%=eyJhIjoiUEQ5d2FIQWdaWFpoYkNna1gxQlBVMVJiTVYwcE93PT0ifQ",
];
const OF_ALL: [&str; 34] = ["bad_ua_score", "shellshock_header", "smuggling_lengths", "header_flood", "oversized_auth",
    "lookup_header_strong", "lookup_header_weak", "crlf",
    "php_object", "php_object_login", "plugin_dropper", "litespeed_cookie", "revslider", "w3tc_comment", "post_smtp",
    "fusion_builder", "kirki_password", "gf_uploader", "batch_route", "batch_oversize", "gravity_smtp", "pys_cookie", "pys_session",
    "pagename_traversal", "reset_preview", "reset_preview_login", "translation_ids", "fabrik_eval", "drupal_render", "rocket_beacon",
    "joomla_public", "b64_nested", "yootheme_customizer", "other_method",
];

fn quoted(s: &str) -> String {
    let one = |c: char| match c {
        '"' | '\\' => format!("\\{c}"),
        c if c < ' ' => format!("\\u{:04x}", c as u32),
        c => c.into(),
    };
    format!("\"{}\"", s.chars().map(one).collect::<String>())
}

struct Made {
    rng: u64,
    /// the strings of the file at hand
    of: Vec<String>,
    /// more headers, methods and lists than the look has room for
    many: bool,
}

impl Made {
    fn below(&mut self, n: usize) -> usize {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        (self.rng >> 20) as usize % n
    }
    fn one<'a>(&mut self, l: &[&'a str]) -> &'a str {
        l[self.below(l.len())]
    }
    fn part(&mut self) -> &'static str {
        if self.below(4) == 0 { self.one(&WORDS) } else { self.one(&SMALL) }
    }
    fn strings(&mut self) -> String {
        let n = if self.below(12) == 0 { 30 } else { 1 + self.below(4) };
        let mut out = Vec::new();
        for _ in 0..n {
            let s: String = (0..1 + self.below(3)).map(|_| self.part()).collect();
            out.push(quoted(&s));
            self.of.push(s);
        }
        format!("[{}]", out.join(","))
    }
    fn name(&mut self) -> String {
        if self.many && self.below(2) == 0 {
            return format!("H-{}", self.below(150));
        }
        let n = self.one(&NAMES);
        [n.to_lowercase(), n.to_uppercase(), n.into()][self.below(3)].clone()
    }
    fn target(&mut self) -> String {
        match self.below(12) {
            0 | 1 => r#"{"t": "uri"}"#.into(),
            n @ 2..=7 => format!(r#"{{"t": "{}"}}"#, ["raw_uri", "query", "host", "cookie", "method", "content_type"][n - 2]),
            _ => format!(r#"{{"t": "header", "key": "{}"}}"#, self.name()),
        }
    }
    /// A condition on the arguments, or on the cookies.
    fn args(&mut self) -> String {
        const KEYS: [&str; 9] = ["a", "a-b", "ab", "a[b]", "exec", "re:^a", r"re:^(?:cmd|exec)\\[[^\\]]*\\]$", "re:b", "0[a]"];
        let t = self.one(&["args", "args", "args_get", "args_post", "cookies"]);
        let mut whr = format!(r#""t": "{t}""#);
        for k in ["key", "not"] {
            if self.below(if k == "key" { 2 } else { 6 }) == 0 {
                whr += &format!(r#", "{k}": ["{}", "{}"]"#, self.one(&KEYS), self.one(&KEYS));
            }
        }
        if self.below(5) == 0 {
            whr += r#", "part": "name""#;
        }
        let tf = ["", r#""tf": ["lowercase"], "#, r#""tf": ["cut_query"], "#, r#""tf": ["lua_normalize"], "#][self.below(4)];
        let not = if self.below(6) == 0 { r#", "negate": true"# } else { "" };
        let op = match self.below(8) {
            n @ 0..=4 => format!(r#""op": "{}", "v": {}"#, ["pm", "pm_all", "prefix", "eq", "suffix"][n], self.strings()),
            5 | 6 => format!(r#""op": "rx", "v": {}"#, quoted(self.one(&RX))),
            _ => format!(r#""op": "check", "v": "{}""#, self.one(&["ip_host", "string_tautology", "lfi_abs", "union_operand"])),
        };
        format!(r#""where": [{{{whr}}}], {tf}"match": [{{{op}{not}}}]"#)
    }
    /// A body or a cookie in which the strings at hand are the values.
    fn sent(&mut self, cookie: bool) -> Vec<u8> {
        const KEYS: [&str; 10] = ["a", "a-b", "ab", "a[b]", "exec", "cmd[x]", "%61", "a%5Bb%5d", "x", " a"];
        let json = !cookie && self.below(2) == 0;
        let mut out = if json { b"{".to_vec() } else { Vec::new() };
        for _ in 0..1 + self.below(3) {
            let (k, v) = (self.one(&KEYS), self.value());
            let how = self.below(3);
            let one = |c: &u8| match (json, how) {
                (true, 0) => format!("\\u{c:04x}").into_bytes(),
                (true, _) if b"\"\\".contains(c) => vec![b'\\', *c],
                (true, 1) if *c == b'/' => b"\\/".to_vec(),
                (false, 0) => format!("%{c:02x}").into_bytes(),
                (false, 1) if *c == b' ' && !cookie => b"+".to_vec(),
                (false, 1) if b"&;=%+ \0".contains(c) => format!("%{c:02X}").into_bytes(),
                _ => vec![*c],
            };
            let v: Vec<u8> = v.iter().flat_map(one).collect();
            let around: [&[u8]; 3] = if json { [b"\"", b"\": \"", b"\","] } else { [b"", b"=", if cookie { b"; " } else { b"&" }] };
            out.extend([around[0], k.as_bytes(), around[1], &v, around[2]].concat());
        }
        out
    }
    /// A condition on a text, or on the query or the body as it was sent.
    fn text(&mut self) -> String {
        let not = if self.below(6) == 0 { r#", "negate": true"# } else { "" };
        let body = self.below(4) == 0;
        let op = match self.below(10) {
            0 | 1 => format!(r#""op": "pm", "v": {}"#, self.strings()),
            n @ 2..=4 => format!(r#""op": "{}", "v": {}"#, ["pm_all", "prefix", "eq"][n - 2], self.strings()),
            5 => format!(r#""op": "rx", "v": {}"#, quoted(self.one(&RX))),
            _ => {
                let c = if body { self.one(&BODY) } else { self.one(&QUERY) };
                let lists = match c {
                    "cmd_param" => r#", "lists": {"commands": ["rm", "ls"], "elfinder": ["rm"]}"#,
                    "oast_host" => r#", "lists": {"hosts": ["bxss.me", "a"]}"#,
                    "tunnel_host" => r#", "lists": {"hosts": {"B_A": ["bxss.me/", "a"], "B_B": ["xss.me"]}}"#,
                    "ssrf_address" => r#", "lists": {"schemes": {"SSRF_FILE": ["file://"], "SSRF_FTP": ["ftp://", "a"]}}"#,
                    "b64_injection" => r#", "lists": {"markers": {"M_A": ["<script"], "M_B": ["a", "eval("]}}"#,
                    "xss_body" => r#", "lists": {"handlers": ["onload", "onerror"]}"#,
                    _ => "",
                };
                format!(r#""op": "check", "v": "{c}"{lists}"#)
            }
        };
        let (at, tf) = match self.below(4) {
            _ if body => (["body", "query", "scan_args"][self.below(3)], ""),
            0 => ("query", ["", r#""tf": ["lowercase"], "#, r#""tf": ["cut_query"], "#, r#""tf": ["lua_normalize"], "#][self.below(4)]),
            _ => (self.one(&TEXTS), ""),
        };
        format!(r#""where": [{{"t": "{at}"}}], {tf}"match": [{{{op}{not}}}]"#)
    }
    fn check(&mut self, l: &[&str], not: &str) -> String {
        let c = self.one(l);
        let lists = match c {
            "content_type_anomaly" => r#", "lists": {"charset": ["utf-8", "us-ascii"]}"#,
            "bad_ua_score" => r#", "lists": {"library": {"CURL": ["curl", "python"], "SQ": ["sqlmap"]}, "machine": ["/api"], "secret": {"HT": [".htaccess"]}}"#,
            _ => "",
        };
        format!(r#"{{"op": "check", "v": "{c}"{lists}{not}}}"#)
    }
    fn op(&mut self, header: bool, tags: bool) -> String {
        let not = if self.below(6) == 0 { r#", "negate": true"# } else { "" };
        let op = match self.below(if header { 13 } else { 12 }) {
            0 if tags && not.is_empty() => format!(r#""pm", "v": {{"T_A": {}, "T_B": {}}}"#, self.strings(), self.strings()),
            0 | 1 => format!(r#""pm", "v": {}"#, self.strings()),
            n @ 2..=5 => format!(r#""{}", "v": {}"#, ["pm_all", "eq", "prefix", "suffix"][n - 2], self.strings()),
            6 => format!(r#""rx", "v": {}"#, quoted(self.one(&RX))),
            7 => format!(r#""{}""#, self.one(&["validate_utf8", "validate_urlenc"])),
            8 => r#""byte_range", "v": "32-126""#.into(),
            12 => format!(r#""lines", "v": {}"#, 1 + self.below(3)),
            _ => return self.check(&CHECKS, not),
        };
        format!(r#"{{"op": {op}{not}}}"#)
    }
    fn cond(&mut self, tags: bool) -> String {
        if self.below(4) == 0 {
            return if self.below(3) == 0 { self.args() } else { self.text() };
        }
        if self.below(8) == 0 {
            let not = if self.below(5) == 0 { r#", "negate": true"# } else { "" };
            return format!(r#""where": [{{"t": "request"}}], "match": [{}]"#, self.check(&OF_ALL, not));
        }
        let at: Vec<String> = (0..if self.below(5) == 0 { 2 } else { 1 }).map(|_| self.target()).collect();
        let any = self.below(3) == 0;
        let tf: Vec<String> = (0..self.below(4)).map(|_| {
            let t = if any && self.below(2) == 0 { self.one(&TFS) } else { self.one(&CUT) };
            quoted(t)
        }).collect();
        let header = at.iter().all(|t| t.contains("header"));
        let ops: Vec<String> = (0..1 + usize::from(self.below(3) == 0)).map(|i| self.op(header, tags && i == 0)).collect();
        let multi = if self.below(4) == 0 && !ops.concat().contains("negate") { r#""multi": true, "# } else { "" };
        // a `\b` where the head ends is not answered: the byte behind it would say
        let head = if self.below(6) == 0 && !ops.concat().contains(r"\\b") { format!(r#""head": {}, "#, 1 + self.below(20)) } else { String::new() };
        format!(r#""where": [{}], "tf": [{}], {multi}{head}"match": [{}]"#, at.join(","), tf.join(","), ops.join(","))
    }
    fn when(&mut self) -> String {
        let mut of = Vec::new();
        for i in 0..4 {
            if self.below(8) != 0 {
                continue;
            }
            of.push(match i {
                0 if self.many => format!(r#""method": ["M{}", "GET"]"#, self.below(120)),
                0 => r#""method": ["GET", "post"]"#.into(),
                1 => format!(r#""header_absent": ["{}"]"#, self.name()),
                2 => format!(r#""header_present": ["{}"]"#, self.name()),
                _ => r#""ct": ["", "php", "json"]"#.into(),
            });
        }
        if of.is_empty() { String::new() } else { format!(r#""when": {{{}}}, "#, of.join(",")) }
    }
    fn rule(&mut self, id: usize) -> String {
        let n = if self.below(10) == 0 { 16 } else { 1 + self.below(3) };
        let legs: Vec<String> = (0..n).map(|_| format!("{{{}{}}}", self.when(), self.cond(true))).collect();
        let all = if self.below(4) == 0 { format!(r#", "all_of": [{{{}}}]"#, self.cond(false)) } else { String::new() };
        format!(r#"{{"id": {id}, "tag": "T", "phase": "request", {}"legs": [{}]{all}}}"#, self.when(), legs.join(","))
    }
    fn value(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.below(4) == 0 {
            // near what the checks of a query look for, and past where they read now and then
            for _ in 0..1 + self.below(5) {
                out.extend(self.one(&NEAR).bytes());
            }
            if self.below(6) == 0 {
                let n = [500, 2036, 8180][self.below(3)] + self.below(20);
                let at = self.below(out.len() + 1);
                out.splice(at..at, vec![b"yA&%"[self.below(4)]; n]);
            }
            return out;
        }
        for _ in 0..self.below(6) {
            match self.below(12) {
                0..=4 => {
                    let i = self.below(self.of.len().max(1));
                    let mut s = self.of.get(i).cloned().unwrap_or_default().into_bytes();
                    if self.below(4) == 0 {
                        s.make_ascii_uppercase();
                    }
                    if self.below(8) == 0 {
                        s.pop();
                    }
                    out.extend(s);
                }
                5 | 6 => out.extend(self.one(&WORDS).bytes()),
                7 => out.push(self.below(256) as u8),
                8 if self.below(10) == 0 => out.extend(vec![b'a'; 100 + self.below(900)]),
                _ => out.extend(self.one(&SMALL).bytes()),
            }
        }
        out
    }
}

fn same(s: &RuleSet, q: &Asked, file: &[String]) -> usize {
    let (a, each) = (s.ask(q), s.ask_each(q, BUDGET));
    assert!(a.unread.is_empty() && each.unread.is_empty() && a.faults.is_empty() && each.faults.is_empty(), "{:?} {:?} {q:?}", a.unread, each.unread);
    for h in &each.hits {
        assert!(a.hits.contains(h), "{}\n{q:?}\n{h:?}", file[h.id as usize - 1]);
    }
    assert_eq!(a.hits.len(), each.hits.len());
    each.hits.len()
}

fn random(many: bool, files: usize) {
    let mut m = Made { rng: 20261226, of: Vec::new(), many };
    let (mut rules, mut hits, mut asked) = (0, 0, 0);
    for _ in 0..files {
        m.of.clear();
        let file: Vec<String> = (1..=if many { 300 } else { 12 }).map(|id| m.rule(id)).collect();
        let s = RuleSet::load(format!(r#"{{"version": 1, "rules": [{}]}}"#, file.join(",")).as_bytes());
        assert!(s.error.is_none(), "{}", s.summary());
        rules += s.request.len();
        for _ in 0..40 {
            let heads: Vec<(String, Vec<u8>)> = (0..m.below(8)).map(|_| (m.name(), m.value())).collect();
            let mut heads = heads;
            let mut v: Vec<Option<Vec<u8>>> = (0..6).map(|_| (m.below(6) != 0).then(|| m.value())).collect();
            if m.below(3) == 0 {
                (v[4], v[5]) = (Some(m.sent(true)), Some(m.sent(false)));
                let ct = ["application/json", "application/x-www-form-urlencoded", "text/plain"][m.below(3)];
                heads.insert(0, ("Content-Type".into(), ct.into()));
            }
            let headers: Vec<(&[u8], &[u8])> = heads.iter().map(|(k, v)| (k.as_bytes(), &v[..])).collect();
            let method = if many { format!("M{}", m.below(120)) } else { m.one(&["GET", "post", "POST", "", "get", "PUT"]).into() };
            let q = Asked {
                method: method.as_bytes(),
                uri: v[0].as_deref(),
                raw_uri: v[1].as_deref(),
                query: v[2].as_deref(),
                host: v[3].as_deref(),
                cookie: v[4].as_deref(),
                body: v[5].as_deref(),
                body_budget: [16, 2048, 8192][m.below(3)],
                body_deferred: m.below(8) == 0,
                body_unread: m.below(8) == 0,
                headers: &headers,
                ..Asked::default()
            };
            hits += same(&s, &q, &file);
            asked += s.request.len();
        }
    }
    eprintln!("many={many}: {rules} rules, {hits} hits of {asked}");
    assert!(rules > 9_000 && hits > asked / 50 && hits < asked / 2, "{rules} rules, {hits} hits of {asked}");
}

#[test]
fn what_is_not_asked_says_nothing() {
    random(false, 3000);
}

#[test]
fn nor_with_more_than_there_is_room_for() {
    random(true, 60);
}

/// What a check reads is not always what stands in the request: the end of a path, or two
/// lines as one.
#[test]
fn what_a_check_reads() {
    let ask = |at: &str, tf: &str, check: &str, headers: &[(&str, &str)]| {
        let rule = format!(r#"{{"id": 1, "tag": "T", "phase": "request", "where": [{at}], "tf": [{tf}], "match": [{{"op": "check", "v": "{check}"}}]}}"#);
        let s = RuleSet::load(format!(r#"{{"version": 1, "rules": [{rule}]}}"#).as_bytes());
        assert_eq!(s.request.len(), 1, "{}", s.summary());
        let headers: Vec<(&[u8], &[u8])> = headers.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())).collect();
        same(&s, &Asked { uri: Some(b"/a/1.2.3.4"), headers: &headers, ..Asked::default() }, &[rule])
    };
    assert_eq!(ask(r#"{"t": "uri"}"#, r#""basename""#, "ip_host", &[]), 1);
    assert_eq!(ask(r#"{"t": "uri"}"#, "", "ip_host", &[]), 0);
    let half = "a".repeat(500);
    let two = [("Content-Type", &half[..]), ("content-type", &half)];
    assert_eq!(ask(r#"{"t": "content_type"}"#, "", "long_path_segment", &two), 1);
    assert_eq!(ask(r#"{"t": "content_type"}"#, "", "long_path_segment", &two[..1]), 0);
}

/// Two of the texts of a query hold what the longest one does not: one that is cut in the
/// middle of a `%XX`, and a path without its `data:` URI next to the query. And a query
/// that a transform changed is not the one that was looked through.
#[test]
fn what_a_text_holds() {
    let ask = |at: &str, tf: &str, op: &str, uri: &str, query: &str| {
        let rule = format!(r#"{{"id": 1, "tag": "T", "phase": "request", "where": [{{"t": "{at}"}}], {tf}"match": [{{{op}}}]}}"#);
        let s = RuleSet::load(format!(r#"{{"version": 1, "rules": [{rule}]}}"#).as_bytes());
        assert_eq!(s.request.len(), 1, "{}", s.summary());
        same(&s, &Asked { uri: Some(uri.as_bytes()), query: Some(query.as_bytes()), ..Asked::default() }, &[rule])
    };
    let cut = "a".repeat(2046) + "%25";
    assert_eq!(ask("scan_args", "", r#""op": "pm", "v": "a%2""#, "/", &cut), 1);
    assert_eq!(ask("scan_args_wide", "", r#""op": "pm", "v": "a%2""#, "/", &cut), 0);
    let joined = r#""op": "pm", "v": "q?z""#;
    assert_eq!(ask("scan_query_nodata", "", joined, "/xqdata:a/b,c", "z"), 1);
    assert_eq!(ask("scan_query", "", joined, "/xqdata:a/b,c", "z"), 0);
    let php = r#""op": "check", "v": "php_code_args""#;
    let code = r"a=<?php \u0066\u006f\u0070\u0065\u006e(1)";
    assert_eq!(ask("query", r#""tf": ["json_unescape_ascii"], "#, php, "/", code), 1);
    assert_eq!(ask("query", "", php, "/", code), 0);
}
