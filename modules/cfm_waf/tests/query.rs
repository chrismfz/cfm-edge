//! The rules on a request's query (`src/query.rs`, `src/texts.rs`, and what of them is
//! data): 101, 302, 306, 310, 312 to 317, 320, 332, 335, 339 and 801, by hand, and with
//! `CFM_WAF_LUA` (`make test-rust`) against the Lua they were twins of (`frozen_request.lua`: CFM took it out), on made-up
//! requests, and `fixtures/query.tsv` (its answers, recorded; `CFM_WAF_LUA_RECORD=1`
//! writes it anew, CFM's tests hold copies).
use cfm_waf::{Answer, Asked, RuleSet};
use lua::Gen;
use std::collections::BTreeMap;

#[allow(dead_code)]
mod lua;

const RULES: [(u32, &str); 15] = [
    (101, include_str!("fixtures/rule-101.json")),
    (302, include_str!("fixtures/rule-302.json")),
    (306, include_str!("fixtures/rule-306.json")),
    (310, include_str!("fixtures/rule-310.json")),
    (312, include_str!("fixtures/rule-312.json")),
    (313, include_str!("fixtures/rule-313.json")),
    (314, include_str!("fixtures/rule-314.json")),
    (315, include_str!("fixtures/rule-315.json")),
    (316, include_str!("fixtures/rule-316.json")),
    (317, include_str!("fixtures/rule-317.json")),
    (320, include_str!("fixtures/rule-320.json")),
    (332, include_str!("fixtures/rule-332.json")),
    (335, include_str!("fixtures/rule-335.json")),
    (339, include_str!("fixtures/rule-339.json")),
    (801, include_str!("fixtures/rule-801.json")),
];
/// The Lua has one function for 312 to 317: here they are asked as 312.
const ASKED: [u32; 10] = [101, 302, 306, 310, 312, 320, 332, 335, 801, 339];

fn load(rules: &[&str]) -> RuleSet {
    let s = RuleSet::load(format!(r#"{{"version": 1, "rules": [{}]}}"#, rules.join(",")).as_bytes());
    assert!(s.error.is_none() && s.not_loaded.is_empty(), "{}", s.summary());
    s
}

fn all() -> RuleSet {
    load(&RULES.map(|r| r.1))
}

fn ask(s: &RuleSet, uri: &[u8], query: &[u8]) -> Answer {
    s.ask(&Asked { method: b"GET", uri: Some(uri), query: Some(query), ..Asked::default() })
}

/// What a rule says; of 312, what one of 312 to 317 does.
fn tag(a: &Answer, id: u32) -> String {
    assert!(a.unread.is_empty() && a.faults.is_empty(), "{a:?}");
    let mine = |h: &&cfm_waf::Hit| h.id == id || id == 312 && (312..=317).contains(&h.id);
    let hits: Vec<_> = a.hits.iter().filter(mine).collect();
    assert!(hits.len() < 2, "{hits:?}");
    hits.first().map_or("nil".into(), |h| h.tag.clone())
}

/// As `lua_twins.lua` reads it: each value behind its length.
fn told(uri: &[u8], query: &[u8]) -> Vec<u8> {
    let all: [&[u8]; 4] = [b"GET", uri, uri, query];
    all.iter().flat_map(|v| [format!("{}:", v.len()).as_bytes(), v].concat()).collect()
}

fn from(v: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (mut parts, mut rest) = (Vec::new(), v);
    while !rest.is_empty() {
        let at = rest.iter().position(|&c| c == b':').unwrap();
        let n: usize = std::str::from_utf8(&rest[..at]).unwrap().parse().unwrap();
        parts.push(rest[at + 1..at + 1 + n].to_vec());
        rest = &rest[at + 1 + n..];
    }
    (parts[1].clone(), parts[3].clone())
}

#[test]
fn by_hand() {
    let s = all();
    let say = |id: u32, line: &str| {
        let (uri, query) = line.split_once('?').unwrap_or((line, ""));
        tag(&ask(&s, uri.as_bytes(), query.as_bytes()), id)
    };
    let long = "x".repeat(2045);
    for (id, line, want) in [
        (101, "/?f=../../a", "TRAVERSAL"),
        (101, "/?f=../a", "nil"),
        (101, "/?f=..%2fwp-config.php", "TRAVERSAL"),
        (101, "/?f=.../.../a", "nil"),
        (101, "/pro.../wp-config", "nil"),
        (101, "/a%2500", "TRAVERSAL"),
        (101, "/?a=..%25255c", "TRAVERSAL"),
        (302, "/?q=%3Cscript%3E", "XSS"),
        (302, "/?q=<svg onload%20=1>", "XSS"),
        (302, "/?creationerror=1", "nil"),
        (302, "/?online=1", "nil"),
        (302, "/?onclick=1", "XSS"),
        (302, "/data:text/html,<script>?x=1", "nil"),
        (302, "/data:text/html?x=<script>", "nil"),
        (302, "/data:x,<script>?x=1", "nil"),
        (302, "/xdata:x/y?x=<script>", "XSS"),
        (306, "/?a=O:8:%22stdClass%22", "SER_O_PLAIN"),
        (306, "/?a=c%25253a12%25253a%252522", "SER_C_URL"),
        (306, "/?a=%3Co:p%20class=%22", "nil"),
        (310, "/?exec=1", "CMD_EXEC"),
        (310, "/?a=1&cmd=whoami", "CMD_CMD"),
        (310, "/?cmd=open", "nil"),
        (310, "/?cmd=rm&task=connector", "nil"),
        (310, "/?cmd=rm&task=connectors", "CMD_CMD"),
        (310, "/a/WP-admin/admin-ajax.php?cmd=rm&action=mk_file_folder_manager", "nil"),
        (310, "/?system=host-01", "nil"),
        (310, "/?command=a%3Bb", "CMD_COMMAND"),
        (312, "/?a=1;wget+x", "PAY_SEMI_CMD"),
        (312, "/?a=1|curl", "PAY_PIPE_CURL"),
        (312, "/?a=1|sh%20", "PAY_PIPE_SH"),
        (312, "/?a=1|bash&gclid=1", "nil"),
        (312, "/?a=`id`", "PAY_BACKTICK"),
        (312, "/?a=`category`", "nil"),
        (312, "/?q=`id`", "nil"),
        (312, "/?q=`x`&b=`id`", "PAY_BACKTICK"),
        (312, "/?a=b||c&d=1|bash", "PAY_PIPE_BASH"),
        (320, "/?a=${jndi:x}", "RCE"),
        (320, "/?a=;wget+http", "RCE"),
        (320, "/a;wget+b?a=1", "nil"),
        (320, "/?a=;wget%2Bhttp", "nil"),
        (320, "/?a=base64,eval(", "RCE"),
        (320, "/data:text/x?a=base64,eval(", "nil"),
        (320, "/data:text/x?a=|bash", "RCE"),
        (332, "/?a=<?php+fopen('x')", "OPEN"),
        (332, "/?a=system+(linux)", "nil"),
        (332, "/?a=system($_GET[1])", "SUPERGLOBAL"),
        (332, "/?a=$h=fopen('x')", "ASSIGN"),
        (332, "/?a=$x->system('a'.'b')", "nil"),
        (332, "/?a='sys'.'tem'&b=1", "nil"),
        (332, "/?a=('sys'.'tem')('id')", "NAME_STRING"),
        (332, "/?a=('sy'.'st'.'em')('id')", "NAME_STRING"),
        (332, "/?a=${@var_dump(md5(31337))}", "VAR_DUMP_MD5"),
        (335, "/app/@fs/etc/passwd", "VITE_FS"),
        (335, "/@id/__vite", "VITE_FS"),
        (335, "/a/@id/__vite", "nil"),
        (335, "/?f=/etc/passwd", "LFI_ABS"),
        (335, "/?f=/etc/passwd-", "nil"),
        (335, "/?f=/x/etc/passwd", "nil"),
        (335, "/?f=file:///etc/passwd&u=bxss.me", "LFI_ABS"),
        (335, "/?f=C:\\Windows\\win.ini", "LFI_ABS"),
        (335, "/?u=http://x.oast.fun/", "OAST"),
        (335, "/?u=notbxss.me", "nil"),
        (335, "/?u={{7*'7'}}", "SSTI_ARITH"),
        (335, "/?u=$((6*7))", "SSTI_ARITH"),
        (339, "/?c=id+2>%261", "PAY_REDIR_STDOUT"),
        (339, "/?c=id 2>+%26 1;", "PAY_REDIR_STDOUT"),
        (339, "/?c=id%202%253E/dev/null", "PAY_REDIR_NULL"),
        (339, "/?c=ls+2>/dev/null+2>%261", "PAY_REDIR_STDOUT"),
        (339, "/?c=12>%261", "nil"),
        (339, "/?c=2>%2612", "nil"),
        (339, "/?c=2>/dev/nullx", "nil"),
        (339, "/2>&1?c=1", "nil"),
        (801, "/?debug=1", "DBG_DEBUG"),
        (801, "/?debug=0&trace=true", "DBG_TRACE"),
        (801, "/?trace=1&xdebug_session_start=", "DBG_XDEBUG"),
        (801, "/?xdebug=0", "DBG_XDEBUG_KEY"),
        // where the Lua stops looking, and a byte before that
        (312, &format!("/?a=;wget&x=base64,{}", "y".repeat(255)), "PAY_SEMI_CMD"),
        (312, &format!("/?a=;wget&x=base64,{}", "y".repeat(256)), "nil"),
        (312, "/?z=;wget?=&&b=", "PAY_SEMI_CMD"),
        (312, "/?q=;`wget`", "PAY_BACKTICK"),
        (332, &format!("/?b=system{}/*x*/ (return 1;$a=$b(", " ".repeat(34)), "nil"),
        (335, &format!("/?a={}b.oast.fun", "oast.funx ".repeat(15)), "OAST"),
        (335, &format!("/?a={}b.oast.fun", "oast.funx ".repeat(16)), "nil"),
        (335, "/?f=file:////////////etc/shadow", "LFI_ABS"),
        (335, "/?f=file://///////////etc/shadow", "nil"),
        (335, "/?c:\\windows\\win.ini", "LFI_ABS"),
        (320, &format!("/?a=+{}%7Cbash", "x".repeat(8182)), "RCE"),
        (320, &format!("/?a=+{}%7Cbash", "x".repeat(8183)), "nil"),
        // how far each reads
        (101, &format!("/?a={long}&f=../../a"), "TRAVERSAL"),
        (306, &format!("/?a={long}&f=o:1:\""), "SER_O_PLAIN"),
        (339, &format!("/?a={long}&c=2>/dev/null"), "PAY_REDIR_NULL"),
        (801, &format!("/?a={long}&debug=1"), "nil"),
    ] {
        assert_eq!(say(id, line), want, "{id} {line}");
    }
}

/// Making a text is paid for, once: a budget it does not fit in answers no rule on it.
#[test]
fn a_text_is_paid_for() {
    let rule = |id: u32| {
        let of = r#""tag": "T", "phase": "request", "where": [{"t": "scan_args"}], "match": [{"op": "pm", "v": "x'"}]"#;
        format!(r#"{{"id": {id}, {of}}}"#)
    };
    let query = "x".repeat(2000) + "%27";
    let q = Asked { method: b"GET", uri: Some(b"/"), query: Some(query.as_bytes()), ..Asked::default() };
    let least = |rules: &[String]| {
        let s = load(&rules.iter().map(|r| &r[..]).collect::<Vec<_>>());
        (1..200).map(|k| k * 100).find(|b| s.ask_within(&q, *b).unread.is_empty()).unwrap()
    };
    let (one, two) = (least(&[rule(1)]), least(&[rule(1), rule(2)]));
    // three times its length to make it, and to look through it each time
    assert!(one > 6000 + 2000 && two < one + 6000, "{one} {two}");
}

/// Each string of a rule, and of its twin's source.
fn words(id: u32) -> Vec<Vec<u8>> {
    let rules = RULES.iter().filter(|r| r.0 == id || id == 312 && (312..=317).contains(&r.0));
    let mut out: Vec<Vec<u8>> = Vec::new();
    for (_, r) in rules {
        out.extend(r.split('"').skip(1).step_by(2).map(|w| w.replace("\\\\", "\\").into_bytes()));
    }
    let more: &[&str] = match id {
        332 => &[
            "file_put_contents", "fopen", "fwrite", "fputs", "file_get_contents", "move_uploaded_file", "shell_exec", "passthru",
            "system", "exec", "proc_open", "popen", "pcntl_exec", "assert", "eval", "create_function", "call_user_func",
            "call_user_func_array", "include", "include_once", "require", "require_once", "curl_exec", "<?php", "<?=", "$_get",
            "$_post", "$_request", "$_server", "$_cookie", "$_files", "$_env", "$globals", "base64_decode(", "hex2bin(", "gzinflate(",
            "gzuncompress(", "gzdecode(", "str_rot13(", "convert_uudecode(", "chr(", "return", "var_dump(md5(31337",
        ],
        312 => &["wget", "curl", "bash", "sh", "nc", "ncat", "perl", "python", "php", "ruby", "lua", "id", "uname", "whoami", "cat", "ls", "ping"],
        335 => &["/etc/passwd", "/etc/shadow", "/proc/self/environ", "/proc/self/cmdline", "windows", "win.ini"],
        _ => &[],
    };
    out.extend(more.iter().map(|w| w.as_bytes().to_vec()));
    out
}

/// What stands around those words, where each rule looks.
fn glue(id: u32) -> &'static [&'static str] {
    match id {
        101 => &["/", "\\", "..", ".", "../", "..\\", "../../", "%2e", "%252e", "%2f", "%5c", "%00", "%2500", "%25252f", "a", "&", "=", "?", "\0"],
        302 => &["<", ">", "=", " ", "\t", "\x0b", "on", "x", "\"", "'", "javascript:", "/", "&", "%3c", "%253c", "data:", "text/html", ",", "é", "_"],
        306 => &["o:", "c:", "O:", "8", "12", ":\"", ":", "\"", "%3a", "%253a", "%25253a", "%2522", "%252522", "%22", "o%25253a", "c%25253a", "x", "&", "="],
        310 => &[
            "exec", "passthru", "shell_exec", "eval", "assert", "system", "cmd", "command", "=", "=", "&", "&", "?", ";", "|", "`", "&&", "$(",
            "${", "<", ">", "/bin/", "/etc/", "-", "_", " ", "+", "task=connector", "action=mk_file_folder_manager", "%26", "%253b", "rm", "ls", "x",
        ],
        312 => &[
            ";", "|", "||", "`", "`", "&", "&", "=", "=", "?", " ", "+", "%60", "%2560", "%3b", "%253b", "%25253b", "%7c", "%25257c", "&&", "q=", "s=",
            "term=", "search=", "query=", "a=", "filters=", "[", "]", "data:", ";base64,", "base64,", "gclid=", "fbclid=", "%2520", "%252520", "x", "sh ", "sh+",
        ],
        320 => &[
            ";", "|", "`", " ", "+", "%2b", "%252b", "wget ", "curl+", "bash", "sh+", "$", "{", "%7b", "${jndi:", "$%25257bjndi", "data:", "text/x", "base64,",
            "eval(", "exec(", "system(", "x", "/", "&",
        ],
        332 => &[
            "(", ")", " ", "+", "\t", "'", "\"", ".", "'.'", "' . \"", "$", "$a", "$_f1", "=", "==", ";", "{", "}", ":", "::", "->", ">", "&", "%26", "%2528",
            "/*x*/", "/*", "*/", "*", "x", "1", "_", "%2b", "?", "$h=", "$_f(", "sys'.'tem", "'fop'.'en'",
        ],
        335 => &[
            "/", "\\", "/@", "/@fs", "/@id/__vite", ":", "c", "c:", "C:\\", "file:", "file://", "=", "&", ",", ";", " ", "+", "-", ".", "x", "{{", "}}", "${", "#{",
            "}", "$((", "))", "<%=", "%>", "%25>", "*", "7", "7.5", "'", "\"", "/x",
        ],
        339 => &[
            "2>", "2>", "&", "1", "%26", "%2526", "2%3e", "2%253e", "2%253E", "/dev/null", "%2fdev/null", "/DEV/null", " ", "+", "%2b", "\t", "x", "2", "_", ";", ">", "a=", "&1", "%261",
        ],
        _ => &["debug", "xdebug", "trace", "stacktrace", "xdebug_session_start", "=", "=", "=1", "=true", "=0", "&", "&", "?", "x", "%26", "%253d", "1", "true"],
    }
}

/// A request near one of the rules.
fn near(g: &mut Gen, id: u32, own: &[Vec<u8>]) -> (Vec<u8>, Vec<u8>) {
    let glue = glue(id);
    let some = |g: &mut Gen, most: usize| -> Vec<u8> {
        let mut v = Vec::new();
        for _ in 0..g.next(most + 1) {
            match g.next(3) {
                0 => v.extend(&own[g.next(own.len())]),
                _ => v.extend(glue[g.next(glue.len())].as_bytes()),
            }
        }
        v
    };
    let mut uri = b"/".to_vec();
    match g.next(8) {
        0 | 1 => uri.extend(some(g, 4)),
        2 => uri.extend(b"data:text/html,"),
        3 if id == 310 => uri = b"/x/wp-admin/admin-ajax.php".to_vec(),
        _ => {}
    }
    let mut query = if g.next(3) == 0 { Vec::new() } else { b"a=".to_vec() };
    query.extend(some(g, 9));
    match (id, g.next(6)) {
        (302, 0..=2) => query.extend([&b" "[..], b"\"", b"x", b"="][g.next(4)].iter().chain(&own[g.next(own.len())]).chain(b"=")),
        (306, 0..=2) => {
            let of = ["o:1:\"", "c:22:\"", "o:x:\"", "o%253a1%25253a%252522", "o%25253a1%25253a%252522", "c%25253a1%25253a%252522"];
            query.extend(of[g.next(6)].as_bytes());
        }
        (310, 0..=2) => {
            let k = ["exec", "passthru", "shell_exec", "eval", "assert", "system", "cmd", "command", "Cmd", "xcmd"][g.next(10)];
            let v = ["rm", "whoami", "ls", "open", "a;b", "%26%26", "%2526%2526", "/bin/x", "-", "", "ls+-la", "x-1"][g.next(12)];
            query = [&some(g, 1)[..], [&b"&"[..], b"", b"?"][g.next(3)], k.as_bytes(), b"=", v.as_bytes()].concat();
            query.extend(["", "", "&task=connector", "&action=mk_file_folder_manager"][g.next(4)].bytes());
        }
        (801, 0..=3) => {
            let k = ["debug", "xdebug", "trace", "stacktrace", "xdebug_session_start", "xtrace"][g.next(6)];
            let v = ["=1", "=true", "=0", "=", "=10", "=trues", "", "%3d1"][g.next(8)];
            query = [&some(g, 1)[..], [&b"&"[..], b"", b"?"][g.next(3)], k.as_bytes(), v.as_bytes(), &some(g, 1)].concat();
        }
        (312, 0) => query = [&b"a=`"[..], &own[g.next(own.len())], b"`"].concat(),
        (312, 1) => {
            let of = [";wget", ";bash", ";sh ", "|wget", "|curl", "|bash", "|sh ", "%25257cwget", "%25257csh+", "%25253bcurl"];
            query = [b"a=".to_vec(), some(g, 1), of[g.next(10)].into()].concat();
        }
        (332, 0..=2) => {
            let c = ["", "<?=", "$_post[1]", "hex2bin(", ";return ", "$a=1", "$a(", "'.'", "chr(chr(chr("][g.next(9)];
            query = [&own[g.next(own.len())], &b"("[..], c.as_bytes(), &some(g, 2)].concat();
        }
        (332, 3) => query = [b"('sys'.'tem')", &b"("[g.next(2)..], &some(g, 2)[..]].concat(),
        (339, 0..=2) => {
            let of = ["2>%261", "2>+%26+1", "2>/dev/null", "2%3E+/dev/null", "2>&1", "2>%25261;", "2> %261x", "2>/dev/nulls"];
            query.extend(of[g.next(8)].bytes().chain(some(g, 1)));
        }
        (335, 0) => {
            let of = ["{{7*7}}", "${7 * 7}", "#{1.5*+2}", "<%=3*3%>", "$((6*7))", "{{7*'7\"}}", "{{7*x}}", "$(7*7)"];
            query.extend(of[g.next(8)].as_bytes());
        }
        (335, 1) => {
            let of = ["=/etc/passwd", "=file:///proc/self/environ", "=c:/windows/win.ini", "=\\windows\\\\win.ini", "xc:/windows/win.ini"];
            query.extend(of[g.next(5)].as_bytes());
        }
        (335, 2) => query.extend(b"=http://".iter().chain(&own[g.next(own.len())])),
        (335, 3) => uri.extend(["/@fs/a", "/@FSc:", "/@fs1", "@fs/", "@ID/__vite/x"][g.next(5)].bytes()),
        _ => {}
    }
    // past what the rules read, now and then
    if g.next(12) == 0 {
        let n = [250, 256, 500, 509, 512, 2030, 2046, 2048, 8180, 8190, 8192][g.next(11)] + g.next(5);
        let at = g.next(query.len() + 1);
        query.splice(at..at, vec![b"yA&%"[g.next(4)]; n]);
    }
    for v in [&mut uri, &mut query] {
        if g.next(5) == 0 {
            let at = g.next(v.len() + 1);
            v.insert(at, g.next(256) as u8);
        }
        if g.next(5) == 0 {
            v.make_ascii_uppercase();
        }
    }
    (uri, query)
}

#[test]
fn recorded() {
    let s = all();
    let mut n = BTreeMap::new();
    for l in include_str!("fixtures/query.tsv").lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = l.split('\t').collect();
        let id = f[0].strip_prefix("rule_").unwrap().parse().unwrap();
        let (uri, query) = from(&lua::unhex(f[1]));
        assert_eq!(tag(&ask(&s, &uri, &query), id), f[2], "{l}");
        *n.entry((id, f[2])).or_insert(0) += 1;
    }
    assert!(n.len() >= 48 && n.values().all(|&n| n >= 4), "{} {n:?}", n.len());
}

#[test]
fn as_the_lua_says() {
    let s = all();
    // each rule with no other next to it, and so none that shares its look for strings
    let alone: BTreeMap<u32, RuleSet> = RULES.iter().map(|(id, r)| (*id, load(&[r]))).collect();
    let mut g = Gen(0x9e37_79b9_7f4a_7c15);
    let rounds: usize = std::env::var("QUERY_ROUNDS").map_or(20_000, |n| n.parse().unwrap());
    let mut said = Vec::new();
    let mut kinds: BTreeMap<(u32, String), usize> = BTreeMap::new();
    for id in ASKED {
        let own = words(id);
        for i in 0..rounds * if matches!(id, 332 | 335 | 312 | 310) { 3 } else { 1 } {
            let (uri, query) = near(&mut g, id, &own);
            let a = ask(&s, &uri, &query);
            let t = tag(&a, id);
            if i % 8 == 0 {
                for (id, set) in &alone {
                    let one = ask(set, &uri, &query);
                    let of = |a: &Answer| a.hits.iter().find(|h| h.id == *id).map(|h| (h.tag.clone(), h.offset, h.value.clone()));
                    assert_eq!(of(&one), of(&a), "{id} alone: {uri:?} {query:?}");
                }
            }
            *kinds.entry((id, t.clone())).or_insert(0) += 1;
            said.push((id, t, uri, query));
        }
    }
    let few: Vec<_> = kinds.iter().filter(|(_, n)| **n * 80 < rounds).collect();
    assert!(kinds.len() >= 48 && few.is_empty(), "{} {few:?} of {kinds:?}", kinds.len());

    let names: Vec<String> = said.iter().map(|q| format!("rule_{}", q.0)).collect();
    let q: Vec<(&str, Vec<u8>)> = said.iter().zip(&names).map(|(q, n)| (&n[..], told(&q.2, &q.3))).collect();
    let Some(lua) = lua::ask(&q) else { return };
    let show = |v: &[u8]| String::from_utf8_lossy(v).into_owned();
    let wrong: Vec<_> = said.iter().zip(&lua).filter(|(q, l)| q.1 != **l).collect();
    for ((id, t, uri, query), l) in wrong.iter().take(20) {
        eprintln!("{id}: {t}, the Lua {l}: {:?} ? {:?}", show(uri), show(&query[..query.len().min(300)]));
    }
    assert!(wrong.is_empty(), "{} of {}", wrong.len(), said.len());
    if std::env::var("CFM_WAF_LUA_RECORD").is_ok() {
        let mut f = String::from(
            "# A rule (312: 312 to 317), a request in hex (its method, path, path as sent and query,\n\
             # each behind its length and a `:`), what CFM's Lua says.\n\
             # Written by tests/query.rs (CFM_WAF_LUA_RECORD=1).\n",
        );
        let mut n: BTreeMap<(u32, &str), usize> = BTreeMap::new();
        for ((id, _, uri, query), l) in said.iter().zip(&lua) {
            let k = n.entry((*id, l)).or_default();
            if *k < if l == "nil" { 60 } else { 16 } && uri.len() + query.len() < 300 {
                *k += 1;
                f.push_str(&format!("rule_{id}\t{}\t{l}\n", lua::hex(&told(uri, query))));
            }
        }
        std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/query.tsv"), f).unwrap();
    }
}
