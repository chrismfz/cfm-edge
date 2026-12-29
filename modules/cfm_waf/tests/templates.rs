//! CFM's rules 445 and 446 (an expression that makes a template engine run code, in the path or the
//! query and in a body), and the path of its rule 605 (a response's header behind a line end). No Lua
//! was ever behind them.
use cfm_waf::{form, Asked, Body, BodyStatus, Request, RuleSet};
use std::time::{Duration, Instant};

const R445: &str = concat!(include_str!("fixtures/rule-445.json"), ",", include_str!("fixtures/rule-446.json"));
const R605: &str = include_str!("fixtures/rule-605.json");

fn load(rules: &str) -> RuleSet {
    let s = RuleSet::load(format!(r#"{{"version": 1, "window": 32768, "rules": [{rules}]}}"#).as_bytes());
    assert!(s.error.is_none() && s.not_loaded.is_empty(), "{}", s.summary());
    s
}

/// The tag of its hit, `-` for none. The path as nginx hands it over: decoded once.
fn ask(s: &RuleSet, raw: &[u8], ct: &str, body: &[u8]) -> String {
    let cut = raw.iter().position(|&b| b == b'?').unwrap_or(raw.len());
    let (uri, method) = (form::decode(&raw[..cut]), if body.is_empty() { &b"GET"[..] } else { b"POST" });
    let headers: &[(&[u8], &[u8])] = &[(b"Content-Type", ct.as_bytes())];
    let a = s.ask(&Asked {
        method,
        uri: Some(&uri),
        raw_uri: Some(raw),
        query: Some(raw.get(cut + 1..).unwrap_or(b"")),
        body: Some(body),
        body_budget: 8192,
        headers,
        ..Asked::default()
    });
    assert!(a.unread.is_empty() && a.faults.is_empty(), "{a:?}");
    let (hits, nr) = s.eval(&Request {
        method,
        headers,
        raw: &body[..body.len().min(32768)],
        body_len: body.len() as u64,
        body: if ct == FORM { Body::Form } else { Body::Other },
        body_status: BodyStatus::Ok,
        whole: None,
    });
    assert!(nr.is_empty(), "{nr:?}");
    a.hits.iter().chain(&hits).next().map_or("-".into(), |h| h.tag.to_string())
}

const FORM: &str = "application/x-www-form-urlencoded";

/// As a browser sends it in a query or a form.
fn encoded(v: &str) -> String {
    v.bytes().map(|b| if b.is_ascii_alphanumeric() { (b as char).to_string() } else if b == b' ' { "+".into() } else { format!("%{b:02X}") }).collect()
}

/// In a query, twice encoded, in a form, in JSON.
fn everywhere(s: &RuleSet, v: &str) -> [String; 4] {
    let e = encoded(v);
    [
        ask(s, format!("/x?q={e}").as_bytes(), "", b""),
        ask(s, format!("/x?q={}", e.replace('%', "%25")).as_bytes(), "", b""),
        ask(s, b"/x", FORM, format!("a=1&b={e}").as_bytes()),
        ask(s, b"/x", "application/json", format!("{{\"a\":\"{}\"}}", v.replace('\\', "\\\\").replace('"', "\\\"")).as_bytes()),
    ]
}

#[test]
fn an_engine_made_to_run_code() {
    let s = load(R445);
    for v in [
        r#"<#assign ex="freemarker.template.utility.Execute"?new()>${ex("id")}"#,
        "${T(java.lang.System).getenv()}",
        "__${T(java.lang.Runtime).getRuntime()}__::.x",
        "*{T(org.apache.commons.io.IOUtils).toString()}",
        r#"${"calc".execute()}"#,
        "{{ cycler.__init__.__globals__.os.popen('id').read() }}",
        "{{''.__class__.__mro__[1].__subclasses__()}}",
        "{{config.items()}}",
        "{% for x in ().__class__.__base__.__subclasses__() %}",
        "${self.module.cache.util.os.system('id')}",
        "{{request|attr('application')}}",
        "{{['id']|filter('system')|join}}",
        "{{ ['id'] | map( 'passthru' ) }}",
        "{{_self.env.registerUndefinedFilterCallback('exec')}}",
        "{system('id')}",
        r#"{{["id"]|filter("system")}}"#,
        r#"<%= system("id") %>"#,
        r#"{{constructor["constructor"]("x")()}}"#,
        "{php}echo 1;{/php}",
        "{$smarty.version}",
        "<#assign c=object?api.class.protectionDomain.classLoader>",
        "{% set b=(1).TYPE.forName('x') %}",
        "{{ request | attr(\"application\") }}",
        "{{ {}.__class__ }}",
        "{if system('id')}{/if}",
        "{if phpinfo()}{/if}",
        "<%require 'open3'%>",
        "<%= Kernel.system('id') %>",
        "<% x=`id` %>",
        "{{constructor['constructor']('x')()}}",
        "<%= system('id') %>",
        "<%= `id` %>",
        "#{ File.open('/etc/passwd').read }",
        "{{constructor.constructor('return 1')()}}",
        "#{global.process.mainModule.require('child_process')}",
        r#"<!--#exec cmd="id" -->"#,
        r#"<!--#include virtual="/etc/passwd" -->"#,
        "#set($e=$class.forName('x'))",
        "#set ($run=$x.getRuntime())",
        "$class.inspect('x')",
        "{{''.getClass().forName('x')}}",
        "${''.getClass()}",
        "{exec('id')}",
        "{{exec('id')}}",
        "{{request|attr(x)}}",
        r"{{request|attr('\x5f\x5fclass')}}",
    ] {
        assert_eq!(everywhere(&s, v), ["EXPR", "EXPR", "EXPR", "EXPR"], "{v}");
    }
    // the product of two numbers is 335's in a query, and here in a body
    for v in ["{{7*7}}", "{{ 7 * '7' }}", "${1337*1338}", "#{16*8787}", "<%= 7*7 %>"] {
        assert_eq!(everywhere(&s, v), ["-", "-", "EXPR", "EXPR"], "{v}");
    }
    // in the path
    assert_eq!(ask(&s, b"/a/%7B%7Bconfig.items()%7D%7D/b", "", b""), "EXPR");
}

/// The kinds of body, each with what each of its legs looks for (a multipart one: `upload_cfm.rs`).
#[test]
fn every_kind_of_body() {
    let s = load(R445);
    for v in ["{{config.items()}}", "<%= system('id') %>", "#set($e=$x.forName('x'))", "$class.inspect('x')"] {
        for ct in ["", "application/json", "application/vnd.api+json", "application/xml", "application/soap+xml", "text/plain", "text/xml"] {
            assert_eq!(ask(&s, b"/x", ct, format!("<a>{v}</a>").as_bytes()), "EXPR", "{v} {ct}");
        }
        for ct in ["image/png", "application/octet-stream"] {
            assert_eq!(ask(&s, b"/x", ct, v.as_bytes()), "-", "{v} {ct}");
        }
    }
}

/// How far into a body.
#[test]
fn a_body_to_32_kb() {
    let s = load(R445);
    let e = encoded("{{config.items()}}");
    for (n, tag) in [(0, "EXPR"), (9000, "EXPR"), (32000, "EXPR"), (32768, "-")] {
        assert_eq!(ask(&s, b"/x", FORM, format!("a={}&b={e}", "x".repeat(n)).as_bytes()), tag, "{n}");
    }
}

/// What templates, editors, scripts and logs have by themselves.
#[test]
fn what_is_only_a_template() {
    let s = load(R445);
    for v in [
        "{{ user.name }} {{#if a}}{{/if}} {{> footer}} {{WRAPPER}} .title{color:red}",
        "{% if config.enabled %}{{ product.title | upcase | truncate: 20 }}{% endif %}",
        "{{ items|map(attribute='name')|join(', ') }} {{ list|sort('name') }} {{ x|filter('active') }}",
        "const u = `${config.url}/${a.b(c)}`; $('#x').filter('.on').map(function(){return 1});",
        "<% if (a) { %><%= name %><% } %> <%# note %>",
        r#"{"error":"java.lang.RuntimeException: x","at":"java.lang.Thread.run(Thread.java:748)"}"#,
        "class A { constructor(a){ this.system('x') } } function exec(a) { return system(a); }",
        "<!-- wp:paragraph {\"a\":1} --><p>x</p><!-- /wp:paragraph --><!--more--># !--",
        "Use `system` or `exec` in PHP; __init__ and __class__ are Python's. {a} (java.util)",
        "a{b:c}d{e:url(x.png)} @media (max-width:3px){.x{margin:2*3px}} 5*3 {5 * 3}",
        "${config[key]} ${config.items.map(a=>b)} ${host[config]}",
        "{{ config['url'] }} {% for i in config.items %}{{ i }}{% endfor %} {{.Config.Items}} {{ index .Values.config 'a' }}",
        "{{ joiner.name }} {% import \"__init__.html\" %} {{ \"Lipsum\" }} {{ states(x)|float }}",
        "class R{exec(s){return 1}} const o={popen(cmd){}, system(a){}}; {{ system(a) }}",
        "x=$((60*60)); .a{width:#{2*3}px}",
        "<%= File.ReadAllText(path) %> <%= system_name %>",
        "<!--#include file=\"../inc/header.asp\"--> <!--#include virtual=\"/inc/a.asp\"-->",
        // PHP and JavaScript, as an editor saves them
        "printf( '<%s class=\"x\">', $tag ); error_log( __CLASS__ );",
        "$h = sprintf(\"<%s>\", $a); $c = $o->getClass(); '<%1$s>' . __CLASS__",
        "function run(){exec(\"bold\")} b.onclick=()=>{exec('copy')}; if(x){exec($(this).data('id'))}",
        "function info(){phpinfo();} <% request.getClass() %> <# print(obj.getClass()) #>",
        "<% var t = `x`; %> <%= `Hello ${name}` %>",
        "{{ attributes|attr(\"class\") }}",
        "${price} x ${qty} = #{total}, {{count}} * 3, {{ 7 }}*{{ 7 }}",
    ] {
        assert_eq!(everywhere(&s, v), ["-"; 4], "{v}");
    }
}

#[test]
fn a_line_end_in_the_path() {
    let s = load(R605);
    for v in [
        "/%0d%0aSet-Cookie:a=b", "/x%0ASet-cookie:%20a=b", "/%0D%0A%20Location%3A%20//x", "/%250d%250aSet-Cookie:a", "/%25%30%41Set-cookie:a",
        "/%25%30%44%25%30%41set-cookie:a", "/%E5%98%8DSet-cookie%3Aa", "/%0aX-XSS-Protection:%200", "/%0dContent-Length:0", "/a/%0AAccess-Control-Allow-Origin:*",
    ] {
        assert_eq!(ask(&s, v.as_bytes(), "", b""), "CRLF_PATH", "{v}");
    }
    for v in [
        "/", "/set-cookie:a", "/a%0A", "/a%0Ahttps://example.com/", "/line%0Aone:two", "/a%20location:b", "/%E5%98%89location:a", "/x-files:%0A", "/tag/movies%0AX-Ray:+the+story", "/a%0A?location:b", "/%CE%B1%0A%CE%B2",
    ] {
        assert_eq!(ask(&s, v.as_bytes(), "", b""), "-", "{v}");
    }
    // in the query and the body it is what it was
    assert_eq!(ask(&s, b"/x?u=%0d%0aSet-Cookie:a", "", b""), "CRLF_URL_ENCODED");
    assert_eq!(ask(&s, b"/x", FORM, b"u=%0d%0aSet-Cookie:a"), "CRLF_URL_ENCODED");
}

/// The longest texts it reads, written against its patterns.
#[test]
fn what_it_costs_at_worst() {
    let s = load(R445);
    let parts = ["{{", "${", "<%", "#set(", "{{__", "{%__clas", "{{|map('", "<%= sys", "{{ 7*", "`exec", "{\"system", "<!--#", "{{.constructor(", "java.lang.x{{"];
    for p in parts {
        let body = p.repeat(32768 / p.len());
        let started = Instant::now();
        for _ in 0..20 {
            ask(&s, format!("/x?{body}").as_bytes(), "application/json", body.as_bytes());
        }
        // a debug build: twenty times 32 KB
        assert!(started.elapsed() < Duration::from_secs(4), "{p}: {:?}", started.elapsed());
    }
}

/// The engine keeps the decoded text of a body's first bytes, by how many: each rule gets as many as it
/// asked for, whichever asked first, and past the three it keeps too.
#[test]
fn the_decoded_text_is_as_long_as_asked() {
    let heads = [2048, 32768, 8192, 100, 16384];
    let rule = |n: usize| {
        format!(
            r#"{{"id": {}, "name": "a{}", "rev": 1, "tag": "T", "tags": ["WAF_T"], "phase": "body", "legs": [{{"where": [{{"t": "raw"}}], "head": {n}, "tf": ["lua_normalize"], "match": [{{"op": "pm", "v": ["<mark"]}}]}}]}}"#,
            n + 1,
            n
        )
    };
    for first in 0..heads.len() {
        let order: Vec<usize> = (0..heads.len()).map(|i| heads[(first + i) % heads.len()]).collect();
        let s = load(&order.iter().map(|&n| rule(n)).collect::<Vec<_>>().join(","));
        for at in [0, 90, 150, 2000, 2500, 8100, 9000, 16000, 20000, 32000, 33000] {
            let body = format!("{}%253Cmark{}", "x".repeat(at), "y".repeat(40000 - at)).into_bytes();
            let (hits, nr) = s.eval(&Request {
                method: b"POST",
                headers: &[(b"Content-Type", FORM.as_bytes())],
                raw: &body[..32768],
                body_len: body.len() as u64,
                body: Body::Form,
                body_status: BodyStatus::Ok,
                whole: None,
            });
            assert!(nr.is_empty(), "{nr:?}");
            let mut got: Vec<usize> = hits.iter().map(|h| h.id as usize - 1).collect();
            got.sort();
            let mut want: Vec<usize> = heads.into_iter().filter(|&n| at + 9 <= n).collect();
            want.sort();
            assert_eq!(got, want, "at {at}, asked {order:?}");
        }
    }
}
