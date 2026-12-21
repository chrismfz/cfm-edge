# ngx_cfm's native WAF engine (modules/ngx_cfm/src/waf.rs, the cfm_waf
# crate; NATIVE-WAF.md phase 1): `cfm_waf_rules <file>;` and $cfm_waf_hits.
#
# The engine's own answers are cfm_waf's tests (cargo test, make fuzz-waf).
# These are the module's:
#   1     without the directive nothing runs: the variable is "not found",
#         each process says so at info;
#   2-5   rule 416 (a body that IS a PHP file) through raw_head: octet-stream,
#         urlencoded (the raw bytes, not the decoded fields), a multipart body
#         (no hit, and the line still says done=1), a body in odd chunks;
#   6     a body cut short: no line (not reported, never clean);
#   7     a GET without a body: no line;
#   8     the load line at warn (what `cfm edge waf on` reads) and a rule this
#         engine cannot run: left out (not_loaded=), the rest loads;
#   9-10  a file that is not JSON, a missing file: the edge starts, no rule
#         is loaded, the variable is "not found";
#   11    the FFI the Lua asks before it trusts a hit: cfm_waf_v1,
#         cfm_waf_loaded_v1 (this worker's set and a loaded id only);
#   12    with cfm_body on too: both lines, and body_status reads the facts.
use Test::Nginx::Socket 'no_plan';
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case

no_shuffle();
repeat_each(1);
no_long_string();
$ENV{TEST_NGINX_HTML_DIR} ||= html_dir();

our $R416 = '{"id": 416, "name": "rule_php_file_body", "description": "A body that IS a PHP file", "rev": 1, "tag": "BODY_IS_", "tags": ["WAF_PHP_WEBSHELL_BODY"],'
  . ' "engine_min": 1, "phase": "body", "where": [{"t": "raw_head"}],'
  . ' "match": [{"op": "check", "v": "php_file_start"}],'
  . ' "all_of": [{"where": [{"t": "header", "key": "content-type"}], "tf": ["lowercase"],'
  . ' "match": [{"op": "pm", "v": ["multipart/"], "negate": true}]}],'
  . ' "when": {"method": ["POST", "PUT", "PATCH"]}}';
our $RBAD = '{"id": 9, "tag": "X", "where": [{"t": "args"}], "match": [{"op": "pm", "v": "a"}]}';
our $RMAL = '{"id": 90002, "tag": "MALFORMED", "where": [{"t": "body_status"}],'
  . ' "match": [{"op": "eq", "v": ["malformed"]}]}';
sub rules { '{"version": 1, "engine_min": 1, "window": 32768, "rules": [' . join(",", @_) . ']}' }
our $RULES = rules($R416);
our $RULES2 = rules($R416, $RBAD);
our $RULES3 = rules($R416, $RMAL);

our $HttpConfig = "    cfm_waf_rules \$TEST_NGINX_HTML_DIR/rules.json;\n";
our $Config = <<'_EOC_';
    location = /up {
        content_by_lua_block {
            ngx.req.read_body()
            ngx.say("hits=[", ngx.var.cfm_waf_hits or "nil", "]")
        }
    }
    location = /lualog {
        content_by_lua_block { ngx.req.read_body() ngx.say("ok") }
        log_by_lua_block { ngx.log(ngx.WARN, "lua saw [", ngx.var.cfm_waf_hits or "nil", "]") }
    }
_EOC_

sub post { my ($path, $body, %h) = @_;
    my $ct = $h{ct} // "application/octet-stream";
    "POST $path HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Type: $ct\r\n"
    . ($h{te} ? "Transfer-Encoding: chunked\r\n" : "Content-Length: " . ($h{cl} // length $body) . "\r\n")
    . "\r\n" . $body }

our $PHP = "<?php system(\$_GET['c']); ?>\n";
our $HIT = "416:PHP_FILE;t=raw_head;o=0;past=0";

run_tests();

__DATA__

=== TEST 1: no cfm_waf_rules: nothing runs, the variable is not found
--- config eval: $::Config
--- raw_request eval
::post("/up", $::PHP)
--- response_body
hits=[nil]
--- error_log
ngx_cfm: cfm_waf_rules not set: no WAF engine
ngx_cfm: cfm_body off everywhere: nothing installed
--- no_error_log
[error]
body filter installed



=== TEST 2: a PHP file as an octet-stream body: rule 416 hits
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- user_files eval
">>> rules.json\n$::RULES"
--- raw_request eval
::post("/up", $::PHP)
--- response_body_like eval
qr/\Ahits=\[v=1 set=\w{12} done=1 \Q$::HIT\E\]\n\z/
--- error_log eval
[qr/ngx_cfm: cfm_waf_rules: 1 rules loaded, set=\w{12}/,
 qr/\[warn\].*ngx_cfm: cfm_waf_rules \S+rules\.json: engine=1 sha256=\w{64} set=\w{12} window=32768 loaded=1$/m,
 "ngx_cfm: cfm_body off everywhere: body filter installed for cfm_waf_rules"]
--- no_error_log
[error]
not_loaded



=== TEST 3: urlencoded: the raw bytes count, not the decoded fields
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- user_files eval
">>> rules.json\n$::RULES"
--- raw_request eval
::post("/up", "\xef\xbb\xbf  <?php+eval(\$_POST[1]);", ct => "application/x-www-form-urlencoded")
--- response_body_like eval
qr/\Ahits=\[v=1 set=\w{12} done=1 \Q$::HIT\E\]\n\z/
--- no_error_log
[error]



=== TEST 4: a multipart body is not 416's: no hit, the line still says done=1
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- user_files eval
">>> rules.json\n$::RULES"
--- raw_request eval
::post("/up", "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.php\"\r\n\r\n$::PHP\r\n--b--\r\n",
       ct => "multipart/form-data; boundary=b")
--- response_body_like eval
qr/\Ahits=\[v=1 set=\w{12} done=1\]\n\z/
--- no_error_log
[error]



=== TEST 5: chunked in pieces of 2 and 3 bytes: the head spans the chunks
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- user_files eval
">>> rules.json\n$::RULES"
--- raw_request eval
my $b = $::PHP; my $out = ""; my @s = (2, 3);
while (length $b) { my $n = shift(@s) || 5; $n = length $b if $n > length $b;
    $out .= sprintf("%x\r\n", $n) . substr($b, 0, $n, "") . "\r\n" }
::post("/up", "$out" . "0\r\n\r\n", te => 1)
--- response_body_like eval
qr/\Ahits=\[v=1 set=\w{12} done=1 \Q$::HIT\E\]\n\z/
--- no_error_log
[error]



=== TEST 6: a body cut short: no line, not reported
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- user_files eval
">>> rules.json\n$::RULES"
--- raw_request eval
::post("/lualog", substr($::PHP, 0, 10), cl => length $::PHP)
--- ignore_response
--- abort
--- timeout: 0.5
--- wait: 1
--- error_log
lua saw [nil]
--- no_error_log
done=1



=== TEST 7: a GET without a body: no line
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- user_files eval
">>> rules.json\n$::RULES"
--- request
GET /up
--- response_body
hits=[nil]
--- no_error_log
[error]



=== TEST 8: the load line at warn; a rule this engine cannot run is left out
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- user_files eval
">>> rules.json\n$::RULES2"
--- raw_request eval
::post("/up", $::PHP)
--- response_body_like eval
qr/\Ahits=\[v=1 set=\w{12} done=1 \Q$::HIT\E\]\n\z/
--- error_log eval
[qr/\[warn\].*ngx_cfm: cfm_waf_rules \S+rules\.json: engine=1 sha256=(\w{12})\w{52} set=\1 window=32768 loaded=1 not_loaded=9:where\.t%20args%3A%20not%20in%20this%20engine/]
--- no_error_log
[error]



=== TEST 9: a file that is not JSON: the edge starts, no rule, no line
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- user_files
>>> rules.json
{"version": 1, "rules": [
--- raw_request eval
::post("/up", $::PHP)
--- response_body
hits=[nil]
--- error_log eval
[qr/\[warn\].*cfm_waf_rules \S+: engine=1 sha256=\w{64} set=\w{12} window=32768 loaded=0 error=not%20JSON/,
 "ngx_cfm: cfm_waf_rules: no rule loaded: no WAF engine"]
--- no_error_log
[error]



=== TEST 10: a missing file: the edge starts, no rule
--- http_config
    cfm_waf_rules $TEST_NGINX_HTML_DIR/none.json;
--- config eval: $::Config
--- raw_request eval
::post("/up", $::PHP)
--- response_body
hits=[nil]
--- error_log eval
qr/\[warn\].*cfm_waf_rules \S+none\.json: .* loaded=0 error=unreadable/
--- no_error_log
[error]



=== TEST 11: the FFI: the engine's version, and loaded asks this worker's set
--- http_config eval: $::HttpConfig
--- config
    location = /ffi {
        content_by_lua_block {
            ngx.req.read_body()
            local ffi = require "ffi"
            ffi.cdef[[
                int cfm_waf_v1(void);
                int cfm_waf_loaded_v1(const unsigned char *set, size_t len, unsigned int id);
            ]]
            local set = ngx.re.match(ngx.var.cfm_waf_hits or "", [[set=(\w{12}) ]])[1]
            ngx.say("v1=", ffi.C.cfm_waf_v1(),
                " 416=", ffi.C.cfm_waf_loaded_v1(set, #set, 416),
                " 402=", ffi.C.cfm_waf_loaded_v1(set, #set, 402),
                " other=", ffi.C.cfm_waf_loaded_v1("000000000000", 12, 416),
                " short=", ffi.C.cfm_waf_loaded_v1(set, 3, 416))
        }
    }
--- user_files eval
">>> rules.json\n$::RULES"
--- raw_request eval
::post("/ffi", $::PHP)
--- response_body
v1=1 416=1 402=0 other=0 short=0
--- no_error_log
[error]



=== TEST 12: with cfm_body on: both lines; body_status reads the facts
--- http_config eval
"    cfm_body on;\n    cfm_waf_rules \$TEST_NGINX_HTML_DIR/rules.json;\n"
--- config
    location = /up {
        content_by_lua_block {
            ngx.req.read_body()
            ngx.say("hits=[", ngx.var.cfm_waf_hits or "nil", "]")
            ngx.say("facts=", ngx.var.cfm_body_facts and "yes" or "no")
        }
    }
--- user_files eval
">>> rules.json\n$::RULES3"
--- raw_request eval
::post("/up", "no boundary in this body", ct => "multipart/form-data")
--- response_body_like eval
qr/\Ahits=\[v=1 set=\w{12} done=1 90002:MALFORMED;t=body_status;o=0;past=0\]\nfacts=yes\n\z/
--- error_log
ngx_cfm: cfm_body on: body filter installed
--- no_error_log
[error]
