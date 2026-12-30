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
#   12    with cfm_body on too: both lines, and body_status reads the facts;
#   13-31 the body targets (raw, file, field, file_name, file_ct), legs and nr=,
#         with rule 402's shape: each leg, one part in small chunks and over
#         HTTP/2, one across the 2 KB line, two needles in two parts, a repeated
#         and an empty Content-Type, a file without a name, the part of a file
#         MAX_FILE_SIZE cancels, cfm_body off (nr=, 416 still answered), a
#         Content-Type changed after the body was read;
#   36-39 engine 2's transforms and operators, end to end: each transform in a
#         rule, rx / prefix / suffix / byte_range / validate_*, multi, and
#         lua_base64 against the edge's own ngx.decode_base64;
#   40-47 "scope": "whole": a needle past the 32 KB window in a file, a field
#         (multipart, urlencoded) and the raw bytes, one on each side of it, over
#         small chunks and HTTP/2 frames, in a body nginx writes to disk, behind
#         300 decoy files, with cfm_body off and a Content-Type changed later;
#   48    rule 402's two checks, end to end: code, and text that is none;
#   49    rule 415: code in a file of the body's first 16 KB, and chance bytes;
#   50    rules 431 and 436: PHP that hides what it calls, in the first 2 KB.
#   53-55 cfm_waf_body_v1: the two lines of a body the Lua holds; 56: a disabled rule; 57-58 its other cases; 59
#         cfm_waf_loaded_v1 of a disabled rule; 60 a panic in cfm_waf_body_v1; 61
#         base64 opened in the whole body.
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

# rule 402 as CFM is to ship it (cfm_waf's tests run it against CFM's Lua)
use FindBin;
sub fixture { my $f = "$FindBin::Bin/../../modules/cfm_waf/tests/fixtures/$_[0]";
    open my $h, "<", $f or die "$f: $!";
    <$h> }
our $R402 = join "", fixture("rule-402.json");
our $R415 = join "", fixture("rule-415.json");
our $R614 = join "", fixture("rule-614.json");
our $R43x = join ",", map { join "", fixture("rule-$_.json") } 431, 436;
our $R40x = join ",", map { join "", fixture("rule-$_.json") } 403, 404, 405, 412, 417, 439;
our $R4names = join ",", map { join "", fixture("rule-$_.json") } 401, 414;
our $RFIELD = '{"id": 90003, "tag": "FIELD", "where": [{"t": "field"}], "tf": ["lowercase"], "match": [{"op": "pm", "v": ["marker"]}]}';
our $RNAME = '{"id": 90004, "tag": "NAME", "where": [{"t": "file_name"}, {"t": "file_ct"}], "match": [{"op": "eq", "v": ["Shell.PHP", "x/y"]}]}';
our $RHID = '{"id": 90005, "tag": "HIDDEN", "where": [{"t": "file"}], "match": [{"op": "eq", "v": ["inside"]}]}';
# rules that search the whole body: raw, file, field
sub whole { my ($id, $t, @v) = @_;
    qq({"id": $id, "tag": "W$id", "scope": "whole", "where": [{"t": "$t"}], "tf": ["lowercase"], "match": [{"op": "pm_all", "v": [) . join(", ", map { qq("$_") } @v) . "]}]}" }
our $RULES5 = rules(whole(1, "raw", "marker"), whole(2, "file", "marker", '$_get['), whole(3, "field", "marker"));
our $RULES4 = rules($R402, $R416, $RFIELD, $RNAME, $RHID);
our $BodyOn = "    cfm_body on;\n    cfm_waf_rules \$TEST_NGINX_HTML_DIR/rules.json;\n";
our $MP = "multipart/form-data; boundary=b";

# parts: [name, filename (undef: a field), content, more headers]
sub mp { join("", map { my ($n, $f, $c, $h) = @$_;
    "--b\r\nContent-Disposition: form-data; name=\"$n\"" . (defined $f ? "; filename=\"$f\"" : "")
    . "\r\n" . ($h ? "$h\r\n" : "") . "\r\n$c\r\n" } @_) . "--b--\r\n" }

# a file whose content starts at raw byte $at
sub at_2k { my ($at, $c) = @_;
    my $n = $at - length(mp(["p", undef, ""], ["up", "a.jpg", ""])) + length("\r\n--b--\r\n");
    mp(["p", undef, "p" x $n], ["up", "a.jpg", $c]) }

# what PHP reads on from, 10238 bytes into a file it cancels (cfm_body)
our $HIDES = "x" x 10238 . "--b\r\nContent-Disposition: form-data; name=\"h\"; filename=\"h\"\r\n\r\ninside";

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

our $RWHOLE = '{"id": 90011, "tag": "WHOLE", "where": [{"t": "file"}], "tf": ["lowercase"], "scope": "whole", "match": [{"op": "pm", "v": ["far-marker"]}]}';
# cfm_waf_body_v1 on a body the Lua holds: /same, next to the variables of one that came;
# /back, of a GET that is made the POST; /bad, calls it refuses
our $Held = <<'_EOC_';
    location = /same { content_by_lua_block {
        ngx.req.read_body()
        local rc, hits, facts = held(ngx.req.get_body_data() or "")
        if not ngx.req.get_body_data() then return ngx.say("none: ", rc, " ", tostring(hits)) end
        local sent = (ngx.var.cfm_body_facts or "nil"):gsub(" us=%d+$", "")
        ngx.say("same hits=", rc == 0 and hits and hits == ngx.var.cfm_waf_hits and 1 or 0, " facts=",
            (facts or ""):gsub(" us=%d+$", "") == sent and 1 or 0, " ", (hits or "nil"):match("done=1 (.+)") or "-")
    } }
    location = /back { content_by_lua_block {
        local b = { raw = { "application/octet-stream", "<?php system($_GET[1]);" },
            form = { "application/x-www-form-urlencoded", "a=1&b=2" }, none = { "a/b", "" } }
        local ct, body = unpack(b[ngx.var.arg_a])
        ngx.req.read_body()
        local before = tostring(ngx.var.cfm_waf_hits)
        ngx.req.set_method(ngx.HTTP_POST)
        ngx.req.set_header("Content-Type", ct)
        ngx.req.set_body_data(body)
        local rc, hits, facts = held(body)
        ngx.say("before=", before == "nil" and before or "a line", " ", rc, " ", hits, " facts=", facts and "yes" or "no")
    } }
    location = /loaded { content_by_lua_block {
        local C = require("ffi").C
        ngx.say("416=", C.cfm_waf_loaded_v1(nil, 0, 416), " 90002=", C.cfm_waf_loaded_v1(nil, 0, 90002),
            " 1=", C.cfm_waf_loaded_v1(nil, 0, 1))
    } }
    location = /bad { content_by_lua_block {
        local ffi = require "ffi"
        local r, o = require("resty.core.base").get_request(), ffi.new("cfm_waf_lines_t")
        o.size = 8
        local a = ffi.C.cfm_waf_body_v1(r, "x", 1, o)
        -- an answer first: a refused call leaves none of it
        local function refused(...)
            local rc = held("x") == 0 and ffi.C.cfm_waf_body_v1(...)
            return rc, (o.hits.data == nil and o.facts.data == nil) and "empty" or "stale"
        end
        o.size = ffi.sizeof(o)
        ffi.C.cfm_waf_body_v1(r, "x", 1, o)
        local b, was = refused(r, nil, 1, o)
        ffi.C.cfm_waf_body_v1(r, "x", 1, o)
        local c, too = refused(nil, "x", 1, o)
        ngx.say(a, " ", b, " ", was, " ", c, " ", too)
    } }
_EOC_
our $HeldInit = <<'_EOC_';
    init_by_lua_block {
        local ffi = require "ffi"
        ffi.cdef[[
            typedef struct { const unsigned char *data; size_t len; } cfm_waf_str_t;
            typedef struct { uint32_t size; cfm_waf_str_t hits, facts; } cfm_waf_lines_t;
            int cfm_waf_body_v1(void *r, const unsigned char *body, size_t len, cfm_waf_lines_t *out);
            int cfm_waf_loaded_v1(const unsigned char *set, size_t len, unsigned int id);
        ]]
        local o = ffi.new("cfm_waf_lines_t")
        o.size = ffi.sizeof(o)
        function held(body)
            local rc = ffi.C.cfm_waf_body_v1(require("resty.core.base").get_request(), body, #body, o)
            local function of(s) return s.data ~= nil and ffi.string(s.data, s.len) or nil end
            return rc, of(o.hits), of(o.facts)
        end
    }
_EOC_

sub post { my ($path, $body, %h) = @_;
    my $ct = $h{ct} // "application/octet-stream";
    "POST $path HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Type: $ct\r\n"
    . ($h{te} ? "Transfer-Encoding: chunked\r\n" : "Content-Length: " . ($h{cl} // length $body) . "\r\n")
    . "\r\n" . $body }

# rules on the header x-a: [id, tf, match, more]
sub on_header { rules(map { my ($id, $tf, $m, $more) = @$_;
    qq({"id": $id, "tag": "T", "where": [{"t": "header", "key": "x-a"}], "tf": [$tf], ) . ($more // "") . qq("match": [$m]}) } @_) }

# cfm_waf's recorded lua_base64 answers (modules/cfm_waf/tests/transforms.rs)
sub b64 { my @l = grep { /^lua_base64\t/ } fixture("lua.tsv");
    @l >= 200 or die "lua.tsv: only " . @l . " lua_base64 lines";
    join "", @l }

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
 qr/\[warn\].*ngx_cfm: cfm_waf_rules \S+rules\.json: engine=20 sha256=\w{64} set=\w{12} window=32768 loaded=1$/m,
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
[qr/\[warn\].*ngx_cfm: cfm_waf_rules \S+rules\.json: engine=20 sha256=(\w{12})\w{52} set=\1 window=32768 loaded=1 not_loaded=9:where\.t%20args%3A%20not%20in%20this%20engine/]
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
[qr/\[warn\].*cfm_waf_rules \S+: engine=20 sha256=\w{64} set=\w{12} window=32768 loaded=0 error=not%20JSON/,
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
v1=20 416=1 402=0 other=0 short=0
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


=== TEST 13: legs: the first leg, on the raw bytes, a text field included
--- http_config eval: $::BodyOn
--- config eval: $::Config
--- user_files eval
">>> rules.json\n$::RULES4"
--- raw_request eval
my $b = ::mp(['note', undef, 'x <?PHP y']);
::post("/up", $b, ct => $::MP)
--- response_body_like eval
my $b = ::mp(['note', undef, 'x <?PHP y']);
qr/\Ahits=\[v=1 set=\w{12} done=1 402:UPLOAD_PHP_TAG;t=raw;o=@{[index($b, q(<?PHP))]};past=0\]\n\z/
--- no_error_log
[error]



=== TEST 14: legs: the second, on one file
--- http_config eval: $::BodyOn
--- config eval: $::Config
--- user_files eval
">>> rules.json\n$::RULES4"
--- raw_request eval
my $b = ::mp(['up', 'a.jpg', 'xx $_GET[1] <? yy']);
::post("/up", $b, ct => $::MP)
--- response_body_like eval
my $b = ::mp(['up', 'a.jpg', 'xx $_GET[1] <? yy']);
qr/\Ahits=\[v=1 set=\w{12} done=1 402:UPLOAD_PHP_SUPERGLOBAL;t=file;k=up;o=@{[index($b, q($_GET))]};past=0\]\n\z/
--- no_error_log
[error]



=== TEST 15: legs: the third, on the raw bytes again
--- http_config eval: $::BodyOn
--- config eval: $::Config
--- user_files eval
">>> rules.json\n$::RULES4"
--- raw_request eval
my $b = ::mp(['up', 'a.mvg', 'push GRAPHIC-context']);
::post("/up", $b, ct => $::MP)
--- response_body_like eval
my $b = ::mp(['up', 'a.mvg', 'push GRAPHIC-context']);
qr/\Ahits=\[v=1 set=\w{12} done=1 402:UPLOAD_IMAGEMAGICK_MVG;t=raw;o=@{[index($b, q(push G))]};past=0\]\n\z/
--- no_error_log
[error]



=== TEST 16: the two needles in two files are not one file's
--- http_config eval: $::BodyOn
--- config eval: $::Config
--- user_files eval
">>> rules.json\n$::RULES4"
--- raw_request eval
my $b = ::mp(['a', 'a.jpg', '$_GET[1]'], ['b', 'b.jpg', '<? yy']);
::post("/up", $b, ct => $::MP)
--- response_body_like eval
my $b = ::mp(['a', 'a.jpg', '$_GET[1]'], ['b', 'b.jpg', '<? yy']);
qr/\Ahits=\[v=1 set=\w{12} done=1\]\n\z/
--- no_error_log
[error]



=== TEST 17: the file in chunks of 1 to 5 bytes
--- http_config eval: $::BodyOn
--- config eval: $::Config
--- user_files eval
">>> rules.json\n$::RULES4"
--- raw_request eval
my $b = ::mp(['up', 'a.jpg', 'xx $_GET[1] <? yy']);
my $out = ""; my $i = 0;
while (length $b) { my $n = 1 + $i++ % 5; $n = length $b if $n > length $b;
    $out .= sprintf("%x\r\n", $n) . substr($b, 0, $n, "") . "\r\n" }
::post("/up", $out . "0\r\n\r\n", te => 1, ct => $::MP)
--- response_body_like eval
my $b = ::mp(['up', 'a.jpg', 'xx $_GET[1] <? yy']);
qr/\Ahits=\[v=1 set=\w{12} done=1 402:UPLOAD_PHP_SUPERGLOBAL;t=file;k=up;o=@{[index($b, q($_GET))]};past=0\]\n\z/
--- no_error_log
[error]



=== TEST 18: a file across the 2 KB line: the needle ends on its last byte
--- http_config eval: $::BodyOn
--- config eval: $::Config
--- user_files eval
">>> rules.json\n$::RULES4"
--- raw_request eval
my $b = ::at_2k(2037, '$_GET[1] <?');
::post("/up", $b, ct => $::MP)
--- response_body_like eval
my $b = ::at_2k(2037, '$_GET[1] <?');
qr/\Ahits=\[v=1 set=\w{12} done=1 402:UPLOAD_PHP_SUPERGLOBAL;t=file;k=up;o=2037;past=0\]\n\z/
--- no_error_log
[error]



=== TEST 19: one byte further: past what the leg reads
--- http_config eval: $::BodyOn
--- config eval: $::Config
--- user_files eval
">>> rules.json\n$::RULES4"
--- raw_request eval
my $b = ::at_2k(2038, '$_GET[1] <?');
::post("/up", $b, ct => $::MP)
--- response_body_like eval
my $b = ::at_2k(2038, '$_GET[1] <?');
qr/\Ahits=\[v=1 set=\w{12} done=1\]\n\z/
--- no_error_log
[error]



=== TEST 20: fields: multipart, decoded only where PHP decodes
--- http_config eval: $::BodyOn
--- config eval: $::Config
--- user_files eval
">>> rules.json\n$::RULES4"
--- raw_request eval
my $b = ::mp(['a', undef, '%6darker'], ['f', 'f', 'marker'], ['x[y]', undef, 'the MARKER']);
::post("/up", $b, ct => $::MP)
--- response_body_like eval
my $b = ::mp(['a', undef, '%6darker'], ['f', 'f', 'marker'], ['x[y]', undef, 'the MARKER']);
qr/\Ahits=\[v=1 set=\w{12} done=1 90003:FIELD;t=field;k=x%5By%5D;o=@{[index($b, q(MARKER))]};past=0\]\n\z/
--- no_error_log
[error]



=== TEST 21: fields: urlencoded, as PHP decodes them
--- http_config eval: $::BodyOn
--- config eval: $::Config
--- user_files eval
">>> rules.json\n$::RULES4"
--- raw_request eval
my $b = 'a=1&x%5B%5D=the+%6dark%65r&b=2';
::post("/up", $b, ct => "application/x-www-form-urlencoded")
--- response_body_like eval
my $b = 'a=1&x%5B%5D=the+%6dark%65r&b=2';
qr/\Ahits=\[v=1 set=\w{12} done=1 90003:FIELD;t=field;k=x%5B%5D;o=16;past=0\]\n\z/
--- no_error_log
[error]



=== TEST 22: a file's name and type as PHP stores them; one without a name is no file
--- http_config eval: $::BodyOn
--- config eval: $::Config
--- user_files eval
">>> rules.json\n$::RULES4"
--- raw_request eval
my $b = ::mp(['none', '', 'inside', 'Content-Type: x/y'], ['up', 'C:\\\\d\\\\Shell.PHP', 'z']);
::post("/up", $b, ct => $::MP)
--- response_body_like eval
my $b = ::mp(['none', '', 'inside', 'Content-Type: x/y'], ['up', 'C:\\\\d\\\\Shell.PHP', 'z']);
qr/\Ahits=\[v=1 set=\w{12} done=1 90004:NAME;t=file_name;k=up;o=@{[index($b, qq(\r\n\r\nz)) + 4]};past=0\]\n\z/
--- no_error_log
[error]



=== TEST 23: the part PHP finds inside a file MAX_FILE_SIZE cancels (glued=1: a hit counts, a miss is nr=)
--- http_config eval: $::BodyOn
--- config eval: $::Config
--- user_files eval
">>> rules.json\n$::RULES4"
--- raw_request eval
my $b = ::mp(['MAX_FILE_SIZE', undef, '9'], ['up', 'a.jpg', $::HIDES]);
::post("/up", $b, ct => $::MP)
--- response_body_like eval
my $b = ::mp(['MAX_FILE_SIZE', undef, '9'], ['up', 'a.jpg', $::HIDES]);
qr/\Ahits=\[v=1 set=\w{12} done=1 nr=402,90003,90004 90005:HIDDEN;t=file;k=h;o=@{[index($b, q(inside))]};past=0\]\n\z/
--- no_error_log
[error]



=== TEST 24: cfm_body off: a leg that needs a file is nr=, 416 is answered
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- user_files eval
">>> rules.json\n$::RULES4"
--- raw_request eval
my $b = ::mp(['up', 'a.jpg', 'xx $_GET[1] <? yy']);
::post("/up", $b, ct => $::MP)
--- response_body_like eval
my $b = ::mp(['up', 'a.jpg', 'xx $_GET[1] <? yy']);
qr/\Ahits=\[v=1 set=\w{12} done=1 nr=402,90003,90004,90005\]\n\z/
--- no_error_log
[error]



=== TEST 25: cfm_body off: a leg before it still hits
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- user_files eval
">>> rules.json\n$::RULES4"
--- raw_request eval
my $b = ::mp(['up', 'a.jpg', '<?php']);
::post("/up", $b, ct => $::MP)
--- response_body_like eval
my $b = ::mp(['up', 'a.jpg', '<?php']);
qr/\Ahits=\[v=1 set=\w{12} done=1 nr=90003,90004,90005 402:UPLOAD_PHP_TAG;t=raw;o=@{[index($b, q(<?php))]};past=0\]\n\z/
--- no_error_log
[error]



=== TEST 26: two Content-Type lines: PHP reads them joined, the boundary ends at the comma
--- http_config eval: $::BodyOn
--- config eval: $::Config
--- user_files eval
">>> rules.json\n$::RULES4"
--- raw_request eval
my $b = ::mp(['up', 'a.jpg', 'xx $_GET[1] <? yy']);
"POST /up HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Type: $::MP\r\nContent-Type: text/plain\r\nContent-Length: " . length($b) . "\r\n\r\n" . $b
--- response_body_like eval
my $b = ::mp(['up', 'a.jpg', 'xx $_GET[1] <? yy']);
qr/\Ahits=\[v=1 set=\w{12} done=1 402:UPLOAD_PHP_SUPERGLOBAL;t=file;k=up;o=@{[index($b, q($_GET))]};past=0\]\n\z/
--- no_error_log
[error]



=== TEST 27: an empty first Content-Type line: no multipart to PHP, so no file
--- http_config eval: $::BodyOn
--- config eval: $::Config
--- user_files eval
">>> rules.json\n$::RULES4"
--- raw_request eval
my $b = ::mp(['up', 'a.jpg', 'xx $_GET[1] <? yy']);
"POST /up HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Type: \r\nContent-Type: $::MP\r\nContent-Length: " . length($b) . "\r\n\r\n" . $b
--- response_body_like eval
my $b = ::mp(['up', 'a.jpg', 'xx $_GET[1] <? yy']);
qr/\Ahits=\[v=1 set=\w{12} done=1\]\n\z/
--- no_error_log
[error]



=== TEST 28: a Content-Type changed after the body was read: nr=, never a miss
--- http_config eval: $::BodyOn
--- config
    location = /up {
        content_by_lua_block {
            ngx.req.read_body()
            ngx.req.set_header("Content-Type", "multipart/form-data; boundary=b")
            ngx.say("hits=[", ngx.var.cfm_waf_hits or "nil", "]")
        }
    }
--- user_files eval
">>> rules.json\n" . ::rules($::R402, $::R416)
--- raw_request eval
::post("/up", "x" x 3000, ct => "text/plain")
--- response_body_like eval
qr/\Ahits=\[v=1 set=\w{12} done=1 nr=402\]\n\z/
--- no_error_log
[error]



=== TEST 29: ... a rule that reads only files too, though the whole body was kept
--- http_config eval: $::BodyOn
--- config
    location = /up {
        content_by_lua_block {
            ngx.req.read_body()
            ngx.req.set_header("Content-Type", "multipart/form-data; boundary=b")
            ngx.say("hits=[", ngx.var.cfm_waf_hits or "nil", "]")
        }
    }
--- user_files eval
">>> rules.json\n" . ::rules($::RHID, $::RNAME, $::R416)
--- raw_request eval
::post("/up", "x" x 100, ct => "text/plain")
--- response_body_like eval
qr/\Ahits=\[v=1 set=\w{12} done=1 nr=90005,90004\]\n\z/
--- no_error_log
[error]



=== TEST 30: the same type set again: the parts stand
--- http_config eval: $::BodyOn
--- config
    location = /up {
        content_by_lua_block {
            ngx.req.read_body()
            ngx.req.set_header("Content-Type", ngx.var.http_content_type)
            ngx.say("hits=[", ngx.var.cfm_waf_hits or "nil", "]")
        }
    }
--- user_files eval
">>> rules.json\n" . ::rules($::RHID)
--- raw_request eval
::post("/up", ::mp(["up", "a.txt", "inside"]), ct => $::MP)
--- response_body_like eval
qr/\Ahits=\[v=1 set=\w{12} done=1 90005:HIDDEN;t=file;k=up;o=\d+;past=0\]\n\z/
--- no_error_log
[error]



=== TEST 31: ... and so when it was sent on two lines and the first is set again
--- http_config eval: $::BodyOn
--- config
    location = /up {
        content_by_lua_block {
            ngx.req.read_body()
            ngx.req.set_header("Content-Type", ngx.req.get_headers()["Content-Type"][1])
            ngx.say("hits=[", ngx.var.cfm_waf_hits or "nil", "]")
        }
    }
--- user_files eval
">>> rules.json\n" . ::rules($::RHID)
--- raw_request eval
my $b = ::mp(["up", "a.txt", "inside"]);
"POST /up HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Type: $::MP\r\nContent-Type: x/y\r\nContent-Length: " . length($b) . "\r\n\r\n" . $b
--- response_body_like eval
qr/\Ahits=\[v=1 set=\w{12} done=1 90005:HIDDEN;t=file;k=up;o=\d+;past=0\]\n\z/
--- no_error_log
[error]



=== TEST 32: ... but set to both joined, the second line stays and the origin reads a third type: nr=
--- http_config eval: $::BodyOn
--- config
    location = /up {
        content_by_lua_block {
            ngx.req.read_body()
            ngx.req.set_header("Content-Type", ngx.var.http_content_type)
            ngx.say("hits=[", ngx.var.cfm_waf_hits or "nil", "] lines=", #ngx.req.get_headers()["Content-Type"])
        }
    }
--- user_files eval
">>> rules.json\n" . ::rules($::RHID)
--- raw_request eval
my $b = ::mp(["up", "a.txt", "inside"]);
"POST /up HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Type: $::MP\r\nContent-Type: x/y\r\nContent-Length: " . length($b) . "\r\n\r\n" . $b
--- response_body_like eval
qr/\Ahits=\[v=1 set=\w{12} done=1 nr=90005\] lines=2\n\z/
--- no_error_log
[error]



=== TEST 33: a changed Content-Type: the body's status is not known either
--- http_config eval: $::BodyOn
--- config
    location = /up {
        content_by_lua_block {
            ngx.req.read_body()
            ngx.req.set_header("Content-Type", "multipart/form-data; boundary=b")
            ngx.say("hits=[", ngx.var.cfm_waf_hits or "nil", "]")
        }
    }
--- user_files eval
">>> rules.json\n" . ::rules($::RMAL)
--- raw_request eval
::post("/up", "x" x 100, ct => "text/plain")
--- response_body_like eval
qr/\Ahits=\[v=1 set=\w{12} done=1 nr=90002\]\n\z/
--- no_error_log
[error]



=== TEST 34: parts PHP may read otherwise (glued=1), and no hit in the ones listed: nr=, never a miss
--- http_config eval: $::BodyOn
--- config eval: $::Config
--- user_files eval
">>> rules.json\n" . ::rules($::RFIELD, $::RNAME, $::RHID)
--- raw_request eval
::post("/up", ::mp(["up", "a.txt", "xx--b\r\nyy"]), ct => $::MP)
--- response_body_like eval
qr/\Ahits=\[v=1 set=\w{12} done=1 nr=90003,90004,90005\]\n\z/
--- no_error_log
[error]



=== TEST 35: HTTP/2: the file in DATA frames of 5 bytes
--- http_config eval: $::BodyOn
--- config
    http2 on;
    location = /up {
        content_by_lua_block {
            ngx.req.read_body()
            ngx.log(ngx.WARN, "hits=[", ngx.var.cfm_waf_hits or "nil", "]")
            ngx.say("ok")
        }
    }
--- user_files eval
">>> rules.json\n$::RULES4"
--- raw_request eval
my $b = ::mp(['up', 'a.jpg', 'xx $_GET[1] <? yy']);
my $out = ::preface() . ::settings() . ::frame(1, 0x04, 1, "\x83\x86\x04\x03/up\x41\x09localhost"
  . "\x0f\x10" . chr(length $::MP) . $::MP . "\x0f\x0d" . chr(length length $b) . length($b));
while (length $b) { my $d = substr($b, 0, 5, ""); $out .= ::frame(0, length $b ? 0 : 1, 1, $d) }
$out
--- ignore_response
--- abort
--- timeout: 1
--- error_log eval
qr/hits=\[v=1 set=\w{12} done=1 402:UPLOAD_PHP_SUPERGLOBAL;t=file;k=up;o=\d+;past=0\]/
--- no_error_log
[error]



=== TEST 36: each transform in a rule
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- user_files eval
my $pm = sub { qq({"op": "pm", "v": ["$_[0]"]}) };
">>> rules.json\n" . ::on_header(
  [1, '"lua_normalize"', $pm->("<?php")],
  [2, '"html_entity", "lowercase"', $pm->("<script")],
  [3, '"remove_sql_comments"', $pm->("union")],
  [4, '"json_unescape_ascii"', $pm->("a'b")],
  [5, '"remove_nulls", "compress_ws"', $pm->("x y")],
  [6, '"cmdline"', $pm->("cat/etc")],
  [7, '"escape_seq"', $pm->("AB")],
  [8, '"lua_base64"', $pm->("<?php")])
--- raw_requests eval
[map { "POST /up HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Length: 1\r\nX-A: $_\r\n\r\na" }
  "%253C%3FPHP &lt;SCRIPT un/*x*/ion a\\u0027b", "x \t y c^a\"t /etc \\x41\\102", "PD9waHAg"]
--- response_body_like eval
[qr/ done=1 1:T;t=header;k=x-a;o=\d+;past=0 2:\S+ 3:\S+ 4:\S+\]$/,
 qr/ done=1 5:T;t=header;k=x-a;o=\d+;past=0 6:\S+ 7:\S+\]$/,
 qr/ done=1 8:T;t=header;k=x-a;o=0;past=0\]$/]
--- no_error_log
[error]



=== TEST 37: the operators, and what a rule cannot have
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- user_files eval
">>> rules.json\n" . ::on_header(
  [1, '', '{"op": "rx", "v": "(?i)system\\\\s*\\\\(\\\\s*\\\\$_(?:get|post)"}'],
  [2, '', '{"op": "prefix", "v": ["ab", "xy"]}'],
  [3, '', '{"op": "suffix", "v": [".php"]}'],
  [4, '', '{"op": "byte_range", "v": "32-126"}'],
  [5, '', '{"op": "validate_utf8"}'],
  [6, '', '{"op": "validate_urlenc"}'],
  [7, '"lua_normalize"', '{"op": "pm", "v": ["%3c"]}', '"multi": true, '],
  [8, '"lua_normalize"', '{"op": "pm", "v": ["%3c"]}'],
  [9, '', '{"op": "rx", "v": "a(?=b)"}'])
--- raw_requests eval
[map { "POST /up HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Length: 1\r\nX-A: $_\r\n\r\na" }
  "x=SyStem ( \$_GET[1])", "xy.php", "a\xffb", "a%zz", "%3c", "clean"]
--- response_body_like eval
[qr/ done=1 1:T;t=header;k=x-a;o=16;past=0\]$/,
 qr/ done=1 2:T;t=header;k=x-a;o=0;past=0 3:T;t=header;k=x-a;o=2;past=0\]$/,
 qr/ done=1 4:T;t=header;k=x-a;o=1;past=0 5:T;t=header;k=x-a;o=1;past=0\]$/,
 qr/ done=1 6:T;t=header;k=x-a;o=1;past=0\]$/,
 qr/ done=1 7:T;t=header;k=x-a;o=0;past=0\]$/,
 qr/ done=1\]$/]
--- no_error_log
[error]



=== TEST 38: rx on a request that asks too much of it: nr=, and the next one is answered
--- http_config eval: $::BodyOn
--- config eval: $::Config
--- user_files eval
">>> rules.json\n" . ::rules('{"id": 1, "tag": "T", "where": [{"t": "raw"}], "head": 32768, "match": [{"op": "rx", "v": "a[ab]{100}c"}]}', $::R416)
--- raw_requests eval
srand(7);
my $bad = join "", map { rand() < 0.5 ? "a" : "b" } 1..32768;
[::post("/up", $bad), ::post("/up", "x" x 9000 . "a" x 101 . "c"), ::post("/up", $bad), ::post("/up", "x")]
--- response_body_like eval
[qr/ done=1 nr=1\]$/, qr/ done=1 1:T;t=raw;o=9102;past=0\]$/, qr/ done=1 nr=1\]$/, qr/ done=1\]$/]
--- no_error_log
[error]



=== TEST 39: lua_base64 is the edge's ngx.decode_base64
--- config
    location = /up {
        content_by_lua_block {
            local function hex(s) return (s:gsub(".", function(c) return ("%02x"):format(c:byte()) end)) end
            local n, bad = 0, 0
            for l in io.lines(ngx.config.prefix() .. "html/b64.tsv") do
                local v, want = l:match("^lua_base64\t(%x*)\t(%w*)$")
                v = v:gsub("%x%x", function(b) return string.char(tonumber(b, 16)) end)
                local got = ngx.decode_base64(v)
                n = n + 1
                if (got and hex(got) or "nil") ~= want then
                    bad = bad + 1
                    ngx.say(l, " is ", got and hex(got) or "nil")
                end
            end
            ngx.say(n >= 200 and "enough" or n, " bad=", bad)
        }
    }
--- user_files eval
">>> b64.tsv\n" . ::b64()
--- request
GET /up
--- response_body
enough bad=0
--- no_error_log
[error]



=== TEST 40: "scope": "whole": a file, a field and the raw bytes past 32 KB
--- http_config eval: $::BodyOn
--- config eval: $::Config
--- user_files eval
">>> rules.json\n$::RULES5"
--- raw_requests eval
[::post("/up", ::mp(["up", "a.jpg", "." x 40000 . 'Marker $_GET[1]']), ct => $::MP),
 ::post("/up", ::mp(["pad", undef, "." x 40000], ["q", undef, "x MARKER"]), ct => $::MP),
 ::post("/up", "pad=" . "." x 40000 . "&q=x+M%41RKER+y", ct => "application/x-www-form-urlencoded"),
 ::post("/up", "." x 40000 . "marker"),
 ::post("/up", "." x 40000)]
--- response_body_like eval
my $f = ::mp(["up", "a.jpg", "." x 40000 . 'Marker $_GET[1]']);
my $q = ::mp(["pad", undef, "." x 40000], ["q", undef, "x MARKER"]);
[qr/\Ahits=\[v=1 set=\w{12} done=1 1:W1;t=raw;o=@{[index($f, "Marker") + 6]};past=1 2:W2;t=file;k=up;o=@{[index($f, '$_GET[') + 6]};past=1\]\n\z/,
 qr/ done=1 1:W1;t=raw;o=@{[index($q, "MARKER") + 6]};past=1 3:W3;t=field;k=q;o=@{[index($q, "MARKER") + 6]};past=1\]$/,
 qr/ done=1 3:W3;t=field;k=q;o=40017;past=1\]$/,
 qr/ done=1 1:W1;t=raw;o=40006;past=1\]$/,
 qr/ done=1\]$/]
--- no_error_log
[error]



=== TEST 41: a match on each side of the window, and one that ends on its last byte
--- http_config eval: $::BodyOn
--- config eval: $::Config
--- user_files eval
">>> rules.json\n$::RULES5"
--- raw_requests eval
[::post("/up", "marker" . "." x 40000 . "marker"), ::post("/up", "." x 32762 . "marker"), ::post("/up", "." x 32763 . "marker")]
--- response_body_like eval
[qr/ done=1 1:W1;t=raw;o=6;past=0 1:W1;t=raw;o=40012;past=1\]$/,
 qr/ done=1 1:W1;t=raw;o=32768;past=0\]$/,
 qr/ done=1 1:W1;t=raw;o=32769;past=1\]$/]
--- no_error_log
[error]



=== TEST 42: the body in chunks of 1 to 5 bytes behind the padding
--- http_config eval: $::BodyOn
--- config eval: $::Config
--- user_files eval
">>> rules.json\n$::RULES5"
--- raw_request eval
my $b = ::mp(["up", "a.jpg", "." x 33000 . 'marker $_GET[1]']);
my $out = sprintf("%x\r\n", 33000) . substr($b, 0, 33000, "") . "\r\n"; my $i = 0;
while (length $b) { my $n = 1 + $i++ % 5; $n = length $b if $n > length $b;
    $out .= sprintf("%x\r\n", $n) . substr($b, 0, $n, "") . "\r\n" }
::post("/up", $out . "0\r\n\r\n", te => 1, ct => $::MP)
--- response_body_like eval
my $b = ::mp(["up", "a.jpg", "." x 33000 . 'marker $_GET[1]']);
qr/ done=1 1:W1;t=raw;o=@{[index($b, "marker") + 6]};past=1 2:W2;t=file;k=up;o=@{[index($b, '$_GET[') + 6]};past=1\]\n\z/
--- no_error_log
[error]



=== TEST 43: a body nginx writes to disk
--- http_config eval: $::BodyOn
--- config eval: "    client_body_buffer_size 1k;\n    client_body_in_file_only clean;\n" . $::Config
--- user_files eval
">>> rules.json\n$::RULES5"
--- raw_request eval
::post("/up", ::mp(["up", "a.jpg", "." x 300000 . 'marker $_GET[1]']), ct => $::MP)
--- response_body_like eval
my $b = ::mp(["up", "a.jpg", "." x 300000 . 'marker $_GET[1]']);
qr/ done=1 1:W1;t=raw;o=@{[index($b, "marker") + 6]};past=1 2:W2;t=file;k=up;o=@{[index($b, '$_GET[') + 6]};past=1\]\n\z/
--- no_error_log
[error]



=== TEST 44: behind 300 files that each have all of it but one byte, and two files' needles are not one's
--- http_config eval: $::BodyOn
--- config eval: $::Config
--- user_files eval
">>> rules.json\n" . ::rules(::whole(2, "file", "marker", '$_get['))
--- raw_requests eval
my @d = map { ["f$_", "a.txt", $_ % 2 ? 'marker marker $_GET' : '$_GET[ $_GET[ marke'] } 1..300;
[::post("/up", ::mp(@d, ["last", "a.txt", '$_GET[1] marker']), ct => $::MP), ::post("/up", ::mp(@d), ct => $::MP)]
--- response_body_like eval
my @d = map { ["f$_", "a.txt", $_ % 2 ? 'marker marker $_GET' : '$_GET[ $_GET[ marke'] } 1..300;
my $b = ::mp(@d, ["last", "a.txt", '$_GET[1] marker']);
[qr/ done=1 2:W2;t=file;k=last;o=@{[index($b, '$_GET[1] marker') + 15]};past=\d\]$/, qr/ done=1\]$/]
--- no_error_log
[error]



=== TEST 45: cfm_body off: the raw bytes are searched, a file or a field is nr=
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- user_files eval
">>> rules.json\n$::RULES5"
--- raw_request eval
::post("/up", ::mp(["up", "a.jpg", "." x 40000 . 'marker $_GET[1]']), ct => $::MP)
--- response_body_like
 done=1 nr=2,3 1:W1;t=raw;o=\d+;past=1\]$
--- no_error_log
[error]



=== TEST 46: a Content-Type changed after the body was read: the parts are nr=, the raw bytes are what they were
--- http_config eval: $::BodyOn
--- config
    location = /up {
        content_by_lua_block {
            ngx.req.read_body()
            ngx.req.set_header("Content-Type", "text/plain")
            ngx.say("hits=[", ngx.var.cfm_waf_hits or "nil", "]")
        }
    }
--- user_files eval
">>> rules.json\n$::RULES5"
--- raw_request eval
::post("/up", ::mp(["up", "a.jpg", "." x 40000 . 'marker $_GET[1]']), ct => $::MP)
--- response_body_like
 done=1 nr=2,3 1:W1;t=raw;o=\d+;past=1\]$
--- no_error_log
[error]



=== TEST 47: HTTP/2: DATA frames of 7 bytes behind the padding
--- http_config eval: $::BodyOn
--- config
    http2 on;
    location = /up {
        content_by_lua_block {
            ngx.req.read_body()
            ngx.log(ngx.WARN, "hits=[", ngx.var.cfm_waf_hits or "nil", "]")
            ngx.say("ok")
        }
    }
--- user_files eval
">>> rules.json\n$::RULES5"
--- raw_request eval
my $b = ::mp(['up', 'a.jpg', "." x 33000 . 'marker $_GET[1]']);
my $out = ::preface() . ::settings() . ::frame(1, 0x04, 1, "\x83\x86\x04\x03/up\x41\x09localhost"
  . "\x0f\x10" . chr(length $::MP) . $::MP . "\x0f\x0d" . chr(length length $b) . length($b));
while (length $b > 1000) { $out .= ::frame(0, 0, 1, substr($b, 0, 1000, "")) }
while (length $b) { my $d = substr($b, 0, 7, ""); $out .= ::frame(0, length $b ? 0 : 1, 1, $d) }
$out
--- ignore_response
--- abort
--- timeout: 1
--- error_log eval
qr/hits=\[v=1 set=\w{12} done=1 1:W1;t=raw;o=\d+;past=1 2:W2;t=file;k=up;o=\d+;past=1\]/
--- no_error_log
[error]



=== TEST 48: rule 402's checks: an opener with code behind it, and one that is text
--- http_config eval: $::BodyOn
--- config eval: $::Config
--- user_files eval
">>> rules.json\n" . ::rules($::R402)
--- raw_requests eval
[map { ::post("/up", ::mp(['t', undef, 'x'], ['up', 'a.jpg', $_]), ct => $::MP) }
  '..<?=/**/1.SYSTEM("id")?>', '..<?= DEBUG ? "on" : "off" ?>', "." x 2048 . '<?=$x',
  '..<? $_GET[1]', '..<Script Language="PHP"> $_COOKIE[1]', '<?xml version="1.0"?> $_GET[1]', '..<?xml:$_GET[1]']
--- response_body_like eval
[qr/ done=1 402:UPLOAD_PHP_TAG;t=raw;o=0;past=0\]$/,
 qr/ done=1\]$/,
 qr/ done=1\]$/,
 (map { qr/ done=1 402:UPLOAD_PHP_SUPERGLOBAL;t=file;k=up;o=\d+;past=0\]$/ } 1 .. 2),
 qr/ done=1\]$/,
 qr/ done=1 402:UPLOAD_PHP_SUPERGLOBAL;t=file;k=up;o=\d+;past=0\]$/]
--- no_error_log
[error]


=== TEST 49: rule 415: PHP or JSP code in a file, what chance puts in a photo, and the 16 KB it reads
--- http_config eval: $::BodyOn
--- config eval: $::Config
--- user_files eval
">>> rules.json\n" . ::rules($::R415)
--- raw_requests eval
[map { ::post("/up", ::mp(['t', undef, '<?php <jsp:'], ['a', 'a.jpg', 'x'], ['up', 'b.jpg', "\xff\xd8\xff" . $_]), ct => $::MP) }
  '<?PHP f()', '<? Echo $a; f();', '<JSP:x', "<?ABC(\xff", "<?ABC(\xff <JSP:x", '<?xml version="1.0"?>',
  "." x 15000 . '<? system($a);', "." x 16384 . '<?php']
--- response_body_like eval
[(map { qr/ done=1 415:UPLOAD_PHP_TAG_DEEP;t=file;k=up;o=\d+;past=0\]$/ } 1 .. 2),
 qr/ done=1 415:UPLOAD_JSP_TAG_DEEP;t=file;k=up;o=\d+;past=0\]$/,
 qr/ done=1 415:UPLOAD_PHP_TAG_CHANCE;t=file;k=up;o=\d+;past=0\]$/,
 qr/ done=1 415:UPLOAD_JSP_TAG_DEEP;t=file;k=up;o=\d+;past=0\]$/,
 qr/ done=1\]$/,
 qr/ done=1 415:UPLOAD_PHP_TAG_DEEP;t=file;k=up;o=\d+;past=0\]$/,
 qr/ done=1\]$/]
--- no_error_log
[error]


=== TEST 50: rules 431 and 436: a call by a hidden name, in any body, in the 2 KB they read
--- http_config eval: $::BodyOn
--- config eval: $::Config
--- user_files eval
">>> rules.json\n" . ::rules($::R43x)
--- raw_requests eval
[(map { ::post("/up", $_) }
  '$f = $t_o[61].$t_o[7] . $t_o[34];', '$t[1].$t[2].$T[3]',
  'gzinflate(Base64_Decode(strrev($p)))', 'gzinflate(base64_decode($p))',
  '$t[1].$t[2].$t[3];gzinflate(base64_decode(strrev($p)))',
  "." x 2031 . '$t[1].$t[2].$t[3]', "." x 2032 . '$t[1].$t[2].$t[3]'),
 ::post("/up", ::mp(['up', 'b.jpg', "\xff\xd8\xff" . '$t[1].$t[2].$t[3]']), ct => $::MP)]
--- response_body_like eval
[qr/ done=1 431:CHAR_POOL_BUILDER;t=raw;o=0;past=0\]$/, qr/ done=1\]$/,
 qr/ done=1 436:DECODE_CHAIN;t=raw;o=0;past=0\]$/, qr/ done=1\]$/,
 qr/ done=1 431:CHAR_POOL_BUILDER;t=raw;o=0;past=0 436:DECODE_CHAIN;t=raw;o=0;past=0\]$/,
 qr/ done=1 431:CHAR_POOL_BUILDER;t=raw;o=0;past=0\]$/, qr/ done=1\]$/,
 qr/ done=1 431:CHAR_POOL_BUILDER;t=raw;o=0;past=0\]$/]
--- no_error_log
[error]



=== TEST 51: rules 403, 404, 405, 412, 417 and 439: scored code, by the type the body says it is
--- http_config eval: $::BodyOn
--- config eval: $::Config
--- user_files eval
">>> rules.json\n" . ::rules($::R40x)
--- raw_requests eval
my $form = "application/x-www-form-urlencoded";
my $shell = '<?php eval($_POST[1]);';
my $obf = 'eval(gzinflate(base64_decode($x)));';
[::post("/up", "x=%3C?php+eval(\$_POST[1]);", ct => $form), ::post("/up", "x=<?php+eval+(\$_POST[1]);", ct => "text/plain"),
 ::post("/up", $shell, ct => "image/png"),
 ::post("/up", "x" x 2040 . $shell, ct => $form),
 ::post("/up", '{"a":"\u003c?php eval(\u0024_POST[1]);"}', ct => "application/json"),
 ::post("/up", ::mp(["a", undef, $shell], ["up", "a.txt", "x"]), ct => $::MP),
 ::post("/up", ::mp(["up", "a.txt", $shell]), ct => $::MP),
 ::post("/up", $obf, ct => $form), ::post("/up", ::mp(["up", "a.txt", $obf]), ct => $::MP),
 ::post("/up", ::mp(["up", "a.JPG", "\xff\xd8<?php 1"]), ct => $::MP),
 ::post("/up", ::mp(["up", "a.txt", "GIF89a<script>1", "Content-Type: image/gif"]), ct => $::MP),
 ::post("/up", ::mp(["up", "a.txt", "\xff\xd8<?php 1"]), ct => $::MP),
 ::post("/up", "(" x 10 . "1" x 42 . "^^^^....")]
--- response_body_like eval
[qr/ done=1 404:RAW_EVAL_POST;\S+ 417:RAW_EVAL_POST;\S+\]$/, qr/ done=1\]$/,
 qr/ done=1\]$/,
 qr/ done=1 405:OBFUSCATED_[0-9A-F]{4};\S+ 417:RAW_EVAL_POST;\S+\]$/,
 qr/ done=1 417:RAW_EVAL_POST;\S+\]$/,
 qr/ done=1 417:RAW_EVAL_POST;t=field;\S+\]$/,
 qr/ done=1\]$/,
 qr/ done=1 405:OBFUSCATED_[0-9A-F]{4};\S+\]$/, qr/ done=1 403:OBFUSCATED_[0-9A-F]{4};\S+\]$/,
 qr/ done=1 412:POLYGLOT_PHP;t=file;\S+\]$/,
 qr/ done=1 412:POLYGLOT_SCRIPT;t=file;\S+\]$/,
 qr/ done=1\]$/,
 qr/ done=1 439:NUMERIC_XOR_OBFUSCATION;\S+\]$/]
--- no_error_log
[error]

=== TEST 52: rules 401 and 414: what an uploaded file is called, and the names inside a zip
--- http_config eval: $::BodyOn
--- config eval: $::Config
--- user_files eval
">>> rules.json\n" . ::rules($::R4names)
--- raw_requests eval
sub zip { my ($n) = @_; "PK\3\4" . "\0" x 22 . pack("v", length $n) . "\0\0$n" . "x" x 20 }
[::post("/up", ::mp(["up", "a.PHP", "x"]), ct => $::MP),
 ::post("/up", ::mp(["up", "a.jpg", "x"], ["up2", "b/.user.ini", "x"]), ct => $::MP),
 # only PHP's reader puts the name together
 ::post("/up", ::mp(["up", "a.p\r\nhp", "x"]), ct => $::MP),
 ::post("/up", ::mp(["up", "a.pharma.pdf", "x"]), ct => $::MP),
 ::post("/up", 'filename="a.php"', ct => "application/x-www-form-urlencoded"),
 ::post("/up", ::mp(["up", "a.zip", zip("fonts/x.woff") . zip("fonts/x.phtml")]), ct => $::MP),
 ::post("/up", ::mp(["up", "a.zip", zip("fonts/x.woff")]), ct => $::MP),
 ::post("/up", ::mp(["p", undef, "p" x 32700], ["up", "a.php", "x"]), ct => $::MP)]
--- response_body_like eval
[qr/ done=1 401:UPLOAD_FNAME_PHP;t=raw;\S+\]$/,
 qr/ done=1 401:UPLOAD_FNAME_USER_INI;t=raw;\S+\]$/,
 qr/ done=1 401:UPLOAD_FNAME_PHP;t=file_name;\S+\]$/,
 qr/ done=1\]$/,
 qr/ done=1\]$/,
 qr/ done=1 414:ZIP_PHTML;t=raw;\S+\]$/,
 qr/ done=1\]$/,
 qr/ done=1\]$/]
--- no_error_log
[error]



=== TEST 53: cfm_waf_body_v1: of a body the Lua holds, what the two variables say of one that came
--- http_config eval: $::BodyOn . $::HeldInit . "    client_body_buffer_size 1m;\n"
--- config eval: $::Held
--- user_files eval
">>> rules.json\n" . ::rules($::R416, $::R402, $::R415, $::R43x, $::R40x, $::R4names, $::RWHOLE)
--- raw_requests eval
[::post("/same", $::PHP), ::post("/same", "a=1", ct => "application/x-www-form-urlencoded"),
 ::post("/same", ::mp(["up", "a.php", "<?php eval(\$_POST[1]);"]), ct => $::MP),
 ::post("/same", ::mp(["p", undef, "p" x 40_000], ["up", "a.jpg", "far-marker"]), ct => $::MP),
 ::post("/same", ::mp(["up", "a.jpg", "x"]), ct => "multipart/form-data"), ::post("/same", "")]
--- response_body_like eval
[qr/^same hits=1 facts=1 416:/, qr/^same hits=1 facts=1 -$/, qr/^same hits=1 facts=1 .*402:/,
 qr/^same hits=1 facts=1 .*90011:WHOLE;\S*past=1/, qr/^same hits=1 facts=1 /, qr/^none: 0 /]
--- no_error_log
[error]



=== TEST 54: a GET that becomes the POST it was before the challenge
--- http_config eval: $::BodyOn . $::HeldInit
--- config eval: $::Held
--- user_files eval
">>> rules.json\n" . ::rules($::R416, $::R402)
--- raw_requests eval
["GET /back?a=raw HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", "GET /back?a=form HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
 "GET /back?a=none HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"]
--- response_body_like eval
[qr/^before=nil 0 v=1 set=\w{12} done=1 416:PHP_FILE;\S+ facts=yes$/, qr/^before=nil 0 v=1 set=\w{12} done=1 facts=yes$/,
 qr/^before=nil 0 v=1 set=\w{12} done=1 facts=yes$/]
--- no_error_log
[error]



=== TEST 55: without cfm_body there are no facts; a wrong call
--- http_config eval: $::HttpConfig . $::HeldInit
--- config eval: $::Held
--- user_files eval
">>> rules.json\n" . ::rules($::R416)
--- raw_requests eval
["GET /back?a=raw HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", "GET /bad HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"]
--- response_body_like eval
[qr/^before=nil 0 v=1 set=\w{12} done=1 416:PHP_FILE;\S+ facts=no$/, qr/^-2 -2 empty -2 empty$/]
--- no_error_log
[error]



=== TEST 56: a rule whose mode is disabled is known, and never hits
--- http_config eval: $::HttpConfig . $::HeldInit
--- config eval: $::Held
--- user_files eval
(my $r = $::R416) =~ s/"rev": 1,/"rev": 1, "mode": "disabled", "hold": true,/;
">>> rules.json\n" . ::rules($r, $::RMAL)
--- raw_requests eval
["GET /back?a=raw HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"]
--- response_body_like eval
[qr/^before=nil 0 v=1 set=\w{12} done=1 facts=no$/]
--- error_log eval
qr/cfm_waf_rules \S+: engine=20 .* loaded=2 disabled=416$/m
--- no_error_log
[error]



=== TEST 57: without a rule on a body: the facts alone, or nothing
--- http_config eval
"    cfm_waf_rules \$TEST_NGINX_HTML_DIR/rules.json;\n" . $::HeldInit
--- config
    location = /on { cfm_body on; content_by_lua_block { local rc, h, f = held("a=1") ngx.say(rc, " ", tostring(h), " ", f and "facts" or "none") } }
    location = /off { content_by_lua_block { local rc, h, f = held("a=1") ngx.say(rc, " ", tostring(h), " ", f and "facts" or "none") } }
--- user_files eval
">>> rules.json\n" . ::rules('{"id": 90012, "tag": "R", "phase": "request", "where": [{"t": "uri"}], "match": [{"op": "eq", "v": ["/none"]}]}')
--- raw_requests eval
["GET /on HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", "GET /off HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"]
--- response_body eval
["0 nil facts\n", "-1 nil none\n"]
--- no_error_log
[error]



=== TEST 58: the same line with cfm_body off, and of a type named twice
--- http_config eval: $::HttpConfig . $::HeldInit . "    client_body_buffer_size 1m;\n"
--- config eval: $::Held
--- user_files eval
">>> rules.json\n" . ::rules($::R416, $::R402, $::R415, $::R4names)
--- raw_requests eval
[::post("/same", $::PHP), ::post("/same", ::mp(["up", "a.php", "<?php eval(\$_POST[1]);"]), ct => $::MP),
 ::post("/same", ::mp(["up", "a.php", "<?php eval(\$_POST[1]);"]), ct => "$::MP\r\nContent-Type: text/plain")]
--- response_body_like eval
[qr/^same hits=1 facts=\d 416:/, qr/^same hits=1 facts=\d /, qr/^same hits=1 facts=\d /]
--- no_error_log
[error]



=== TEST 59: and the Lua is told apart that it is disabled, not loaded
--- http_config eval: $::HttpConfig . $::HeldInit
--- config eval: $::Held
--- user_files eval
(my $r = $::R416) =~ s/"rev": 1,/"rev": 1, "mode": "disabled",/;
">>> rules.json\n" . ::rules($r, $::RMAL)
--- request
GET /loaded
--- response_body
416=2 90002=1 1=0
--- no_error_log
[error]



=== TEST 60: cfm_waf_body_v1: a rule that panics costs that body's answer, not the worker
--- http_config eval: $::HttpConfig . $::HeldInit
--- config
    location = /t {
        cfm_body on;
        content_by_lua_block {
            ngx.req.read_body()
            for _, body in ipairs{"a", "fault", "a", "fault", "<?php a"} do
                local rc, hits, facts = held(body)
                ngx.say(rc, " ", hits and hits:match("done=1.*") or "nil", " ", facts and "facts" or "nil")
            end
        }
    }
--- user_files eval
">>> rules.json\n" . ::rules($::R416, '{"id": 90013, "tag": "F", "phase": "body", "when": {}, "where": [{"t": "raw"}], "head": 2048, "match": [{"op": "check", "v": "test_fault_held"}]}')
--- raw_requests eval
["POST /t HTTP/1.1\r\nHost: t\r\nContent-Type: application/octet-stream\r\nContent-Length: 5\r\nConnection: close\r\n\r\nfault"]
--- response_body
0 done=1 facts
-4 nil nil
0 done=1 facts
-4 nil nil
0 done=1 416:PHP_FILE;t=raw_head;o=0;past=0 facts
--- grep_error_log: a body put back panicked: not reported for this request
--- grep_error_log_out
a body put back panicked: not reported for this request
a body put back panicked: not reported for this request
--- expects_crit



=== TEST 61: base64, once and twice, past the window: a field, JSON, and a body the Lua holds
--- http_config eval: $::HttpConfig . $::HeldInit . "    client_body_buffer_size 4k; cfm_body on;\n"
--- config eval: $::Held . $::Config
--- user_files eval
">>> rules.json\n" . ::rules(
 '{"id": 90014, "tag": "FIELD", "when": {}, "where": [{"t": "field"}], "tf": ["base64", "lowercase"], "scope": "whole", "match": [{"op": "pm", "v": ["<?php"]}]}',
 '{"id": 90015, "tag": "TWICE", "when": {}, "where": [{"t": "field"}], "tf": ["base64", "base64", "lowercase"], "scope": "whole", "match": [{"op": "pm", "v": ["<?php"]}]}',
 '{"id": 90016, "tag": "JSON", "when": {"media": ["application/json"]}, "where": [{"t": "raw"}], "tf": ["base64", "lowercase"], "scope": "whole", "match": [{"op": "pm", "v": ["<?php"]}]}')
--- raw_requests eval
my $once = "PD9waHAgc3lzdGVtKDEpOw"; my $twice = "UEQ5d2FIQWdjM2x6ZEdWdEtERXBPdw"; my $pad = "lorem+ipsum+" x 4000;
my $form = "application/x-www-form-urlencoded";
[::post("/up", "a=$pad&b=$once", ct => $form), ::post("/up", "a=$pad&b=$twice", ct => $form),
 ::post("/up", "{\"a\":\"$pad\",\"b\":\"$once\"}", ct => "application/json"), ::post("/up", "a=$pad&b=c", ct => $form),
 ::post("/same", "a=1&b=$once", ct => $form)]
--- response_body_like eval
[qr/done=1 90014:FIELD;t=field;k=b;o=48012;past=1/, qr/done=1 90015:TWICE;t=field;k=b;o=\d+;past=1/, qr/done=1 90016:JSON;t=raw;o=48020;past=1/,
 qr/done=1\]$/, qr/^same hits=1 facts=\d 90014:FIELD;t=field;k=b;o=13;past=0/]
--- no_error_log
[error]



=== TEST 62: a rule that acts could not say: rule 614, where PHP may read other parts than the scanner
--- http_config eval: $::BodyOn
--- config eval: $::Config
--- user_files eval
">>> rules.json\n" . ::rules($::R402, $::R416, $::R614)
--- raw_requests eval
[::post("/up", ::mp(['MAX_FILE_SIZE', undef, '9'], ['up', 'a.jpg', $::HIDES]), ct => $::MP),
 ::post("/up", ::mp(['up', 'a.jpg', 'x']), ct => $::MP)]
--- response_body_like eval
[qr/\Ahits=\[v=1 set=\w{12} done=1 nr=402 614:BODY;t=rules;k=402;o=1;past=0\]\n\z/, qr/\Ahits=\[v=1 set=\w{12} done=1\]\n\z/]
--- no_error_log
[error]



=== TEST 63: ... and not where cfm-edge itself did not read the body, nor read it as another type
--- http_config eval: $::HttpConfig
--- config eval
$::Config . q(
    location = /typed {
        cfm_body on;
        content_by_lua_block {
            ngx.req.read_body()
            ngx.req.set_header("Content-Type", "multipart/form-data; boundary=b")
            ngx.say("hits=[", ngx.var.cfm_waf_hits or "nil", "]")
        }
    }
)
--- user_files eval
">>> rules.json\n" . ::rules($::R402, $::R416, $::R614)
--- raw_requests eval
[::post("/up", ::mp(['up', 'a.jpg', 'xx $_GET[1] <? yy']), ct => $::MP), ::post("/typed", "x" x 3000, ct => "text/plain")]
--- response_body_like eval
[qr/\Ahits=\[v=1 set=\w{12} done=1 nr=402\]\n\z/, qr/\Ahits=\[v=1 set=\w{12} done=1 nr=402\]\n\z/]
--- no_error_log
[error]
