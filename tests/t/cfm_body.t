# ngx_cfm (modules/ngx_cfm): $cfm_body_facts. Every build has the module
# (tests/test-nginx.sh fails a binary without it).
#
# The scanner's own answers are cfm_body's tests (cargo test, make
# fuzz-body). These are the module's: every byte of the body reaches the
# scanner, however nginx receives it. One multipart body, sent with
# Content-Length, chunked in odd sizes, in pieces with pauses, as HTTP/2
# DATA frames, unbuffered to an upstream, read and then redirected, must give
# the SAME facts line (us= aside). Then the edges: a body cut short
# (partial=1, read by Lua or by the proxy), a marker past the WAF's 32 KB (past=1), urlencoded, off, a
# GET, and a body nginx refuses before anything reads it. Last, where the
# directive is: off everywhere installs nothing (the variable stays empty and
# nothing breaks), and an `on` anywhere, a nested location included, turns
# the module on. The variable is empty either way, so each process says at
# info (unseen at a node's warn) whether the module installed anything, and
# 18, 20 and 21 check that line. 22: a long line drops plain fields, not the
# parts with evidence (a shell after 100 padding fields stays in it). 23-25:
# cfm_body_max_uploads (a host whose PHP reads more than 20 files; 38: every
# file is read by default). 26: which
# marker is past 32 KB (+past_<marker>, pm=1). 27-33: the Content-Type is
# read as Apache hands it to PHP (lines joined, white space trimmed); 29 and
# 30 are guards, true before that change too. 34: a file PHP finds inside one
# that MAX_FILE_SIZE cancels, over two client buffers. 35: a field that starts
# like an archive is scanned. 36: the body's own delimiter inside a file, over
# two client buffers (glued=1); 37: at a line's start it is not inside one.
use Test::Nginx::Socket 'no_plan';
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case

no_shuffle();
repeat_each(1);
no_long_string();

# The body every delivery sends: a "jpg" that is PHP, and a text field.
our $B = "XyZ";
our $BODY = "--$B\r\n"
  . "Content-Disposition: form-data; name=\"f\"; filename=\"a.jpg\"\r\n"
  . "Content-Type: image/jpeg\r\n\r\n"
  . "<?php system(\$_GET[c]); ?>\r\n"
  . "--$B\r\n"
  . "Content-Disposition: form-data; name=\"t\"\r\n\r\n"
  . "hello\r\n"
  . "--$B--\r\n";
our $CT = "multipart/form-data; boundary=$B";
# ... and its facts, the same for every delivery
our $FACTS = "enc=mp bytes=" . length($BODY)
  . " n=2 closed=1 past=0 F:f:.jpg:image/jpeg:php:26~mm~av!php_tag+system+sg_get f:t:-:-:text:5";
# a line as the access log writes it: the facts, then the scanner's time
sub line { my ($facts) = @_; qr/facts=\[\Q$facts\E us=\d+\]/ }

sub post { my ($path, $body, %h) = @_;
    my $ct = $h{ct} // $CT;
    "POST $path HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Type: $ct\r\n"
    . ($h{te} ? "Transfer-Encoding: chunked\r\n" : "Content-Length: " . ($h{cl} // length $body) . "\r\n")
    . "\r\n" . $body }
sub chunked { my @sizes = @_; my $b = $BODY; my $out = "";
    while (length $b) { my $n = shift(@sizes) || 7; $n = length $b if $n > length $b;
        $out .= sprintf("%x\r\n", $n) . substr($b, 0, $n, "") . "\r\n" }
    "$out" . "0\r\n\r\n" }

# HTTP/2: POST /up with the body in DATA frames of $size bytes
sub h2_post { my ($size) = @_;
    my $hp = "\x83\x86\x04\x03/up\x41\x09localhost"
      . "\x0f\x10" . chr(length $CT) . $CT
      . "\x0f\x0d" . chr(length length $BODY) . length($BODY);
    my $out = preface() . settings() . frame(1, 0x04, 1, $hp);
    my $b = $BODY;
    while (length $b) { my $d = substr($b, 0, $size, "");
        $out .= frame(0, length $b ? 0 : 0x01, 1, $d) }
    $out }

our $HttpConfig = <<'_EOC_';
    log_format cfm_facts 'facts=[$cfm_body_facts]';
    # the upstream of the unbuffered case: reads the body, then answers
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        cfm_body off;
        location / { content_by_lua_block { ngx.req.read_body() ngx.say("sink") } }
    }
_EOC_

# Every request logs its facts, us= apart (it is a time).
our $Config = <<'_EOC_';
    http2 on;
    cfm_body on;
    # as a node logs it: an access log (the module finishes a cut body
    # before the access log's handler), here into error.log for the checks
    access_log logs/error.log cfm_facts;
    location = /up {
        client_max_body_size 1m;
        content_by_lua_block { ngx.req.read_body() ngx.say("ok") }
    }
    location = /off { cfm_body off; content_by_lua_block { ngx.req.read_body() ngx.say("ok") } }
    location = /refuse { return 403; }
    location = /buffered { proxy_pass http://127.0.0.1:$TEST_NGINX_RAND_PORT_1; }
    location = /unbuffered {
        proxy_request_buffering off;
        proxy_pass http://127.0.0.1:$TEST_NGINX_RAND_PORT_1;
    }
    # read, then redirected: nginx zeroes the module contexts on the way
    location = /redir { proxy_pass http://127.0.0.1:1; error_page 502 = @after; }
    location = /exec { content_by_lua_block { ngx.req.read_body() ngx.exec("@after") } }
    location @after { return 200 "after\n"; }
    # a log_by_lua reader: it runs after the module's log handler, so it
    # sees a cut body finished too (modules/ngx_cfm/config)
    location = /lualog {
        content_by_lua_block { ngx.req.read_body() ngx.say("ok") }
        log_by_lua_block { ngx.log(ngx.WARN, "lua saw [", ngx.var.cfm_body_facts, "]") }
    }
_EOC_

run_tests();

__DATA__

=== TEST 1: Content-Length: the reference line
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
::post("/up", $::BODY)
--- response_body
ok
--- error_log eval
::line($::FACTS)
--- no_error_log
[error]



=== TEST 2: chunked, in chunks of 1, 2, 3 ... bytes (every boundary split)
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
::post("/up", ::chunked(1 .. 40), te => 1)
--- response_body
ok
--- error_log eval
::line($::FACTS)
--- no_error_log
[error]



=== TEST 3: the body in four pieces with pauses: the reads cut part 1's
headers, then <?php, then system
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
my $r = ::post("/up", $::BODY);
# the request headers are 119 bytes: 150 is in part 1's Content-Disposition,
# 216 in "<?php" (at 214), 222 in "system" (at 220)
[ substr($r, 0, 150), substr($r, 150, 66), substr($r, 216, 6), substr($r, 222) ]
--- raw_request_middle_delay: 0.2
--- response_body
ok
--- error_log eval
::line($::FACTS)
--- no_error_log
[error]



=== TEST 4: HTTP/2, the body in DATA frames of 13 bytes
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
::h2_post(13)
--- ignore_response
--- abort
--- timeout: 1
--- error_log eval
::line($::FACTS)
--- no_error_log
[error]



=== TEST 5: proxy_request_buffering off: the body streams to the upstream
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
::post("/unbuffered", $::BODY)
--- response_body
sink
--- error_log eval
::line($::FACTS)
--- no_error_log
[error]



=== TEST 6: read, then error_page to a named location: the facts survive
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
::post("/redir", $::BODY)
--- response_body
after
--- error_log eval
::line($::FACTS)



=== TEST 7: read, then ngx.exec to a named location: the facts survive
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
::post("/exec", $::BODY)
--- response_body
after
--- error_log eval
::line($::FACTS)
--- no_error_log
[error]



=== TEST 8: a body cut short (the client goes away): partial=1
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
::post("/up", substr($::BODY, 0, 120), cl => length $::BODY)
--- ignore_response
--- abort
--- timeout: 0.5
--- wait: 1
--- error_log eval
::line("partial=1 enc=mp bytes=120 n=1 closed=0 past=0 F:f:.jpg:image/jpeg:php:25+~mm~av!php_tag+system+sg_get")



=== TEST 9: cut short, proxied with buffering on (nginx's proxy reads the body)
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
::post("/buffered", substr($::BODY, 0, 120), cl => length $::BODY)
--- ignore_response
--- abort
--- timeout: 0.5
--- wait: 1
--- error_log eval
::line("partial=1 enc=mp bytes=120 n=1 closed=0 past=0 F:f:.jpg:image/jpeg:php:25+~mm~av!php_tag+system+sg_get")



=== TEST 10: a marker past the WAF's 32 KB window: past=1
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
my $pad = "A" x 40000;
my $b = "--XyZ\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\n$pad<?php\r\n--XyZ--\r\n";
::post("/up", $b)
--- response_body
ok
--- error_log eval
::line("enc=mp bytes=40067 n=1 closed=1 past=1 pm=1 f:t:-:-:text:40005!php_tag+past_php_tag")
--- no_error_log
[error]



=== TEST 11: urlencoded, with the escapes PHP decodes
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
::post("/up", "a=1&b=%3C%3Fphp+x&c%5B%5D=y", ct => "application/x-www-form-urlencoded")
--- response_body
ok
--- error_log eval
qr/facts=\[enc=ue bytes=27 n=3 closed=0 past=0 f:a:-:-:text:1 f:b:-:-:php:7~av!php_tag f:c\[\]:-:-:text:1 us=\d+\]/
--- no_error_log
[error]



=== TEST 12: cfm_body off: nothing
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
::post("/off", $::BODY)
--- response_body
ok
--- error_log
facts=[-]
--- no_error_log
[error]



=== TEST 13: a GET: nothing
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- request
GET /up
--- response_body
ok
--- error_log
facts=[-]
--- no_error_log
[error]



=== TEST 14: refused before anything reads the body: nothing
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
::post("/refuse", $::BODY)
--- error_code: 403
--- ignore_response_body
--- error_log
facts=[-]
--- no_error_log
[error]



=== TEST 15: over client_max_body_size (413): nothing
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
::post("/up", "x" x 16, cl => 2000000, ct => "text/plain")
--- ignore_response
--- abort
--- timeout: 1
--- error_log
facts=[-]



=== TEST 16: log_by_lua reads the facts after the module finished them
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
::post("/lualog", $::BODY)
--- response_body
ok
--- error_log eval
qr/lua saw \[\Q$::FACTS\E us=\d+\]/
--- no_error_log
[error]



=== TEST 17: log_by_lua sees a cut body as partial=1
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
::post("/lualog", substr($::BODY, 0, 120), cl => length $::BODY)
--- ignore_response
--- abort
--- timeout: 0.5
--- wait: 1
--- error_log eval
qr/lua saw \[partial=1 enc=mp bytes=120 /



=== TEST 18: cfm_body off everywhere: the module installs nothing, the variable is empty
--- http_config
    log_format cfm_facts 'facts=[$cfm_body_facts]';
--- config
    access_log logs/error.log cfm_facts;
    location = /up {
        content_by_lua_block { ngx.req.read_body() ngx.say("ok") }
        log_by_lua_block { ngx.log(ngx.WARN, "lua saw [", ngx.var.cfm_body_facts, "]") }
    }
--- raw_request eval
::post("/up", $::BODY)
--- response_body
ok
--- error_log
facts=[-]
lua saw [nil]
ngx_cfm: cfm_body off everywhere: nothing installed
--- no_error_log
[error]
body filter installed



=== TEST 19: off everywhere, a body cut short: still nothing, nothing breaks
--- http_config
    log_format cfm_facts 'facts=[$cfm_body_facts]';
--- config
    access_log logs/error.log cfm_facts;
    location = /up { content_by_lua_block { ngx.req.read_body() ngx.say("ok") } }
--- raw_request eval
::post("/up", substr($::BODY, 0, 120), cl => length $::BODY)
--- ignore_response
--- abort
--- timeout: 0.5
--- wait: 1
--- error_log
facts=[-]



=== TEST 20: on in a nested location only: the module is installed for it
--- http_config
    log_format cfm_facts 'facts=[$cfm_body_facts]';
--- config
    access_log logs/error.log cfm_facts;
    location /a/ {
        location = /a/up {
            cfm_body on;
            content_by_lua_block { ngx.req.read_body() ngx.say("ok") }
        }
    }
--- raw_request eval
::post("/a/up", $::BODY)
--- response_body
ok
--- error_log eval
[::line($::FACTS), qr/ngx_cfm: cfm_body on: body filter installed/]
--- no_error_log
[error]
nothing installed



=== TEST 21: on at http level only (the node's drop-in): the module is installed
--- http_config
    cfm_body on;
    log_format cfm_facts 'facts=[$cfm_body_facts]';
--- config
    access_log logs/error.log cfm_facts;
    location = /up { content_by_lua_block { ngx.req.read_body() ngx.say("ok") } }
--- raw_request eval
::post("/up", $::BODY)
--- response_body
ok
--- error_log eval
[::line($::FACTS), qr/ngx_cfm: cfm_body on: body filter installed/]
--- no_error_log
[error]
nothing installed



=== TEST 22: 100 padding fields, then a shell: the line drops plain fields, never the shell
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
my $b = "";
$b .= "--XyZ\r\nContent-Disposition: form-data; name=\"elementor_page_settings_field_" . sprintf("%010d", $_) . "\"\r\n\r\n1\r\n" for 0 .. 99;
$b .= "--XyZ\r\nContent-Disposition: form-data; name=\"up\"; filename=\"shell.php\"\r\nContent-Type: image/gif\r\n\r\nGIF89a\n<?php system(\$_GET['c']); ?>\r\n--XyZ--\r\n";
::post("/up", $b)
--- response_body
ok
--- error_log eval
[qr/facts=\[enc=mp bytes=\d+ n=101 closed=1 past=0 f:elementor_page_settings_field_0000000000:-:-:text:1 [^\]]* F:up:\.php:image\/gif:gif:\d+~mm~av![a-z_+]*php_tag[^\]]* drop=\d+ hidden=0 us=\d+\]/]
--- no_error_log
[error]
cut=1



=== TEST 23: by default a shell as the 30th file is read, as a PHP that takes 50 reads it
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
my $b = "";
$b .= "--XyZ\r\nContent-Disposition: form-data; name=\"g$_\"; filename=\"p$_.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01photo\r\n" for 1 .. 29;
$b .= "--XyZ\r\nContent-Disposition: form-data; name=\"up\"; filename=\"shell.php\"\r\nContent-Type: image/gif\r\n\r\nGIF89a\n<?php system(\$_GET['c']); ?>\r\n--XyZ--\r\n";
::post("/up", $b)
--- response_body
ok
--- error_log eval
[qr/facts=\[enc=mp bytes=\d+ n=30 [^\]]* F:up:\.php:image\/gif:gif:\d+~mm~av![a-z_+]*php_tag[^\]]* us=\d+\]/]
--- no_error_log
[error]



=== TEST 24: cfm_body_max_uploads 20 (PHP's default): the 30th file is not read, here as in that PHP
--- http_config eval: $::HttpConfig
--- config eval: "cfm_body_max_uploads 20;\n" . $::Config
--- raw_request eval
my $b = "";
$b .= "--XyZ\r\nContent-Disposition: form-data; name=\"g$_\"; filename=\"p$_.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01photo\r\n" for 1 .. 29;
$b .= "--XyZ\r\nContent-Disposition: form-data; name=\"up\"; filename=\"shell.php\"\r\nContent-Type: image/gif\r\n\r\nGIF89a\n<?php system(\$_GET['c']); ?>\r\n--XyZ--\r\n";
::post("/up", $b)
--- response_body
ok
--- error_log eval
[qr/facts=\[enc=mp bytes=\d+ n=30 [^\]]* F:up:\.php:image\/gif:[a-z_]+:0(?:~av)?[ \]]/]
--- no_error_log
[error]



=== TEST 25: cfm_body_max_uploads refuses a value outside 1 to 1000
--- http_config
    cfm_body_max_uploads 0;
--- config
    location = /t { return 200; }
--- must_die
--- error_log
"cfm_body_max_uploads" directive needs a number from 1 to 1000



=== TEST 26: past per marker: an early <?php and a system( past 32 KB mark only the call
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
my $pad = "A" x 40000;
my $b = "--XyZ\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\n<?php echo 1; $pad system(1);\r\n--XyZ--\r\n";
::post("/up", $b)
--- response_body
ok
--- error_log eval
[qr/facts=\[enc=mp bytes=\d+ n=1 closed=1 past=1 pm=1 f:t:-:-:php:\d+~av!php_tag\+system\+past_system us=\d+\]/]
--- no_error_log
[error]



=== TEST 27: the boundary on a second Content-Type line is PHP's boundary (Apache joins the lines)
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
::post("/up", $::BODY, ct => "multipart/form-data\r\nContent-Type: $::CT")
--- response_body
ok
--- error_log eval
::line($::FACTS)
--- no_error_log
[error]



=== TEST 28: three lines, an empty one between: still joined, in order
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
::post("/up", $::BODY, ct => "multipart/form-data\r\nContent-Type:\r\nContent-Type: $::CT")
--- response_body
ok
--- error_log eval
::line($::FACTS)
--- no_error_log
[error]



=== TEST 29: the first boundary wins, as PHP reads the joined value (guard: true before the join too)
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
::post("/up", $::BODY, ct => "$::CT\r\nContent-Type: multipart/form-data; boundary=other")
--- response_body
ok
--- error_log eval
::line($::FACTS)
--- no_error_log
[error]



=== TEST 30: an empty first line: PHP parses no multipart, the body is one raw part (guard, as above)
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
::post("/up", $::BODY, ct => "\r\nContent-Type: $::CT")
--- response_body
ok
--- error_log eval
qr/facts=\[enc=raw /
--- no_error_log
[error]



=== TEST 31: a tab after the boundary: Apache trims it, so PHP reads the file
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
::post("/up", $::BODY, ct => "$::CT\t")
--- response_body
ok
--- error_log eval
::line($::FACTS)
--- no_error_log
[error]



=== TEST 32: tabs and spaces around each of two lines
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
::post("/up", $::BODY, ct => "\tmultipart/form-data \t\r\nContent-Type: \tboundary=$::B \t")
--- response_body
ok
--- error_log eval
::line($::FACTS)
--- no_error_log
[error]



=== TEST 33: HTTP/2 keeps a trailing space in the value: trimmed too
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
{ local $::CT = "$::CT "; ::h2_post(100) }
--- ignore_response
--- abort
--- timeout: 1
--- error_log eval
::line($::FACTS)
--- no_error_log
[error]



=== TEST 34: a file hidden where PHP reads on after MAX_FILE_SIZE cancels one
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
my $b = "--XyZ\r\nContent-Disposition: form-data; name=\"MAX_FILE_SIZE\"\r\n\r\n1000\r\n"
  . "--XyZ\r\nContent-Disposition: form-data; name=\"up\"; filename=\"a.txt\"\r\n\r\n" . ("A" x 10238)
  . "--XyZ\r\nContent-Disposition: form-data; name=\"h\"; filename=\"s.php\"\r\nContent-Type: image/gif\r\n\r\n"
  . "<?php system(\$_GET[1]);\r\n--XyZ--\r\n";
my $r = ::post("/up", $b);
[ substr($r, 0, 6000), substr($r, 6000, 4450), substr($r, 10450) ]
--- raw_request_middle_delay: 0.1
--- response_body
ok
--- error_log eval
[qr/facts=\[enc=mp bytes=\d+ n=3 closed=1 past=0 .*F:up:\.txt:-:text:\d+!php_tag\+system\+sg_get F:h:\.php:image\/gif:php:23~mm~av!php_tag\+system\+sg_get/]
--- no_error_log
[error]



=== TEST 35: a text field that starts like a zip is scanned
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
::post("/up", "--XyZ\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\nPK\x03\x04"
  . ("A" x 40000) . "<?php system(1);\r\n--XyZ--\r\n")
--- response_body
ok
--- error_log eval
[qr/facts=\[enc=mp bytes=\d+ n=1 closed=1 past=1 pm=1 f:t:-:-:zip:\d+[^ ]*!php_tag\+system\+past_/]
--- no_error_log
[error]



=== TEST 36: the body's own delimiter inside a file, cut by the client: glued=1
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
my $r = ::post("/up", "--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\n"
  . ("A" x 9000) . "--XyZ\r\nmore\r\n--XyZ--\r\n");
my $at = index($r, "A--XyZ") + 4;
[ substr($r, 0, $at), substr($r, $at) ]
--- raw_request_middle_delay: 0.1
--- response_body
ok
--- error_log eval
::line("enc=mp bytes=9091 n=1 closed=1 past=0 glued=1 F:f:.txt:-:text:9011")
--- no_error_log
[error]



=== TEST 37: a delimiter at a line's start ends the file: nothing glued
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
::post("/up", "--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\n"
  . ("A" x 900) . "\r\n--XyZ\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\nx\r\n--XyZ--\r\n")
--- response_body
ok
--- error_log eval
::line("enc=mp bytes=1034 n=2 closed=1 past=0 F:f:.txt:-:text:900 f:t:-:-:text:1")
--- no_error_log
[error]



=== TEST 38: by default no file is skipped by its number: a shell after 1200 files is read
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
my $b = "";
$b .= "--XyZ\r\nContent-Disposition: form-data; name=\"g$_\"; filename=\"p$_.txt\"\r\n\r\nphoto\r\n" for 1 .. 1200;
$b .= "--XyZ\r\nContent-Disposition: form-data; name=\"up\"; filename=\"shell.php\"\r\nContent-Type: image/gif\r\n\r\nGIF89a\n<?php system(\$_GET['c']); ?>\r\n--XyZ--\r\n";
::post("/up", $b)
--- response_body
ok
--- error_log eval
[qr/facts=\[enc=mp bytes=\d+ n=1201 [^\]]* F:up:\.php:image\/gif:gif:\d+~mm~av![a-z_+]*php_tag[^\]]* us=\d+\]/]
--- no_error_log
[error]
