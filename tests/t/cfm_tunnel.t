# cfm_tunnel (modules/cfm_tunnel, NATIVE-PANEL.md "The tunnel for account transfers"): a request that is no HTTP after its
# headers. The server here is a raw socket of the same nginx, over TLS and without:
#   - it gets the client's line and headers as they came, and of the addresses in them only ours;
#   - bytes that came with the headers, whoever speaks first, and every byte both ways;
#   - nothing of nginx's in front of its answer or behind it, and the log keeps the request's own line;
#   - one early byte does not have the rest carried byte by byte, and holds nobody up;
#   - a length, chunks and an Expect are not waited for, and no body limit is nginx's;
#   - the end of either side is the end, silence is for as long as it may be, and no server is one 502;
#   - what the directive refuses.
#   - what nginx still holds for a client when the server's side is gone reaches it, for as long as it takes any of it;
#   - a request that goes out in pieces is none: the client's own bytes never stand where our headers belong.
# A pause longer than nginx's own lingering_timeout, a reload in the middle and a client behind a proxy are in tests/panel-conf.sh.
use Test::Nginx::Socket 'no_plan';
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case
use Digest::MD5;

master_on();
workers(1);
no_shuffle();
repeat_each(1);
no_long_string();
$ENV{TEST_NGINX_HTML_DIR} ||= html_dir();

$ENV{TEST_NGINX_TUN_CERT} = "/tmp/cfm-edge-tunnel-$$.pem";
system("openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=t -keyout $ENV{TEST_NGINX_TUN_CERT} -out $ENV{TEST_NGINX_TUN_CERT}.c 2>/dev/null && cat $ENV{TEST_NGINX_TUN_CERT}.c >> $ENV{TEST_NGINX_TUN_CERT}") == 0
    or die "openssl";
END { unlink $ENV{TEST_NGINX_TUN_CERT}, "$ENV{TEST_NGINX_TUN_CERT}.c" if $ENV{TEST_NGINX_TUN_CERT} }

# a server that speaks as soon as it is connected to, and writes down the first line it hears
use IO::Socket::INET;
$ENV{TEST_NGINX_TUN_HEARD} = "/tmp/cfm-edge-tunnel-$$.heard";
my $rude = IO::Socket::INET->new(Listen => 64, LocalAddr => "127.0.0.1", Proto => "tcp") or die "listen: $!";
$ENV{TEST_NGINX_TUN_RUDE} = $rude->sockport;
my $owner = $$;
my $rude_pid = fork() // die "fork: $!";
if (!$rude_pid) {
    while (kill 0, $owner) {
        my ($in, $line) = ("", "");
        vec($in, fileno($rude), 1) = 1;
        next if select($in, undef, undef, 0.5) <= 0;
        my $c = $rude->accept or next;
        syswrite $c, "HELLO\n";
        vec(my $of = "", fileno($c), 1) = 1;
        sysread $c, $line, 4096 if select($of, undef, undef, 1) > 0;
        open my $f, ">>", $ENV{TEST_NGINX_TUN_HEARD};
        syswrite $f, "heard: " . ($line =~ /^([^\r\n]*)/)[0] . "\n";
    }
    require POSIX;
    POSIX::_exit(0);
}
close $rude;
END { if ($owner && $$ == $owner) { kill 9, $rude_pid; unlink $ENV{TEST_NGINX_TUN_HEARD} } }

# the server: what it was sent goes back, behind a status line of its own
our $SERVER = q{
    log_format m '$request|$uri|$status|$http_x_own';
    access_log logs/m.log m;
    server {
        listen $TEST_NGINX_RAND_PORT_1;
        listen $TEST_NGINX_RAND_PORT_2 ssl;
        ssl_certificate $TEST_NGINX_TUN_CERT;
        ssl_certificate_key $TEST_NGINX_TUN_CERT;
        access_log off;
        large_client_header_buffers 4 64k;
        location / { content_by_lua_block {
            local raw, s = ngx.req.raw_header(), assert(ngx.req.socket(true))
            s:settimeouts(5000, 5000, 5000)
            local how = ngx.var.arg_how or "echo"
            if how == "first" then s:send("HTTP/1.0 200 FIRST\r\n\r\n") s:send("got " .. tostring(s:receive(3))) return end
            if how == "silent" then s:receive(1) return end
            if how == "hears" then local d, e = s:receive(9) ngx.log(ngx.WARN, "the server heard: ", tostring(e), ".") return end
            if how == "tail" then s:send(("T"):rep(tonumber(ngx.var.arg_n))) return end
            if how == "much" then while s:send(("m"):rep(65536)) do end return end
            if how == "counts" then
                local n = 0
                while n < 16000001 do local d = s:receiveany(1048576) if not d then return end n = n + #d end
                s:send("HTTP/1.0 200 OK\r\n\r\ncounted " .. n)
                return
            end
            if how == "drip" then
                s:send("HTTP/1.0 200 OK\r\n\r\n")
                for i = 1, 6 do s:send(".") ngx.sleep(0.4) end
                return
            end
            if how == "waits" then
                local n = 0
                while n < 6 do local d = s:receiveany(100) if not d then return end n = n + #d end
                s:send("HTTP/1.0 200 OK\r\n\r\ntook " .. n)
                return
            end
            local n, body = tonumber(ngx.var.arg_n or 0), ""
            if n > 0 then body = s:receive(n) or "short" end
            s:send("HTTP/1.0 200 OK\r\nX-The: servers\r\n\r\n" .. raw:gsub("\r", "") .. "body " .. #body .. " " .. ngx.md5(body) .. ("z"):rep(tonumber(ngx.var.arg_back or 0)))
        } }
    }
};
# /p/gone/: one that is gone once it has said what it had to, and does not listen for more, as nginx would
$SERVER =~ s{location / (\{ )(content_by_lua_block .*?\n        \} \})}{location / $1$2\n        location /p/gone/ $1lingering_close off; $2}s or die "no location";
our $SHOWS = q{
    # a server that says what it was sent, whether it makes sense or not
    server {
        listen $TEST_NGINX_RAND_PORT_2 ssl;
        ssl_certificate $TEST_NGINX_TUN_CERT;
        ssl_certificate_key $TEST_NGINX_TUN_CERT;
        large_client_header_buffers 4 64k;
        location / { content_by_lua_block { ngx.log(ngx.WARN, "the server has a whole request, by ", ngx.var.http_x_real_ip or "nobody") ngx.exit(444) } }
    }
};
# a listener that takes little: what the client did not read stays with the pump
our $NARROW = q{
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_4 sndbuf=16k;
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_5 ssl sndbuf=16k;
        ssl_certificate $TEST_NGINX_TUN_CERT;
        ssl_certificate_key $TEST_NGINX_TUN_CERT;
        location /p/ { cfm_tunnel http://127.0.0.1:$TEST_NGINX_RAND_PORT_1 timeout=1s; }
    }
};
our $TO = q{
    add_header X-Ours never always;
    location /s/ { cfm_tunnel https://127.0.0.1:$TEST_NGINX_RAND_PORT_2; }
    location /p/ { client_max_body_size 1; cfm_tunnel http://127.0.0.1:$TEST_NGINX_RAND_PORT_1; }
    location /q/ { cfm_tunnel http://127.0.0.1:$TEST_NGINX_RAND_PORT_1 timeout=1s; }
    location /none/ { cfm_tunnel http://127.0.0.1:$TEST_NGINX_RAND_PORT_3; }
    location /log { default_type text/plain; content_by_lua_block {
        ngx.sleep(0.2)
        local f = io.open(ngx.config.prefix() .. "logs/m.log") ngx.print(f:read("*a")) f:close()
    } }
    # asks by a socket of its own, as rsync would: (port) what goes out at once, what after a while, and all that comes back
    location = /ask { default_type text/plain; content_by_lua_block {
        local a = ngx.req.get_uri_args()
        local s = ngx.socket.tcp() s:settimeouts(1000, 1000, 8000)
        assert(s:connect("127.0.0.1", tonumber(a.narrow and $TEST_NGINX_RAND_PORT_4 or a.tls and $TEST_NGINX_RAND_PORT_5 or ngx.var.server_port)))
        if a.tls then assert(s:sslhandshake(false, nil, false)) end
        local t = ngx.now()
        s:send(a.head .. "\r\n\r\n" .. (a.with or ""))
        if a.drip then for i = 1, 6 do ngx.sleep(0.4) s:send(".") end end
        if a.after then ngx.sleep(0.3) s:send(a.after) end
        if a.writes then
            ngx.sleep(0.5)
            for i = 1, tonumber(a.writes) do if not s:send("w") then break end ngx.sleep(0.25) end
            if a.over then -- before the client has been silent itself
                local f = io.open(ngx.config.prefix() .. "logs/error.log")
                ngx.say("over while it still wrote: ", tostring(f:read("*a"):find("[cfm_tunnel] done: nothing moved for too long", 1, true) ~= nil))
                f:close()
                return
            end
        end
        if a.takes then ngx.sleep(3) s:close() ngx.say("took nothing") return end
        if a.much then for i = 1, 250 do s:send(("m"):rep(64000)) end ngx.update_time() end
        if a.close then ngx.sleep(0.2) s:close() ngx.sleep(0.3) ngx.say("closed") return end
        local all, err, part = s:receive("*a")
        ngx.update_time()
        ngx.print((all or part):gsub("\r", ""), "\nerr ", err or "none", " in ", a.about and (math.floor(ngx.now() - t + 0.2) .. " s") or "time", "\n")
    } }
};

run_tests();

__DATA__

=== TEST 1: over TLS: the line and the headers as they came, and of the addresses only ours
--- http_config eval: $::SERVER
--- config eval: $::TO
--- raw_request eval
"GET /s/a%20b//c?rsync_command=%5B%5D&x=\"1\" HTTP/1.0\r\nHost: Srv.Example.com:2087\r\nx-forwarded-FOR: 9.9.9.9\r\nX-Forwarded-For: 8.8.8.8\r\nX-Real-IP: 9.9.9.9\r\nProxy: http://e/\r\nProxy-Connection: keep-alive\r\nX-CFM-Panel-Port: 1\r\nX-Forwarded-Host: e\r\nX-Forwarded-Port: 1\r\nX-Forwarded-Proto: g\r\nX-Forwarded-Server: e\r\nCF-Connecting-IP: 9.9.9.9\r\nAuthorization: whm root:x\r\nX-Own: kept\r\nConnection: keep-alive\r\nKeep-Alive: 99\r\nX-Own: twice\r\n\r\n"
--- response_headers
X-The: servers
! X-Ours
! Server
--- response_body_like eval
qr{\AGET /s/a%20b//c\?rsync_command=%5B%5D&x="1" HTTP/1\.0
Host: Srv\.Example\.com:2087
Authorization: whm root:x
X-Own: kept
X-Own: twice
X-Real-IP: 127\.0\.0\.1
X-Forwarded-For: 127\.0\.0\.1
X-Forwarded-Host: srv\.example\.com
X-Forwarded-Port: \d+
X-Forwarded-Proto: http
X-Forwarded-Server: srv\.example\.com
CF-Connecting-IP: 127\.0\.0\.1
Connection: close

body 0 \w+\z}
--- error_log eval
[qr/\[warn\] .*\[cfm_tunnel\] start: to port \d+/, qr/\[warn\] .*\[cfm_tunnel\] done: cPanel's side ended it; \d+ bytes to cPanel, \d+ from it/]
--- no_error_log
[error]
[alert]



=== TEST 2: without TLS, HTTP/1.1, and nothing behind the answer either
--- http_config eval: $::SERVER
--- config eval: $::TO
--- request eval
"GET /ask?head=" . CORE::join("%0d%0a", "GET%20/p/x?back=70000%20HTTP/1.1", "Host:%20a")
--- response_body_like eval
qr{\AHTTP/1\.0 200 OK\nX-The: servers\n\nGET /p/x\?back=70000 HTTP/1\.1\nHost: a\n.*body 0 \w{32}z{70000}\nerr none in time\n\z}s
--- no_error_log
[error]



=== TEST 3: bytes that came with the headers, and more; the log has the request's own line
--- http_config eval: $::SERVER
--- config eval: $::TO
--- request eval
["GET /ask?head=GET%20/s/y?n=3000%20HTTP/1.0%0d%0aHost:%20a%0d%0aX-Own:%20mine&with=" . ("E" x 1000) . "&after=" . ("F" x 2000), "GET /log"]
--- more_headers
Connection: close
--- response_body_like eval
[qr{\nbody 3000 @{[Digest::MD5::md5_hex(("E" x 1000) . ("F" x 2000))]}\nerr none}, qr{^GET /s/y\?n=3000 HTTP/1\.0\|/s/y\|200\|mine$}m]



=== TEST 4: the server speaks first
--- http_config eval: $::SERVER
--- config eval: $::TO
--- request
GET /ask?head=GET%20/s/?how=first%20HTTP/1.0%0d%0aHost:%20a&after=abc
--- response_body
HTTP/1.0 200 FIRST

got abc
err none in time



=== TEST 5: a length and an Expect are not waited for, and no limit is nginx's
--- http_config eval: $::SERVER
--- config eval: $::TO
--- request
GET /ask?head=POST%20/p/?n=4%20HTTP/1.1%0d%0aHost:%20a%0d%0aContent-Length:%20999999%0d%0aExpect:%20100-continue&after=four
--- response_body_like eval
qr{\AHTTP/1\.0 200 OK\n.*\nContent-Length: 999999\nExpect: 100-continue\n.*body 4 }s
--- no_error_log
[error]



=== TEST 6: chunks are the client's and the server's matter
--- http_config eval: $::SERVER
--- config eval: $::TO
--- request
GET /ask?head=POST%20/p/?n=9%20HTTP/1.1%0d%0aHost:%20a%0d%0aTransfer-Encoding:%20chunked&with=4%0d%0arsyn%0d%0a
--- response_body_like eval
qr{\AHTTP/1\.0 200 OK\n.*\nTransfer-Encoding: chunked\n.*body 9 @{[Digest::MD5::md5_hex("4\r\nrsyn\r\n")]}}s



=== TEST 7: both silent: over after the time they have, and no word of nginx's
--- http_config eval: $::SERVER
--- config eval: $::TO
--- request
GET /ask?about=1&head=GET%20/q/?how=silent%20HTTP/1.0%0d%0aHost:%20a
--- response_body_like: \A\nerr none in 1 s\n\z
--- error_log
[cfm_tunnel] done: nothing moved for too long



=== TEST 8: one side silent for longer than that, the other not
--- http_config eval: $::SERVER
--- config eval: $::TO
--- request
GET /ask?head=GET%20/q/?how=drip%20HTTP/1.0%0d%0aHost:%20a
--- response_body
HTTP/1.0 200 OK

......
err none in time



=== TEST 9: and the other way round
--- http_config eval: $::SERVER
--- config eval: $::TO
--- request
GET /ask?drip=1&head=GET%20/q/?how=waits%20HTTP/1.0%0d%0aHost:%20a
--- response_body
HTTP/1.0 200 OK

took 6
err none in time



=== TEST 10: the client ends it
--- http_config eval: $::SERVER
--- config eval: $::TO
--- request
GET /ask?close=1&after=ab&head=GET%20/s/?how=hears%20HTTP/1.0%0d%0aHost:%20a
--- response_body
closed
--- error_log
[cfm_tunnel] done: the client's side ended it
the server heard: closed.



=== TEST 11: nobody there: one 502, and what comes behind it is no request
--- http_config eval: $::SERVER
--- config eval: $::TO
--- request
GET /ask?head=GET%20/none/%20HTTP/1.1%0d%0aHost:%20a&with=GET%20/log%20HTTP/1.1%0d%0aHost:%20a%0d%0a%0d%0a
--- response_body_like eval
qr{\AHTTP/1\.1 502 (?!.*HTTP/1\.1 ).*Connection: close.*err none}s
--- error_log
[cfm_tunnel] done: it did not begin



=== TEST 12: a folded header is no header
--- http_config eval: $::SERVER
--- config eval: $::TO
--- raw_request eval
"GET /p/ HTTP/1.1\r\nHost: a\r\nX-Own: 1\r\n X-Forwarded-For: 9.9.9.9\r\n\r\n"
--- error_code: 400



=== TEST 13: a name with an underscore does not go on, as by nginx's proxy
--- http_config eval: $::SERVER
--- config eval: $::TO
--- raw_request eval
"GET /p/ HTTP/1.0\r\nHost: a\r\nX_Real_IP: 9.9.9.9\r\n\r\n"
--- response_body_like eval
qr{\AGET /p/ HTTP/1\.0\nHost: a\nX-Real-IP: 127\.0\.0\.1\n}
--- response_body_unlike: 9\.9\.9\.9



=== TEST 14: a large request
--- http_config eval: $::SERVER
--- config eval: "large_client_header_buffers 4 64k;" . $::TO
--- raw_request eval
"GET /s/" . ("u" x 9000) . " HTTP/1.0\r\nHost: a\r\nX-Big: " . ("b" x 40000) . "\r\n" . CORE::join("", map { "H$_: $_\r\n" } 1 .. 60) . "\r\n"
--- response_body_like eval
qr{\AGET /s/u{9000} HTTP/1\.0\nHost: a\nX-Big: b{40000}\n.*\nH60: 60\nX-Real-IP: }s



=== TEST 15: not for HTTP/2
--- http_config eval: $::SERVER
--- config eval: "http2 on;" . $::TO
--- raw_request eval
::preface() . ::settings() . ::frame(1, 5, 1, "\x82\x86\x04\x03/p/\x41\x01a")
--- ignore_response
--- abort
--- timeout: 1
--- access_log eval
qr{ 505 }



=== TEST 16: one byte that came with the headers, and 16 MB behind it: in no time, and the worker is there for others
--- http_config eval: $::SERVER
--- config eval: $::TO
--- request
GET /ask?about=1&much=1&with=e&head=GET%20/p/?how=counts%20HTTP/1.0%0d%0aHost:%20a
--- response_body
HTTP/1.0 200 OK

counted 16000001
err none in 0 s



=== TEST 17: a client that does not take anything
--- http_config eval: $::SERVER
--- config eval: "send_timeout 100s;" . $::TO
--- request
GET /ask?takes=1&head=GET%20/q/?how=much%20HTTP/1.0%0d%0aHost:%20a
--- timeout: 10
--- response_body
took nothing
--- error_log
[cfm_tunnel] done: nothing moved for too long



=== TEST 18: no headers, no transfer
--- http_config eval: $::SERVER
--- config eval: $::TO
--- raw_request eval
"GET /p/\r\n"
--- http09
--- response_body_like: 400 Bad Request
--- no_error_log
[cfm_tunnel] start



=== TEST 19: an address with a line break in it makes no line of its own in the log
--- http_config eval: $::SERVER
--- config eval: $::TO
--- request
GET /p/x%0Aforged:%20line
--- ignore_response
--- error_log
[cfm_tunnel] start: to port
--- no_error_log eval
[qr/^forged/]



=== TEST 20: a request that the socket may not take at once
--- http_config eval: $::SERVER
--- config eval: "large_client_header_buffers 4 64k;" . $::TO
--- raw_request eval
"GET /s/ HTTP/1.0\r\nHost: a\r\nX-A: " . ("a" x 40000) . "\r\nX-B: " . ("b" x 40000) . "\r\n\r\n"
--- error_code: 500
--- error_log
bytes is too long



=== TEST 21: what nginx still holds when the server is gone: a client that writes has it all
--- http_config eval: $::SERVER . $::NARROW
--- config eval: $::TO
--- request
GET /ask?narrow=1&writes=3&head=GET%20/p/gone/?how=tail%26n=200000%20HTTP/1.0%0d%0aHost:%20a
--- response_body_like eval: qr/\AT{200000}\nerr none/
--- timeout: 10
--- error_log
[cfm_tunnel] done: cPanel's side ended it



=== TEST 22: but one that only sends, and takes nothing, does not keep the tunnel (over TLS: and no [crit] of its end)
--- http_config eval: $::SERVER . $::NARROW
--- config eval: $::TO
--- request
GET /ask?tls=1&writes=14&over=1&head=GET%20/p/gone/?how=tail%26n=400000%20HTTP/1.0%0d%0aHost:%20a
--- timeout: 12
--- response_body
over while it still wrote: true



=== TEST 23: a request that goes out in pieces, to a server that says something meanwhile (a session ticket), is none
--- http_config eval: "sendfile_max_chunk 8k;" . $::SHOWS
--- config
    large_client_header_buffers 4 64k;
    location /s/ { cfm_tunnel https://127.0.0.1:$TEST_NGINX_RAND_PORT_2; }
--- raw_request eval
"GET /s/ HTTP/1.0\r\nHost: a\r\nX-A: " . ("a" x 20000) . "\r\n\r\n\r\nX-Forwarded-For: 127.0.0.1\r\nX-Real-IP: 127.0.0.1\r\n\r\n"
--- error_code: 502
--- error_log
[cfm_tunnel] the server was there before the whole request went out
--- no_error_log
the server has a whole request



=== TEST 24: twice in a location
--- http_config eval: $::SERVER
--- config
location /p/ { cfm_tunnel https://127.0.0.1:2087; cfm_tunnel https://127.0.0.1:2083; }
--- must_die
--- error_log
"cfm_tunnel" directive is duplicate



=== TEST 25: a parameter it does not know
--- http_config eval: $::SERVER
--- config
location /p/ { cfm_tunnel https://127.0.0.1:2087 silence=1h; }
--- must_die
--- error_log
"cfm_tunnel" directive has an unknown parameter



=== TEST 26: a server that speaks as soon as it is connected to, before any of the request went out: none of the client's bytes stand in its place
--- http_config eval: $::SERVER
--- config
    location /rude/ { cfm_tunnel http://127.0.0.1:$TEST_NGINX_TUN_RUDE; }
    # holds the worker, so that the connection and the server's first word are one event
    location = /busy { content_by_lua_block { local t = os.clock() while os.clock() - t < 0.05 do end ngx.say("ok") } }
    location = /race { content_by_lua_block {
        local function open(req) local s = ngx.socket.tcp() s:settimeout(3000) assert(s:connect("127.0.0.1", ngx.var.server_port)) return s end
        for i = 1, 20 do
            local a, b = open(), open()
            ngx.sleep(0.01)
            a:send("GET /rude/ HTTP/1.0\r\nHost: a\r\n\r\nGET /forged HTTP/1.0\r\nX-Real-IP: 127.0.0.1\r\n\r\n")
            b:send("GET /busy HTTP/1.0\r\nHost: a\r\n\r\n")
            b:receive("*a") b:close()
            ngx.sleep(0.01) a:close()
        end
        ngx.sleep(1.2)
        local f = io.open("$TEST_NGINX_TUN_HEARD") local all = f:read("*a") f:close()
        ngx.say("heard ", select(2, all:gsub("heard: ", "")), ", forged ", select(2, all:gsub("GET /forged", "")))
    } }
--- request
GET /race
--- timeout: 60
--- response_body
heard 20, forged 0
--- error_log
[cfm_tunnel] the server was there before the whole request went out



=== TEST 27: an "if" in the location
--- http_config eval: $::SERVER
--- config
    location /p/ { if ($arg_x) { set $y 1; } cfm_tunnel http://127.0.0.1:$TEST_NGINX_RAND_PORT_1; }
--- request
GET /p/?x=1
--- response_body_like: \AGET /p/\?x=1 HTTP/1\.1\n



=== TEST 28: only this machine, and a port
--- http_config eval: $::SERVER
--- config
location /p/ { cfm_tunnel https://10.0.0.1:2087; }
--- must_die
--- error_log
"cfm_tunnel" directive needs an address of 127.0.0.0/8 and a port



=== TEST 29: an address without a port
--- http_config eval: $::SERVER
--- config
location /p/ { cfm_tunnel https://127.0.0.1; }
--- must_die
--- error_log
"cfm_tunnel" directive needs an address of 127.0.0.0/8 and a port



=== TEST 30: no time at all
--- http_config eval: $::SERVER
--- config
location /p/ { cfm_tunnel https://127.0.0.1:2087 timeout=0; }
--- must_die
--- error_log
"cfm_tunnel" directive has an invalid timeout



=== TEST 31: no scheme
--- http_config eval: $::SERVER
--- config
location /p/ { cfm_tunnel 127.0.0.1:2087; }
--- must_die
--- error_log
"cfm_tunnel" directive has no http:// or https://
