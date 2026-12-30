# cfm_uploads.t: ngx_cfm's cfm_upload_v1 (modules/ngx_cfm/src/uploads.rs; what it reads and
# writes: modules/cfm_tables/src/uploads.rs). Run by tests/test-nginx.sh.
#
# Cases:
#   1     a body in memory: the file, its note, and nothing else in the directory;
#   2     a body in nginx's own file: linked, and there after the request;
#   3     nothing to scan, and a body that was not read;
#   4     what the policy says of a site;
#   5     a policy that is not there, not whole, or that no daemon renews;
#   6     a directory that is not there: said, and nothing stays;
#   7     the last part of a large body in memory, a PUT, calls it does not know;
#   8     without the directive: the daemon's own path, where there is nothing here;
#   9     a kept connection, in memory and in a file;
#   10    a body the scanner does not take, and too much that waits;
#   12    what was not handed over, in the native status.
use Test::Nginx::Socket 'no_plan';
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case

no_shuffle();
repeat_each(1);
master_on();    # without a master nothing is counted
no_long_string();
$ENV{TEST_NGINX_HTML_DIR} ||= html_dir();

our $Lua = <<'_EOC_';
    init_by_lua_block {
        local ffi = require "ffi"
        ffi.cdef[[
            typedef struct { const unsigned char *data; size_t len; } cfm_upload_str_t;
            typedef struct { uint32_t size, reserved; cfm_upload_str_t ip, waf, rule, tag; } cfm_upload_t;
            int cfm_upload_v1(void *r, const cfm_upload_t *in);
        ]]
        root = "$TEST_NGINX_HTML_DIR"
        dir = root .. "/up"
        os.execute("rm -rf " .. dir .. " && mkdir -m 777 " .. dir)
        function policy(text)
            local f = assert(io.open(root .. "/uploads.conf", "w"))
            f:write(text)
            f:close()
        end
        function scan(more) policy("cfm-uploads 1\ndir " .. dir .. "\nmax 5000000\nall scan\n" .. (more or "") .. "end\n") end
        scan()
        os.execute("chmod 666 " .. root .. "/uploads.conf; chmod 777 " .. root)
        function call(size)
            local req = require("resty.core.base").get_request()
            local i = ffi.new("cfm_upload_t")
            i.size = size or ffi.sizeof(i)
            local function set(k, s) i[k].data, i[k].len = s, #s end
            set("ip", "192.0.2.7") set("waf", "logonly") set("rule", "605") set("tag", 'WAF_"X"')
            return ffi.C.cfm_upload_v1(req, i)
        end
        function files()
            local t = {}
            local p = io.popen("cd " .. dir .. " && ls")
            for l in p:lines() do t[#t + 1] = l end
            p:close()
            return t
        end
        function read(name)
            local f = assert(io.open(dir .. "/" .. name, "rb"))
            local s = f:read("*a")
            f:close()
            return s
        end
        function form(name, value) return "--b\r\nContent-Disposition: form-data; " .. name .. "\r\n\r\n" .. value .. "\r\n--b--\r\n" end
        function send(uri, body, method, ct, host)
            local sock = ngx.socket.tcp()
            assert(sock:connect("127.0.0.1", ngx.var.server_port))
            assert(sock:send((method or "POST") .. " " .. uri .. " HTTP/1.1\r\nHost: " .. (host or "Shop.Test:80") .. "\r\nConnection: close\r\nContent-Type: "
                .. (ct or "Multipart/Form-Data; boundary=b") .. "\r\nContent-Length: " .. #body .. "\r\n\r\n" .. body))
            local all = sock:receive("*a")
            sock:close()
            return (all:match("\r\n\r\n%x+\r\n(.-)%s*\r\n0\r\n")) -- its one chunk
        end
    }
_EOC_
our $Http = $Lua . "    cfm_uploads \$TEST_NGINX_HTML_DIR/uploads.conf;\n";
our $Ask = <<'_EOC_';
    location /ask {
        client_body_buffer_size 1m;
        client_body_temp_path $TEST_NGINX_HTML_DIR/spool;
        content_by_lua_block { ngx.req.read_body() ngx.say(call()) }
    }
    location /unread { content_by_lua_block { local a = call() ngx.req.read_body() ngx.say(a, " ", call()) } }
_EOC_

run_tests();

__DATA__

=== TEST 1: a body in memory
--- http_config eval: $::Http
--- config eval
$::Ask . q{
    location = /t { content_by_lua_block {
        local body = form('name="a"; FileName = "x.php"', "<?php\0\255")
        ngx.say(send("/ask/a%20b?q=1", body))
        local f = files()
        ngx.say(#f, " ", f[1]:gsub("%d+", "N"), " ", f[2]:gsub("%d+", "N"), " ", f[1]:sub(1, -6) == f[2]:sub(1, -6))
        ngx.say(read(f[1]) == body)
        ngx.say(read(f[2]))
        send("/ask", body)
        ngx.say(#files())
    } }
}
--- request
GET /t
--- response_body
1
2 N-N-N.body N-N-N.note true
true
{"ip":"192.0.2.7","host":"shop.test","uri":"/ask/a%20b?q=1","method":"POST","filename":"x.php","reason":"WAF_\"X\"","waf":"logonly","waf_rule_id":"605","size":"85"}
4
--- no_error_log
[error]



=== TEST 2: a body in nginx's own file is linked, and outlives the request
--- http_config eval: $::Http
--- config eval
$::Ask . q{
    location = /t { content_by_lua_block {
        local body = form('name="pad"', ("x"):rep(2^21)) .. form('name="a"; filename="late.zip"', "PK")
        ngx.say(send("/ask", body))
        ngx.sleep(0.2)
        local f = files()
        ngx.say(#f, " ", read(f[1]) == body, " ", read(f[2]):match('"filename"'))
        local p = io.popen("stat -c '%h %a' " .. dir .. "/" .. f[1] .. "; find " .. root .. "/spool -type f | wc -l")
        ngx.print(p:read("*a"))
        p:close()
        ngx.say(send("/ask", form('name="a"; filename="b.zip"', ("x"):rep(2^21))))
        f = files()
        ngx.say(read(f[4]):match('"filename":"[^"]*"'))
    } }
}
--- request
GET /t
--- response_body
1
2 true nil
1 600
0
1
"filename":"b.zip"
--- timeout: 10
--- no_error_log
[error]



=== TEST 3: nothing to scan
--- http_config eval: $::Http
--- config eval
$::Ask . q{
    location = /t { content_by_lua_block {
        local up = form('name="a"; filename="x"', "1")
        ngx.say("no file ", send("/ask", form('name="a"', "filename")))
        ngx.say("empty ", send("/ask", ""))
        ngx.say("no form ", send("/ask", up, nil, "application/x-www-form-urlencoded"))
        ngx.say("GET ", send("/ask", up, "GET"))
        ngx.say("files ", #files())
        ngx.say("unread ", send("/unread", up))
        ngx.say("files ", #files())
    } }
}
--- request
GET /t
--- response_body
no file 0
empty 0
no form 0
GET 0
files 0
unread 3 1
files 2
--- no_error_log
[error]



=== TEST 4: a site's own mode
--- http_config eval: $::Http
--- config eval
$::Ask . q{
    location = /t { content_by_lua_block {
        local up = form('name="a"; filename="x"', "1")
        scan("host shop.test off\nhost wait.test inline\n")
        ngx.say(send("/ask", up), " ", send("/unread", up), " ", send("/ask", up, nil, nil, "WAIT.test."), " ", #files())
        ngx.say(send("/ask", up, nil, nil, "www.shop.test"), " ", #files())
        policy("cfm-uploads 1\ndir " .. dir .. "\nmax 5000000\nall off\nhost shop.test scan\nend\n")
        ngx.say(send("/ask", up, nil, nil, "other.test"), " ", send("/ask", up), " ", #files())
    } }
}
--- request
GET /t
--- response_body
0 0 0 2 0
1 2
0 1 4
--- no_error_log
[error]



=== TEST 5: a panel's account transfer never waits for a verdict
--- http_config eval: $::Http
--- config eval
$::Ask . q{
    location /acctxfer { content_by_lua_block { ngx.req.read_body() ngx.say(call()) } }
    location /x { content_by_lua_block { ngx.req.read_body() ngx.say(call()) } }
    location = /t { content_by_lua_block {
        local up = form('name="a"; filename="x"', "1")
        scan("host shop.test inline\nhost off.test off\n")
        ngx.say(send("/acctxfer/a", up), " ", send("/%61cctxfer1/a", up), " ", #files())
        ngx.say(send("/acctxfer/../x", up), " ", send("/x/acctxfer", up), " ", send("/acctxfer/a", up, nil, nil, "off.test"), " ", #files())
    } }
}
--- request
GET /t
--- response_body
1 1 4
2 2 0 4
--- no_error_log
[error]



=== TEST 6: no policy to go by
--- http_config eval: $::Http
--- config eval
$::Ask . q{
    location = /t { content_by_lua_block {
        local up = form('name="a"; filename="x"', "1")
        os.execute("touch -d '-4 minutes' " .. root .. "/uploads.conf")
        ngx.print(send("/ask", up), " ")
        os.execute("touch -d '-2 minutes' " .. root .. "/uploads.conf")
        ngx.print(send("/ask", up), " ")
        os.execute("touch -d '+1 day' " .. root .. "/uploads.conf")
        ngx.say(send("/ask", up))
        policy("cfm-uploads 1\ndir " .. dir .. "\nmax 5000000\nall scan\n")
        ngx.print(send("/ask", up), " ")
        policy("cfm-uploads 1\ndir " .. dir .. "\nmax 5000000\nall scan\n\255\nend\n")
        ngx.print(send("/ask", up), " ")
        policy("")
        ngx.print(send("/ask", up), " ")
        os.remove(root .. "/uploads.conf")
        ngx.say(send("/ask", up), " ", #files())
    } }
}
--- request
GET /t
--- response_body
-1 1 1
-1 -1 -1 -1 4
--- no_error_log
[error]



=== TEST 7: a directory that is not there
--- http_config eval: $::Http
--- config eval
$::Ask . q{
    location = /t { content_by_lua_block {
        local up = form('name="a"; filename="x"', "1")
        policy("cfm-uploads 1\ndir " .. dir .. "/none\nmax 9\nall scan\nend\n")
        ngx.say(send("/ask", up), " ", send("/ask", up .. ("x"):rep(2^21)), " ", #files())
    } }
}
--- request
GET /t
--- response_body
-5 -5 0
--- error_log
an upload could not be handed over: No such file or directory
--- no_error_log
[error]



=== TEST 8: a file at the end of a large body in memory, a PUT, unknown calls
--- http_config eval: $::Http
--- config eval
$::Ask . q{
    location /bad { content_by_lua_block {
        ngx.req.read_body()
        local ffi = require "ffi"
        ngx.say(call(8), " ", ffi.C.cfm_upload_v1(nil, ffi.new("cfm_upload_t")), " ", ffi.C.cfm_upload_v1(require("resty.core.base").get_request(), nil))
    } }
    location = /t { content_by_lua_block {
        local body = form('name="pad"', ("f"):rep(900000)) .. form('name="a"; filename="x"', "1")
        ngx.say(send("/ask", body, "PUT"))
        local f = files()
        ngx.say(#f, " ", read(f[1]) == body, " ", read(f[2]):match('"method":"PUT"'))
        ngx.say(send("/bad", body))
    } }
}
--- request
GET /t
--- response_body
1
2 true "method":"PUT"
-2 -2 -2
--- timeout: 10
--- no_error_log
[error]



=== TEST 9: without the directive
--- http_config eval: $::Lua
--- config eval
$::Ask . q{
    location = /t { content_by_lua_block { ngx.say(send("/ask", form('name="a"; filename="x"', "1")), " ", #files()) } }
}
--- request
GET /t
--- response_body
-1 0
--- no_error_log
[error]



=== TEST 10: a kept connection
--- http_config eval: $::Http
--- config eval
$::Ask . q{
    location = /t { content_by_lua_block {
        local sock = ngx.socket.tcp()
        assert(sock:connect("127.0.0.1", ngx.var.server_port))
        for _, pad in ipairs { "", ("x"):rep(2^21), "" } do
            local body = form('name="a"; filename="x"', pad)
            assert(sock:send("POST /ask HTTP/1.1\r\nHost: shop.test\r\nContent-Type: multipart/form-data; boundary=b\r\nContent-Length: " .. #body .. "\r\n\r\n" .. body))
            assert(sock:receiveuntil("\r\n\r\n"))()
            ngx.print(assert(sock:receive("*l")), ":", assert(sock:receive("*l")), " ")
            assert(sock:receive(7) == "\r\n0\r\n\r\n") -- the chunk's end and the last one
        end
        ngx.say(#files())
        sock:close()
    } }
}
--- request
GET /t
--- response_body
2:1 2:1 2:1 6
--- timeout: 10
--- no_error_log
[error]



=== TEST 11: a body the scanner does not take, and too much that waits
--- http_config eval: $::Http
--- config eval
$::Ask . q{
    location = /t { content_by_lua_block {
        local up = form('name="a"; filename="x"', "1")
        policy("cfm-uploads 1\ndir " .. dir .. "\nmax 100\nall scan\nend\n")
        ngx.print(send("/ask", form('name="a"; filename="x"', ("x"):rep(100))), " ", send("/ask", form('name="a"; filename="x"', ("x"):rep(2^21))))
        local f = files()
        ngx.say(" ", #f, " ", read(f[1]):match('"size":"%d+"'), " ", read(f[2]):match('"size":"%d+"'))
        scan()
        -- the large ones have a limit of their own, by size and by number, and it is not the small ones'
        local large = form('name="a"; filename="x"', ("x"):rep(2^20))
        os.execute("truncate -s 2146000000 " .. dir .. "/big")
        ngx.print(send("/ask", large), " ")
        os.execute("truncate -s 2147000000 " .. dir .. "/big")
        ngx.say(send("/ask", large), " ", send("/ask", up), " ", #files())
        os.execute("rm " .. dir .. "/* && cd " .. dir .. " && seq 500 | xargs truncate -s 1048577")
        ngx.say(send("/ask", large), " ", send("/ask", up), " ", #files())
        os.execute("rm " .. dir .. "/* && cd " .. dir .. " && seq 2500 | xargs touch")
        ngx.say(send("/ask", large), " ", send("/ask", up), " ", #files())
    } }
}
--- request
GET /t
--- response_body
1 1 2 "size":"172" "size":"2097224"
1 -5 1 7
-5 1 502
1 -5 2502
--- timeout: 10
--- error_log
an upload could not be handed over: too much waits for the daemon
--- no_error_log
[error]



=== TEST 12: what was not handed over is counted
--- http_config eval: $::Http . "    cfm_log \$TEST_NGINX_HTML_DIR/none.sock;\n"
--- config eval
$::Ask . q{
    location = /t { content_by_lua_block {
        local ffi = require "ffi"
        pcall(ffi.cdef, "int cfm_native_status_v1(unsigned char *out, size_t cap);")
        local function status()
            local out = ffi.new("unsigned char[8192]")
            local s = ffi.string(out, ffi.C.cfm_native_status_v1(out, 8192)):match('"uploads":(%b{})')
            return (s:gsub('"(%w+_at)":(%d+)', function(k, v) return k .. (tonumber(v) > 1700000000 and " now" or " " .. v) end))
        end
        local up = form('name="a"; filename="x"', "1")
        ngx.say(send("/ask", up), " ", status())
        policy("nothing")
        ngx.say(send("/ask", up), " ", send("/ask", up, "GET"), " ", status())
        scan()
        os.execute("cd " .. dir .. " && seq 2500 | xargs touch")
        ngx.say(send("/ask", up), " ", status())
    } }
}
--- request
GET /t
--- response_body
1 {"failed":0,failed_at 0,"unknown":0,unknown_at 0}
-1 0 {"failed":0,failed_at 0,"unknown":1,unknown_at now}
-5 {"failed":1,failed_at now,"unknown":1,unknown_at now}
--- no_error_log
[error]
