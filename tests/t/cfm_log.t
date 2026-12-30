# cfm_log.t: ngx_cfm's cfm_log_compare_v1 (modules/ngx_cfm/src/log.rs; the line itself:
# modules/cfm_log, whose tests ask CFM's own Lua; tests/cfm-conf.sh compares the two on real requests). Run by
# tests/test-nginx.sh.
#
# Cases:
#   1  a request's columns, on a kept connection;
#   2  a login's: the answer's headers, the body, the query;
#   3  what differs, by name; the Site Cache's word; calls it does not know;
#   4  a body in nginx's own file, one of several buffers, one that was not read.
use Test::Nginx::Socket 'no_plan';
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case

no_shuffle();
repeat_each(1);
no_long_string();
$ENV{TEST_NGINX_HTML_DIR} ||= html_dir();

our $Http = <<'_EOC_';
    map $http_x $cfm_upstream { default "cfm_apache"; "micro" "cfm_apache_micro"; }
    init_by_lua_block {
        local ffi = require "ffi"
        ffi.cdef[[ int cfm_log_compare_v1(void *r, const unsigned char *line, size_t len, const unsigned char *unstorable,
                                          size_t unstorable_len, unsigned char *out, size_t cap); ]]
        local buf = ffi.new("unsigned char[1024]")
        function compare(line, unstorable, cap)
            local n = ffi.C.cfm_log_compare_v1(require("resty.core.base").get_request(), line, #line, unstorable, unstorable and #unstorable or 0, buf, cap or 1024)
            return n < 0 and tostring(n) or n == 0 and "same" or ffi.string(buf, n)
        end
        function bad() return ffi.C.cfm_log_compare_v1(nil, "x", 1, nil, 0, buf, 9), ffi.C.cfm_log_compare_v1(require("resty.core.base").get_request(), nil, 0, nil, 0, buf, 9) end
        -- the line of this request, with these for its last columns. In the last one: SYN, TRT, HO(<the names that count>)
        function mine(auth, form, ext)
            local v = ngx.var
            local t = { v.msec, "127.0.0.1", "a.test", v.request_method, v.request_uri, "HTTP/1.1", v.status, v.body_bytes_sent, v.request_time, "-",
                (v.http_referer or ""):gsub("\t", " "), v.http_user_agent or "", v.cfm_upstream, "-" }
            t[#t + 1], t[#t + 2], t[#t + 3] = auth or "-", form or "-", (ext:gsub("SYN", v.cfm_syn):gsub("TRT", v.tcpinfo_rtt):gsub("HO%((.-)%)", function(l)
                return ('"ho":"%08x","hn":%d'):format(ngx.crc32_long(l), select(2, l:gsub("[^,]+", "")))
            end))
            return table.concat(t, "\t") .. "\n"
        end
        said = {}
        function say(s) said[#said + 1] = s end
    }
_EOC_

run_tests();

__DATA__

=== TEST 1: a request's columns
--- http_config eval: $::Http
--- config
    location = /told { content_by_lua_block { ngx.say(table.concat(said, "\n")) } }
    location ~ . {
        content_by_lua_block { ngx.header.content_length = 3 ngx.print("abc") }
        log_by_lua_block {
            say(compare(mine(nil, nil, ngx.var.connection_requests == "1" and '{"cr":1,"tcp":"SYN","trt":TRT,HO(connection,user-agent,accept-language,accept),"ck":2,"al":"el","ac":"h"}'
                or '{"cr":2,HO(connection,user-agent,accept-language,accept),"ck":2,"al":"el","ac":"h"}')))
        }
    }
--- pipelined_requests eval
["GET /a%20b?q=1", "GET /x", "GET /told"]
--- more_headers eval
"Referer: http://r/\tx\nUser-Agent: Moz illa\nCookie: a=1; cfm_x=2; b=3\nAccept-Language: el-GR\nAccept: text/html\nHost: A.test:80"
--- response_body eval
["abc", "abc", "same\nsame\n"]
--- no_error_log
[error]



=== TEST 2: a login's columns
--- http_config eval: $::Http
--- config
    location = /told { content_by_lua_block { ngx.say(table.concat(said, "\n")) } }
    location ~ . {
        content_by_lua_block {
            ngx.req.read_body()
            ngx.header["Set-Cookie"] = { "wordpress_test_cookie=1", "wordpress_logged_in_x=admin%7C1800000000%7Ctokentoken; path=/" }
            ngx.header["Location"] = "https://b.a.test/wp-admin/?x=1"
            ngx.status = 302
            ngx.header.content_length = 2
            ngx.print("ok")
        }
        log_by_lua_block {
            say(compare(mine("WP_LOGIN;li=1;a=lostpassword;x=1;tc=1;l=/wp-admin/;c=wordpress_test_cookie,wordpress_logged_in_x",
                "b=1;ac=1;aj=0;j=0;f=log,pwd", '{"cr":1,"tcp":"SYN","trt":TRT,"ck":0}')))
        }
    }
--- pipelined_requests eval
["POST /wp-l%6Fgin.php?action=lostpassword&next=/my-account/&na=s\nlog=me&pwd=it", "GET /told"]
--- more_headers
Host: a.test
Content-Type: application/x-www-form-urlencoded
--- error_code eval
[302, 200]
--- response_body eval
["ok", "same\n"]
--- no_error_log
[error]



=== TEST 3: what differs
--- http_config eval: $::Http
--- config
    location = /told { content_by_lua_block { ngx.say(table.concat(said, "\n")) } }
    location ~ . {
        content_by_lua_block { ngx.print("ok") }
        log_by_lua_block {
            local ext = '{"cr":1,"tcp":"SYN","trt":TRT,HO(connection),"ck":0,"al":"n","ac":"n"}'
            say(compare(mine(nil, nil, ext)))
            say(compare(mine("x", nil, '{"cr":2,"tcp":"SYN","trt":TRT,HO(connection),"ck":0,"al":"n"}')))
            say(compare(mine("x", nil, '{"cr":2,"tcp":"SYN","trt":TRT,HO(connection),"ck":0,"al":"n"}'), nil, 6))
            say(compare("x"))
            say(table.concat({ bad() }, " "))
        }
    }
--- pipelined_requests eval
["GET /", "GET /told"]
--- more_headers
Host: a.test
--- response_body eval
["ok", "same\nauth,ext.cr,ext.ac\nauth,e\nts,ip,host,method,uri,proto,status,bytes,rt,urt,ref,ua,up,bp,auth,form,ext.cr,ext.tcp,ext.trt,ext.ho,ext.hn,ext.ck,ext.al,ext.ac\n-2 -2\n"]
--- no_error_log
[error]



=== TEST 4: a body in a file, in several buffers, not read
--- http_config eval: $::Http
--- config
    client_body_buffer_size 40k;
    location = /told { content_by_lua_block { ngx.say(table.concat(said, "\n")) } }
    location ~ . {
        content_by_lua_block {
            if ngx.var.uri ~= "/contact/unread" then ngx.req.read_body() end
            ngx.header.content_length = 0
        }
        log_by_lua_block {
            for _, b in ipairs { "b=1;ac=0;aj=0;j=0;f=email", "b=0;ac=0;aj=0;j=0;f=" } do
                for _, e in ipairs { '{"cr":1,"tcp":"SYN","trt":TRT,"ck":0}' } do say(ngx.var.uri .. " " .. b:sub(1, 3) .. " " .. compare(mine(nil, b, e))) end
            end
        }
    }
    location = /t {
        content_by_lua_block {
            for _, x in ipairs { { "small", 10 }, { "large", 30000 }, { "file", 60000 }, { "unread", 10 } } do
                local sock = ngx.socket.tcp()
                assert(sock:connect("127.0.0.1", ngx.var.server_port))
                local body = "x=" .. ("y"):rep(x[2]) .. "&email=a"
                assert(sock:send("POST /contact/" .. x[1] .. " HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " .. #body .. "\r\n\r\n" .. body))
                sock:receiveuntil("\r\n\r\n")()
                sock:close()
            end
            ngx.sleep(0.1)
            ngx.say(table.concat(said, "\n"))
        }
    }
--- request
GET /t
--- response_body
/contact/small b=1 same
/contact/small b=0 form
/contact/large b=1 same
/contact/large b=0 form
/contact/file b=1 form
/contact/file b=0 same
/contact/unread b=1 form
/contact/unread b=0 same
--- no_error_log
[error]
