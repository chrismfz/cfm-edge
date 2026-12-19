# $cfm_hdr_names (patches/nginx/0007): the request's header names in arrival
# order, lower-cased, at most 100, joined by ":". Every case also reads the
# same list the way CFM's log-cfm.lua reads it today (lua-nginx-module's
# internal FFI, ngx_http_lua_ffi_req_get_headers with raw = 0, 100 at most)
# and logs whether the two agree: the variable replaces that FFI reading,
# so any difference is a failure. HTTP/1.1 (duplicates, mixed case, the cap),
# HTTP/1.0 without headers (which also passes on a binary without the patch:
# the other cases do not), a header Lua adds after the variable was read once
# (it is never cached), and HTTP/2 (nginx merges cookie crumbs and appends host
# from :authority).
use Test::Nginx::Socket 'no_plan';
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case

no_shuffle();
repeat_each(1);
no_long_string();

# HPACK: :method GET and :scheme http indexed, :path /t a literal (static
# name 4), :authority a literal (static name 1); then literal header fields
# without indexing, new names (0x00, name length, name, value length, value)
sub lit { my ($n, $v) = @_; "\x00" . chr(length $n) . $n . chr(length $v) . $v }
sub h2req { my ($sid, @hdrs) = @_;
    my $block = "\x82\x86\x04\x02/t\x01\x09localhost";
    while (@hdrs) { my $n = shift @hdrs; my $v = shift @hdrs; $block .= lit($n, $v) }
    frame(1, 0x05, $sid, $block) }

our $HttpConfig = <<'_EOC_';
    init_by_lua_block {
        -- log-cfm.lua's reading (ffi_header_names), verbatim in substance
        local ffi = require "ffi"
        local base = require "resty.core.base"
        require "resty.core.request"
        local C = ffi.C
        local et = ffi.typeof("ngx_http_lua_ffi_table_elt_t*")
        local es = ffi.sizeof("ngx_http_lua_ffi_table_elt_t")
        local tr = ffi.new("int[1]")
        function ffi_names()
            local r = base.get_request()
            local n = tonumber(C.ngx_http_lua_ffi_req_get_headers_count(r, 100, tr))
            if not n or n <= 0 then return nil end
            local buf = ffi.cast(et, base.get_string_buf(n * es))
            if C.ngx_http_lua_ffi_req_get_headers(r, buf, n, 0) ~= 0 then return nil end
            local names = {}
            for i = 0, n - 1 do
                names[i + 1] = ffi.string(buf[i].key.data, buf[i].key.len)
            end
            return table.concat(names, ":")
        end
        function report()
            local v, f = ngx.var.cfm_hdr_names, ffi_names()
            local n = 0
            if v then n = select(2, v:gsub(":", ":")) + 1 end
            ngx.log(ngx.WARN, "names=[", v or "nil", "] n=", n,
                    v == f and " same" or (" DIFFERENT ffi=[" .. tostring(f) .. "]"))
        end
    }
_EOC_

our $Config = <<'_EOC_';
    http2 on;
    location = /t {
        return 200 "ok\n";
        log_by_lua_block { report() }
    }
    location = /set {
        # indexes the variable and reads it once before the header is added:
        # the log phase must still see the new header (NGX_HTTP_VAR_NOCACHEABLE)
        set $before $cfm_hdr_names;
        content_by_lua_block {
            ngx.log(ngx.WARN, "before=[", ngx.var.before, "]")
            ngx.req.set_header("X-Added", "1")
            ngx.say("ok")
        }
        log_by_lua_block { report() }
    }
_EOC_

run_tests();

__DATA__

=== TEST 1: HTTP/1.1: arrival order, lower-cased, duplicates kept
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
"GET /t HTTP/1.1\r\nHost: localhost\r\nUser-Agent: t\r\nX-MiXeD: 1\r\nAccept: */*\r\nX-MiXeD: 2\r\nConnection: close\r\n\r\n"
--- response_body
ok
--- error_log
names=[host:user-agent:x-mixed:accept:x-mixed:connection] n=6 same
--- no_error_log
DIFFERENT



=== TEST 2: HTTP/1.0 with no header at all: not found, and the FFI reads none
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
"GET /t HTTP/1.0\r\n\r\n"
--- response_body
ok
--- error_log
names=[nil] n=0 same
--- no_error_log
DIFFERENT



=== TEST 3: 105 headers: the first 100, like the FFI's count of 100
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
"GET /t HTTP/1.1\r\nHost: localhost\r\n" . join("", map { "H$_: v\r\n" } 1 .. 103) . "Connection: close\r\n\r\n"
--- response_body
ok
--- error_log eval
qr/names=\[host:h1:h2:.*:h98:h99\] n=100 same/
--- no_error_log
DIFFERENT
h100



=== TEST 4: a header Lua adds after the variable was read once is seen (never cached)
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
"GET /set HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
--- response_body
ok
--- error_log
names=[host:connection:x-added] n=3 same
before=[host:connection]
--- no_error_log
DIFFERENT



=== TEST 5: HTTP/2: cookie crumbs merged and host from :authority, as the FFI sees them
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- raw_request eval
::preface() . ::settings() . ::h2req(1, "user-agent", "t", "cookie", "a=1", "x-two", "2", "cookie", "b=2")
--- ignore_response
--- abort
--- timeout: 1
--- error_log eval
qr/names=\[user-agent:x-two:(cookie:host|host:cookie)\] n=4 same/
--- no_error_log
DIFFERENT
