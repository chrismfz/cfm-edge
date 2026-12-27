# cfm_clear.t: ngx_cfm's cfm_clear_check_v1 and cfm_clear_mint_v1, CFM's clearance cookie
# (modules/ngx_cfm/src/clear.rs, NATIVE-CLEARANCE.md). What a token may look like is
# cfm_clear's tests (cargo test) and its fuzzer's. Run by tests/test-nginx.sh.
#
# Cases:
#   1     the tokens both repositories have, through the FFI;
#   2     a minted one is taken for its client, host, scope and time, and for no other, and
#         no two are alike;
#   3     nothing to sign with, no room, null pointers: none, and no crash;
#   4     a minted one says what CFM's own readers expect.
use Test::Nginx::Socket 'no_plan';
use Cwd 'abs_path';
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case

no_shuffle();
repeat_each(1);
no_long_string();
our $TOKENS = abs_path('../modules/cfm_clear/tests/tokens.txt') || die "no tokens.txt";

our $Lua = <<'_EOC_';
    init_by_lua_block {
        local ffi = require "ffi"
        ffi.cdef[[
            int cfm_clear_check_v1(const unsigned char *token, size_t token_len,
                const unsigned char *ip, size_t ip_len, const unsigned char *host, size_t host_len,
                const unsigned char *scope, size_t scope_len, const unsigned char *secret, size_t secret_len, int64_t now);
            int cfm_clear_mint_v1(const unsigned char *ip, size_t ip_len, const unsigned char *host, size_t host_len,
                const unsigned char *scope, size_t scope_len, const unsigned char *secret, size_t secret_len, int64_t exp,
                unsigned char *out, size_t cap);
        ]]
        function check(t, ip, host, scope, secret, now)
            return ffi.C.cfm_clear_check_v1(t, t and #t or 0, ip, #ip, host, #host, scope, #scope, secret, secret and #secret or 0, now)
        end
        function mint(ip, host, scope, secret, exp, cap)
            local b = ffi.new("unsigned char[4096]")
            local n = ffi.C.cfm_clear_mint_v1(ip, #ip, host, #host, scope, #scope, secret, secret and #secret or 0, exp, b, cap or 4096)
            return n > 0 and ffi.string(b, n) or n
        end
    }
_EOC_

run_tests();

__DATA__

=== TEST 1: the shared tokens
--- http_config eval: $::Lua
--- config eval
qq{
    location = /t { content_by_lua_block {
        local want = { ok = 0, missing = 1, missing_secret = 2, bad_sig = 3, expired = 4, ip_mismatch = 5, host_mismatch = 6, scope_mismatch = 7 }
        local n = 0
        for l in io.lines("$::TOKENS") do
            if l:sub(1, 1) ~= "#" then
                local f = {}
                for x in l:gmatch("[^\\t]+") do f[#f + 1] = x == "-" and "" or x end
                local got = check(f[8], f[4], f[5], f[6], f[7], tonumber(f[3]))
                if got ~= want[f[1]] then ngx.say(f[2], ": ", got) end
                n = n + 1
            end
        end
        ngx.say(n >= 35 and "all" or n)
    } }
}
--- request
GET /t
--- response_body
all
--- no_error_log
[error]



=== TEST 2: a minted token
--- http_config eval: $::Lua
--- config
    location = /t { content_by_lua_block {
        local t = mint("192.0.2.1", "Example.test:443", "web", "s", 1000)
        ngx.say(check(t, "192.0.2.1", "example.test", "web", "s", 999), check(t, "192.0.2.1", "example.test", "web", "s", 1000),
                check(t, "192.0.2.2", "example.test", "web", "s", 999), check(t, "192.0.2.1", "example.tes", "web", "s", 999),
                check(t, "192.0.2.1", "example.test", "panel:2083", "s", 999), check(t, "192.0.2.1", "example.test", "web", "S", 999))
        local seen, same = {}, 0
        for _ = 1, 1000 do
            local x = mint("192.0.2.1", "example.test", "web", "s", 1000)
            same, seen[x] = same + (seen[x] and 1 or 0), true
        end
        ngx.say(same, " alike")
    } }
--- request
GET /t
--- response_body
045673
0 alike
--- no_error_log
[error]



=== TEST 3: none
--- http_config eval: $::Lua
--- config
    location = /t { content_by_lua_block {
        ngx.say(mint("a", "b", "web", "", 1000), " ", mint("a", "b", "web", nil, 1000), " ", mint("a", "b", "web", "s", 0), " ",
                mint("a", "b", "web", "s", 1000, 10), " ", mint("a", ("b"):rep(5000), "web", "s", 1000))
        ngx.say(check(nil, "a", "b", "web", "s", 1), check("x", "a", "b", "web", nil, 1), check(("A"):rep(1000000), "a", "b", "web", "s", 1))
        ngx.say(require("ffi").C.cfm_clear_mint_v1(nil, 0, nil, 0, nil, 0, "s", 1, 9, nil, 100))
    } }
--- request
GET /t
--- response_body
-1 -1 -1 -1 -1
123
-1
--- no_error_log
[error]



=== TEST 4: what a minted token says
--- http_config eval: $::Lua
--- config
    location = /t { content_by_lua_block {
        local t = mint("2001:db8::1", "[2001:db8::2]:2083", "panel:2083", "s", 1800000000)
        local o = require("cjson").decode((assert(require("ngx.base64").decode_base64url(t))))
        ngx.say(o.v, " ", o.exp, " ", o.ip, " ", o.host, " ", o.scope, " ", #o.nonce, " ", #o.hmac, " ", type(o.v), " ", type(o.exp))
    } }
--- request
GET /t
--- response_body
1 1800000000 2001:db8::1 2001:db8::2 panel:2083 22 64 string number
--- no_error_log
[error]
