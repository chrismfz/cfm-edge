# shdict incr with an init value (patches/lua-nginx-module/0001): two keys
# with the same crc32 must count apart. Without the patch the new entry goes
# into the rbtree before its key is copied, the tree compares the colliding
# key against uninitialised bytes, and the second key's node lands where no
# lookup finds it: every incr then returns init + value again (1 here), and
# the dict fills with orphan nodes.
#
# "cfm:29685295" and "cfm:32060020" share crc32 0x023232e2 (zlib.crc32, which
# ngx_crc32_short is). The second sorts above the first, and a fresh slab
# node's key bytes are zero, which sorts below it: the wrong side, every
# time, on an unpatched build (TEST 1 and 3; in TEST 2's order zero happens
# to be the right side, so it pins the ttl path only). On a node the slab is
# reused and the stale bytes are arbitrary: either order can lose there.
# Each block needs a fresh dict: Test::Nginx's default restart per block,
# not TEST_NGINX_USE_HUP.
use Test::Nginx::Socket 'no_plan';
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case

no_shuffle();
repeat_each(1);
no_long_string();

our $HttpConfig = <<'_EOC_';
    lua_shared_dict cnt 1m;
_EOC_

run_tests();

__DATA__

=== TEST 1: two keys with the same crc32 count apart
--- http_config eval: $::HttpConfig
--- config
    location = /t {
        content_by_lua_block {
            local d = ngx.shared.cnt
            local a, b = "cfm:29685295", "cfm:32060020"
            assert(ngx.crc32_short(a) == ngx.crc32_short(b), "not a collision")
            for i = 1, 3 do
                local va = assert(d:incr(a, 1, 0))
                local vb = assert(d:incr(b, 1, 0))
                ngx.say(i, ": ", va, " ", vb)
            end
            ngx.say("get: ", d:get(a), " ", d:get(b))
            ngx.say("keys: ", #d:get_keys(0))
        }
    }
--- request
GET /t
--- response_body
1: 1 1
2: 2 2
3: 3 3
get: 3 3
keys: 2
--- no_error_log
[error]



=== TEST 2: the other order with a ttl (passes unpatched too: a regression case)
--- http_config eval: $::HttpConfig
--- config
    location = /t {
        content_by_lua_block {
            local d = ngx.shared.cnt
            local a, b = "cfm:29685295", "cfm:32060020"
            for i = 1, 3 do
                local vb = assert(d:incr(b, 1, 0, 60))
                local va = assert(d:incr(a, 1, 0, 60))
                ngx.say(i, ": ", vb, " ", va)
            end
            ngx.say("keys: ", #d:get_keys(0))
        }
    }
--- request
GET /t
--- response_body
1: 1 1
2: 2 2
3: 3 3
keys: 2
--- no_error_log
[error]



=== TEST 3: a colliding key after another was set: incr finds both
--- http_config eval: $::HttpConfig
--- config
    location = /t {
        content_by_lua_block {
            local d = ngx.shared.cnt
            local a, b = "cfm:29685295", "cfm:32060020"
            assert(d:set(a, 10))
            ngx.say((assert(d:incr(b, 5, 0))), " ", (assert(d:incr(b, 5, 0))))
            ngx.say((assert(d:incr(a, 1))), " ", d:get(b))
            ngx.say("keys: ", #d:get_keys(0))
        }
    }
--- request
GET /t
--- response_body
5 10
11 10
keys: 2
--- no_error_log
[error]
