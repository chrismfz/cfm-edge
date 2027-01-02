# What the node sets for its WAF, from the daemon's file and without Lua (ngx_cfm's waf_settings.rs; NATIVE-WAF-DECIDE.md): a worker that no Lua told
# anything goes by it from its first request, a change is there without a reload, and a file that does not say leaves it to what was told.
#
# Cases:
#   1     as it ships: known at once, asked and answered, and what the Lua is given
#   2     a node's own: a rule's mode, the body's budget, header lines, times; what nobody knows is said and changes nothing
#   3     a file without them (an older CFM's): nobody knows, until the Lua tells
#   4     a change, and back, without a reload
# That the WAF goes by it is cfm_panel.t's (22, 23), and CFM's real Lua with it cfm-conf.sh's.

use Test::Nginx::Socket 'no_plan';
use Digest::SHA 'sha256_hex';
use FindBin;
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case

master_on();
workers(1);
no_shuffle();
no_root_location();
repeat_each(1);
no_long_string();
log_level('info');
$ENV{TEST_NGINX_HTML_DIR} ||= html_dir();

our $FILES = sub {
    my $rows = "s cookie_refresh 1\ns cookie_life 1800\ns cadence 0\ns policies 1\ns site_cache 0\ns micro_cache 0\n" . join("", map { "$_\n" } @_);
    $rows .= "end " . ($rows =~ tr/\n//) . "\n";
    my $about = "7 " . time;
    return "CFMNODE1 $about " . sha256_hex("$about\n$rows") . "\n$rows";
};
our $RULES = '{"version": 1, "window": 32768, "rules": [{"id": 301, "tag": "T301", "mode": "block", "tags": ["WAF_SQLI"], "cfm": {"pos": 60}, "phase": "request", "where": [{"t": "query"}], "match": [{"op": "pm", "v": ["union"]}]}]}';

our $HTTP = q{
    cfm_node $TEST_NGINX_HTML_DIR/n interval=100ms;
    cfm_waf_rules $TEST_NGINX_HTML_DIR/rules.json;
    init_by_lua_block {
        local ffi = require "ffi"
        ffi.cdef [[
            typedef struct { uint32_t size, enabled, max_headers, more_headers, redirect, push_secs, login_secs, other, form, json, xml, multipart, wide; } cfm_waf_settings_t;
            unsigned int cfm_waf_settings_v1(cfm_waf_settings_t *out);
            void cfm_waf_told_v1(int enabled, uint32_t max_headers, uint32_t body_budget);
            int cfm_waf_node_v1(const char *name, size_t name_len, const char *value, size_t value_len);
            int cfm_native_status_v1(unsigned char *out, size_t cap);
        ]]
        function settings()
            local s = ffi.new("cfm_waf_settings_t")
            s.size = ffi.sizeof(s)
            if ffi.C.cfm_waf_settings_v1(s) == 0 then return "not said" end
            return table.concat({ s.enabled, s.max_headers, s.more_headers, s.redirect, s.push_secs, s.login_secs, s.other, s.form, s.json, s.xml, s.multipart, s.wide }, " ")
        end
        function status()
            local b = ffi.new("unsigned char[16384]")
            local s = ffi.string(b, ffi.C.cfm_native_status_v1(b, 16384))
            return s:match('"waf_settings":(null)') or s:match('"waf_settings":(%b{})')
        end
    }
};
our $SERVER = q{
    location = /s { content_by_lua_block { ngx.say(settings()) ngx.say(status()) } }
    location = /odd { content_by_lua_block {
        local ffi = require "ffi"
        local s = ffi.new("cfm_waf_settings_t")
        s.size = 8
        ngx.say(ffi.C.cfm_waf_settings_v1(nil), " ", ffi.C.cfm_waf_settings_v1(s), " ", s.max_headers)
    } }
};

run_tests();

__DATA__

=== TEST 1: as it ships
--- http_config eval: $main::HTTP
--- config eval: $main::SERVER
--- user_files eval: [["n", $main::FILES->("w on")], ["rules.json", $main::RULES]]
--- request eval
["GET /s", "GET /odd"]
--- response_body eval
["1 1000 1 1 60 20 2048 8192 32768 16384 16384 32768\n{\"enabled\":true,\"own\":0,\"refused\":[]}\n", "0 0 0\n"]
--- no_error_log
[error]
NOT applied



=== TEST 2: a node's own
--- http_config eval: $main::HTTP
--- config eval: $main::SERVER
--- user_files eval
[["n", $main::FILES->("w on", "w 301 logonly", "w max_header_lines 5", "w max_header_lines_mode block", "w auth_window_sec 30", "w body_scan_budget_json 100", "w push_cooldown_sec 5", "w body_scan_wide 0",
    "w wc_cart_crawl_redirect 0", "w no_such 1", "w 302 perhaps", "w body_scan_budget_xml 0")], ["rules.json", $main::RULES]]
--- request
GET /s
--- response_body
1 100 2 0 5 30 2048 8192 100 16384 16384 0
{"enabled":true,"own":8,"refused":["no_such","302","body_scan_budget_xml"]}
--- error_log
cfm_node: 3 of the WAF's settings NOT applied: no_such 302 body_scan_budget_xml



=== TEST 3: a file without them
--- http_config eval: $main::HTTP
--- config eval: $main::SERVER
--- user_files eval: [["n", $main::FILES->()], ["rules.json", $main::RULES]]
--- request
GET /s
--- response_body
not said
null
--- no_error_log
[error]



=== TEST 4: a change, without a reload
--- http_config eval: $main::HTTP
--- config eval
$main::SERVER . q{
    location = /put { content_by_lua_block {
        local dir = ngx.config.prefix() .. "html/"
        assert(os.rename(dir .. ngx.var.arg_f, dir .. "n"))
        ngx.sleep(0.5)
        ngx.say("put")
    } }
}
--- user_files eval
[["n", $main::FILES->("w on")], ["n2", $main::FILES->("w on", "w enabled 0", "w push_cooldown_sec 7")], ["n3", $main::FILES->()], ["rules.json", $main::RULES]]
--- request eval
["GET /s", "GET /put?f=n2", "GET /s", "GET /put?f=n3", "GET /s"]
--- response_body_like eval
["^1 1000 1 1 60 ", "put", "^0 1000 1 1 7 20 2048 8192 32768 16384 16384 32768\n.\"enabled\":false,\"own\":2,", "put", "^not said\nnull\$"]
--- no_error_log
[error]
