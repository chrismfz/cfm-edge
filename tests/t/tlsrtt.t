# $cfm_tls_rtt (patches/nginx/0003) with nginx as the TLS client (proxy_ssl):
# the patch's callback must stay off the client side, and the server side
# still measures a full handshake and a resumption (the second request
# reuses the session). smoke.sh measures curl's handshakes; this one runs
# OpenSSL on both ends of the same binary. Plain HTTP reads empty.
use Test::Nginx::Socket 'no_plan';

no_shuffle();
repeat_each(1);
no_long_string();

# Every case: a worker crash ([alert] ... exited on signal) or a [crit]
# fails it, not only a warning.
add_block_preprocessor(sub {
    my $block = shift;
    my $nel = $block->no_error_log;
    my @p = defined $nel ? (ref $nel ? @$nel : split /\n/, $nel) : ();
    $block->set_value("no_error_log", [(grep { length } @p), "[alert]", "[crit]"]);
});

our $HttpConfig = <<'_EOC_';
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1 ssl;
        ssl_certificate $TEST_NGINX_CERT_DIR/test.crt;
        ssl_certificate_key $TEST_NGINX_CERT_DIR/test.key;
        # nginx >= 1.29.7 keeps upstream connections alive by default: close
        # each one, so every request is a handshake of its own
        keepalive_timeout 0;
        location = /rtt {
            return 200 "rtt=[$cfm_tls_rtt] proto=$ssl_protocol reused=$ssl_session_reused\n";
        }
    }
    upstream tls_up {
        server 127.0.0.1:$TEST_NGINX_RAND_PORT_1;
    }
_EOC_

our $Config = <<'_EOC_';
    location = /plain { return 200 "rtt=[$cfm_tls_rtt]\n"; }
    location = /via13 {
        proxy_ssl_protocols TLSv1.3;
        proxy_ssl_session_reuse on;
        proxy_pass https://tls_up/rtt;
    }
    location = /via12 {
        proxy_ssl_protocols TLSv1.2;
        proxy_ssl_session_reuse on;
        proxy_pass https://tls_up/rtt;
    }
_EOC_

run_tests();

__DATA__

=== TEST 1: plain HTTP reads empty
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- request
GET /plain
--- response_body
rtt=[]
--- no_error_log
[error]



=== TEST 2: TLS 1.3 from proxy_ssl: measured, then measured again on the resumption
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- request eval
["GET /via13", "GET /via13"]
--- response_body_like eval
[qr{^rtt=\[\d+/\d+/\d+/\d+\] proto=TLSv1\.3 reused=\.$},
 qr{^rtt=\[\d+/\d+/\d+/\d+\] proto=TLSv1\.3 reused=r$}]
--- no_error_log
[error]



=== TEST 3: TLS 1.2 from proxy_ssl: a full handshake, then a resumption
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- request eval
["GET /via12", "GET /via12"]
--- response_body_like eval
[qr{^rtt=\[\d+/\d+/\d+/\d+\] proto=TLSv1\.2 reused=\.$},
 qr{^rtt=\[\d+/\d+/\d+/\d+\] proto=TLSv1\.2 reused=r$}]
--- no_error_log
[error]
