# patches/nginx/0006: a UDP listener with reuseport (CFM's `listen 9043 quic
# reuseport`) must refuse a second, tenant-style bind of its port. On UDP,
# SO_REUSEADDR on both sockets lets any user co-bind the port and take the
# datagrams; nginx used to set it on every UDP listener.
#
# The blocks: an edge with two workers (two reuseport sockets, so nginx's own
# second bind still works without SO_REUSEADDR) and a Lua FFI bind with
# SO_REUSEADDR from the worker, on the address and on the wildcard.
# The control is a QUIC listener WITHOUT reuseport, which keeps nginx's
# SO_REUSEADDR: there the same bind must succeed, so the probe can tell.
#
# The last test is the upgrade path (cfm-edge-upgrade-restart.sh's USR2, and
# every reload): the master inherits a socket a build without 0006 bound with
# SO_REUSEADDR. It is handed over the way nginx's binary upgrade does
# (NGINX="<fd>;"), and the new master must clear the option: a co-bind that
# succeeds before the start is refused after it, and getsockopt on that very
# socket reads 0. (Patch 0006's first hunk, no SO_REUSEADDR at bind, is not
# visible from outside: the second clears a fresh socket right after.)
use Test::Nginx::Socket 'no_plan';
use CfmEdge;    # tests/lib: a worker crash or a [crit] fails every case
use IO::Socket::INET;
use Socket qw(SOL_SOCKET SO_REUSEADDR SO_REUSEPORT);
use Fcntl qw(F_GETFD F_SETFD FD_CLOEXEC);
use POSIX ();

no_shuffle();
repeat_each(1);
no_long_string();
master_on();
workers(2);

our $HttpConfig = <<'_EOC_';
    init_by_lua_block {
        local ffi = require "ffi"
        ffi.cdef[[
            int socket(int domain, int type, int protocol);
            int setsockopt(int fd, int level, int name, const void *val, unsigned int len);
            int bind(int fd, const void *addr, unsigned int len);
            int close(int fd);
            char *strerror(int errnum);
            struct cfm_t_sin { uint16_t family; uint8_t port[2]; uint8_t addr[4]; uint8_t zero[8]; };
        ]]
        -- a UDP bind of addr:port as a tenant would try it: "bound" or the error
        function try_bind(addr, port, reuseaddr)
            local C = ffi.C
            local s = C.socket(2, 2, 0)                     -- AF_INET, SOCK_DGRAM
            if s < 0 then return "socket: " .. ffi.string(C.strerror(ffi.errno())) end
            if reuseaddr then
                C.setsockopt(s, 1, 2, ffi.new("int[1]", 1), 4)  -- SOL_SOCKET, SO_REUSEADDR
            end
            local sin = ffi.new("struct cfm_t_sin")
            sin.family = 2
            sin.port[0] = math.floor(port / 256)
            sin.port[1] = port % 256
            local i = 0
            for b in addr:gmatch("%d+") do sin.addr[i] = tonumber(b) i = i + 1 end
            local rc = C.bind(s, sin, ffi.sizeof(sin))
            local err = ffi.errno()
            C.close(s)
            return rc == 0 and "bound" or ffi.string(C.strerror(err))
        end
    }
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1 quic reuseport;
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_2 quic;
        server_name quic;
        ssl_certificate $TEST_NGINX_CERT_DIR/test.crt;
        ssl_certificate_key $TEST_NGINX_CERT_DIR/test.key;
        location / { return 200 "h3\n"; }
    }
_EOC_

our $Config = <<'_EOC_';
    location = /t {
        content_by_lua_block {
            local rp, plain = $TEST_NGINX_RAND_PORT_1, $TEST_NGINX_RAND_PORT_2
            ngx.say("reuseport, SO_REUSEADDR, addr: ", try_bind("127.0.0.1", rp, true))
            ngx.say("reuseport, SO_REUSEADDR, any: ", try_bind("0.0.0.0", rp, true))
            ngx.say("no reuseport, SO_REUSEADDR, addr: ", try_bind("127.0.0.1", plain, true))
        }
    }
_EOC_

run_tests();

# --- the upgrade path: an inherited socket that carries SO_REUSEADDR ---

sub cobind {    # a tenant-style bind of 127.0.0.1:port with SO_REUSEADDR
    my $port = shift;
    my $s = IO::Socket::INET->new(Proto => 'udp', LocalAddr => '127.0.0.1',
                                  LocalPort => $port, ReuseAddr => 1);
    return $s ? "bound" : "$!";
}

{
    my $nginx = $ENV{TEST_NGINX_BINARY} || 'nginx';
    my $dir = "$ENV{TEST_NGINX_SERVROOT}/inherit";
    my $cert = $ENV{TEST_NGINX_CERT_DIR};
    system("rm", "-rf", $dir) == 0 or die "rm $dir";
    system("mkdir", "-p", "$dir/logs") == 0 or die "mkdir $dir/logs";

    # the socket an older build left behind: reuseport AND SO_REUSEADDR
    my $old = IO::Socket::INET->new(Proto => 'udp', LocalAddr => '127.0.0.1',
                                    LocalPort => 0, ReuseAddr => 1, ReusePort => 1)
        or die "udp socket: $!";
    my $port = $old->sockport;
    is(cobind($port), "bound", "inherit: precondition, the old socket accepts a co-bind");

    # as root, nginx's default `user nobody nobody` fails on Debian (nogroup)
    my $user = $> == 0
        ? "user nobody " . (defined getgrnam("nobody") ? "nobody" : "nogroup") . ";"
        : "";
    open my $fh, '>', "$dir/nginx.conf" or die;
    print $fh <<"_EOC_";
$user
daemon off;
master_process on;
worker_processes 2;
pid $dir/logs/nginx.pid;
error_log $dir/logs/error.log info;
events { worker_connections 64; }
http {
    access_log off;
    server {
        listen 127.0.0.1:$port quic reuseport;
        ssl_certificate $cert/test.crt;
        ssl_certificate_key $cert/test.key;
        location / { return 200; }
    }
}
_EOC_
    close $fh;

    my $flags = fcntl($old, F_GETFD, 0) or die "fcntl: $!";
    fcntl($old, F_SETFD, $flags & ~FD_CLOEXEC) or die "fcntl: $!";
    my $pid = fork() // die "fork: $!";
    if ($pid == 0) {
        $ENV{NGINX} = fileno($old) . ";";
        # -e: the inheritance notice is logged before the config's error_log
        exec($nginx, "-p", $dir, "-e", "$dir/logs/early.log",
             "-c", "$dir/nginx.conf") or POSIX::_exit(127);
    }
    # never leave this nginx running, whatever fails below
    my $stop = sub { if ($pid) { kill 'QUIT', $pid; waitpid($pid, 0); $pid = 0; } };
    local $SIG{__DIE__} = sub { $stop->() };
    my $up = 0;
    for (1 .. 300) {    # up to 30 s: the ASan build starts slowly
        select(undef, undef, undef, 0.1);
        last if waitpid($pid, POSIX::WNOHANG()) != 0;
        if (open my $l, '<', "$dir/logs/error.log") {
            local $/; my $log = <$l>;
            my $workers = () = $log =~ /start worker process/g;
            if ($workers >= 2) { $up = 1; last; }
        }
    }
    ok($up, "inherit: cfm-edge started, two workers");
    my $err = do { local $/; open my $l, '<', "$dir/logs/early.log" or die; <$l> };
    like($err, qr/using inherited sockets/, "inherit: the master took the socket it was handed");
    # the same open socket as the master's: the option is cleared on IT, not
    # merely refused through a fresh socket of nginx's own
    is(unpack("i", getsockopt($old, SOL_SOCKET, SO_REUSEADDR)), 0,
       "inherit: SO_REUSEADDR is off on the inherited socket");
    is(cobind($port), "Address already in use",
       "inherit: the new master cleared SO_REUSEADDR, a co-bind is refused");

    $stop->();
    my $log = do { local $/; open my $l, '<', "$dir/logs/error.log" or die; <$l> };
    unlike($log, qr/\[(?:alert|crit|emerg)\]/, "inherit: no alert, crit or emerg in its log");
}

__DATA__

=== TEST 1: a reuseport UDP listener refuses a co-bind; one without reuseport (the control) does not
--- http_config eval: $::HttpConfig
--- config eval: $::Config
--- request
GET /t
--- response_body
reuseport, SO_REUSEADDR, addr: Address already in use
reuseport, SO_REUSEADDR, any: Address already in use
no reuseport, SO_REUSEADDR, addr: bound
--- no_error_log
[error]
