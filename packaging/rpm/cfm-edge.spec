# cfm-edge.spec: stock nginx.org nginx + the Lua stack CFM's edge needs,
# under its own name, so it never conflicts with openresty, angie or ea-nginx.
#
# Build it with `make rpm` (or `make rpm-el9` etc. in a container): the
# Makefile reads versions.env and passes every pin as a --define, so the pins
# live in ONE file. Sources are fetched and verified by tools/fetch-sources.sh,
# never by rpmbuild.
#
# RPM SPEC RULE (see CLAUDE.md): never write a bare percent-macro in a comment.
# EL's redhat macros expand them inside comments; escape as a double percent.

%{!?nginx_version:%{error:nginx_version undefined: build through the Makefile (make rpm)}}
%{!?build_stamp:%{error:build_stamp undefined: build through the Makefile (make rpm)}}

# The Rust module ngx_cfm (modules/ngx_cfm: the cfm_body request-body scanner
# as $cfm_body_facts) is in every build. It does nothing until a `cfm_body on`
# in the config (CFM's drop-in, modules/ngx_cfm/README.md): with it off
# everywhere, its body filter and log handler are not even installed.
%{!?rust_version:%{error:rust_version undefined: build through the Makefile (make rpm)}}

# TEST ONLY, off by default: AddressSanitizer on a nginx without its pool
# allocator (patches/nginx/0005-no-pool.patch), for the Test::Nginx suite in a
# container. The Makefile turns it on with CFM_EDGE_ASAN=1 (--define
# "_with_asan 1"). Its Release ends in .asan, make sync refuses it, and it is
# never installed on a node: the ASan runtime is not hardened (it reads its
# options from the environment and writes reports where they say), costs 2-3x
# the memory, and kills a worker at the first finding. EL8 only (make
# package), with gcc-toolset-13: EL8's own gcc has no static libasan, and
# -static-libasan is what lets the same binary run in the Debian container.
%bcond_with asan

# No LTO: LuaJIT's VM is hand-written assembly plus C that LTO is known to
# miscompile (Fedora's own luajit package turns it off), and one switch for
# the whole build keeps nginx, LuaJIT and cjson compiled the same way.
%global _lto_cflags %{nil}

# Private files under /usr/lib/cfm-edge, NOT the EL-only /usr/lib64: the paths
# are compiled into the binary (RPATH, Lua cpath), and ONE binary built on
# EL8 (glibc 2.28 floor) serves EL8/9/10 and, packaged as a .deb, Debian 10+
# and Ubuntu 20.04+, where /usr/lib64 does not exist.
%global edge_libdir      %{_prefix}/lib/cfm-edge
%global luajit_prefix    %{edge_libdir}/luajit
%global clualib_dir      %{edge_libdir}/lualib
%global lualib_dir       %{_datadir}/cfm-edge/lualib
%global site_lualib_dir  %{_datadir}/cfm-edge/site/lualib
%global edge_confdir     %{_sysconfdir}/cfm-edge
%global edge_logdir      %{_localstatedir}/log/cfm-edge
%global edge_statedir    %{_localstatedir}/lib/cfm-edge

Name:           cfm-edge
Version:        %{nginx_version}
# Release = build time in UTC (YYYYMMDD.HHMMSS, from the Makefile), as cfm's
# packages carry: every build sorts newer than the last, so a fixed rebuild is
# an update dnf sees. No dist tag: one rpm for every EL.
Release:        %{build_stamp}%{?with_asan:.asan}
Summary:        CFM edge proxy: nginx with the CFM Lua stack
License:        BSD-2-Clause AND MIT AND Apache-2.0
URL:            https://github.com/chrismfz/cfm-edge

Source0:        nginx-%{nginx_version}.tar.gz
Source1:        openssl-%{openssl_version}.tar.gz
Source2:        luajit2-%{luajit_version}.tar.gz
Source3:        ngx_devel_kit-%{ndk_version}.tar.gz
Source4:        lua-nginx-module-%{lua_nginx_module_version}.tar.gz
Source5:        lua-resty-core-%{lua_resty_core_version}.tar.gz
Source6:        lua-resty-lrucache-%{lua_resty_lrucache_version}.tar.gz
Source7:        lua-cjson-%{lua_cjson_version}.tar.gz
Source8:        lua-resty-http-%{lua_resty_http_version}.tar.gz
Source9:        lua-resty-maxminddb-%{lua_resty_maxminddb_version}.tar.gz
Source10:       lua-resty-string-%{lua_resty_string_version}.tar.gz
Source20:       cfm-edge.service
Source21:       cfm-edge.logrotate
Source22:       nginx.conf
Source23:       cfm-edge-upgrade-restart.sh
Source24:       elf-hardening-check.sh
Source25:       cfm-edge.tmpfiles
Source26:       cfm-edge-certs-serve-guard.sh
# rust.org's toolchain (sha256 + PGP verified by fetch-sources), the crates
# vendored from modules/ngx_cfm/Cargo.lock, and modules/ (ngx_cfm, cfm_body,
# cfm_certs, cfm_geo, cfm_waf).
Source30:       rust-%{rust_version}-x86_64-unknown-linux-gnu.tar.xz
Source31:       ngx_cfm-vendor.tar.gz
Source32:       cfm-edge-modules.tar.gz

# Our own patches, one change each (patches/<component>/ in the repo).
Patch1:         nginx-0001-server-name-cfm-edge.patch
Patch2:         nginx-0002-http2-fingerprint-variable.patch
Patch3:         nginx-0003-tls-handshake-rtt-variable.patch
Patch4:         nginx-0004-tcp-syn-fingerprint-variable.patch
Patch5:         nginx-0005-no-pool.patch
Patch6:         nginx-0006-udp-reuseport-no-reuseaddr.patch
Patch7:         nginx-0007-header-names-variable.patch
Patch50:        lua-nginx-module-0001-shdict-incr-copy-key-before-insert.patch
Patch51:        lua-nginx-module-0002-ssl-cert-hook-before-the-lua.patch
Patch100:       lua-resty-maxminddb-0001-load-runtime-soname.patch
Patch200:       openssl-0001-client-hello-extensions-raw.patch
Patch300:       ngx-rust-0001-pool-resize-without-pool-internals.patch

BuildRequires:  gcc
BuildRequires:  make
BuildRequires:  pcre2-devel
BuildRequires:  zlib-devel
# OpenSSL's Configure is perl, and EL's minimal perl lacks the modules it uses.
BuildRequires:  perl-interpreter
BuildRequires:  perl(IPC::Cmd)
BuildRequires:  perl(FindBin)
BuildRequires:  perl(File::Compare)
BuildRequires:  perl(File::Copy)
BuildRequires:  perl(Time::Piece)
BuildRequires:  perl(lib)
BuildRequires:  systemd
# bindgen (the ngx-rust bindings are generated from this nginx's own headers)
# loads libclang at build time.
BuildRequires:  clang-devel
BuildRequires:  xz
%if 0%{?rhel} >= 9 || 0%{?fedora}
BuildRequires:  systemd-rpm-macros
%endif
%if %{with asan}
BuildRequires:  gcc-toolset-13-gcc
BuildRequires:  gcc-toolset-13-libasan-devel
# EL's optflags load the annobin gcc plugin: the toolset's own build of it
BuildRequires:  gcc-toolset-13-annobin-plugin-gcc
%endif

# resty.maxminddb reaches libmaxminddb through the LuaJIT FFI (no ELF link,
# so rpm's automatic requires cannot see it).
Requires:       libmaxminddb
Requires:       logrotate
Requires(post):   systemd
Requires(preun):  systemd
Requires(postun): systemd

# The private LuaJIT is ours: never satisfy another package's luajit
# requirement, and never let rpm think we need a system one.
%global __provides_exclude_from ^%{edge_libdir}/.*$
%global __requires_exclude ^libluajit-5\\.1\\.so.*$

%description
cfm-edge is the in-path edge proxy of CFM, built from the pristine nginx.org
release: nginx with lua-nginx-module, ngx_devel_kit, OpenResty's LuaJIT2,
lua-resty-core/lrucache/string, lua-cjson, lua-resty-http and
lua-resty-maxminddb,
statically linked against a private OpenSSL 3.5 LTS (QUIC/HTTP/3).

It installs as /usr/sbin/cfm-edge with its own config (/etc/cfm-edge), logs,
state and systemd unit, and conflicts with nothing: it can sit next to an
OpenResty or Angie edge, and the CFM install script switches between them.

%prep
%setup -q -c -n cfm-edge-%{version} -a 1 -a 2 -a 3 -a 4 -a 5 -a 6 -a 7 -a 8 -a 9 -a 10

tar -xzf %{SOURCE31}
tar -xzf %{SOURCE32}

pushd nginx-%{nginx_version}
%patch -P 1 -p1
%patch -P 2 -p1
%patch -P 3 -p1
%patch -P 4 -p1
%patch -P 6 -p1
%patch -P 7 -p1
%if %{with asan}
%patch -P 5 -p1
%endif
popd

%if %{with asan}
# The vendored ngx crate without the pool internals no-pool removes; cargo
# checks every vendored file against .cargo-checksum.json, so the patched
# file's sum is updated there (the patch header says why).
pushd vendor/ngx
old=$(sha256sum src/core/pool.rs | cut -d' ' -f1)
%patch -P 300 -p1
new=$(sha256sum src/core/pool.rs | cut -d' ' -f1)
grep -q "\"src/core/pool.rs\":\"$old\"" .cargo-checksum.json
sed -i "s/\"src\/core\/pool.rs\":\"$old\"/\"src\/core\/pool.rs\":\"$new\"/" .cargo-checksum.json
grep -q "\"src/core/pool.rs\":\"$new\"" .cargo-checksum.json
popd
%endif

pushd lua-nginx-module-%{lua_nginx_module_version}
%patch -P 50 -p1
%patch -P 51 -p1
popd

pushd lua-resty-maxminddb-%{lua_resty_maxminddb_version}
%patch -P 100 -p1
popd

pushd openssl-%{openssl_version}
%patch -P 200 -p1
popd

# Compile CFM's default Lua search path into ngx_lua (what OpenResty's own
# configure does): the trailing ";;" in CFM's lua_package_path then resolves to
# this package's lualib instead of LuaJIT's empty defaults.
cat >> lua-nginx-module-%{lua_nginx_module_version}/config <<'EOF'

echo '
#ifndef LUA_DEFAULT_PATH
#define LUA_DEFAULT_PATH "%{site_lualib_dir}/?.lua;%{site_lualib_dir}/?/init.lua;%{lualib_dir}/?.lua;%{lualib_dir}/?/init.lua"
#endif
#ifndef LUA_DEFAULT_CPATH
#define LUA_DEFAULT_CPATH "%{clualib_dir}/?.so"
#endif
' >> "$ngx_addon_dir/src/ngx_http_lua_autoconf.h"
EOF

%build
top="$PWD"
stage="$top/.luajit-stage"

# --- The ASan build (with asan only). nginx, its patches, lua-nginx-module,
# ndk and ngx_cfm's C glue are instrumented. LuaJIT is not (its VM reads past
# allocations on purpose) but allocates through the system malloc, which ASan
# intercepts, instead of its own allocator; OpenSSL and the Rust code are not
# instrumented either, and their mallocs are checked the same way.
luajit_xc=""
asan_cc=""
asan_ld=""
%if %{with asan}
. /opt/rh/gcc-toolset-13/enable
luajit_xc="-DLUAJIT_USE_SYSMALLOC"
asan_cc="-fsanitize=address -fno-omit-frame-pointer"
asan_ld="-fsanitize=address -static-libasan"
%endif

# --- LuaJIT2: a private shared library under %%{luajit_prefix}. Built first
# and installed into a staging root only so nginx can link against it; the
# real install happens in the install section.
make -C luajit2-%{luajit_version} %{?_smp_mflags} \
    PREFIX=%{luajit_prefix} Q= E=@: TARGET_STRIP=: CCDEBUG=-g \
    XCFLAGS="-DLUAJIT_ENABLE_LUA52COMPAT $luajit_xc" \
    CFLAGS="%{optflags}" LDFLAGS="%{build_ldflags}"
make -C luajit2-%{luajit_version} install PREFIX=%{luajit_prefix} DESTDIR="$stage" Q= E=@:
export LUAJIT_LIB="$stage%{luajit_prefix}/lib"
export LUAJIT_INC="$stage%{luajit_prefix}/include/luajit-2.1"

# --- lua-cjson (C module, loaded by the LuaJIT above)
make -C lua-cjson-%{lua_cjson_version} %{?_smp_mflags} \
    LUA_INCLUDE_DIR="$LUAJIT_INC" CC=gcc \
    CFLAGS="%{optflags} -DNDEBUG" LDFLAGS="%{build_ldflags}"

# OPENSSLDIR: nginx builds the static OpenSSL with its BUILD directory as
# OPENSSLDIR, so the binary would read openssl.cnf (as root, at start) from a
# path like /work/build/... on every node, wherever someone created it. Pin it
# to a private directory the package does not create: no config is loaded, the
# same behaviour as today, and nothing outside /usr/lib/cfm-edge decides it.
# (CFM verifies no upstream certificate through OpenSSL's default CA paths.)
#
# OpenSSL's hardening: its Configure does not read the distro optflags, so
# without these libcrypto/libssl (every TLS handshake) were built with
# "-Wall -O3 -fPIC" only: no stack protector, no FORTIFY (measured by the
# check section, 2026-11-22). The flags redhat-rpm-config gives the rest of
# the build; the assembly stays on (it emits CET endbr64 under -fcf-protection).
ossl_harden="-fstack-protector-strong -fstack-clash-protection -fcf-protection -D_FORTIFY_SOURCE=2"

# --- The Rust module (ngx_cfm, in every build). The toolchain goes into the
# build tree, never the system; cargo reads only the vendored crates
# (offline, --locked: exactly Cargo.lock). nginx's configure then runs cargo itself
# (modules/ngx_cfm/config, ngx-rust's auto/rust) and links the staticlib.
# -static-libgcc: Rust's unwinder would otherwise make the cfm-edge binary
# itself need libgcc_s.so.1 (only LuaJIT's library and CLI need it today).
tar -xJf %{SOURCE30}
./rust-%{rust_version}-x86_64-unknown-linux-gnu/install.sh --prefix="$top/.rust" \
    --components=rustc,cargo,rust-std-x86_64-unknown-linux-gnu --disable-ldconfig >/dev/null
export PATH="$top/.rust/bin:$PATH"
export CARGO_HOME="$top/.cargo-home"
mkdir -p "$CARGO_HOME"
printf '%%s\n' '[source.crates-io]' 'replace-with = "vendored"' '' \
    '[source.vendored]' "directory = \"$top/vendor\"" '' '[net]' 'offline = true' \
    >"$CARGO_HOME/config.toml"
export NGX_RUSTC_OPT="--locked"
#
# --- nginx. Only the modules CFM's edge uses; every module left out is attack
# surface nobody audits for us (the list lives in README "What is built").
cd nginx-%{nginx_version}
./configure \
    --prefix=%{_datadir}/cfm-edge \
    --sbin-path=%{_sbindir}/cfm-edge \
    --modules-path=%{edge_libdir}/modules \
    --conf-path=%{edge_confdir}/nginx.conf \
    --error-log-path=%{edge_logdir}/error.log \
    --http-log-path=%{edge_logdir}/access.log \
    --pid-path=/run/cfm-edge/cfm-edge.pid \
    --lock-path=/run/cfm-edge/cfm-edge.lock \
    --http-client-body-temp-path=%{edge_statedir}/client_body \
    --http-proxy-temp-path=%{edge_statedir}/proxy \
    --build="cfm-edge-%{version}-%{release}" \
    --with-compat \
    --with-pcre-jit \
    --with-http_ssl_module \
    --with-http_v2_module \
    --with-http_v3_module \
    --with-http_realip_module \
    --with-http_auth_request_module \
    --without-http_auth_basic_module \
    --without-http_fastcgi_module \
    --without-http_uwsgi_module \
    --without-http_scgi_module \
    --without-http_grpc_module \
    --without-http_memcached_module \
    --without-http_ssi_module \
    --without-http_autoindex_module \
    --without-http_userid_module \
    --without-http_mirror_module \
    --without-http_empty_gif_module \
    --without-http_split_clients_module \
    --with-openssl="$top/openssl-%{openssl_version}" \
    --with-openssl-opt="-fPIC $ossl_harden no-weak-ssl-ciphers no-tests no-docs --openssldir=%{edge_libdir}/ssl" \
    --add-module="$top/ngx_devel_kit-%{ndk_version}" \
    --add-module="$top/lua-nginx-module-%{lua_nginx_module_version}" \
    --add-module="$top/modules/ngx_cfm" \
    --with-cc-opt="%{optflags} -DNGX_LUA_ABORT_AT_PANIC $asan_cc" \
    --with-ld-opt="%{build_ldflags} -Wl,-rpath,%{luajit_prefix}/lib -static-libgcc $asan_ld"
%make_build

%install
top="$PWD"
%if %{with asan}
# make install runs cargo again (below): the same compiler as the build
. /opt/rh/gcc-toolset-13/enable
%endif

# LuaJIT (library, the luajit CLI for CFM's Lua selftests, jit.* modules).
make -C luajit2-%{luajit_version} install PREFIX=%{luajit_prefix} DESTDIR=%{buildroot} Q= E=@:
rm -f %{buildroot}%{luajit_prefix}/lib/libluajit-5.1.a
rm -rf %{buildroot}%{luajit_prefix}/lib/pkgconfig %{buildroot}%{luajit_prefix}/share/man

# nginx itself; drop the sample configs we do not use.
# ngx-rust's Makefile target runs cargo on every make (cargo, not make, knows
# when the crate changed), install included: give it %%build's toolchain. It
# finds the staticlib fresh, so nothing is rebuilt or relinked.
export PATH="$top/.rust/bin:$PATH"
export CARGO_HOME="$top/.cargo-home"
make -C nginx-%{nginx_version} install DESTDIR=%{buildroot}
rm -f %{buildroot}%{edge_confdir}/*.default
rm -f %{buildroot}%{edge_confdir}/{fastcgi,fastcgi.conf,fastcgi_params,scgi_params,uwsgi_params,koi-utf,koi-win,win-utf}
install -p -m 0644 %{SOURCE22} %{buildroot}%{edge_confdir}/nginx.conf
# No sample html: CFM's config uses none, and nginx's 50x.html signs itself
# "Faithfully yours, nginx."
rm -rf %{buildroot}%{_datadir}/cfm-edge/logs %{buildroot}%{_datadir}/cfm-edge/html

# Lua libraries: pure Lua into lualib, the C module into the arch dir.
install -d %{buildroot}%{lualib_dir} %{buildroot}%{site_lualib_dir} %{buildroot}%{clualib_dir}
cp -a lua-resty-core-%{lua_resty_core_version}/lib/.           %{buildroot}%{lualib_dir}/
cp -a lua-resty-lrucache-%{lua_resty_lrucache_version}/lib/.   %{buildroot}%{lualib_dir}/
cp -a lua-resty-string-%{lua_resty_string_version}/lib/.       %{buildroot}%{lualib_dir}/
cp -a lua-resty-http-%{lua_resty_http_version}/lib/.           %{buildroot}%{lualib_dir}/
cp -a lua-resty-maxminddb-%{lua_resty_maxminddb_version}/lib/. %{buildroot}%{lualib_dir}/
install -p -m 0755 lua-cjson-%{lua_cjson_version}/cjson.so %{buildroot}%{clualib_dir}/cjson.so
# lua-cjson's pure-Lua helper (cjson.util) is not used by CFM; not shipped.

install -d -m 0755 %{buildroot}%{edge_logdir}
install -d -m 0755 %{buildroot}%{edge_statedir}
install -D -p -m 0644 %{SOURCE20} %{buildroot}%{_unitdir}/cfm-edge.service
install -D -p -m 0644 %{SOURCE21} %{buildroot}%{_sysconfdir}/logrotate.d/cfm-edge
install -D -p -m 0644 %{SOURCE25} %{buildroot}%{_tmpfilesdir}/cfm-edge.conf
install -D -p -m 0755 %{SOURCE23} %{buildroot}%{edge_libdir}/upgrade-restart.sh
install -D -p -m 0755 %{SOURCE26} %{buildroot}%{edge_libdir}/certs-serve-guard-%{version}-%{release}.sh

%check
bin=%{buildroot}%{_sbindir}/cfm-edge
# The binary must find its private LuaJIT through its own RPATH, and carry the
# hardening the distro gives its own nginx (PIE, full RELRO, BIND_NOW).
LD_LIBRARY_PATH=%{buildroot}%{luajit_prefix}/lib "$bin" -V 2>&1 | tee version.txt
grep -q "nginx/%{nginx_version}" version.txt
grep -q "OpenSSL %{openssl_version}" version.txt
grep -q -- "--add-module=.*lua-nginx-module" version.txt
grep -q -- "--add-module=.*modules/ngx_cfm" version.txt
nm -D --defined-only "$bin" | grep -qw ngx_http_cfm_module
# the certificate store's lookup, resolved by name from LuaJIT's FFI
nm -D --defined-only "$bin" | grep -qw cfm_certs_lookup_v1
# and its switch for 3b (serve=on), asked by the same Lua
nm -D --defined-only "$bin" | grep -qw cfm_certs_serve_v1
# and the one that says it reads blob= (3c step 3), looked for by CFM's
# guards and the package's own
nm -D --defined-only "$bin" | grep -qw cfm_certs_blob_v1
# and the one that says it reads parse= (every pair parsed at load)
nm -D --defined-only "$bin" | grep -qw cfm_certs_parse_v1
# and callback= (phase 4a, NATIVE-CERTS.md)
nm -D --defined-only "$bin" | grep -qw cfm_certs_callback_v1
# and alone= (phase 4b), which CFM's Lua also asks whether its store may sleep
nm -D --defined-only "$bin" | grep -qw cfm_certs_alone_v1
# and own= (phase 4c), which CFM's health endpoint also asks, with the count of
# the pairs set aside
nm -D --defined-only "$bin" | grep -qw cfm_certs_own_v1
nm -D --defined-only "$bin" | grep -qw cfm_certs_aside_v1
# the native WAF engine (cfm_waf_rules): its version, read by CFM's guards,
# and the loaded-rule question the Lua asks before it trusts a hit
nm -D --defined-only "$bin" | grep -qw cfm_waf_v1
nm -D --defined-only "$bin" | grep -qw cfm_waf_request_v1
nm -D --defined-only "$bin" | grep -qw cfm_waf_loaded_v1
if readelf -d "$bin" | grep -q 'libgcc_s'; then echo "libgcc_s linked (no -static-libgcc?)" >&2; exit 1; fi
%if %{with asan}
# ASan in, statically (no libasan to install), and nginx without its pool
grep -q "nginx/%{nginx_version} (no pool)" version.txt
nm -D "$bin" | grep -q ' __asan_init$'
if readelf -d "$bin" | grep -q 'libasan'; then echo "libasan linked dynamically" >&2; exit 1; fi
%else
if grep -q -- "no pool" version.txt || nm -D "$bin" | grep -q ' __asan_init$'; then echo "ASan or no-pool without --with asan" >&2; exit 1; fi
%endif
# Link hardening on every ELF the package ships (non-executable stack, full
# RELRO, PIE), enforced; plus a report of the static OpenSSL's compile
# hardening (stack protector, FORTIFY) next to nginx's own objects. The
# script's header says what each line means.
sh %{SOURCE24} %{buildroot} "$bin" openssl-%{openssl_version} nginx-%{nginx_version}/objs
readelf -d "$bin" | grep -E 'R(UN)?PATH' | grep -q "%{luajit_prefix}/lib"
# (no "! cmd" here: an inverted command never trips sh -e)
if readelf -d "$bin" | grep -E 'R(UN)?PATH' | grep -q "luajit-stage"; then echo "staging RPATH leaked" >&2; exit 1; fi

%post
# Logs written before UMask=0027 (and their rotated copies) were 0644: drop
# the world bits once, so a visitor's IP and full URL are not readable by
# every local account. Logs rotated after it are 0640 (logrotate create).
chmod o-rwx %{edge_logdir}/* 2>/dev/null || :
# The pid dir (/run/cfm-edge) exists from the next boot through tmpfiles.d;
# create it now, before the restart in the posttrans section and before any
# `cfm-edge -t` CFM runs.
%tmpfiles_create cfm-edge.conf
%systemd_post cfm-edge.service

%preun
%systemd_preun cfm-edge.service
# The certificate store's serve= (certs-serve-guard says why). Another
# version replaces this one ($1 >= 1): on a downgrade the older package's
# files are already in place here, this package's not yet removed (the
# postun section runs too late: the script is gone), so a serve= the older
# binary cannot read goes before its posttrans tests the config; a newer
# binary changes nothing. A removal ($1 = 0): serve= goes, so a later older
# install does not meet it. This build's own copy, by its versioned path.
if [ -x %{edge_libdir}/certs-serve-guard-%{version}-%{release}.sh ]; then
    if [ "$1" -ge 1 ]; then
        %{edge_libdir}/certs-serve-guard-%{version}-%{release}.sh package || :
    else
        %{edge_libdir}/certs-serve-guard-%{version}-%{release}.sh remove || :
    fi
fi

# No blind restart on upgrade: this is the in-path edge. A plain stop+start
# refuses every new connection while it drains, and if the new binary's -t
# refuses the live config the edge stays DOWN. So the unit is not restarted
# here (systemd_postun, not its with_restart form); posttrans runs
# upgrade-restart.sh instead, which restarts a RUNNING edge only after the new
# binary passes -t, and takes it out of the path first when CFM's DNAT is on.
%postun
%systemd_postun cfm-edge.service

# After the whole transaction (cfm, if upgraded with it, is in place). Never
# fails the transaction; does nothing for an edge that is not running.
%posttrans
if [ -x %{edge_libdir}/upgrade-restart.sh ]; then
    %{edge_libdir}/upgrade-restart.sh || :
fi

%files
%license nginx-%{nginx_version}/LICENSE
%doc nginx-%{nginx_version}/CHANGES
%{_sbindir}/cfm-edge
%dir %{edge_confdir}
%config(noreplace) %{edge_confdir}/nginx.conf
%config(noreplace) %{edge_confdir}/mime.types
%config(noreplace) %{_sysconfdir}/logrotate.d/cfm-edge
%{_unitdir}/cfm-edge.service
%{_tmpfilesdir}/cfm-edge.conf
%{edge_libdir}
%{_datadir}/cfm-edge
%dir %attr(0755,root,root) %{edge_logdir}
%dir %attr(0755,root,root) %{edge_statedir}

%changelog
* %{edge_changelog_date} cfm-edge builder <noreply@nixpal.com> - %{version}-%{release}
- Built by the Makefile from versions.env (see git log for what changed).
