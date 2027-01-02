# cfm-edge builder. Every pin comes from versions.env (valid make syntax too),
# so nothing here repeats a version.
#
# ONE package for every EL: it is built on EL8 (the oldest glibc we serve,
# 2.28; glibc is backward compatible) and the SAME rpm is tested on EL8, EL9
# and EL10. No dist tag, and Release is the build time (UTC):
# cfm-edge-1.31.9-20261119.182233.x86_64.rpm, not .el8 on an EL10 box.
#
#   make help         every target, one line each
#   make doctor       does this host have what a build needs?
#   make package      THE shipped rpm: built in AlmaLinux 8 -> dist/el8/
#                     (always from the sources; what it builds WITH is kept in
#                     an image, made again each week. EDGE_BUILDER=0: no image)
#   make deb          the same files as a .deb (repacked, not rebuilt) -> dist/deb/
#   make test-all     smoke + cfm-conf of that rpm on EL8, EL9 and EL10, and of
#                     its .deb on Debian 12/13 and Ubuntu 24.04, and
#                     the Test::Nginx suite (tests/t) on Debian 13; the
#                     images side by side, the suite beside them from 16 CPUs
#                     up; their logs in build/test-logs
#   make sync         upload that rpm to repo.nixpal.com (only if test-all passed)
#
#   make check        report which pins are behind upstream (changes nothing)
#   make update       rewrite versions.env to the newest pins (then review the diff)
#
#   The release ritual:  make update && make package test-all && make sync
#
#   make sources      fetch + verify every input into SOURCES/
#   make rpm          build the rpm on THIS host (EL with rpm-build)
#   make rpm-el9      build inside an AlmaLinux 9 container (also -el8 / -el10)
#   make rpms         all three
#   make smoke-el9    install the el9 rpm in a clean container and smoke it
#   make cfm-conf-el9 run CFM's real edge config + Lua on it (CFM_DIR=../cfm)
#   make test-nginx   the Test::Nginx suite (tests/t) on the .deb, Debian 13
#                     (TEST_NGINX_JOBS= cases at a time, default 4 per CPU)
#   make bench-waf    CFM's WAF check on the .deb: its time, and with BASE_DIR= (another
#                     cfm checkout) the same verdicts as there (BENCHMARKS.md, CFM_DIR=)
#   make waf-corpus   what CFM's WAF catches of labelled attacks, and holds up that is none
#                     (BlazeHTTP, GoTestWAF; cfm's docs/waf.md)
#   make lint         bash -n + shellcheck + py_compile
#   make fuzz-body    libFuzzer + ASan on the cfm_body parser (FUZZ_SECONDS=)
#   make fuzz-certs   the same on cfm_certs (the certificate store's reader)
#   make fuzz-geo     the same on cfm_geo (the country and ASN table)
#   make fuzz-clear   the same on cfm_clear (the clearance cookie)
#   make fuzz-flow    the same on cfm_flow (what is done with a body, the daemon's word)
#   make fuzz-log     the same on cfm_log (the line reported of each request)
#   make fuzz-tables  the same on cfm_tables (the edge bans, denies and lockdowns)
#   make fuzz-cache   the same on cfm_cache (the Site Cache's rules)
#   make fuzz-fp      the same on cfm_fp (the ClientHello's fingerprints)
#   make fuzz-syn     the SYN parser of patches/nginx/0004, under ASan (FUZZ_SECONDS=)
#   make fuzz-waf     the same on cfm_waf (the native WAF's rules reader and matcher)
#
#   Every build has the Rust module ngx_cfm (modules/ngx_cfm, ROADMAP.md),
#   off until a `cfm_body on` in the config.
#   CFM_EDGE_ASAN=1   TEST ONLY: AddressSanitizer on a nginx without its pool
#                     (patches/nginx/0005-no-pool.patch). Release ends in .asan; make sync
#                     refuses it; it runs in test containers, never on a node:
#                     make package deb test-nginx CFM_EDGE_ASAN=1
include versions.env

SHELL        := /bin/bash

# --- Remote sync (same target as cfm's `make sync`) ---
# Lands in chris@repo.nixpal.com:~/packages/{rpm,deb}, where root's
# repos-update.sh signs and publishes them: the rpm to
# https://repo.nixpal.com/el/ (createrepo), the .deb to /debian/ (reprepro).
REMOTE_USER ?= chris
REMOTE_HOST ?= repo.nixpal.com
REMOTE_PORT ?= 65535
REMOTE_DIR  ?= ~/packages/
RSYNC_FLAGS ?= -av --partial --inplace
SSH_CMD     ?= ssh -p $(REMOTE_PORT)
PKG_DIR     := dist/el8
DEB_DIR     := dist/deb
# The rpm's test images (built once, on the oldest: CLAUDE.md).
EL_IMAGES   ?= $(addprefix quay.io/almalinuxorg/almalinux:,8 9 10)
# The .deb's test images: mirror.gcr.io is Google's mirror of Docker Hub's
# library images (Docker Hub rate-limits anonymous pulls).
DEB_IMAGES  ?= mirror.gcr.io/library/debian:12 mirror.gcr.io/library/debian:13 \
               mirror.gcr.io/library/ubuntu:24.04
# Test::Nginx's image: its archive has every Perl module the suite needs
TEST_NGINX_IMAGE ?= mirror.gcr.io/library/debian:13
TOPDIR      := $(CURDIR)/build/rpmbuild
CHANGELOG_DATE := $(shell LC_ALL=C date -u '+%a %b %d %Y')
# The package Release: build time in UTC, computed ONCE here on the host and
# exported, so the container's own `make rpm` uses the same value (and
# `BUILD_STAMP=... make package` really rebuilds that exact release).
# cfm-edge-1.31.9-20261119.182233.x86_64.rpm sorts newer than every earlier
# build, so a fixed rebuild is an update dnf sees.
ifndef BUILD_STAMP
BUILD_STAMP := $(shell date -u +%Y%m%d.%H%M%S)
endif
export BUILD_STAMP
# Container engine for tools/container-build.sh: docker if present, else podman
# (the devbox has only podman). ENGINE= overrides.
ENGINE ?= $(shell command -v docker >/dev/null 2>&1 && echo docker || echo podman)
export ENGINE
# CFM_EDGE_RUST was the canary's build flag (Release .rust) until ngx_cfm went
# into every build: a leftover CFM_EDGE_RUST=0 must not read as "built
# without it".
ifneq ($(filter-out 1,$(CFM_EDGE_RUST)),)
$(error CFM_EDGE_RUST=$(CFM_EDGE_RUST): ngx_cfm is in every build now, there is no build without it)
endif
# tools/container-build.sh: 0 = no builder image, everything a build needs is
# installed for that one build.
EDGE_BUILDER ?= 1
export EDGE_BUILDER
# AddressSanitizer + no pool (off unless CFM_EDGE_ASAN=1): the container build
# and tests/test-nginx.sh read it from the environment too.
CFM_EDGE_ASAN ?= 0
export CFM_EDGE_ASAN
ifeq ($(CFM_EDGE_ASAN),1)
RPM_WITH += --define "_with_asan 1"
endif
# Where packaging/rpm/install-rust.sh has already put the pinned toolchain
# (tools/container-build.sh's builder image); unset, the spec unpacks it.
ifneq ($(RUST_PREBUILT),)
RPM_WITH += --define "rust_prebuilt $(RUST_PREBUILT)"
endif
# SOURCE_DATE_EPOCH clamps file mtimes on EL10; use the build time, not a
# changelog date (the lesson CFM's own spec learnt).
export SOURCE_DATE_EPOCH ?= $(shell date -u +%s)

RPM_DEFINES := \
  --define "_topdir $(TOPDIR)" \
  --define "nginx_version $(NGINX_VERSION)" \
  --define "build_stamp $(BUILD_STAMP)" \
  --define "openssl_version $(OPENSSL_VERSION)" \
  --define "luajit_version $(LUAJIT_VERSION)" \
  --define "ndk_version $(NDK_VERSION)" \
  --define "lua_nginx_module_version $(LUA_NGINX_MODULE_VERSION)" \
  --define "lua_resty_core_version $(LUA_RESTY_CORE_VERSION)" \
  --define "lua_resty_lrucache_version $(LUA_RESTY_LRUCACHE_VERSION)" \
  --define "lua_cjson_version $(LUA_CJSON_VERSION)" \
  --define "lua_resty_string_version $(LUA_RESTY_STRING_VERSION)" \
  --define "lua_resty_http_version $(LUA_RESTY_HTTP_VERSION)" \
  --define "rust_version $(RUST_VERSION)" \
  --define "edge_changelog_date $(CHANGELOG_DATE)" \
  --define "dist %{nil}" \
  $(RPM_WITH)

# A bare `make` shows the help (it used to fetch the sources: `make sources`).
.DEFAULT_GOAL := help

.PHONY: help sources stage rpm srpm rpms rpm-el8 rpm-el9 rpm-el10 package deb test-all test-nginx doctor check update sync smoke-el8 smoke-el9 smoke-el10 cfm-conf-el8 cfm-conf-el9 cfm-conf-el10 lint clean distclean release fuzz-body fuzz-certs fuzz-clear fuzz-flow fuzz-geo fuzz-fp fuzz-log fuzz-syn fuzz-waf test-rust bench-waf bench-flow waf-corpus


# `make help`: every target with its `## description`, as cfm's Makefile does.
help: ## Show this help
	@echo "cfm-edge targets:"
	@grep -E '^[a-zA-Z0-9 _-]+:.*## ' $(firstword $(MAKEFILE_LIST)) | \
	  awk 'BEGIN {FS = ":.*## "}; {printf "  \033[36m%-40s\033[0m %s\n", $$1, $$2}'
	@echo
	@echo "Release: make update && make release && make sync"
	@echo "         (then, as root on repo.nixpal.com: /root/repos-update.sh)"

sources: ## Fetch + verify every pinned input into SOURCES/ (sha256, PGP, git pins)
	tools/fetch-sources.sh SOURCES

# rpmbuild's SOURCES: the verified inputs, the packaging files, and each
# patches/<component>/<file> as <component>-<file> (the spec's PatchNNN names).
stage: sources ## Lay out an rpmbuild tree in build/ (used by rpm / srpm)
	rm -rf $(TOPDIR) && mkdir -p $(TOPDIR)/{SOURCES,SPECS,BUILD,RPMS,SRPMS}
	cp -p SOURCES/*.tar.gz $(TOPDIR)/SOURCES/
	cp -p packaging/rpm/cfm-edge.service packaging/rpm/cfm-edge.logrotate packaging/rpm/nginx.conf packaging/rpm/cfm-edge-upgrade-restart.sh packaging/rpm/elf-hardening-check.sh packaging/rpm/cfm-edge.tmpfiles packaging/rpm/install-rust.sh $(TOPDIR)/SOURCES/
	for p in patches/*/*.patch; do cp -p "$$p" "$(TOPDIR)/SOURCES/$$(basename $$(dirname $$p))-$$(basename $$p)"; done
	cp -p packaging/rpm/cfm-edge.spec $(TOPDIR)/SPECS/
	@# The Rust module: the toolchain, the vendored crates, and modules/ as
	@# it is in this checkout (ngx_cfm + the cfm_body, cfm_cache, cfm_certs, cfm_clear, cfm_flow, cfm_fp, cfm_geo, cfm_log, cfm_tables and cfm_waf crates it builds on).
	cp -p SOURCES/rust-$(RUST_VERSION)-x86_64-unknown-linux-gnu.tar.xz SOURCES/ngx_cfm-vendor.tar.gz $(TOPDIR)/SOURCES/
	tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --exclude=target --exclude=modules/cfm_body/fuzz \
	    --exclude=modules/cfm_certs/fuzz --exclude=modules/cfm_certs/tools --exclude=modules/cfm_certs/examples \
	    --exclude=modules/cfm_waf/fuzz --exclude=modules/cfm_geo/fuzz --exclude=modules/cfm_fp/fuzz --exclude=modules/cfm_clear/fuzz --exclude=modules/cfm_tables/fuzz --exclude=modules/cfm_log/fuzz --exclude=modules/cfm_cache/fuzz \
	    -cf - modules/ngx_cfm modules/cfm_body modules/cfm_cache modules/cfm_certs modules/cfm_clear modules/cfm_flow modules/cfm_fp modules/cfm_geo modules/cfm_log modules/cfm_tables modules/cfm_tunnel modules/cfm_waf | gzip -n > $(TOPDIR)/SOURCES/cfm-edge-modules.tar.gz

rpm: stage ## Build the rpm on THIS host (an EL with rpm-build)
	rpmbuild -ba $(RPM_DEFINES) $(TOPDIR)/SPECS/cfm-edge.spec
	mkdir -p dist && find $(TOPDIR)/RPMS $(TOPDIR)/SRPMS -name '*.rpm' -exec cp -p {} dist/ \;
	@ls -1 dist/

srpm: stage ## Build the source rpm on this host
	rpmbuild -bs $(RPM_DEFINES) $(TOPDIR)/SPECS/cfm-edge.spec

rpm-el8 rpm-el9 rpm-el10: sources ## Build inside an AlmaLinux 8 / 9 / 10 container
	tools/container-build.sh $(subst rpm-el,,$@) build

rpms: rpm-el8 rpm-el9 rpm-el10 ## Build on all three (diagnostics; the shipped rpm is el8)

package: rpm-el8 ## THE shipped rpm: built on EL8 -> dist/el8/

# The .deb is THE rpm's files repacked (tools/build-deb.sh says why and what
# changes), so it never needs a build of its own: make package first.
deb: ## The shipped rpm repacked as a .deb (Debian 12+ / Ubuntu 24.04+) -> dist/deb/
	tools/build-deb.sh

# The el8-built rpm, installed into each image (IMAGE= overrides the image,
# not which rpm: tools/container-build.sh 8 reads dist/el8), then its .deb
# (repacked here first, so it is THIS rpm's) in each of DEB_IMAGES.
test-all: sources ## Smoke + CFM config tests: the rpm on EL8/9/10, its .deb on Debian 12/13 + Ubuntu 24.04, + Test::Nginx (stamps .tested)
	rm -f $(PKG_DIR)/.tested $(DEB_DIR)/.tested
	tools/build-deb.sh
	@# Side by side, TEST_IMAGES_JOBS= at a time (default 2 per CPU);
	@# Test::Nginx (tests/t) once, on TEST_NGINX_IMAGE.
	tools/test-images.sh $(EL_IMAGES:%=8=%) $(DEB_IMAGES:%=deb=%) test-nginx=$(TEST_NGINX_IMAGE)
	@# Stamp exactly the bytes that passed: sync refuses anything else.
	cd $(PKG_DIR) && sha256sum cfm-edge-[0-9]*.x86_64.rpm > .tested
	cd $(DEB_DIR) && sha256sum cfm-edge_*_amd64.deb > .tested
	@echo "tested: $$(cat $(PKG_DIR)/.tested) $$(cat $(DEB_DIR)/.tested)"

# One command for the whole pre-publish run, in order: lint, the EL8 build
# (its check section enforces the ELF/OpenSSL hardening), then smoke +
# cfm-conf on EL8/9/10 and of the .deb on Debian/Ubuntu, which stamp both for sync. Sub-makes, so the order
# holds under -j; BUILD_STAMP is exported, so all three see one stamp.
release: ## lint + package + test-all: the tested rpm make sync uploads
	$(MAKE) lint
	$(MAKE) package
	$(MAKE) test-all

# What a build host needs (a new test VM: run this first). Everything that
# compiles (gcc, rpm-build, perl, pcre2/zlib headers) lives in the AlmaLinux
# containers; the host only fetches + verifies sources and drives containers.
doctor: ## Does this host have what a build needs?
	@miss=0; \
	command -v $(ENGINE) >/dev/null && echo "✓ container engine: $(ENGINE)" \
	  || { echo "✗ container engine $(ENGINE): install podman or docker (or set ENGINE=)"; miss=1; }; \
	for t in make git curl gpg gpgv gzip xz sha256sum python3; do \
	  command -v $$t >/dev/null && echo "✓ $$t" || { echo "✗ $$t   (build: make sources / check-deps)"; miss=1; }; done; \
	for t in ssh rsync; do \
	  command -v $$t >/dev/null && echo "✓ $$t" || echo "• $$t   (only for make sync)"; done; \
	command -v c++ >/dev/null && echo "✓ c++" || echo "• c++   (only for make fuzz-body; EL: dnf install gcc-c++)"; \
	for t in rpm2cpio cpio dpkg-deb; do \
	  command -v $$t >/dev/null && echo "✓ $$t" || { echo "✗ $$t   (make deb; EL: dnf install dpkg cpio, EPEL for dpkg)"; miss=1; }; done; \
	command -v shellcheck >/dev/null && echo "✓ shellcheck" \
	  || { echo "✗ shellcheck   (make lint / make release; EL: dnf install ShellCheck, from EPEL)"; miss=1; }; \
	c=$$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 https://mirror.gcr.io/v2/); \
	[ "$$c" != 000 ] && echo "✓ reach https://mirror.gcr.io (the .deb test images)" || { echo "✗ reach https://mirror.gcr.io (the .deb test images)"; miss=1; }; \
	for u in https://nginx.org/download/ https://quay.io https://repo.almalinux.org/almalinux/ https://deb.debian.org/debian/ https://archive.ubuntu.com/ubuntu/; do \
	  curl -fsI -o /dev/null --max-time 10 "$$u" && echo "✓ reach $$u" || { echo "✗ reach $$u"; miss=1; }; done; \
	git ls-remote https://github.com/openresty/luajit2 HEAD >/dev/null 2>&1 \
	  && echo "✓ git over https to github.com" || { echo "✗ git over https to github.com (modules are git-pinned)"; miss=1; }; \
	. ./versions.env; curl -fsL -o /dev/null --max-time 20 \
	  "https://github.com/openssl/openssl/releases/download/openssl-$$OPENSSL_VERSION/openssl-$$OPENSSL_VERSION.tar.gz.sha256" \
	  && echo "✓ GitHub release downloads (OpenSSL)" || { echo "✗ GitHub release downloads (OpenSSL tarball)"; miss=1; }; \
	cfm="$(or $(CFM_DIR),../cfm)"; { [ -f "$$cfm/configs/cfm-edge.conf" ] || [ -f "$$cfm/configs/openresty.conf" ]; } && echo "✓ cfm checkout: $$cfm" \
	  || { echo "✗ no cfm checkout at $$cfm (clone chrismfz/cfm there, or CFM_DIR=): test-all runs CFM's real edge config"; miss=1; }; \
	[ $$miss = 0 ] && echo "ready: make release   (ENGINE=$(ENGINE))" || { echo "missing pieces above"; exit 1; }

# Pins: `check` only reports; `update` rewrites versions.env (exit 3 = bumped,
# 4 = an nginx SECURITY fix: both are success here). Review
# `git diff versions.env`, then build, test and sync.
check: ## Report which pins are behind upstream (changes nothing)
	@python3 tools/check-deps.py; rc=$$?; \
	case $$rc in 0) echo "all pins current";; 3) echo "behind: run make update";; \
	  4) echo "SECURITY: nginx security fix available: run make update";; *) exit $$rc;; esac

update: ## Rewrite versions.env to the newest pins (then review the diff)
	@python3 tools/check-deps.py --bump; rc=$$?; \
	case $$rc in 0) echo "all pins current, nothing changed";; \
	  3|4) echo; if git diff --quiet -- versions.env; then \
	         echo "behind$$( [ $$rc = 4 ] && echo ' (SECURITY)' ), but nothing to bump automatically: see the notes above (a newer nginx line is a manual move)"; \
	       else git --no-pager diff --stat -- versions.env; \
	         echo "pins updated$$( [ $$rc = 4 ] && echo ' (SECURITY)' ): review git diff versions.env, then make package test-all sync"; fi;; \
	  *) exit $$rc;; esac

# Upload THE rpm (not debuginfo/src) and its .deb, together: every check below
# runs on both before either is uploaded (the uploads themselves are two
# rsyncs, not one atomic step: re-run sync after a failed upload). Refuses a package whose exact bytes did not pass test-all (its .tested), a
# .deb that is not this rpm's repack (another version), and a filename the
# repo already has (a build stamp reused through BUILD_STAMP= would silently
# change a published package). FORCE=1 overrides those checks, knowingly.
sync: ## Upload the tested rpm + .deb to repo.nixpal.com (refuses an untested one)
	@set -euo pipefail; \
	RPM_FILE="$$(ls -1 $(PKG_DIR)/cfm-edge-[0-9]*.x86_64.rpm 2>/dev/null | head -n1 || true)"; \
	DEB_FILE="$$(ls -1 $(DEB_DIR)/cfm-edge_*_amd64.deb 2>/dev/null | head -n1 || true)"; \
	[ -n "$$RPM_FILE" ] || { echo "❌ No rpm in $(PKG_DIR): run make package test-all"; exit 1; }; \
	[ -n "$$DEB_FILE" ] || { echo "❌ No .deb in $(DEB_DIR): run make test-all (it repacks the rpm)"; exit 1; }; \
	NAME="$$(basename "$$RPM_FILE")"; DNAME="$$(basename "$$DEB_FILE")"; \
	case "$$NAME" in *.asan.x86_64.rpm) \
	  echo "❌ $$NAME is a CFM_EDGE_ASAN=1 build: test containers only, never on a node; never synced (not even with FORCE=1)"; exit 1;; esac; \
	case "$$NAME" in *.rust.x86_64.rpm) \
	  echo "❌ $$NAME is an old CFM_EDGE_RUST=1 canary build (before ngx_cfm went into every build): never synced (not even with FORCE=1)"; exit 1;; esac; \
	V="$${NAME#cfm-edge-}"; V="$${V%.x86_64.rpm}"; \
	[ "$$DNAME" = "cfm-edge_$${V}_amd64.deb" ] \
	  || { echo "❌ $$DNAME is not the .deb of $$NAME: run make test-all"; exit 1; }; \
	if [ "$(FORCE)" != 1 ]; then \
	  ( cd $(PKG_DIR) && sha256sum -c --quiet .tested 2>/dev/null ) \
	    || { echo "❌ $$NAME has not passed make test-all (or was rebuilt since): run make test-all"; exit 1; }; \
	  ( cd $(DEB_DIR) && sha256sum -c --quiet .tested 2>/dev/null ) \
	    || { echo "❌ $$DNAME has not passed make test-all (or was rebuilt since): run make test-all"; exit 1; }; \
	  if $(SSH_CMD) $(REMOTE_USER)@$(REMOTE_HOST) "test -e $(REMOTE_DIR)/rpm/$$NAME" \
	     || curl -sfI "https://$(REMOTE_HOST)/el/$$NAME" >/dev/null; then \
	    echo "❌ $(REMOTE_HOST) already has $$NAME: rebuild (a new build gets a new stamp)"; exit 1; fi; \
	  if $(SSH_CMD) $(REMOTE_USER)@$(REMOTE_HOST) "test -e $(REMOTE_DIR)/deb/$$DNAME" \
	     || curl -sfI "https://$(REMOTE_HOST)/debian/pool/main/c/cfm-edge/$$DNAME" >/dev/null; then \
	    echo "❌ $(REMOTE_HOST) already has $$DNAME: rebuild (a new build gets a new stamp)"; exit 1; fi; \
	fi; \
	( sha256sum "$$RPM_FILE" "$$DEB_FILE" | sed 's#  .*/#  #' ) > $(PKG_DIR)/cfm-edge-checksums.txt; \
	echo "🌐 Syncing to $(REMOTE_USER)@$(REMOTE_HOST):$(REMOTE_DIR)"; \
	$(SSH_CMD) $(REMOTE_USER)@$(REMOTE_HOST) "mkdir -p $(REMOTE_DIR)/rpm $(REMOTE_DIR)/deb"; \
	echo "→ Upload: $$RPM_FILE -> $(REMOTE_DIR)/rpm/"; \
	rsync $(RSYNC_FLAGS) -e "$(SSH_CMD)" "$$RPM_FILE" "$(REMOTE_USER)@$(REMOTE_HOST):$(REMOTE_DIR)/rpm/"; \
	echo "→ Upload: $$DEB_FILE -> $(REMOTE_DIR)/deb/"; \
	rsync $(RSYNC_FLAGS) -e "$(SSH_CMD)" "$$DEB_FILE" "$(REMOTE_USER)@$(REMOTE_HOST):$(REMOTE_DIR)/deb/"; \
	echo "→ Upload: cfm-edge-checksums.txt -> $(REMOTE_DIR)/"; \
	rsync $(RSYNC_FLAGS) -e "$(SSH_CMD)" $(PKG_DIR)/cfm-edge-checksums.txt "$(REMOTE_USER)@$(REMOTE_HOST):$(REMOTE_DIR)/"; \
	echo "✅ Uploaded. To publish both: on $(REMOTE_HOST) run (as root) /root/repos-update.sh"

# The suite alone, on the .deb already in dist/deb (make deb, or test-all).
test-nginx: sources ## The Test::Nginx suite (tests/t) on the .deb in dist/deb, Debian 13
	IMAGE=$(TEST_NGINX_IMAGE) tools/container-build.sh deb test-nginx

smoke-el8 smoke-el9 smoke-el10: ## Smoke the rpm built for that EL (dist/elN) in a clean container
	tools/container-build.sh $(subst smoke-el,,$@) smoke

# CFM's real edge config + Lua against the built rpm (CFM_DIR=../cfm by default)
cfm-conf-el8 cfm-conf-el9 cfm-conf-el10: ## CFM's real edge config + Lua on that EL's rpm (CFM_DIR=../cfm)
	tools/container-build.sh $(subst cfm-conf-el,,$@) cfm-conf

# A measurement, not a gate: nothing else runs it, and the machine should be quiet.
bench-waf: ## CFM's WAF check on the .deb in dist/deb: with BASE_DIR= (another cfm checkout) the same verdicts, then the times (BENCHMARKS.md; CFM_DIR=, BASE_BIN=, ONLY=, SEED=, SECS=)
	IMAGE=$(TEST_NGINX_IMAGE) tools/container-build.sh deb $(if $(BASE_DIR),waf-verdict) waf-speed

bench-flow: ## What a request costs the whole edge with CFM's real configuration, on the .deb in dist/deb: with BASE_DIR= (another cfm checkout) now and before (BENCHMARKS.md; CFM_DIR=, BASE_BIN=, ONLY=)
	IMAGE=$(TEST_NGINX_IMAGE) tools/container-build.sh deb flow-speed

# What the WAF catches of labelled attacks, and what it holds up that is none (docs/waf.md in cfm).
waf-corpus: ## BlazeHTTP's and GoTestWAF's labelled requests against CFM's WAF on the .deb in dist/deb (fetched once; go; CFM_DIR=, BASE_DIR= / BASE_BIN= names what changed, CORPUS=blazehttp|gotestwaf, OUT_DIR=)
	corpora="$$(tools/waf-corpora.sh $(CORPUS))" && \
	  CORPORA="$$corpora" IMAGE=$(TEST_NGINX_IMAGE) tools/container-build.sh deb waf-corpus

lint: ## bash -n + shellcheck + py_compile + the upgrade-restart, config-files, waf-tolerance, container-build and check-deps tests
	for f in tools/*.sh tests/*.sh packaging/deb/postinst packaging/deb/prerm packaging/deb/postrm; do bash -n "$$f"; done
	shellcheck -S warning tools/*.sh tests/*.sh packaging/rpm/*.sh packaging/deb/postinst packaging/deb/prerm packaging/deb/postrm
	python3 -m py_compile tools/*.py
	python3 tools/gen-html-entities.py --check
	bash tests/upgrade-restart_test.sh
	bash tests/config-files_test.sh
	bash tests/waf-tolerance_test.sh
	bash tests/container-build_test.sh
	python3 tests/check-deps_test.py

test-rust: ## cargo test of the parsers (cfm_body and cfm_waf against php -S, cfm_waf against CFM's Lua too, cfm_fp against the Lua it replaced), with the host's cargo, php and luajit (CFM_DIR=../cfm)
	command -v php >/dev/null || { echo "test-rust: needs php (the PHP the scanner is compared with)" >&2; exit 1; }
	cd modules/cfm_body && CFM_BODY_PHP=1 CFM_BODY_PHP_N=3000 cargo test --locked --release
	cfm="$$(realpath "$(or $(CFM_DIR),../cfm)")" && [ -f "$$cfm/configs/lua/cfm_waf_util.lua" ] && command -v luajit >/dev/null \
	  || { echo "test-rust: needs luajit and a cfm checkout (CFM_DIR=): the Lua the transforms are compared with" >&2; exit 1; }; \
	  cd modules/cfm_waf && CFM_WAF_LUA="$$cfm" CFM_BODY_PHP=1 CFM_BODY_PHP_N=3000 cargo test --locked --release
	cd modules/cfm_certs && cargo test --locked --release
	cd modules/cfm_geo && cargo test --locked --release
	for f in waf_excludes.policy waf_excludes.asks waf_exclude_value.txt waf_exclude_scope.txt waf_exclude_client.txt; do \
	  cmp "modules/cfm_waf/tests/excludes/$$f" "$(or $(CFM_DIR),../cfm)/scripts/tests/fixtures/$$f" || exit 1; done
	cmp modules/cfm_waf/tests/told.tsv "$(or $(CFM_DIR),../cfm)/scripts/tests/fixtures/waf_told.tsv"
	cmp modules/cfm_clear/tests/tokens.txt "$(or $(CFM_DIR),../cfm)/scripts/tests/fixtures/clearance_tokens.txt"
	cmp modules/cfm_clear/tests/setcookies.txt "$(or $(CFM_DIR),../cfm)/scripts/tests/fixtures/clearance_setcookies.txt"
	cd modules/cfm_clear && cargo test --locked --release
	cmp modules/cfm_tables/tests/tables.bin "$(or $(CFM_DIR),../cfm)/scripts/tests/fixtures/edge_tables.bin"
	cmp modules/cfm_tables/tests/tables.txt "$(or $(CFM_DIR),../cfm)/scripts/tests/fixtures/edge_tables.txt"
	cmp modules/cfm_tables/tests/ipkey.txt "$(or $(CFM_DIR),../cfm)/scripts/tests/fixtures/ipkey.txt"
	cmp modules/cfm_tables/tests/tls_id.txt "$(or $(CFM_DIR),../cfm)/scripts/tests/fixtures/tls_id.txt"
	cmp modules/cfm_tables/tests/ua_norm.txt "$(or $(CFM_DIR),../cfm)/scripts/tests/fixtures/ua_norm.txt"
	cmp modules/cfm_tables/tests/wellknown.txt "$(or $(CFM_DIR),../cfm)/scripts/tests/fixtures/wellknown_exempt.txt"
	cd modules/cfm_tables && cargo test --locked --release
	cd modules/cfm_log && cargo test --locked --release
	for f in h2fp_field.txt tls_rtt_tcpfp_field.txt; do cmp "modules/cfm_flow/tests/$$f" "$(or $(CFM_DIR),../cfm)/scripts/tests/fixtures/$$f" || exit 1; done
	cmp modules/cfm_flow/tests/waf_settings.txt "$(or $(CFM_DIR),../cfm)/scripts/tests/fixtures/waf_settings.txt"
	cd modules/cfm_flow && CFM_FLOW_LUA=1 CFM_LUA=$(abspath $(or $(CFM_DIR),../cfm))/configs/lua cargo test --locked --release
	cmp modules/cfm_cache/tests/cases.txt "$(or $(CFM_DIR),../cfm)/scripts/tests/fixtures/site_cache_cases.txt"
	cmp modules/cfm_cache/tests/site_cache.policy "$(or $(CFM_DIR),../cfm)/scripts/tests/fixtures/site_cache.policy"
	cmp modules/cfm_cache/tests/site_cache.hosts "$(or $(CFM_DIR),../cfm)/scripts/tests/fixtures/site_cache.hosts"
	cmp modules/cfm_cache/tests/node.policy "$(or $(CFM_DIR),../cfm)/scripts/tests/fixtures/edge_node.policy"
	cmp modules/cfm_cache/tests/http3.policy "$(or $(CFM_DIR),../cfm)/scripts/tests/fixtures/edge_http3.policy"
	cmp modules/cfm_cache/tests/http3.asks "$(or $(CFM_DIR),../cfm)/scripts/tests/fixtures/edge_http3.asks"
	cd modules/cfm_cache && cargo test --locked --release
	cd modules/cfm_fp && CFM_FP_LUA=1 cargo test --locked --release

fuzz-body: sources ## libFuzzer + ASan on the cfm_body parser (FUZZ_SECONDS per target, default 300)
	tools/fuzz-body.sh

fuzz-certs: sources ## libFuzzer + ASan on cfm_certs (the cert store's dump reader, shm blob and manifest; FUZZ_SECONDS)
	FUZZ_DIR=$(CURDIR)/modules/cfm_certs/fuzz FUZZ_TARGETS="$${FUZZ_TARGETS:-dump blob manifest}" tools/fuzz-body.sh

fuzz-geo: sources ## libFuzzer + ASan on cfm_geo (the country and ASN table's check and lookup; FUZZ_SECONDS)
	FUZZ_DIR=$(CURDIR)/modules/cfm_geo/fuzz FUZZ_TARGETS="$${FUZZ_TARGETS:-table}" tools/fuzz-body.sh

fuzz-cache: sources ## libFuzzer + ASan on cfm_cache (the Site Cache's rules and policies; FUZZ_SECONDS)
	FUZZ_DIR=$(CURDIR)/modules/cfm_cache/fuzz FUZZ_TARGETS="$${FUZZ_TARGETS:-cache hosts}" tools/fuzz-body.sh

fuzz-log: sources ## libFuzzer + ASan on cfm_log (the line reported of each request; FUZZ_SECONDS)
	FUZZ_DIR=$(CURDIR)/modules/cfm_log/fuzz FUZZ_TARGETS="$${FUZZ_TARGETS:-line}" tools/fuzz-body.sh

fuzz-tables: sources ## libFuzzer + ASan on cfm_tables (the edge tables' check and lookups; FUZZ_SECONDS)
	FUZZ_DIR=$(CURDIR)/modules/cfm_tables/fuzz FUZZ_TARGETS="$${FUZZ_TARGETS:-tables}" tools/fuzz-body.sh

fuzz-clear: sources ## libFuzzer + ASan on cfm_clear (the clearance cookie; FUZZ_SECONDS)
	FUZZ_DIR=$(CURDIR)/modules/cfm_clear/fuzz FUZZ_TARGETS="$${FUZZ_TARGETS:-token cookies}" tools/fuzz-body.sh

fuzz-flow: sources ## libFuzzer + ASan on cfm_flow (which bodies are read, where a kept form's visitor goes, the daemon's word, cPanel's ports; FUZZ_SECONDS)
	FUZZ_DIR=$(CURDIR)/modules/cfm_flow/fuzz FUZZ_TARGETS="$${FUZZ_TARGETS:-body panel}" tools/fuzz-body.sh

fuzz-fp: sources ## libFuzzer + ASan on cfm_fp (the ClientHello's fingerprints, the tls_fp tuple; FUZZ_SECONDS)
	FUZZ_DIR=$(CURDIR)/modules/cfm_fp/fuzz FUZZ_TARGETS="$${FUZZ_TARGETS:-hello tuple}" tools/fuzz-body.sh

fuzz-syn: sources ## The SYN parser of patches/nginx/0004 on made SYNs, under ASan + UBSan (FUZZ_SECONDS, default 60)
	tools/fuzz-syn.sh

fuzz-waf: sources ## libFuzzer + ASan on cfm_waf (the native WAF's rules file reader and matcher; FUZZ_SECONDS)
	FUZZ_DIR=$(CURDIR)/modules/cfm_waf/fuzz FUZZ_TARGETS="$${FUZZ_TARGETS:-load eval parts ops ask fields judge excludes}" tools/fuzz-body.sh

clean: ## Remove build/ and dist/
	rm -rf build dist

distclean: clean ## clean + the fetched SOURCES/ (the next build fetches and verifies again)
	rm -rf SOURCES
