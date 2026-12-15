#!/usr/bin/env python3
"""
check-deps.py — is anything cfm-edge pins behind upstream?

Detection is automatic, adoption is not: this reports what is behind and
`--bump` rewrites versions.env so a human reviews the diff (the scheduled
GitHub Action opens it as a PR). A build never fetches "latest".

Checked:

    nginx        newest release on our nginx.org line (1.<minor>.x; mainline is
                 the odd minor, which is what OpenResty and Angie track). A
                 newer minor is reported, never bumped to. The CHANGES entries
                 between the pin and the new release are read: any "Security:"
                 line makes this a SECURITY bump (exit 4, summary says so).
                 --bump downloads the tarball and PGP-verifies it against
                 keys/nginx/ BEFORE recording its sha256.
    openssl      newest 3.5.x (the LTS line chrismfz/php pins too), sha256 from
                 OpenSSL's own .sha256 next to the release tarball.
    openresty    the Lua set (LuaJIT2, NDK, lua-nginx-module, lua-resty-core,
                 lua-resty-lrucache, lua-cjson, lua-resty-string) exactly as
                 openresty/openresty master's util/mirror-tarballs pins it:
                 they CI that combination, so we take it whole, never per
                 module. Their util/ver says which nginx they validated it
                 against; a set validated against an OLDER nginx than ours is
                 reported (it is what we run until they catch up).
    resty-http / maxminddb / test-nginx
                 newest release tag (no rc) of ledgetech/lua-resty-http,
                 anjia0532/lua-resty-maxminddb and openresty/test-nginx (the
                 test suite's framework, in no package).
    rust         newest stable Rust (rust.org's channel-rust-stable.toml)
                 against RUST_VERSION, the toolchain that builds ngx_cfm.
                 Reported as "newer (manual)" with a note, never bumped and
                 never "behind" (exit 3 would put every run on the workflow's
                 quiet path for a release cycle): a new toolchain is a
                 reviewed change (RUST_VERSION + RUST_SHA256, PGP-verified by
                 fetch-sources). Known limit: a point release that fixes a
                 std or toolchain CVE is only this note (OSV has no crates.io
                 entry for std); read its release notes.
    rust-crates  every crates.io package in modules/ngx_cfm/Cargo.lock (what
                 the module is built from, vendored --locked) against the
                 RustSec advisories, through OSV (api.osv.dev). A
                 vulnerability, or an "unsound" advisory (undefined behaviour
                 from safe code, in a crate linked into the edge), is a
                 SECURITY finding (exit 4); "unmaintained" and "notice" are
                 notes. Build-time crates (bindgen and its dependencies)
                 count too: the lock does not say which crates ship. Never
                 bumped: a crate moves only through a reviewed Cargo.lock
                 diff. modules/ngx_cfm/advisories.ignore holds the reviewed
                 exceptions, each with a review-by date after which it counts
                 again. A failed query, a lock line cargo does not write or a
                 malformed exception is an error, never "none".

Every git pin is recorded as tag + the commit it resolves to.

    tools/check-deps.py                    # report
    tools/check-deps.py --bump             # also rewrite versions.env
    tools/check-deps.py --only nginx,openssl
    tools/check-deps.py --summary f.md     # also write a markdown report

Exit: 4 a SECURITY finding (an nginx fix on our line or a newer one, or a
RustSec vulnerability in a crate ngx_cfm is built from), 3 behind,
2 a check failed and nothing was found, 0 current. A finding outranks errors.
Stdlib only (Python 3.7+), plus the git CLI and (for --bump of nginx)
gpg/gpgv.
"""
import argparse, hashlib, json, os, re, subprocess, sys, tempfile, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VERSIONS = os.path.join(ROOT, "versions.env")
UA = {"User-Agent": "cfm-edge-check-deps"}
CHECKS = ("nginx", "openssl", "openresty", "resty-http", "maxminddb", "test-nginx",
          "rust", "rust-crates")
# The lock ngx_cfm is built from: fetch-sources vendors exactly these crates.
CARGO_LOCK = os.path.join(ROOT, "modules", "ngx_cfm", "Cargo.lock")
# Reviewed exceptions to the advisory check (read_ignores).
ADVISORY_IGNORE = os.path.join(ROOT, "modules", "ngx_cfm", "advisories.ignore")
OSV = "https://api.osv.dev/v1"

# versions.env key prefix -> (github repo, tag prefix, mirror-tarballs name)
OPENRESTY_SET = {
    "LUAJIT":             ("openresty/luajit2",            "v", "luajit2"),
    "NDK":                ("openresty/ngx_devel_kit",      "v", "ngx_devel_kit"),
    "LUA_NGINX_MODULE":   ("openresty/lua-nginx-module",   "v", "lua-nginx-module"),
    "LUA_RESTY_CORE":     ("openresty/lua-resty-core",     "v", "lua-resty-core"),
    "LUA_RESTY_LRUCACHE": ("openresty/lua-resty-lrucache", "v", "lua-resty-lrucache"),
    "LUA_CJSON":          ("openresty/lua-cjson",          "",  "lua-cjson"),
    "LUA_RESTY_STRING":   ("openresty/lua-resty-string",   "v", "lua-resty-string"),
}
STANDALONE = {
    "resty-http": ("LUA_RESTY_HTTP",      "ledgetech/lua-resty-http"),
    "maxminddb":  ("LUA_RESTY_MAXMINDDB", "anjia0532/lua-resty-maxminddb"),
    "test-nginx": ("TEST_NGINX",          "openresty/test-nginx"),
}
# A release tag: vX.Y.Z, except test-nginx's vX.Y
RELEASE_TAG = {
    "test-nginx": r"v\d+\.\d+",
}


def get(url, timeout=120):
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout) as r:
        return r.read()


def post_json(url, obj, timeout=120):
    req = urllib.request.Request(url, data=json.dumps(obj).encode(), method="POST",
                                 headers={**UA, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def vkey(v):
    return [int(x) if x.isdigit() else x for x in re.split(r"[.\-]", v)]


def tag_key(v):
    """Order release tags incl. rc's: 0.10.32rc8 < 0.10.32 < 0.10.33rc1."""
    parts = []
    for n, a in re.findall(r"(\d+)|([a-zA-Z]+)", v):
        parts.append((1, int(n), "") if n else (0, 0, a.lower()))
    # a bare release sorts after its own rc's: pad with a "release" marker
    return parts + [(0.5, 0, "")]


def read_env():
    env = {}
    with open(VERSIONS) as f:
        for line in f:
            m = re.match(r"^([A-Z0-9_]+)=(.*)$", line.strip())
            if m:
                env[m.group(1)] = m.group(2)
    return env


def write_env(changes, set_comment=None):
    with open(VERSIONS) as f:
        text = f.read()
    if set_comment:
        text, n = re.subn(r"(?m)^# --- OpenResty set \(.*$", set_comment, text)
        if n != 1:
            raise SystemExit("versions.env: the '# --- OpenResty set (...)' comment line is missing")
    for k, v in changes.items():
        text, n = re.subn(rf"(?m)^{k}=.*$", f"{k}={v}", text)
        if n != 1:
            raise SystemExit(f"versions.env: expected exactly one {k}= line, found {n}")
    with open(VERSIONS, "w") as f:
        f.write(text)


def git_tags(repo):
    out = subprocess.run(["git", "ls-remote", "--tags", f"https://github.com/{repo}"],
                         check=True, capture_output=True, text=True).stdout
    tags = {}
    for line in out.splitlines():
        sha, ref = line.split("\t")
        name = ref[len("refs/tags/"):]
        if name.endswith("^{}"):
            tags[name[:-3]] = sha          # peeled: the commit an annotated tag points at
        else:
            tags.setdefault(name, sha)
    return tags


def commit_of(repo, tag):
    c = git_tags(repo).get(tag)
    if not c:
        raise RuntimeError(f"{repo}: tag {tag} not found")
    return c


class Report:
    def __init__(self):
        self.rows, self.changes, self.notes = [], {}, []
        self.set_comment = None
        self.behind = self.security = False
        self.security_what = []       # what made it SECURITY, for the title

    def flag_security(self, what):
        self.security = True
        if what not in self.security_what:
            self.security_what.append(what)

    def row(self, name, pinned, latest, status):
        self.rows.append((name, pinned, latest, status))
        if status.startswith("behind"):
            self.behind = True


# --------------------------------------------------------------------- nginx
def check_nginx(env, rep, bump):
    pinned = env["NGINX_VERSION"]
    major_minor = ".".join(pinned.split(".")[:2])
    listing = get("https://nginx.org/download/").decode()
    rels = sorted(set(re.findall(r"nginx-(\d+\.\d+\.\d+)\.tar\.gz\"", listing)), key=vkey)
    line = [v for v in rels if v.startswith(major_minor + ".")]
    latest = line[-1] if line else pinned
    newer_line = [v for v in rels if vkey(v)[:2] > vkey(pinned)[:2]]
    newest = newer_line[-1] if newer_line else latest
    # Security entries in EVERY release newer than the pin, on any line: once
    # nginx cuts a stable branch and starts the next mainline, fixes stop
    # landing on our line, and a check confined to it would go blind.
    sec = []
    if vkey(newest) > vkey(pinned):
        changes = get("https://nginx.org/en/CHANGES").decode(errors="replace")
        for ver, body in re.findall(r"Changes with nginx (\S+)\s+[^\n]*\n(.*?)(?=\nChanges with nginx |\Z)", changes, re.S):
            if vkey(ver) > vkey(pinned):
                sec += [f"{ver}: " + " ".join(m.split()) for m in re.findall(r"\*\) Security: (.*?)(?=\n\s*\*\)|\Z)", body, re.S)]
    if sec:
        rep.flag_security("nginx security release")
        rep.notes += ["nginx security: " + s for s in sec]
    if newer_line:
        rep.notes.append(f"nginx: a newer line exists ({newest}); moving to it is a manual, reviewed change "
                         "(check the openresty row: their Lua set must support it)."
                         + (" It carries SECURITY fixes our line may never get." if sec else ""))
    if vkey(latest) <= vkey(pinned):
        if newer_line:
            # Nothing to bump on our line, but stay red: a newer line exists.
            rep.row("nginx", pinned, newest, "behind (SECURITY, newer line)" if sec else "behind (newer line)")
        else:
            rep.row("nginx", pinned, latest, "current")
        return
    rep.row("nginx", pinned, latest, "behind (SECURITY)" if sec else "behind")
    if bump:
        rep.changes.update(NGINX_VERSION=latest, NGINX_SHA256=fetch_verified_nginx(latest))


def fetch_verified_nginx(ver):
    tb = get(f"https://nginx.org/download/nginx-{ver}.tar.gz", timeout=600)
    asc = get(f"https://nginx.org/download/nginx-{ver}.tar.gz.asc")
    with tempfile.TemporaryDirectory() as d:
        open(os.path.join(d, "t.tar.gz"), "wb").write(tb)
        open(os.path.join(d, "t.asc"), "wb").write(asc)
        kr = os.path.join(d, "keys.gpg")
        with open(kr, "wb") as out:
            for k in sorted(os.listdir(os.path.join(ROOT, "keys", "nginx"))):
                with open(os.path.join(ROOT, "keys", "nginx", k), "rb") as kf:
                    out.write(subprocess.run(["gpg", "--dearmor"], input=kf.read(), check=True,
                                             capture_output=True).stdout)
        r = subprocess.run(["gpgv", "--keyring", kr, os.path.join(d, "t.asc"), os.path.join(d, "t.tar.gz")],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"nginx {ver}: PGP signature does NOT verify against keys/nginx/ — not bumping\n{r.stderr}")
    return hashlib.sha256(tb).hexdigest()


# ------------------------------------------------------------------- openssl
def check_openssl(env, rep, bump):
    pinned = env["OPENSSL_VERSION"]
    line = ".".join(pinned.split(".")[:2])
    tags = [t[len("openssl-"):] for t in git_tags("openssl/openssl")
            if re.fullmatch(rf"openssl-{re.escape(line)}\.\d+", t)]
    latest = max(tags, key=vkey) if tags else pinned
    if vkey(latest) <= vkey(pinned):
        rep.row("openssl", pinned, latest, "current")
        return
    rep.row("openssl", pinned, latest, "behind")
    if bump:
        base = f"https://github.com/openssl/openssl/releases/download/openssl-{latest}/openssl-{latest}.tar.gz"
        sha = get(base + ".sha256").decode().split()[0]
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise RuntimeError(f"openssl {latest}: unexpected .sha256 content")
        rep.changes.update(OPENSSL_VERSION=latest, OPENSSL_SHA256=sha)  # sha already validated above
        rep.notes.append(f"openssl {latest}: bump chrismfz/php's OPENSSL pin in the same week (one LTS line, two repos).")


# ----------------------------------------------------------------- openresty
def check_openresty(env, rep, bump):
    with tempfile.TemporaryDirectory() as d:
        subprocess.run(["git", "clone", "-q", "--depth", "1", "https://github.com/openresty/openresty", d],
                       check=True)
        head = subprocess.run(["git", "-C", d, "rev-parse", "--short", "HEAD"],
                              check=True, capture_output=True, text=True).stdout.strip()
        mt = open(os.path.join(d, "util", "mirror-tarballs")).read().splitlines()
        uv = open(os.path.join(d, "util", "ver")).read()
    or_nginx = re.search(r"^main_ver=(\S+)", uv, re.M).group(1)
    if vkey(or_nginx) < vkey(env["NGINX_VERSION"]):
        rep.notes.append(f"openresty master ({head}) still validates its Lua set against nginx {or_nginx}; "
                         f"we run it on {env['NGINX_VERSION']} (the smoke + cfm-conf tests are the check).")
    staged = {}                       # all-or-nothing: the set moves as one
    for key, (repo, prefix, name) in OPENRESTY_SET.items():
        ver = None
        for i, l in enumerate(mt):
            # the exact repo in the URL: "lua-nginx-module" alone also matches
            # stream-lua-nginx-module's line
            if "get-tarball" in l and f"github.com/{repo}/" in l:
                vs = [x for x in mt[:i] if re.match(r"^ver=", x)]
                ver = vs[-1].split("=", 1)[1].strip() if vs else None
                break
        if not ver:
            raise RuntimeError(f"openresty mirror-tarballs: no ver= for {name} (layout changed?)")
        pinned = env[f"{key}_VERSION"]
        label = f"openresty:{name}"
        if ver == pinned:
            rep.row(label, pinned, ver, "current")
            continue
        rep.row(label, pinned, ver, "behind")
        if bump:
            staged[f"{key}_VERSION"] = ver
            staged[f"{key}_COMMIT"] = commit_of(repo, prefix + ver)
    rep.changes.update(staged)        # only reached when every module resolved
    if staged:
        rep.set_comment = (f"# --- OpenResty set (openresty/openresty util/mirror-tarballs @ {head}, "
                           f"main_ver={or_nginx})")
    # WATCH ONLY: each module's own newest tag. A fix a module ships that
    # OpenResty has not taken into its set yet is reported (never bumped: the
    # set moves as one), so a security fix there is seen, not missed.
    for key, (repo, prefix, name) in OPENRESTY_SET.items():
        pat = re.compile(rf"{re.escape(prefix)}(\d[\w.\-]*)")
        tags = [m.group(1) for t in git_tags(repo) for m in [pat.fullmatch(t)] if m]
        if not tags:
            continue
        newest = max(tags, key=tag_key)
        ours = rep.changes.get(f"{key}_VERSION", env[f"{key}_VERSION"])
        if tag_key(newest) > tag_key(ours):
            rep.notes.append(f"watch: {repo} has {prefix}{newest}, newer than the OpenResty set's {ours}; "
                             "read its changes; if it is a security fix, take it as a patch until OpenResty moves.")


def check_standalone(env, rep, bump, which):
    key, repo = STANDALONE[which]
    pat = RELEASE_TAG.get(which, r"v\d+\.\d+\.\d+")
    tags = [t[1:] for t in git_tags(repo) if re.fullmatch(pat, t)]
    latest = max(tags, key=vkey)
    pinned = env[f"{key}_VERSION"]
    if vkey(latest) <= vkey(pinned):
        rep.row(which, pinned, latest, "current")
        return
    rep.row(which, pinned, latest, "behind")
    if bump:
        commit = commit_of(repo, "v" + latest)     # resolve first: never a VERSION without its COMMIT
        rep.changes.update({f"{key}_VERSION": latest, f"{key}_COMMIT": commit})


# ---------------------------------------------------------------------- rust
def check_rust(env, rep, bump):
    pinned = env["RUST_VERSION"]
    toml = get("https://static.rust-lang.org/dist/channel-rust-stable.toml").decode()
    m = re.search(r'(?ms)^\[pkg\.rust\]\s*\nversion = "(\d+\.\d+\.\d+) ', toml)
    if not m:
        raise RuntimeError("channel-rust-stable.toml: no [pkg.rust] version (layout changed?)")
    latest = m.group(1)
    if vkey(latest) <= vkey(pinned):
        rep.row("rust", pinned, latest, "current")
        return
    # not "behind": nothing here is bumped, and a standing "behind" would make
    # every run exit 3, the workflow's quiet path, for a whole release cycle
    rep.row("rust", pinned, latest, "newer (manual)")
    rep.notes.append(f"rust {latest}: the toolchain that builds ngx_cfm. Not bumped automatically: set "
                     "RUST_VERSION and RUST_SHA256 (rust.org's .sha256; fetch-sources checks the PGP "
                     "signature against keys/rust/) in a reviewed change, then make package test-all.")


def lock_crates(path=None):
    """(name, version) of every crates.io package in a Cargo.lock; path crates
    (cfm-body, ngx_cfm itself) are ours and have no advisories.

    Read by hand, not with tomllib (3.11+): cargo writes the lock in one fixed
    shape (`[[package]]` blocks of `key = "value"` lines and a `dependencies`
    array), and the script must run on any host's Python 3. Anything outside
    that shape is an error, never a skipped crate."""
    path = path or CARGO_LOCK
    with open(path, encoding="utf-8") as f:
        lines = f.read().splitlines()
    pkgs, cur, in_array, in_meta = [], None, False, False
    for n, line in enumerate(lines, 1):
        t = line.strip()
        if in_array:
            if t == "]":
                in_array = False
            elif not re.fullmatch(r'"[^"\\]*",?', t):
                raise RuntimeError(f"{path}:{n}: not an array item cargo writes: {t[:80]!r}")
            continue
        if not t or t.startswith("#"):
            continue
        if t == "[[package]]":
            cur, in_meta = {}, False
            pkgs.append(cur)
            continue
        if t in ("[metadata]", "[[patch.unused]]"):   # cargo's other tables: not packages
            cur, in_meta = None, t == "[metadata]"
            continue
        if t.startswith("["):
            raise RuntimeError(f"{path}:{n}: a table cargo does not write: {t[:80]!r}")
        if cur is None and in_meta and re.fullmatch(r'"[^"\\]*" = "[^"\\]*"', t):
            continue                  # [metadata] of an old lock: "checksum <crate> ..." = "<sum>"
        m = re.fullmatch(r'([A-Za-z0-9_-]+) = (?:"([^"\\]*)"|(\d+)|(\[)(.*))', t)
        if not m:
            raise RuntimeError(f"{path}:{n}: not a Cargo.lock line cargo writes: {t[:80]!r}")
        key, sval, ival, arr, rest = m.groups()
        if arr is not None:
            if not rest.rstrip().endswith("]"):
                in_array = True       # a multi-line array (dependencies)
            continue
        if cur is not None:
            if key in cur:
                raise RuntimeError(f"{path}:{n}: {key} twice in one [[package]]")
            cur[key] = sval if sval is not None else ival
    out = []
    for p in pkgs:
        if not p.get("name") or not p.get("version"):
            raise RuntimeError(f"{path}: a [[package]] without name or version")
        src = p.get("source", "")
        if src.startswith("registry+https://github.com/rust-lang/crates.io-index"):
            out.append((p["name"], p["version"]))
        elif src:
            # a git or another registry's crate: OSV cannot answer for it
            raise RuntimeError(f"Cargo.lock: {p['name']} {p['version']} comes from {src}, not crates.io: "
                               "check it by hand and teach check-deps about it")
    if not out:
        raise RuntimeError(f"{path}: no crates.io packages (wrong file?)")
    return out


def read_ignores(path=None):
    """The reviewed exceptions: advisory id -> (review-by date, reason).
    One per line, `<id> <YYYY-MM-DD> <reason>`; past its date an entry no
    longer counts, so an exception is re-decided, never forgotten."""
    path = path or ADVISORY_IGNORE
    out = {}
    if not os.path.exists(path):
        return out
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            t = line.strip()
            if not t or t.startswith("#"):     # a comment is a whole line: a reason may say "#12"
                continue
            m = re.fullmatch(r"((?:RUSTSEC|GHSA|CVE)-[\w-]+)\s+(\S+)\s+(\S.*)", t)
            try:
                day = __import__("datetime").date.fromisoformat(m.group(2)).isoformat() if m else None
            except ValueError:
                day = None
            if not m or not day:
                raise RuntimeError(f"{path}:{n}: want '<advisory id> <review-by YYYY-MM-DD> <reason>'")
            if m.group(1) in out:
                raise RuntimeError(f"{path}:{n}: {m.group(1)} twice: one decision per advisory")
            out[m.group(1)] = (day, m.group(3))
    return out


def safe_text(t):
    """Advisory text goes into a PR body: one line, and no @mention."""
    return " ".join(str(t).split()).replace("@", "@\u200b")


def advisory_kind(vuln, crate):
    """'vulnerability', or the RustSec informational kind (unmaintained,
    unsound, notice) of this advisory for this crate."""
    for a in vuln.get("affected", []):
        if a.get("package", {}).get("name") == crate:
            info = (a.get("database_specific") or {}).get("informational")
            if info:
                return info
    return "vulnerability"


def check_rust_crates(env, rep, bump):
    crates = lock_crates()
    ignores = read_ignores()
    today = __import__("datetime").date.today().isoformat()
    res = post_json(f"{OSV}/querybatch", {"queries": [
        {"package": {"ecosystem": "crates.io", "name": n}, "version": v} for n, v in crates]})
    results = res.get("results")
    if not isinstance(results, list) or len(results) != len(crates):
        raise RuntimeError(f"osv querybatch: {len(crates)} queries, an answer of "
                           f"{len(results) if isinstance(results, list) else 'no'} results")
    found = []                        # (crate, version, ids, record)
    for (name, ver), r in zip(crates, results):
        if r.get("next_page_token"):
            raise RuntimeError(f"osv: {name} {ver} has more advisories than one page; read them by hand")
        groups = []                   # one issue, several databases: [ids, record]
        for hit in r.get("vulns", []):
            v = json.loads(get(f"{OSV}/vulns/{hit['id']}"))
            if v.get("withdrawn"):
                continue
            ids = {v["id"], *v.get("aliases", [])}
            # RUSTSEC, GHSA and CVE records of one issue alias each other,
            # not always both ways: merge every group that shares an id, and
            # keep the RustSec record (it carries the informational kind)
            hit_groups = [g for g in groups if g[0] & ids]
            for g in hit_groups:
                groups.remove(g)
                ids |= g[0]
                if g[1]["id"].startswith("RUSTSEC-") and not v["id"].startswith("RUSTSEC-"):
                    v = g[1]
            groups.append([ids, v])
        found += [(name, ver, ids, v) for ids, v in groups]
    seen = set().union(*(f[2] for f in found)) if found else set()
    for i in sorted(set(ignores) - seen):
        rep.notes.append(f"advisories.ignore: {i} matches no advisory of the current lock: remove it")
    vulns = []
    for name, ver, ids, v in sorted(found, key=lambda f: (f[0], f[1], f[3]["id"])):
        kind = advisory_kind(v, name)
        key = next((i for i in sorted(ids) if i.startswith("RUSTSEC-")), v["id"])
        aka = ", ".join(i for i in sorted(ids) if i != key)
        about = safe_text(v.get("summary") or (v.get("details") or "")[:160])
        text = f"{name} {ver}: {key}" + (f" ({aka})" if aka else "") + f": {about}"
        ign = next((ignores[i] for i in sorted(ids) if i in ignores), None)
        if ign and ign[0] >= today:
            rep.notes.append(f"ignored until {ign[0]} (modules/ngx_cfm/advisories.ignore: {safe_text(ign[1])}): "
                             f"rust crate advisory ({kind}): " + text)
            continue
        if ign:
            rep.notes.append(f"advisories.ignore: the exception for {key} expired on {ign[0]}: decide again")
        if kind in ("vulnerability", "unsound"):
            vulns.append(text)
            rep.notes.append("rust crate SECURITY" + (" (unsound)" if kind == "unsound" else "")
                             + ": " + text + ". Fix: a reviewed Cargo.lock bump "
                             "(cargo update -p, then make package test-all and the ASan run).")
        else:
            rep.notes.append(f"watch: rust crate advisory ({kind}): " + text)
    label = f"Cargo.lock ({len(crates)} crates)"
    if vulns:
        rep.flag_security("RustSec advisory in an ngx_cfm crate")
        rep.row("rust-crates", label, f"{len(vulns)} advisory(ies)", "SECURITY")
    else:
        rep.row("rust-crates", label, "no advisory", "current")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--bump", action="store_true")
    ap.add_argument("--only", default=",".join(CHECKS))
    ap.add_argument("--summary")
    a = ap.parse_args()
    only = [c.strip() for c in a.only.split(",") if c.strip()]
    for c in only:
        if c not in CHECKS:
            ap.error(f"unknown check {c!r} (have: {', '.join(CHECKS)})")

    env, rep = read_env(), Report()
    errors = []
    for c in only:
        try:
            if c == "nginx":
                check_nginx(env, rep, a.bump)
            elif c == "openssl":
                check_openssl(env, rep, a.bump)
            elif c == "openresty":
                check_openresty(env, rep, a.bump)
            elif c == "rust":
                check_rust(env, rep, a.bump)
            elif c == "rust-crates":
                check_rust_crates(env, rep, a.bump)
            else:
                check_standalone(env, rep, a.bump, c)
        except Exception as e:                       # one broken check must not hide the others
            errors.append(f"{c}: {e}")

    if a.bump and rep.changes:
        # (no release counter to bump: the package Release is the build time)
        write_env(rep.changes, rep.set_comment)

    w = max([len(r[0]) for r in rep.rows] + [10])
    for name, pinned, latest, status in rep.rows:
        print(f"{name:<{w}}  {pinned:<20} {latest:<20} {status}")
    for n in rep.notes:
        print("note:", n)
    for e in errors:
        print("ERROR:", e, file=sys.stderr)

    if a.summary:
        title = ("SECURITY: " + "; ".join(rep.security_what)) if rep.security else (
            "pins behind upstream" if rep.behind else "all pins current")
        with open(a.summary, "w") as f:
            f.write(f"## cfm-edge deps: {title}\n\n| input | pinned | latest | status |\n|---|---|---|---|\n")
            for r in rep.rows:
                f.write("| " + " | ".join(r) + " |\n")
            if rep.notes:
                f.write("\n" + "\n".join(f"- {n}" for n in rep.notes) + "\n")
            if errors:
                f.write("\n**Check errors:**\n" + "\n".join(f"- {e}" for e in errors) + "\n")
            if rep.behind:
                f.write("\nMerge only after CI is green (build + smoke + cfm-conf on EL8/9/10), "
                        "then canary before promoting to stable (README, Release flow).\n")

    # A finding outranks a broken check: one flaky upstream (an ls-remote, the
    # openresty clone) must never hold back a SECURITY or bump PR that another
    # check found. The errors are in the summary / PR body either way.
    if rep.security:
        return 4
    if rep.behind:
        return 3
    return 2 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
