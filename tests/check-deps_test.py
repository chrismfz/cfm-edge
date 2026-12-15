#!/usr/bin/env python3
"""check-deps_test.py: tools/check-deps.py's Rust checks against canned
upstream answers (no network). Run by `make lint`.

Pins: a RustSec vulnerability in a Cargo.lock crate is SECURITY (exit 4) and
named once, whatever databases alias it; an informational advisory is a
note; a withdrawn one is nothing; path crates are not asked about; a crate
from git, or an OSV answer of the wrong shape, is an error (exit 2), never
"no advisory"; a newer stable Rust is "behind" (exit 3) and never bumped.
"""
import contextlib, importlib.util, io, json, os, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("check_deps", os.path.join(HERE, "..", "tools", "check-deps.py"))
cd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cd)

LOCK = """version = 4

[[package]]
name = "aho-corasick"
version = "1.1.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "00"

[[package]]
name = "time"
version = "0.1.43"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "00"

[[package]]
name = "instant"
version = "0.1.12"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "00"

[[package]]
name = "cfm-body"
version = "0.1.0"
"""

VULNS = {
    "RUSTSEC-2020-0071": {"id": "RUSTSEC-2020-0071", "aliases": ["CVE-2020-26235", "GHSA-wcg3-cvx6-7396"],
                          "summary": "Potential segfault in the time crate",
                          "affected": [{"package": {"name": "time"}, "database_specific": {"informational": None}}]},
    "GHSA-wcg3-cvx6-7396": {"id": "GHSA-wcg3-cvx6-7396", "aliases": ["CVE-2020-26235", "RUSTSEC-2020-0071"],
                            "summary": "Segmentation fault in time",
                            "affected": [{"package": {"name": "time"}}]},
    "RUSTSEC-2024-0384": {"id": "RUSTSEC-2024-0384", "summary": "`instant` is unmaintained",
                          "affected": [{"package": {"name": "instant"},
                                        "database_specific": {"informational": "unmaintained"}}]},
    "RUSTSEC-2099-0002": {"id": "RUSTSEC-2099-0002", "summary": "unsound\n  in\tthree lines",
                          "affected": [{"package": {"name": "aho-corasick"},
                                        "database_specific": {"informational": "unsound"}}]},
    # aliases only one way: the CVE alone, while the RustSec record names it
    "GHSA-0000-0000-0001": {"id": "GHSA-0000-0000-0001", "aliases": ["CVE-2099-1"],
                            "summary": "one way", "affected": [{"package": {"name": "aho-corasick"}}]},
    "RUSTSEC-2099-0003": {"id": "RUSTSEC-2099-0003", "aliases": ["CVE-2099-1"],
                          "summary": "one way", "affected": [{"package": {"name": "aho-corasick"},
                                                              "database_specific": {"informational": None}}]},
    "RUSTSEC-2099-0001": {"id": "RUSTSEC-2099-0001", "withdrawn": "2099-01-01T00:00:00Z",
                          "summary": "withdrawn", "affected": [{"package": {"name": "aho-corasick"}}]},
}
STABLE = b'[pkg.rust]\nversion = "1.101.0 (abcdef012 2026-12-31)"\n'

fails = 0


def run(args, lock=LOCK, answers=None, queries=None, env_rust="1.100.1", ignore=None):
    """check-deps main() with the network replaced; returns (rc, stdout+notes)."""
    with tempfile.TemporaryDirectory() as d:
        lp = os.path.join(d, "Cargo.lock")
        open(lp, "w").write(lock)
        cd.CARGO_LOCK = lp
        cd.ADVISORY_IGNORE = os.path.join(d, "advisories.ignore")
        if ignore is not None:
            open(cd.ADVISORY_IGNORE, "w").write(ignore)
        cd.read_env = lambda: {"RUST_VERSION": env_rust}

        def post_json(url, obj, timeout=120):
            if queries is not None:
                queries.extend(obj["queries"])
            if answers is not None:
                return answers
            return {"results": [{"vulns": [{"id": i} for i in ids]} for ids in
                                ({"time": ["RUSTSEC-2020-0071", "GHSA-wcg3-cvx6-7396"],
                                  "instant": ["RUSTSEC-2024-0384"],
                                  "aho-corasick": ["RUSTSEC-2099-0001"]}.get(q["package"]["name"], [])
                                 for q in obj["queries"])]}

        def get(url, timeout=120):
            if url.endswith("channel-rust-stable.toml"):
                return STABLE
            return json.dumps(VULNS[url.rsplit("/", 1)[1]]).encode()

        cd.post_json, cd.get = post_json, get
        out, err = io.StringIO(), io.StringIO()
        sys.argv = ["check-deps.py"] + args
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cd.main()
        return rc, out.getvalue() + err.getvalue()


def check(desc, cond, detail=""):
    global fails
    if cond:
        print(f"  ok    {desc}")
    else:
        fails += 1
        print(f"  FAIL  {desc}\n{detail}")


asked = []
rc, out = run(["--only", "rust-crates"], queries=asked)
check("a RustSec vulnerability is SECURITY (exit 4)", rc == 4 and "SECURITY" in out, out)
check("named once, by its RustSec id, with its aliases",
      out.count("RUSTSEC-2020-0071") == 1 and "GHSA-wcg3-cvx6-7396" in out
      and out.count("rust crate SECURITY:") == 1, out)
check("an unmaintained crate is a note, not SECURITY",
      "watch: rust crate advisory (unmaintained): instant 0.1.12: RUSTSEC-2024-0384" in out, out)
check("a withdrawn advisory is nothing", "RUSTSEC-2099-0001" not in out, out)

oneway = {"results": [{"vulns": [{"id": "GHSA-0000-0000-0001"}, {"id": "RUSTSEC-2099-0003"},
                                 {"id": "RUSTSEC-2099-0002"}]}, {}, {}]}
rc, out = run(["--only", "rust-crates"], answers=oneway)
check("records aliased one way only are still one issue (via the CVE)",
      out.count("CVE-2099-1") == 1 and "RUSTSEC-2099-0003 (CVE-2099-1, GHSA-0000-0000-0001)" in out, out)
check("an unsound advisory is SECURITY, on one line",
      rc == 4 and "rust crate SECURITY (unsound): aho-corasick 1.1.3: RUSTSEC-2099-0002: unsound in three lines" in out, out)
check("each crate is asked by ecosystem, name AND version (path crates not at all)",
      sorted(json.dumps(q, sort_keys=True) for q in asked) == sorted(json.dumps(
          {"package": {"ecosystem": "crates.io", "name": n}, "version": v}, sort_keys=True)
          for n, v in [("aho-corasick", "1.1.3"), ("time", "0.1.43"), ("instant", "0.1.12")]), asked)

rc, out = run(["--only", "rust-crates"], ignore="RUSTSEC-2020-0071 2999-01-01 the module never calls time::now\n")
check("a dated exception silences that advisory, still listed as a note",
      rc == 0 and "ignored until 2999-01-01" in out and "rust crate SECURITY" not in out, out)
rc, out = run(["--only", "rust-crates"], ignore="CVE-2020-26235 2000-01-01 old reason\n")
check("an expired exception (by an alias) counts again, and says so",
      rc == 4 and "expired on 2000-01-01" in out and "rust crate SECURITY" in out, out)
rc, out = run(["--only", "rust-crates"], ignore="RUSTSEC-2020-0071 tomorrow\n")
check("a malformed exception is an error (exit 2), not a silenced check", rc == 2 and "review-by" in out, out)

VULNS["RUSTSEC-2099-0004"] = {"id": "RUSTSEC-2099-0004", "summary": None, "details": None,
                              "affected": [{"package": {"name": "aho-corasick"}}]}
VULNS["RUSTSEC-2099-0005"] = {"id": "RUSTSEC-2099-0005", "summary": "ping @someone",
                              "affected": [{"package": {"name": "aho-corasick"}}]}
rc, out = run(["--only", "rust-crates"],
              answers={"results": [{"vulns": [{"id": "RUSTSEC-2099-0004"}, {"id": "RUSTSEC-2099-0005"}]}, {}, {}]})
check("an advisory with null summary and details is still reported", rc == 4 and "RUSTSEC-2099-0004" in out, out)
check("advisory text cannot @mention anyone", "@someone" not in out and "@\u200bsomeone" in out, out)

rc, out = run(["--only", "rust-crates"], lock=LOCK + "\n[[package]]\nname = 'odd'\n")
check("a lock line cargo does not write is an error", rc == 2 and "not a Cargo.lock line" in out, out)

clean = LOCK.replace('name = "time"\nversion = "0.1.43"', 'name = "time"\nversion = "0.3.0"')
rc, out = run(["--only", "rust-crates"], lock=clean,
              answers={"results": [{}, {}, {"vulns": [{"id": "RUSTSEC-2024-0384"}]}]})
check("informational only: exit 0, current", rc == 0 and "current" in out and "SECURITY" not in out, out)

rc, out = run(["--only", "rust-crates"], answers={"results": [{}]})
check("an OSV answer of the wrong length is an error (exit 2)", rc == 2 and "ERROR" in out, out)

rc, out = run(["--only", "rust-crates"], answers={"results": [{"next_page_token": "x"}, {}, {}]})
check("a paged OSV answer is an error, never read as none", rc == 2 and "ERROR" in out, out)

git = LOCK + '\n[[package]]\nname = "x"\nversion = "1.0.0"\nsource = "git+https://example.org/x#abc"\n'
rc, out = run(["--only", "rust-crates"], lock=git)
check("a crate from git is an error", rc == 2 and "not crates.io" in out, out)

rc, out = run(["--only", "rust"])
check("a newer stable Rust is a note, not behind (exit 0: the quiet path never hides errors for weeks)",
      rc == 0 and "1.101.0" in out and "newer (manual)" in out and "Not bumped automatically" in out, out)
rc, out = run(["--only", "rust"], env_rust="1.101.0")
check("the current stable Rust is current (exit 0)", rc == 0 and "current" in out, out)

with tempfile.TemporaryDirectory() as d:
    summ = os.path.join(d, "s.md")
    rc, out = run(["--only", "rust-crates", "--summary", summ])
    title = open(summ).read().splitlines()[0]
    check("the summary title names the RustSec finding, not nginx",
          "SECURITY" in title and "RustSec" in title and "nginx" not in title, title)

if fails:
    print(f"check-deps: {fails} FAILED")
    sys.exit(1)
print("check-deps: OK (Rust toolchain + RustSec advisories)")
