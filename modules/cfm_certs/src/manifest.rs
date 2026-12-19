//! `dump.manifest`: which `dump.blob` the cfm daemon wrote for which
//! `dump.json` (ROADMAP §4, phase 3c). The daemon's writer is CFM's
//! `internal/sslcollector/snapshot_manifest.go`; its format, one field per
//! line, in this order, LF only, canonical decimal:
//!
//! ```text
//! cfm-certs-manifest 1
//! version <printable ASCII, no space, 1-256 bytes>
//! complete 0|1
//! ok <n>
//! fail <n>
//! json <dev> <inode> <size> <sha256, 64 lowercase hex>
//! blob <size> <sha256>          (absent: no blob for this dump)
//! made <unix seconds>
//! ```
//!
//! Read strictly: anything else is an error, and the caller treats the
//! manifest as absent (the JSON is read as before). The edge binds it by
//! the JSON's size and sha256 only; `dev` and `inode` are the daemon's own
//! check (an inode is reused), parsed but never trusted here.

/// The largest manifest read (the daemon's are ~300 bytes).
pub const MANIFEST_MAX: usize = 4096;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Manifest {
    pub version: Vec<u8>,
    pub complete: bool,
    pub ok: u64,
    pub fail: u64,
    pub json_dev: u64,
    pub json_ino: u64,
    pub json_size: u64,
    pub json_sha256: [u8; 32],
    /// size and sha256 of `dump.blob`; `None`: the daemon made no blob
    pub blob: Option<(u64, [u8; 32])>,
    pub made: u64,
}

fn num(s: &[u8]) -> Option<u64> {
    if s.is_empty() || s.len() > 20 || (s.len() > 1 && s[0] == b'0') {
        return None;
    }
    let mut n: u64 = 0;
    for &c in s {
        if !c.is_ascii_digit() {
            return None;
        }
        n = n.checked_mul(10)?.checked_add(u64::from(c - b'0'))?;
    }
    Some(n)
}

fn sha(s: &[u8]) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        let hex = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        };
        *o = hex(*s.get(2 * i)?)? << 4 | hex(*s.get(2 * i + 1)?)?;
    }
    Some(out)
}

fn version_ok(v: &[u8]) -> bool {
    !v.is_empty() && v.len() <= 256 && v.iter().all(|&c| c > b' ' && c < 0x7f)
}

/// Parses a manifest; `None` for anything not exactly in the format.
pub fn parse_manifest(b: &[u8]) -> Option<Manifest> {
    if b.len() > MANIFEST_MAX || b.last() != Some(&b'\n') {
        return None;
    }
    let body = b.get(..b.len() - 1)?;
    let mut lines = body.split(|&c| c == b'\n').peekable();
    if lines.next()? != b"cfm-certs-manifest 1" {
        return None;
    }
    let mut field = |key: &[u8], n: usize| -> Option<Vec<&[u8]>> {
        let l = lines.next()?;
        let f: Vec<&[u8]> = l.split(|&c| c == b' ').collect();
        (f.len() == n + 1 && f[0] == key).then(|| f[1..].to_vec())
    };
    let mut m = Manifest::default();
    let v = field(b"version", 1)?;
    if !version_ok(v[0]) {
        return None;
    }
    m.version = v[0].to_vec();
    m.complete = match field(b"complete", 1)?[0] {
        b"0" => false,
        b"1" => true,
        _ => return None,
    };
    // the bounds the daemon's own parser keeps (parseManifest)
    m.ok = num(field(b"ok", 1)?[0]).filter(|&n| n <= 1 << 31)?;
    m.fail = num(field(b"fail", 1)?[0]).filter(|&n| n <= 1 << 31)?;
    let j = field(b"json", 4)?;
    m.json_dev = num(j[0])?;
    m.json_ino = num(j[1])?;
    m.json_size = num(j[2]).filter(|&n| n <= 1 << 62)?;
    m.json_sha256 = sha(j[3])?;
    // optional blob line, then made
    let l = lines.next()?;
    let f: Vec<&[u8]> = l.split(|&c| c == b' ').collect();
    let made_line = if f.first() == Some(&&b"blob"[..]) {
        if f.len() != 3 {
            return None;
        }
        let size = num(f[1])?;
        if size > u64::from(u32::MAX) {
            return None;
        }
        m.blob = Some((size, sha(f[2])?));
        lines.next()?
    } else {
        l
    };
    let f: Vec<&[u8]> = made_line.split(|&c| c == b' ').collect();
    if f.len() != 2 || f[0] != b"made" {
        return None;
    }
    m.made = num(f[1]).filter(|&n| n <= 1 << 62)?;
    if lines.next().is_some() {
        return None;
    }
    Some(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SUM: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn text(blob: bool) -> String {
        let mut s = format!(
            "cfm-certs-manifest 1\nversion v1\ncomplete 1\nok 2\nfail 0\njson 3 4 5 {SUM}\n"
        );
        if blob {
            s += &format!("blob 4294967295 {SUM}\n");
        }
        s += "made 7\n";
        s
    }

    #[test]
    fn reads_the_format() {
        let m = parse_manifest(text(true).as_bytes()).unwrap();
        assert_eq!(m.version, b"v1");
        assert!(m.complete);
        assert_eq!((m.ok, m.fail, m.json_dev, m.json_ino, m.json_size, m.made), (2, 0, 3, 4, 5, 7));
        assert_eq!(m.json_sha256[0], 0x00);
        assert_eq!(m.json_sha256[31], 0xff);
        assert_eq!(m.blob.unwrap().0, u64::from(u32::MAX));
        assert_eq!(parse_manifest(text(false).as_bytes()).unwrap().blob, None);
    }

    #[test]
    fn refuses_anything_else() {
        let t = text(true);
        let cases = [
            t.replace("manifest 1", "manifest 2"),
            t.trim_end_matches('\n').to_string(),
            t.replace("ok 2\nfail 0\n", "fail 0\nok 2\n"),
            t.clone() + "x 1\n",
            t.replace("complete 1", "complete 2"),
            t.replace("ok 2", "ok 02"),
            t.replace("ok 2", "ok +2"),
            t.replace("ok 2", "ok -2"),
            t.replace("ok 2", "ok "),
            t.replace("ok 2", "ok  2"),
            t.replace("version v1", "version v 1"),
            t.replace("version v1", "version v\u{e9}"),
            t.replace("version v1", "version "),
            t.replace("blob 4294967295", "blob 4294967296"),
            t.replace(&format!("json 3 4 5 {SUM}"), &format!("json 3 4 5 {}", SUM.to_uppercase())),
            t.replace(&format!("json 3 4 5 {SUM}"), &format!("json 3 4 5 {}", &SUM[..63])),
            t.replace('\n', "\r\n"),
            t.replace("made 7", &format!("blob 1 {SUM}\nmade 7")),
            t.replace("ok 2", "ok 99999999999999999999"),
            t.replace("ok 2", "ok 2147483649"),
            t.replace("made 7", "made 4611686018427387905"),
            t.replace("json 3 4 5", "json 3 4 4611686018427387905"),
            "x".repeat(MANIFEST_MAX + 1),
            String::new(),
        ];
        for c in cases {
            assert!(parse_manifest(c.as_bytes()).is_none(), "accepted {c:?}");
        }
    }
}
