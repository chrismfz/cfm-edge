//! What `ngx_cfm`'s `cfm_uploads` reads and writes: the daemon's policy file, the name of an upload's file, and the
//! note that goes with one (src/uploads.rs there).

/// How much of a body is looked at for the file's name, which is a label.
pub const LABEL_IN: usize = 32 << 10;
const LABEL_MAX: usize = 128;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Off,
    Scan,
    Inline,
}

impl Mode {
    fn of(s: &str) -> Option<Mode> {
        match s {
            "off" => Some(Mode::Off),
            "scan" => Some(Mode::Scan),
            "inline" => Some(Mode::Inline),
            _ => None,
        }
    }
}

/// The policy for `host`: what to do, the directory, and the largest body the scanner takes. None: not a file to
/// be used.
///
/// ```text
/// cfm-uploads 1
/// dir /var/lib/cfm/nginx/uploads
/// max 104857600
/// all scan
/// host shop.example off
/// end
/// ```
pub fn policy<'a>(text: &'a str, host: &[u8]) -> Option<(Mode, &'a str, u64)> {
    let mut lines = text.strip_suffix("\nend\n")?.split('\n');
    if lines.next()? != "cfm-uploads 1" {
        return None;
    }
    let (mut dir, mut all, mut own, mut max) = (None, None, None, None);
    for l in lines {
        let (what, rest) = l.split_once(' ')?;
        match what {
            "dir" => dir = Some(rest).filter(|d| d.starts_with('/')),
            "max" => max = Some(rest.parse().ok()?),
            "all" => all = Some(Mode::of(rest)?),
            "host" => {
                let (h, mode) = rest.split_once(' ')?;
                let mode = Mode::of(mode)?;
                if h.as_bytes() == host {
                    own = Some(mode);
                }
            }
            _ => return None, // a later daemon's
        }
    }
    Some((own.or(all).filter(|_| all.is_some())?, dir?, max?))
}

const WAIT_MS: u32 = 3000;

/// How many ms a visitor waits for a scan at the most, by the daemon's `cfm_clamav_config.lua` (`text`; empty: it is not there): None, nobody waits. Whatever the
/// operator set (`CLAM_INLINE_TIMEOUT`): a shorter one of ours would let pass what is refused.
pub fn wait(text: &str) -> Option<u32> {
    let of = |name: &str| {
        let v = text.lines().find_map(|l| l.trim().strip_prefix(name)?.trim_start().strip_prefix('='))?;
        Some(v.trim().trim_end_matches(','))
    };
    if of("enabled") == Some("false") {
        return None;
    }
    let most = u64::from(i32::MAX as u32);
    Some(of("inline_timeout_ms").and_then(|v| v.parse::<u64>().ok()).filter(|ms| *ms > 0).map_or(WAIT_MS, |ms| ms.min(most) as u32))
}

/// Where the value of a next `filename =` begins, in any case, as PHP and most others read it.
pub fn after_filename(b: &[u8]) -> Option<usize> {
    const NAME: &[u8] = b"filename";
    let mut at = 0;
    while let Some(i) = b[at..].iter().position(|c| c | 0x20 == b'f') {
        at += i;
        let Some(name) = b.get(at..at + NAME.len()) else { return None };
        if name.eq_ignore_ascii_case(NAME) {
            let rest = &b[at + NAME.len()..];
            let ws = rest.iter().take_while(|c| matches!(c, b' ' | b'\t'..=b'\r')).count();
            if rest.get(ws) == Some(&b'=') {
                return Some(at + NAME.len() + ws + 1);
            }
        }
        at += 1;
    }
    None
}

/// The first name in quotes, for the report.
pub fn label(b: &[u8]) -> &[u8] {
    let mut b = &b[..b.len().min(LABEL_IN)];
    while let Some(i) = after_filename(b) {
        b = &b[i..];
        let v = b.trim_ascii_start();
        if let Some((q, v)) = v.split_first().filter(|(q, _)| matches!(q, b'"' | b'\'')) {
            if let Some(end) = v.iter().position(|c| c == q).filter(|&end| end > 0) {
                return &v[..end.min(LABEL_MAX)];
            }
        }
    }
    &[]
}

pub fn json(o: &mut Vec<u8>, name: &str, v: &[u8]) {
    if v.is_empty() {
        return;
    }
    o.extend_from_slice(if o.is_empty() { b"{\"" } else { b",\"" });
    o.extend_from_slice(name.as_bytes());
    o.extend_from_slice(b"\":\"");
    // bytes that are no UTF-8 go as they are: the daemon's reader takes them
    for &c in v {
        match c {
            b'"' | b'\\' => o.extend_from_slice(&[b'\\', c]),
            0..0x20 => {
                o.extend_from_slice(format!("\\u{c:04x}").as_bytes());
            }
            _ => o.push(c),
        }
    }
    o.push(b'"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_policy() {
        let p = "cfm-uploads 1\ndir /d\nmax 9\nall scan\nhost a.test off\nhost b.test inline\nend\n";
        assert_eq!(policy(p, b"a.test"), Some((Mode::Off, "/d", 9)));
        assert_eq!(policy(p, b"b.test"), Some((Mode::Inline, "/d", 9)));
        assert_eq!(policy(p, b"www.a.test"), Some((Mode::Scan, "/d", 9)));
        assert_eq!(policy("cfm-uploads 1\ndir /d\nmax 9\nall off\nhost a.test scan\nend\n", b"a.test"), Some((Mode::Scan, "/d", 9)));
        for bad in [
            "",
            "end\n",
            "cfm-uploads 2\ndir /d\nmax 9\nall scan\nend\n",
            "cfm-uploads 1\ndir /d\nmax 9\nall scan\n",
            "cfm-uploads 1\ndir /d\nmax 9\nall scan\nend",
            "cfm-uploads 1\ndir /d\nall scan\nend\n",
            "cfm-uploads 1\ndir /d\nmax -1\nall scan\nend\n",
            "cfm-uploads 1\ndir d\nmax 9\nall scan\nend\n",
            "cfm-uploads 1\nmax 9\nall scan\nend\n",
            "cfm-uploads 1\ndir /d\nmax 9\nend\n",
            "cfm-uploads 1\ndir /d\nmax 9\nhost a.test scan\nend\n",
            "cfm-uploads 1\ndir /d\nmax 9\nall maybe\nend\n",
            "cfm-uploads 1\ndir /d\nmax 9\nall scan\nhost a.test\nend\n",
            "cfm-uploads 1\ndir /d\nmax 9\nall scan\nlater x\nend\n",
            "cfm-uploads 1\ndir /d\nmax 9\nall scan\n\nend\n",
        ] {
            assert_eq!(policy(bad, b"a.test"), None, "{bad:?}");
        }
    }

    #[test]
    fn a_file_part() {
        for (b, name) in [
            (&b"name=\"f\"; filename=\"a.php\"\r\n"[..], &b"a.php"[..]),
            (b"FileName \t\r\n= 'b'", b"b"),
            (b"filename=\"\"; FILENAME=\"c\"", b"c"),
            (b"ffilename=\"d\"", b"d"),
            (b"filename=e", b""),
            (b"filename=\"open", b""),
        ] {
            assert!(after_filename(b).is_some());
            assert_eq!(label(b), name);
        }
        for b in [&b""[..], b"f", b"filename", b"filename*=UTF-8''x", b"file name=\"x\"", b"xfilenam"] {
            assert_eq!(after_filename(b), None);
        }
        assert_eq!(label(&[b"filename=\"", &[b'x'; 200][..], b"\""].concat()).len(), LABEL_MAX);
    }

    #[test]
    fn a_note() {
        let mut o = Vec::new();
        json(&mut o, "a", b"\"\\\n\xff");
        json(&mut o, "b", b"");
        json(&mut o, "c", b"x");
        assert_eq!(o, b"{\"a\":\"\\\"\\\\\\u000a\xff\",\"c\":\"x\"");
    }

    #[test]
    fn how_long_a_visitor_waits() {
        // as CFM's WriteClamavLuaConfig writes it
        let of = |on: bool, ms: u64| wait(&format!("-- AUTO-GENERATED by CFM — do not edit\n-- CFM_HOOK_ENABLED={on}\nreturn {{\n  enabled = {on},\n  inline_timeout_ms = {ms},\n}}\n"));
        assert_eq!((of(true, 3000), of(true, 1), of(true, 60_001), of(true, 300_000)), (Some(3000), Some(1), Some(60_001), Some(300_000)));
        assert_eq!((of(false, 5000), of(true, 0), of(true, u64::MAX)), (None, Some(3000), Some(i32::MAX as u32)));
        assert_eq!((wait(""), wait("return {}")), (Some(3000), Some(3000)));
    }
}
