//! dump.manifest as the daemon's directory could hold it: parse_manifest
//! never panics, and whatever it accepts is exactly the canonical text of
//! what it read (one spelling per manifest: no leading zero, no case, no
//! extra space or line), so the daemon's writer and this reader cannot
//! disagree on a field silently.
#![no_main]
use cfm_certs::parse_manifest;
use libfuzzer_sys::fuzz_target;

fn hex(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fuzz_target!(|data: &[u8]| {
    let Some(m) = parse_manifest(data) else {
        return;
    };
    let mut s = format!(
        "cfm-certs-manifest 1\nversion {}\ncomplete {}\nok {}\nfail {}\njson {} {} {} {}\n",
        String::from_utf8_lossy(&m.version),
        u8::from(m.complete),
        m.ok,
        m.fail,
        m.json_dev,
        m.json_ino,
        m.json_size,
        hex(&m.json_sha256)
    );
    if let Some((size, sum)) = m.blob {
        s += &format!("blob {size} {}\n", hex(&sum));
    }
    s += &format!("made {}\n", m.made);
    assert_eq!(s.as_bytes(), data, "accepted a non-canonical manifest");
});
