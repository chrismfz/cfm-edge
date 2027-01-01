//! What CFM's own Lua said of the same requests (`body_cfm.lua`).
use cfm_flow::body::{Asked, Budgets, read};

#[test]
fn as_cfm_lua() {
    let budgets = Budgets { other: 1, form: 2, json: 3, xml: 4, multipart: 5 };
    let (mut n, mut yes) = (0, 0);
    for l in include_bytes!("body_cfm.tsv").split(|&c| c == b'\n').filter(|l| !l.is_empty()) {
        let f: Vec<&[u8]> = l.split(|&c| c == b'\t').collect();
        let length = std::str::from_utf8(f[4]).unwrap().parse().ok();
        let a = Asked { method: f[0], path: f[1], args: f[2], ctype: f[3], length, buffered: f[5] == b"1" };
        assert_eq!(read(&a), f[6] == b"1", "{}", String::from_utf8_lossy(l));
        assert_eq!(budgets.of(f[3]).to_string().as_bytes(), f[7], "{}", String::from_utf8_lossy(l));
        n += 1;
        yes += u32::from(f[6] == b"1");
    }
    assert!(n >= 2500 && yes > n / 4 && yes < n * 3 / 4, "{yes} of {n}");
}
