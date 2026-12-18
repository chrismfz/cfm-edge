//! cfm_body::rule419 against the shared fixture (tests/fixtures/rule419.txt),
//! which CFM's Lua rule 419 runs too: the part a long body's summary keeps
//! first must be the one rule 419 blocks on.

#[test]
fn rule419_matches_the_fixture() {
    let src = include_str!("fixtures/rule419.txt");
    let mut n = 0;
    for (i, line) in src.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        // mm and expect are 0 or 1: a row whose columns ran together
        // (`htaccess1`) shifts every field and must fail, not pass by chance
        assert!(
            f.len() >= 5 && matches!(f[2], "0" | "1") && matches!(f[4], "0" | "1"),
            "line {}: {line}",
            i + 1
        );
        let ext = (f[1] != "-").then_some(f[1]);
        let mm = f[2] == "1";
        let hits: Vec<&str> = if f[3] == "-" {
            vec![]
        } else {
            f[3].split(',').collect()
        };
        let want = f[4] == "1";
        assert_eq!(
            cfm_body::rule419(f[0], ext, mm, &hits),
            want,
            "line {}: {line}",
            i + 1
        );
        n += 1;
    }
    assert!(n >= 110, "the whole fixture was read ({n} rows)");
}
