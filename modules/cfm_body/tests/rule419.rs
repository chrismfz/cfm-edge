//! cfm_body::rule419 against the shared fixture (tests/fixtures/rule419.txt),
//! which the WAF engine's rule 419 runs too (cfm_waf/tests/upload_cfm.rs): the part a long body's summary keeps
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

/// Rule 418's block, against the fixture that cfm_waf's rule runs too.
#[test]
fn rule418_matches_the_fixture() {
    let mut n = 0;
    for line in include_str!("fixtures/rule418.txt").lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        assert!(f.len() == 3 && matches!(f[2], "0" | "1"), "{line}");
        let hits: Vec<&str> = f[1].split(',').collect();
        assert_eq!(cfm_body::rule418(f[0], &hits), f[2] == "1", "{line}");
        n += 1;
    }
    assert!(n >= 640, "the whole fixture was read ({n} rows)");
}
