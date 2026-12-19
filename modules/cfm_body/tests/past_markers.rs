//! Which markers ended past the window, per part (`+past_<marker>`, `pm=1`,
//! 2026-12-20): CFM's rule 418 blocks PHP the Lua rules cannot read, and the
//! body-wide `past=1` alone said nothing about WHICH marker (independent
//! review of the 418 promotion: an article whose `<?php` sits in its first
//! 32 KB counted as soon as any later marker ended past it).
mod common;
use common::*;

const WIN: usize = 32 * 1024;
const UE: &[u8] = b"application/x-www-form-urlencoded";

fn tok<'a>(line: &'a str, prefix: &str) -> &'a str {
    line.split(' ')
        .find(|t| t.starts_with(prefix))
        .unwrap_or_else(|| panic!("no {prefix} in {line}"))
}

fn marks(t: &str) -> Vec<&str> {
    t.split_once('!')
        .map(|(_, m)| m.split('+').collect())
        .unwrap_or_default()
}

#[test]
fn an_early_tag_and_a_later_call_mark_only_the_call() {
    // `<?php` in the first 32 KB (the Lua rules read it), `system(` past it
    let body = format!("x=<?php+echo+1;+{}+system(1);", "a".repeat(WIN + 100));
    let f = scan(UE, body.as_bytes());
    let line = f.summary();
    assert!(line.contains(" past=1 pm=1 "), "{line}");
    let m = marks(tok(&line, "f:x:"));
    assert!(m.contains(&"php_tag") && m.contains(&"system"), "{line}");
    assert!(m.contains(&"past_system"), "{line}");
    assert!(
        !m.contains(&"past_php_tag"),
        "the early tag is not past: {line}"
    );
}

#[test]
fn a_tag_past_the_window_is_marked() {
    let body = format!("pad={}&x=<?php+system($_GET[c]);", "a".repeat(WIN + 10));
    let line = scan(UE, body.as_bytes()).summary();
    let m = marks(tok(&line, "f:x:"));
    for want in ["php_tag", "past_php_tag", "past_system", "past_sg_get"] {
        assert!(m.contains(&want), "{want}: {line}");
    }
}

#[test]
fn any_occurrence_past_the_window_marks_the_marker() {
    // the first <?php early, a second one past 32 KB
    let body = format!("x=<?php+{}+<?php+echo+1;", "a".repeat(WIN + 10));
    let line = scan(UE, body.as_bytes()).summary();
    let m = marks(tok(&line, "f:x:"));
    assert!(m.contains(&"past_php_tag"), "{line}");
}

#[test]
fn a_part_past_the_window_in_a_multipart_file() {
    let pad = vec![b'a'; WIN + 10];
    let body = mp_body(&[
        ("pad", None, None, &pad),
        (
            "up",
            Some("a.txt"),
            Some("text/plain"),
            b"<?php system($_GET['c']); ?>",
        ),
    ]);
    let line = scan(MP, &body).summary();
    assert!(line.contains(" past=1 pm=1 "), "{line}");
    let m = marks(tok(&line, "F:up:"));
    assert!(
        m.contains(&"php_tag") && m.contains(&"past_php_tag"),
        "{line}"
    );
}

#[test]
fn a_body_within_the_window_marks_nothing() {
    let line = scan(UE, b"x=<?php+system($_GET[c]);").summary();
    assert!(line.contains(" past=0 ") && !line.contains("pm="), "{line}");
    assert!(!line.contains("past_"), "{line}");
}

#[test]
fn past_entries_follow_every_marker() {
    // an older reader takes `past_*` for unknown markers: they come after
    // every real one, so a reader that stops early still has them all
    let body = format!("pad={}&x=<?php+eval($_POST[1]);", "a".repeat(WIN + 10));
    let line = scan(UE, body.as_bytes()).summary();
    let m = marks(tok(&line, "f:x:"));
    let first_past = m.iter().position(|n| n.starts_with("past_")).unwrap();
    assert!(
        m[first_past..].iter().all(|n| n.starts_with("past_")),
        "{line}"
    );
    for n in &m[first_past..] {
        assert!(
            m[..first_past].contains(&&n["past_".len()..]),
            "{n} names a listed marker: {line}"
        );
    }
}

#[test]
fn a_compact_token_keeps_at_most_three_past_entries() {
    let pad = vec![b'a'; WIN + 10];
    let shell = b"GIF89a <?php eval( assert( gzinflate( str_rot13( shell_exec( passthru( system( proc_open( $_GET['c'] $_POST['d'] ?>";
    let body = mp_body(&[
        ("pad", None, None, &pad),
        ("up", Some("x.gif"), Some("image/gif"), shell),
    ]);
    let f = scan(MP, &body);
    let p = f.parts.iter().find(|p| p.file).expect("the file part");
    let t = p.token_compact();
    let m = marks(&t);
    let pasts = m.iter().filter(|n| n.starts_with("past_")).count();
    assert!(pasts >= 1 && pasts <= 3, "{t}");
    assert_eq!(
        m.iter().filter(|n| !n.starts_with("past_")).count().min(8),
        m.len() - pasts,
        "{t}"
    );
    for n in m.iter().filter(|n| n.starts_with("past_")) {
        assert!(
            m.contains(&&n["past_".len()..]),
            "{n} names a kept marker: {t}"
        );
    }
}
