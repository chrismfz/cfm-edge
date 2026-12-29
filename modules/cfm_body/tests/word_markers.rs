//! `b374k` is five characters of the base64 alphabet, any case: a file of a few
//! megabytes of base64 (a dump, an export, an SVG with an image in it) holds it
//! by chance, and CFM's rule 418 blocks a file on it. In content it counts only
//! as a word (2026-12-29); a part's names are neither long nor base64.
mod common;
use cfm_body::{Facts, Hit};
use common::*;

const WIN: usize = 32 * 1024;
const UE: &[u8] = b"application/x-www-form-urlencoded";

fn file(content: &[u8]) -> Facts {
    scan(
        MP,
        &mp_body(&[("f", Some("large.txt"), Some("text/plain"), content)]),
    )
}

fn hit(f: &Facts) -> Option<Hit> {
    let h = f.parts[0].hits.iter().find(|h| h.name() == "ws_b374k");
    // the totals say the same
    let all = f.parts.iter().flat_map(|p| &p.hits);
    let count: u32 = (all.filter(|h| h.name() == "ws_b374k").map(|h| h.count)).sum();
    let total = (f.totals.iter()).find(|t| cfm_body::markers::name(t.0) == "ws_b374k");
    assert_eq!(total.map_or(0, |t| t.1), count);
    h.cloned()
}

fn base64(n: usize, rng: &mut Rng) -> Vec<u8> {
    let abc = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    (0..n).map(|_| abc[rng.below(64)]).collect()
}

#[test]
fn a_base64_run_that_holds_the_name_is_no_webshell() {
    let mut rng = Rng(0x374);
    for name in ["b374k", "B374K", "b374K"] {
        for line in [usize::MAX, 76, 64] {
            // the name wherever it can stand in a line, the edges included
            for at in 0..80 {
                let mut c = base64(WIN + 4000, &mut rng);
                c[WIN + 800 + at..][..5].copy_from_slice(name.as_bytes());
                let c = c.chunks(line).collect::<Vec<_>>().join(&b"\r\n"[..]);
                let f = file(&c);
                assert!(!f.parts[0].rule418() && !f.past, "{at}: {}", f.summary());
                assert_eq!(hit(&f), None);
            }
        }
    }
}

#[test]
fn every_base64_character_beside_the_name_and_no_other() {
    for b in 0..=255u8 {
        let in_run = b.is_ascii_alphanumeric() || b"+/_-".contains(&b);
        for c in [
            [&[b][..], b"b374k "].concat(),
            [b" b374k", &[b][..]].concat(),
        ] {
            // behind some text, so that the byte changes nothing of the class
            let c = [&b"some text "[..], &c, b" more"].concat();
            assert_eq!(hit(&file(&c)).is_none(), in_run, "{b:#04x}");
        }
    }
}

#[test]
fn the_name_as_a_word_past_the_window_is_rule_418s() {
    for word in [
        "/* b374k shell */",
        "'b374k'",
        "b374k 2.8",
        "<title>B374K</title>",
        "b374k",
    ] {
        let c = [&vec![b'.'; WIN + 100][..], word.as_bytes()].concat();
        let f = file(&c);
        assert!(f.parts[0].rule418(), "{word}: {}", f.summary());
        assert!(
            f.summary().contains("!ws_b374k+past_ws_b374k"),
            "{}",
            f.summary()
        );
    }
}

#[test]
fn a_word_at_either_end_of_the_content() {
    // in a file, short (its class is known when it ends) and long
    for pad in [0, 600] {
        let pad = vec![b' '; pad];
        let (first, last) = ([b"b374k", &pad[..]].concat(), [&pad[..], b"b374k"].concat());
        assert_eq!(hit(&file(&first)).unwrap().first_end, 5);
        assert_eq!(hit(&file(&last)).unwrap().first_end, pad.len() as u64 + 5);
    }
    // in a pair, and in the pairs past `max_parts`, which are not all listed
    assert_eq!(hit(&scan(UE, b"a=b374k&b=1")).unwrap().raw_end, 7);
    let many = [&b"a=1&".repeat(300)[..], b"a=b374k&a=xb374k&a=b374kx"].concat();
    let f = scan(UE, &many);
    let named: Vec<_> = f.parts.iter().filter(|p| !p.hits.is_empty()).collect();
    assert_eq!((named.len(), f.unkept_evidence), (1, 0), "{}", f.summary());
    // a raw body
    assert_eq!(hit(&scan(b"text/plain", b"b374k")).unwrap().count, 1);
}

#[test]
fn it_stands_where_the_name_ends_whatever_the_chunks() {
    // the byte that shows it is a word may come later: past the window, in the
    // next chunk, as an escape
    let ue =
        |n: usize, after: &str| format!("a={}%20B374k{after}", "x".repeat(n - 10)).into_bytes();
    for (n, past) in [(WIN, false), (WIN + 1, true)] {
        for after in ["", "%20tail", "+tail", "&b=1"] {
            let body = ue(n, after);
            let whole = scan(UE, &body);
            let h = hit(&whole).unwrap();
            assert_eq!((h.raw_end, h.first_end), (n as u64, n as u64 - 4));
            assert_eq!((h.past, whole.past, h.count), (past, past, 1), "{n}{after}");
            for cut in n - 8..=body.len() {
                let (x, y) = body.split_at(cut);
                assert_eq!(scan_chunks(UE, &[x, y]), whole, "{n}{after} cut at {cut}");
            }
        }
        assert_eq!(hit(&scan(UE, &ue(n, "%2Btail"))), None);
    }
    let body = mp_body(&[
        ("f", Some("a.txt"), None, b"b374k,b374kb374k b374k"),
        ("g", None, None, b"-b374k"),
        ("h", None, None, b"b374k"),
    ]);
    let whole = scan(MP, &body);
    assert_eq!(hit(&whole).unwrap().count, 2);
    assert!(whole.parts[1].hits.is_empty() && whole.parts[2].hits.len() == 1);
    let bytes: Vec<&[u8]> = body.chunks(1).collect();
    assert_eq!(scan_chunks(MP, &bytes), whole);
}

#[test]
fn a_parts_names_count_it_anywhere() {
    for name in ["b374k.php", "b374k-2.8.php", "my_b374k_shell.php"] {
        let f = scan(MP, &mp_body(&[("f", Some(name), None, b"x")]));
        let n: Vec<_> = f.parts[0]
            .name_hits
            .iter()
            .map(|h| (h.name(), h.count))
            .collect();
        assert_eq!(n, [("ws_b374k", 1)], "{name}");
    }
}

#[test]
fn behind_the_bodys_delimiter_inside_an_archive() {
    // an archive is scanned from there on: the byte before the name counts too
    for (tail, word) in [("b374k ", false), (" b374k ", true), ("\nb374k", true)] {
        let c = [
            b"PK\x03\x04",
            &[b'.'; 700][..],
            b"------WebKitFormBoundaryX7",
            tail.as_bytes(),
        ];
        let body = mp_body(&[("f", Some("a.zip"), None, &c.concat())]);
        let whole = scan(MP, &body);
        assert_eq!(hit(&whole).is_some(), word, "{tail:?}: {}", whole.summary());
        let bytes: Vec<&[u8]> = body.chunks(1).collect();
        assert_eq!(scan_chunks(MP, &bytes), whole);
    }
}
