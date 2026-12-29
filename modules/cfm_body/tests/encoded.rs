//! Text in an alphabet with `<`, `?` and `=` in it (ASCII85 in PostScript,
//! uuencode): the short tags stand there by chance, and rule 418 does not block
//! on one alone. A shell behind such a header still counts, and only a file
//! named as one is read so: the first line is the sender's.
mod common;
use cfm_body::magic::{classify, Class};
use cfm_body::Part;
use common::*;

const PS: &[u8] = b"%!PS-Adobe-3.0 EPSF-3.0\n%%BoundingBox: 0 0 600 600\n";
const UU: &[u8] = b"begin 644 logo.gif\n";

fn part(filename: &str, ct: &str, content: &[u8]) -> Part {
    let f = scan(MP, &mp_body(&[("f", Some(filename), Some(ct), content)]));
    f.parts[0].clone()
}

/// The header, `size` random bytes of the alphabet in lines of 75, and `then`.
fn encoded(head: &[u8], from: u8, letters: usize, size: usize, seed: u64, then: &[u8]) -> Vec<u8> {
    let mut r = Rng(seed);
    let mut b = head.to_vec();
    for i in 0..size {
        if i % 75 == 74 {
            b.push(b'\n');
        }
        b.push(from + r.below(letters) as u8);
    }
    b.extend_from_slice(then);
    b
}

#[test]
fn the_classes_by_their_first_line() {
    for (head, class) in [
        (&b"%!PS-Adobe-3.0 EPSF-3.0\n"[..], Class::Ps),
        (b"%!PS\n", Class::Ps),
        (b"%!ps-adobe-2.0", Class::Ps),
        (b"%!TEX program = xelatex\n", Class::Text),
        (b"%PS", Class::Text),
        (b" %!PS", Class::Text),
        // bytes in front of its text: as before
        (b"%!PS\x00\x01", Class::Bin),
        (b"begin 644 a.gif\n", Class::Uu),
        (b"begin 0644 a.gif\n", Class::Uu),
        (b"begin 64 a", Class::Text),
        (b"begin 64444 a", Class::Text),
        (b"begin 689 a", Class::Text),
        (b"begin 644", Class::Text),
        (b"begin the day", Class::Text),
    ] {
        assert_eq!(classify(head), class, "{}", head.escape_ascii());
    }
}

#[test]
fn chance_in_an_encoded_image_is_not_418s() {
    for (head, from, letters, name) in [(PS, b'!', 85, "logo.eps"), (UU, b'!', 64, "logo.uu")] {
        let (mut lone, mut blocks, mut n) = (0, 0, 0);
        for seed in 1..=20 {
            let p = part(
                name,
                "application/postscript",
                &encoded(head, from, letters, 1_000_000, seed, b""),
            );
            assert!(!p.mismatch, "{}", p.token());
            blocks += usize::from(p.rule418());
            lone += usize::from(p.hits.iter().any(|h| h.name() == "php_echo" && h.past));
            n += 1;
        }
        // the mark is still on the line, and it is there in most of them; what is left is
        // `<?php` or `b374k` by chance, or `eval(` or `$_get` next to `<?=`: one such file in 200
        assert!(blocks <= 1, "{name}: {blocks} of {n}");
        assert!(lone * 2 > n, "{name}: {lone} of {n}");
    }
}

#[test]
fn a_shell_behind_the_header_is() {
    for shell in [
        &b"<?=`$_GET[0]`?>"[..],
        b"<?=system($_GET[0])?>",
        b"<?='<pre>'.shell_exec($c)?>",
        b"<?=\"{$_POST[0]}\"?>",
        b"<? system($c);",
        b"<? $f = $_GET[0]; $f($_GET[1]);",
        b"<?php include 'x';",
    ] {
        for (head, from, letters) in [(PS, b'!', 85), (UU, b'!', 64)] {
            let p = part(
                if letters == 85 { "a.eps" } else { "a.uu" },
                "text/plain",
                &encoded(head, from, letters, 40_000, 7, shell),
            );
            assert!(p.rule418(), "{}: {}", shell.escape_ascii(), p.token());
        }
    }
}

/// Text with neither header, any other name, a script's and a field keep the bare form.
#[test]
fn a_lone_short_tag_elsewhere_still_counts() {
    let long = format!("a.php.{}.eps", "x".repeat(250));
    let pad = |head: &[u8], shell: &[u8]| [head, &[b'x'; 40_000], shell].concat();
    for (name, ct, head) in [
        ("a.txt", "text/plain", &b"hello\n"[..]),
        ("a.eps", "application/postscript", b"\n"),
        ("a.txt", "text/plain", PS),
        ("a.txt", "application/postscript", PS),
        ("a", "application/postscript", PS),
        ("a.uu", "text/plain", PS),
        ("a.eps", "text/plain", UU),
        ("a.php", "text/plain", PS),
        ("a.phtml", "text/plain", UU),
        ("a.php.eps", "application/postscript", PS),
        ("a.php2.eps", "application/postscript", PS),
        ("a.phps.eps", "application/postscript", PS),
        ("a.asp.b.EPS", "application/postscript", PS),
        ("a.php;.eps", "application/postscript", PS),
        ("a.php~", "text/plain", PS),
        ("ps", "text/plain", PS),
        (long.as_str(), "text/plain", PS),
        (".htaccess", "text/plain", PS),
        ("a.eps", "application/x-php", PS),
    ] {
        for shell in [&b"<?='x' ?>"[..], b"<? return 1;"] {
            let p = part(name, ct, &pad(head, shell));
            assert_eq!(p.class, Class::Text, "{name}");
            assert!(p.rule418(), "{name}: {}", p.token());
        }
    }
    for (name, head, class) in [
        ("logo.eps", PS, Class::Ps),
        ("php.new.AI", PS, Class::Ps),
        ("a.b.ps", PS, Class::Ps),
        ("a.uue", UU, Class::Uu),
    ] {
        let p = part(name, "application/postscript", &pad(head, b"<?='x' ?>"));
        assert!(p.class == class && !p.rule418(), "{}", p.token());
        let p = part(name, "application/postscript", &pad(head, b"%3c%3f%3d"));
        assert!(p.rule418(), "nine bytes are no chance: {}", p.token());
    }
    // a field, multipart and urlencoded, and a raw body
    let field = mp_body(&[("logo.eps", None, None, PS)]);
    assert_eq!(scan(MP, &field).parts[0].class, Class::Text);
    let ue = b"application/x-www-form-urlencoded";
    assert_eq!(scan(ue, b"f=%25!PS-Adobe-3.0").parts[0].class, Class::Text);
    assert_eq!(scan(b"text/plain", PS).parts[0].class, Class::Text);
}
