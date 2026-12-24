mod common;
use cfm_body::magic::Class;
use cfm_body::{boundary_of, php_key, Encoding};
use common::*;

fn hit_names(p: &cfm_body::Part) -> Vec<&'static str> {
    p.hits.iter().map(|h| h.name()).collect()
}

#[test]
fn multipart_file_and_field() {
    let body = mp_body(&[
        ("title", None, None, b"hello"),
        (
            "upload",
            Some("C:\\x\\shell.PHP"),
            Some("image/jpeg"),
            b"<?php system($_GET[1]); ?>",
        ),
    ]);
    let f = scan(MP, &body);
    assert_eq!(f.enc, Encoding::Multipart);
    assert_eq!(f.n_parts, 2);
    assert!(f.closed);
    let a = &f.parts[0];
    assert!(!a.file);
    assert_eq!(a.name, b"title");
    assert_eq!(a.size, 5);
    assert_eq!(a.class, Class::Text);
    let b = &f.parts[1];
    assert!(b.file);
    assert_eq!(b.filename.as_deref(), Some(&b"shell.PHP"[..]));
    assert_eq!(b.ext.as_deref(), Some("php"));
    assert_eq!(b.ct.as_deref(), Some("image/jpeg"));
    assert_eq!(b.class, Class::Php);
    assert_eq!(b.size, 26, "the CRLF before the delimiter is not content");
    assert!(b.mismatch, "declared image/jpeg, bytes are php");
    assert!(b.scanned && b.clamav);
    assert_eq!(hit_names(b), vec!["php_tag", "system", "sg_get"]);
    assert!(!b.open);
    assert_eq!(
        &body[b.raw_start as usize..b.raw_start as usize + 5],
        b"<?php"
    );
}

#[test]
fn marker_past_the_window() {
    let mut pad = vec![b'a'; 40000];
    pad.extend_from_slice(b"eval(base64_decode('x'))");
    let body = mp_body(&[("f", Some("a.txt"), Some("text/plain"), &pad)]);
    let f = scan(MP, &body);
    let p = &f.parts[0];
    assert!(f.past);
    assert_eq!(hit_names(p), vec!["eval", "b64_decode"]);
    assert!(p.hits[0].raw_end > 32768);
    assert_eq!(p.hits[0].first_end, 40005);
}

#[test]
fn images_are_scanned_too() {
    // an image magic in front of PHP is a polyglot: scanned, the class reported
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend_from_slice(b"junk<?php system($_GET[1]);");
    let body = mp_body(&[("img", Some("a.png"), Some("image/png"), &png)]);
    let f = scan(MP, &body);
    let p = &f.parts[0];
    assert_eq!(p.class, Class::Png);
    assert!(p.scanned && !p.mismatch);
    assert_eq!(hit_names(p), vec!["php_tag", "system", "sg_get"]);
}

#[test]
fn weak_marker_is_not_counted_in_a_binary_format() {
    // `<?=` is three bytes: in compressed data it occurs by chance (every
    // php_echo hit in an image, a PDF or a zip on 2026-12-15 was one)
    for (name, ct, head) in [
        ("a.png", "image/png", &b"\x89PNG\r\n\x1a\n"[..]),
        ("a.jpg", "image/jpeg", &b"\xff\xd8\xff\xe0"[..]),
        ("a.pdf", "application/pdf", &b"%PDF-1.7\n"[..]),
        ("a.mp3", "audio/mpeg", &b"ID3\x04\x00"[..]),
    ] {
        let mut b = head.to_vec();
        b.extend_from_slice(b"\x9c<?=\x01\x02");
        let body = mp_body(&[("f", Some(name), Some(ct), &b)]);
        let p = &scan(MP, &body).parts[0];
        assert!(p.scanned, "{name}: still scanned");
        assert!(
            p.hits.is_empty(),
            "{name}: php_echo not counted, got {:?}",
            hit_names(p)
        );
    }
    // ... but in text it is
    let body = mp_body(&[("f", Some("a.txt"), Some("text/plain"), b"x <?= $a ?>")]);
    assert_eq!(hit_names(&scan(MP, &body).parts[0]), vec!["php_echo"]);
    // ... and in an unknown binary (no magic) too
    let body = mp_body(&[("f", Some("a.dat"), None, b"\x00\x01<?= $a ?>")]);
    let p = &scan(MP, &body).parts[0];
    assert_eq!(p.class, Class::Bin);
    assert_eq!(hit_names(p), vec!["php_echo"]);
}

#[test]
fn php_echo_in_a_binary_format_counts_when_php_follows() {
    // the magic-prefixed polyglot: PNG header, then a short tag running a
    // backtick command (no strong marker at all)
    let png = b"\x89PNG\r\n\x1a\n";
    for (tail, want) in [
        (&b"<?=`$_GET[0]`?>"[..], true),
        (b"<?= $x ?>", true),
        (b"<?=\t\r\n$x", true),
        (b"<?=phpinfo()?>", true),
        (b"<?= passthru ($c)", true),
        (b"<?=@`id`?>", true),
        (b"<?=(`id`)?>", true),
        (b"<?= @ $x", true),
        (b"<?=\\system('id')", true),
        (b"<?=\\A\\b('id')", true),
        (b"<?=@\x9c", false),
        (b"<?=\x9c\x01", false),
        (b"<?=abc;", false),
        (b"<?=1+1", false),
    ] {
        let mut b = png.to_vec();
        b.extend_from_slice(tail);
        let body = mp_body(&[("f", Some("a.png"), Some("image/png"), &b)]);
        let p = &scan(MP, &body).parts[0];
        let names = hit_names(p);
        assert_eq!(names.contains(&"php_echo"), want, "{tail:?}: {names:?}");
        assert!(
            names.iter().filter(|n| **n == "php_echo").count() <= 1,
            "{tail:?} counted once: {names:?}"
        );
    }
    // forty bytes of spaces after `<?=` end the wait
    let mut b = png.to_vec();
    b.extend_from_slice(b"<?=");
    b.extend_from_slice(&[b' '; 41]);
    b.extend_from_slice(b"$x");
    let body = mp_body(&[("f", Some("a.png"), Some("image/png"), &b)]);
    assert!(scan(MP, &body).parts[0].hits.is_empty());
    // verified across chunk boundaries, byte by byte
    let mut b = png.to_vec();
    b.extend_from_slice(b"<?= `id`");
    let body = mp_body(&[("f", Some("a.png"), Some("image/png"), &b)]);
    let chunks: Vec<&[u8]> = body.chunks(1).collect();
    let f = scan_chunks(MP, &chunks);
    assert_eq!(hit_names(&f.parts[0]), vec!["php_echo"]);
    // in text, one php_echo per `<?=`, verified or not
    let body = mp_body(&[("f", Some("a.txt"), None, b"<?= $a ?> <?=1?>")]);
    let p = &scan(MP, &body).parts[0];
    assert_eq!(hit_names(p), vec!["php_echo"]);
    assert_eq!(p.hits[0].count, 2);
    assert_eq!(
        cfm_body::markers::name(cfm_body::markers::PHP_ECHO),
        "php_echo"
    );
}

#[test]
fn script_names_inside_the_name_and_php_ini() {
    let mut jpg = b"\xff\xd8\xff\xe0\x00\x10JFIF".to_vec();
    jpg.extend_from_slice(b"\x00<?=\x9c");
    // shell.php.jpg: Apache runs it as PHP under an AddHandler mapping
    for name in [
        "shell.php.jpg",
        "SHELL.PHTML.png",
        "x.php5.gif",
        "logo.pl.png",
        "x.CGI.jpg",
        "a.shtml.gif",
        "backup.inc.jpg",
    ] {
        let body = mp_body(&[("f", Some(name), Some("image/jpeg"), &jpg)]);
        let p = &scan(MP, &body).parts[0];
        assert!(p.scanned && p.clamav, "{name}");
        assert_eq!(hit_names(p), vec!["php_echo"], "{name}: bare <?= counts");
    }
    // ordinary dotted names are not
    for name in ["my.photo.jpg", "a..jpg", "x.plx.jpg", "p.include.jpg"] {
        let body = mp_body(&[("f", Some(name), Some("image/jpeg"), &jpg)]);
        let p = &scan(MP, &body).parts[0];
        assert!(!p.clamav && p.hits.is_empty(), "{name}");
    }
    // PHP's per-directory ini
    for name in [".user.ini", "PHP.INI"] {
        let body = mp_body(&[("f", Some(name), None, b"auto_prepend_file=x.jpg")]);
        let p = &scan(MP, &body).parts[0];
        assert!(p.scanned && p.clamav, "{name}");
    }
    let body = mp_body(&[("f", Some("settings.ini"), None, b"a=1")]);
    assert!(!scan(MP, &body).parts[0].clamav);
}

#[test]
fn script_name_outranks_the_magic() {
    // a JPEG under a .php name (the 2026-12-15 restore-plugin upload on
    // mars): mismatch, scanned, ClamAV, and the weak marker counts again
    let mut jpg = b"\xff\xd8\xff\xe0\x00\x10JFIF".to_vec();
    jpg.extend_from_slice(b"\x00<?=`$_GET[0]`;");
    for (name, ct) in [
        ("shell.php", "application/octet-stream"),
        ("shell.phtml", "image/jpeg"),
        ("shell.PHP5", "image/jpeg"),
        ("a.jpg", "application/x-php"),
    ] {
        let body = mp_body(&[("upload_file", Some(name), Some(ct), &jpg)]);
        let p = &scan(MP, &body).parts[0];
        assert_eq!(p.class, Class::Jpeg, "{name}");
        assert!(p.scanned && p.clamav, "{name}: scanned and sent to ClamAV");
        assert_eq!(hit_names(p), vec!["php_echo", "sg_get"], "{name}");
    }
    // the name decides the mismatch first: .php promises a script, the bytes are an image
    let body = mp_body(&[("f", Some("shell.php"), Some("image/jpeg"), &jpg)]);
    assert!(scan(MP, &body).parts[0].mismatch);
    // PHP source under a .php name is no mismatch, still ClamAV
    let body = mp_body(&[("f", Some("plugin.php"), None, b"<?php echo 1;")]);
    let p = &scan(MP, &body).parts[0];
    assert_eq!(p.class, Class::Php);
    assert!(!p.mismatch && p.clamav);
    for ct in [
        "application/octet-stream",
        "application/x-php",
        "text/plain",
    ] {
        let body = mp_body(&[("f", Some("plugin.php"), Some(ct), b"<?php echo 1;")]);
        assert!(!scan(MP, &body).parts[0].mismatch, "{ct}");
    }
    // ... but sent as an image, the declared type is the disguise: mismatch
    let body = mp_body(&[("f", Some("plugin.php"), Some("image/png"), b"<?php echo 1;")]);
    assert!(scan(MP, &body).parts[0].mismatch);
    // and a .htaccess, text, likewise
    let body = mp_body(&[(
        "f",
        Some(".htaccess"),
        None,
        b"AddType application/x-httpd-php .jpg",
    )]);
    let p = &scan(MP, &body).parts[0];
    assert_eq!(p.ext.as_deref(), Some("htaccess"));
    assert!(!p.mismatch && p.clamav && p.scanned);
    // a binary blob named .php is a mismatch
    let body = mp_body(&[("f", Some("x.php"), None, b"\x00\x01\x02\x03")]);
    assert!(scan(MP, &body).parts[0].mismatch);
}

#[test]
fn raw_mpeg_audio_without_id3_is_mp3() {
    // MPEG-1 Layer III, 128 kbit/s, 44.1 kHz: FF FB 90 64 (the orion upload
    // that read as bin and raised a false ~mm on 2026-12-15)
    let body = mp_body(&[(
        "t",
        Some("a.mp3"),
        Some("audio/mpeg"),
        b"\xff\xfb\x90\x64\x00\x00rest",
    )]);
    let p = &scan(MP, &body).parts[0];
    assert_eq!(p.class, Class::Mp3);
    assert!(!p.mismatch);
    // the reserved values are not a frame: version 01, layer 00, bitrate 1111, rate 11
    for h in [
        &b"\xff\xeb\x90\x64"[..],
        b"\xff\xf9\x90\x64",
        b"\xff\xfb\xf0\x64",
        b"\xff\xfb\x9c\x64",
        // Layer I is what a UTF-16LE byte-order mark looks like: text, not mp3
        b"\xff\xfe\x61\x62",
        b"\xff\xff\x61\x62",
    ] {
        let mut b = h.to_vec();
        b.extend_from_slice(b"\x00\x01");
        let body = mp_body(&[("t", Some("a.bin"), None, &b)]);
        assert_eq!(scan(MP, &body).parts[0].class, Class::Bin, "{h:02x?}");
    }
}

#[test]
fn compressed_archives_are_not_scanned() {
    let body = mp_body(&[("f", Some("a.zip"), None, b"PK\x03\x04<?php")]);
    let p = &scan(MP, &body).parts[0];
    assert!(!p.scanned && p.hits.is_empty() && p.clamav);
}

#[test]
fn zip_named_jpg_is_mismatch_and_clamav() {
    let body = mp_body(&[("f", Some("a.jpg"), None, b"PK\x03\x04rest")]);
    let p = &scan(MP, &body).parts[0];
    assert_eq!(p.class, Class::Zip);
    assert!(p.mismatch && p.clamav);
}

#[test]
fn empty_file_is_not_mismatch() {
    let body = mp_body(&[("f", Some("a.jpg"), Some("image/jpeg"), b"")]);
    let p = &scan(MP, &body).parts[0];
    assert_eq!(p.size, 0);
    assert!(!p.mismatch);
}

#[test]
fn lf_only_line_ends() {
    let body = b"--b\nContent-Disposition: form-data; name=\"a\"\n\nxy\n--b\nContent-Disposition: form-data; name=\"c\"\n\nz\n--b--\n";
    let f = scan(b"multipart/form-data; boundary=b", body);
    assert_eq!(f.n_parts, 2);
    assert_eq!(f.parts[0].size, 2);
    assert_eq!(f.parts[1].size, 1);
    assert!(f.closed);
}

#[test]
fn preamble_and_near_delimiters_are_content() {
    // a preamble line, a "\n--bX" inside content (prefix match ends the part,
    // as PHP), and "\n-" / "\n--" that are not delimiters
    let body =
        b"junk\r\n--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\n-y\n--\r\nz\r\n--b--";
    let f = scan(b"multipart/form-data; boundary=b", body);
    assert_eq!(f.n_parts, 1);
    assert_eq!(f.parts[0].size, b"x\n-y\n--\r\nz".len() as u64);
    assert!(f.closed);
}

#[test]
fn missing_closing_delimiter_leaves_the_part_open() {
    // PHP ends the content at the trailing start of a delimiter ("\r\n--")
    let body = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nabc\r\n--";
    let f = scan(b"multipart/form-data; boundary=b", body);
    assert!(f.parts[0].open);
    assert_eq!(f.parts[0].size, 3);
    assert!(!f.closed);
}

#[test]
fn header_continuation_and_params() {
    let body = b"--b\r\nContent-Disposition: form-data;\r\n name=\"a.b c\"; filename='../../x.phtml'\r\nContent-Type: Application/Octet-Stream; x=y\r\n\r\nq\r\n--b--";
    let f = scan(b"multipart/form-data; boundary=b", body);
    let p = &f.parts[0];
    assert!(p.file);
    assert_eq!(p.name, b"a.b c");
    assert_eq!(p.php_key.as_deref(), Some(&b"a_b_c"[..]));
    assert_eq!(p.filename.as_deref(), Some(&b"x.phtml"[..]));
    assert_eq!(p.ext.as_deref(), Some("phtml"));
    assert_eq!(p.ct.as_deref(), Some("application/octet-stream"));
}

#[test]
fn star_filename_is_not_a_file() {
    let body = b"--b\r\nContent-Disposition: form-data; name=\"a\"; filename*=UTF-8''x.php\r\n\r\nq\r\n--b--";
    let p = &scan(b"multipart/form-data; boundary=b", body).parts[0];
    assert!(!p.file);
}

#[test]
fn no_boundary_is_one_raw_part() {
    let f = scan(b"multipart/form-data", b"--x\r\n\r\n<?php");
    assert!(f.no_boundary);
    assert_eq!(f.n_parts, 1);
    assert_eq!(hit_names(&f.parts[0]), vec!["php_tag"]);
}

#[test]
fn boundary_parsing() {
    assert_eq!(
        boundary_of(b"multipart/form-data; boundary=abc").unwrap(),
        b"abc"
    );
    assert_eq!(
        boundary_of(b"multipart/form-data; BOUNDARY=\"a;b\"; x=1").unwrap(),
        b"a;b"
    );
    assert_eq!(
        boundary_of(b"multipart/form-data; boundary=abc, x").unwrap(),
        b"abc"
    );
    // PHP: the case-sensitive "boundary" first; an empty one is "--"
    assert_eq!(
        boundary_of(b"multipart/form-data; BOUNDARY=fake; boundary=real").unwrap(),
        b"real"
    );
    assert_eq!(boundary_of(b"multipart/form-data; boundary=").unwrap(), b"");
    assert!(boundary_of(b"multipart/form-data; boundary=\"open").is_none());
    assert!(boundary_of(b"multipart/form-data").is_none());
}

#[test]
fn urlencoded_decodes_markers_split_by_escapes() {
    let body = b"a=1&code=%3C%3Fph%70+sys%74em(1)&x&=nameless&p%5B%5D=%zz%4";
    let f = scan(b"application/x-www-form-urlencoded; charset=UTF-8", body);
    assert_eq!(f.enc, Encoding::Urlencoded);
    assert_eq!(f.n_parts, 5);
    let code = &f.parts[1];
    assert_eq!(code.name, b"code");
    assert_eq!(code.size, b"<?php system(1)".len() as u64);
    assert_eq!(hit_names(code), vec!["php_tag", "system"]);
    assert_eq!(f.parts[2].name, b"x");
    assert_eq!(f.parts[2].size, 0);
    assert_eq!(f.parts[3].php_key, None);
    let p = &f.parts[4];
    assert_eq!(p.name, b"p[]");
    assert_eq!(p.php_key.as_deref(), Some(&b"p"[..]));
    assert_eq!(p.size, b"%zz%4".len() as u64);
}

#[test]
fn raw_json_body() {
    let f = scan(b"application/json", br#"{"a":"\u003c?php eval($x)"}"#);
    assert_eq!(f.enc, Encoding::Raw);
    assert_eq!(hit_names(&f.parts[0]), vec!["php_tag_json", "eval"]);
}

#[test]
fn php_object_markers() {
    let f = scan(
        b"text/plain",
        br#"x O:8:"stdClass" C:12:"ArrayObject" o:x:"no""#,
    );
    assert_eq!(hit_names(&f.parts[0]), vec!["php_obj", "php_cobj"]);
}

#[test]
fn php_key_mangling() {
    assert_eq!(php_key(b"  a.b c[x]").unwrap(), b"a_b_c");
    assert_eq!(php_key(b"a[b").unwrap(), b"a_b");
    assert_eq!(php_key(b"a\0b").unwrap(), b"a");
    assert_eq!(php_key(b"[x]"), None);
    assert_eq!(php_key(b"   "), None);
}

#[test]
fn part_cap_counts_the_rest() {
    let mut body = Vec::new();
    for i in 0..300 {
        body.extend_from_slice(format!("f{i}=1&").as_bytes());
    }
    body.extend_from_slice(b"last=<?php");
    let f = scan(b"application/x-www-form-urlencoded", &body);
    assert_eq!(f.n_parts, 301);
    // the plain fields past the cap are counted only; the one with evidence
    // is kept past it (Limits::max_evidence_parts, summary_budget.rs)
    assert_eq!(f.parts.len(), 257);
    assert_eq!(f.parts[256].name, b"last");
    assert_eq!(f.unkept_evidence, 0);
    assert!(f
        .totals
        .iter()
        .any(|&(id, n)| cfm_body::markers::name(id) == "php_tag" && n == 1));
}

#[test]
fn summary_line() {
    let body = mp_body(&[("upload", Some("x.jpg"), Some("image/jpeg"), b"<?php")]);
    let s = scan(MP, &body).summary();
    assert!(s.starts_with("enc=mp "), "{s}");
    assert!(
        s.contains("F:upload:.jpg:image/jpeg:php:5~mm~av!php_tag"),
        "{s}"
    );
}

// ── PHP 8.3 rfc1867 quirks the differential test found ─────────────────────

const B: &[u8] = b"multipart/form-data; boundary=b";

#[test]
fn a_part_starts_only_at_an_exact_delimiter_line() {
    // "\n--bXYZ" ends x's content (prefix), but "--bXYZ" and "--b--" do not
    // start a part: PHP skips lines until one equals "--b"
    let body = b"--b\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\n1\r\n--bXYZ\r\nContent-Disposition: form-data; name=\"y\"\r\n\r\n2\r\n--b--\r\nContent-Disposition: form-data; name=\"after\"\r\n\r\n3\r\n--b\r\nContent-Disposition: form-data; name=\"z\"\r\n\r\n4\r\n--b--";
    let f = scan(B, body);
    let names: Vec<&[u8]> = f.parts.iter().map(|p| &p.name[..]).collect();
    assert_eq!(names, vec![&b"x"[..], b"z"]);
    assert!(f.closed);
}

#[test]
fn nameless_disposition_is_garbled_and_php_stops() {
    let body = b"--b\r\nContent-Disposition: form-data; nme=\"a\"\r\n\r\n<?php\r\n--b\r\nContent-Disposition: form-data; name=\"z\"\r\n\r\n1\r\n--b--";
    let f = scan(B, body);
    assert!(f.garbled);
    assert_eq!(f.parts.len(), 1);
    assert_eq!(f.parts[0].php_key, None);
    assert_eq!(hit_names(&f.parts[0]), vec!["php_tag"]);
}

#[test]
fn no_disposition_is_skipped() {
    let body = b"--b\r\nContent-Type: text/plain\r\n\r\n<?php\r\n--b\r\nContent-Disposition: form-data; name=\"z\"\r\n\r\n1\r\n--b--";
    let f = scan(B, body);
    assert_eq!(f.skipped, 1);
    assert_eq!(f.parts.len(), 1);
    assert_eq!(f.parts[0].name, b"z");
}

#[test]
fn a_bad_bracket_file_skips_every_later_file() {
    let body = b"--b\r\nContent-Disposition: form-data; name=\"u]\"; filename=\"a.php\"\r\n\r\nx\r\n--b\r\nContent-Disposition: form-data; name=\"ok\"; filename=\"b.txt\"\r\n\r\ny\r\n--b\r\nContent-Disposition: form-data; name=\"field\"\r\n\r\nz\r\n--b--";
    let f = scan(B, body);
    let keys: Vec<Option<&[u8]>> = f.parts.iter().map(|p| p.php_key.as_deref()).collect();
    assert_eq!(keys, vec![None, None, Some(&b"field"[..])]);
}

#[test]
fn an_empty_filename_is_not_read() {
    // PHP does not read its content: the delimiter right after the blank
    // line (no CRLF before it) still starts the next part
    let body = b"--b\r\nContent-Disposition: form-data; name=\"e\"; filename=\"\"\r\n\r\n--b\r\nContent-Disposition: form-data; name=\"z\"\r\n\r\n1\r\n--b--";
    let f = scan(B, body);
    assert!(f.parts[0].no_file);
    assert_eq!(f.parts[0].size, 0);
    assert_eq!(f.parts[1].name, b"z");
}

#[test]
fn quoted_params_and_escapes() {
    let body = b"--b\r\nContent-Disposition: form-data; name=\"a\\\"b;c\"; filename='x\\\\y.php'\r\n\r\nq\r\n--b--";
    let p = &scan(B, body).parts[0];
    assert_eq!(p.name, b"a\"b;c");
    assert_eq!(p.filename.as_deref(), Some(&b"y.php"[..]));
}

#[test]
fn anonymous_file_name() {
    let body = b"--b\r\nContent-Disposition: form-data; filename=\"a.txt\"\r\n\r\nq\r\n--b--";
    let p = &scan(B, body).parts[0];
    assert_eq!(p.php_key.as_deref(), Some(&b"0"[..]));
}

#[test]
fn declared_type_is_one_summary_field() {
    // found by the fuzzer: the sender's Content-Type went into the summary
    // as sent, so a ':' split its field and a non-ASCII byte broke the line
    let body = b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.jpg\"\r\nContent-Type: image/jp:e\"g\xc3\xa9\x01\r\n\r\nq\r\n--b--";
    let f = scan(B, body);
    assert_eq!(f.parts[0].ct.as_deref(), Some("image/jp:e\"g\u{e9}\u{1}"));
    let s = f.summary();
    assert!(s.ends_with(" F:f:.jpg:image/jp_e_g___:text:1~mm"), "{s}");
}

#[test]
fn php_echo_in_a_name_counts_once() {
    let body = mp_body(&[("f<?=$a", Some("x<?=$b.txt"), None, b"hello")]);
    let f = scan(MP, &body);
    let names: Vec<_> = f.parts[0].name_hits.iter().map(|h| h.name()).collect();
    assert_eq!(names, vec!["php_echo"]);
    let f = scan(
        b"application/x-www-form-urlencoded",
        b"a%3C%3F%3D%24x=1&b=2",
    );
    let names: Vec<_> = f.parts[0].name_hits.iter().map(|h| h.name()).collect();
    assert_eq!(names, vec!["php_echo"]);
}

#[test]
fn short_open_tag_followed_by_php() {
    // `<?` then white space then PHP-shaped bytes, in a text field
    let cases: &[(&[u8], bool)] = &[
        (b"<? system($_GET[c]); ?>", true),
        (b"<?\n\t$f = $_GET[1]; $f($_POST[2]);", true),
        (b"<? @eval($x);", true),
        (b"<? `id`;", true),
        (b"<? \\System\\run('x');", true),
        (b"<? echo 1; ?>", true),
        (b"<? include_once 'x.php';", true),
        (b"<? (function(){})();", true),
        (b"<?php echo 1;", false),
        (b"<?xml version=\"1.0\"?><a/>", false),
        (b"<?= $x ?>", false),
        (b"<?x(1)", false),
        (b"a <? b c d", false),
        (b"<? echo", false),
        (b"<?\techo1;", false),
        (b"<?  averyveryverylongname_with_more x(", false),
    ];
    for (v, want) in cases {
        let body = mp_body(&[("t", None, None, v)]);
        let names = hit_names(&scan(MP, &body).parts[0]);
        assert_eq!(
            names.contains(&"php_short"),
            *want,
            "{:?}: {names:?}",
            String::from_utf8_lossy(v)
        );
    }
    // a name longer than the buffer, then `(`: a call, and no out-of-bounds read
    let long = b"<? aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa(1)";
    let body = mp_body(&[("t", None, None, &long[..])]);
    assert!(hit_names(&scan(MP, &body).parts[0]).contains(&"php_short"));
    // forty bytes of spaces after `<? ` end the wait
    let mut v = b"<?".to_vec();
    v.extend_from_slice(&[b' '; 41]);
    v.extend_from_slice(b"$x");
    let body = mp_body(&[("t", None, None, &v)]);
    assert!(!hit_names(&scan(MP, &body).parts[0]).contains(&"php_short"));
}

#[test]
fn short_open_tag_across_chunks() {
    let body = b"a=1&b=%3C? system(1)";
    for cut in 1..body.len() {
        let f = scan_chunks(
            b"application/x-www-form-urlencoded",
            &[&body[..cut], &body[cut..]],
        );
        assert!(
            hit_names(&f.parts[1]).contains(&"php_short"),
            "cut at {cut}"
        );
    }
}

#[test]
fn superglobals_are_markers() {
    for (v, m) in [
        (&b"$f=$_GET[1];"[..], "sg_get"),
        (b"$_post['x']", "sg_post"),
        (b"$_REQUEST", "sg_request"),
        (b"$_COOKIE", "sg_cookie"),
        (b"$_SERVER['HTTP_X']", "sg_server"),
        (b"$_FILES", "sg_files"),
        (b"$GLOBALS['a']", "sg_globals"),
    ] {
        let body = mp_body(&[("t", None, None, v)]);
        assert_eq!(hit_names(&scan(MP, &body).parts[0]), vec![m], "{m}");
    }
    let body = mp_body(&[("t", None, None, b"price $ 5 _GET")]);
    assert!(hit_names(&scan(MP, &body).parts[0]).is_empty());
}

#[test]
fn base64_php_opener_is_a_marker() {
    // base64("<?php system($_GET[1]); ?>"), the way rule 438's payloads come.
    let b64 = b"PD9waHAgc3lzdGVtKCRfR0VUWzFdKTsgPz4=";
    let mut body = b"a=1&p=".to_vec();
    body.extend_from_slice(b64);
    let f = scan(b"application/x-www-form-urlencoded", &body);
    assert_eq!(hit_names(&f.parts[1]), vec!["b64_php"]);
    // Split anywhere, it is still one marker.
    for cut in 1..body.len() {
        let f = scan_chunks(
            b"application/x-www-form-urlencoded",
            &[&body[..cut], &body[cut..]],
        );
        assert_eq!(hit_names(&f.parts[1]), vec!["b64_php"], "cut at {cut}");
    }
    // Wider than rule 438: mid-value and in any case.
    let body = mp_body(&[("t", None, None, b"xxPD9WAHAyy")]);
    assert_eq!(hit_names(&scan(MP, &body).parts[0]), vec!["b64_php"]);
    // base64("<?= 1 ?>") and a bare `PD8g` are not markers (too short).
    for v in [&b"PD89IDEgPz4="[..], b"PD8gZWNobyAxOyA/Pg=="] {
        let body = mp_body(&[("t", None, None, v)]);
        assert!(hit_names(&scan(MP, &body).parts[0]).is_empty());
    }
}

/// A form with MAX_FILE_SIZE = `limit` and one file of `at` filler bytes, then
/// `inside`, then a field.
fn cut_form(limit: &str, at: usize, inside: &str) -> Vec<u8> {
    let mut b = format!(
        "--b\r\nContent-Disposition: form-data; name=\"MAX_FILE_SIZE\"\r\n\r\n{limit}\r\n\
         --b\r\nContent-Disposition: form-data; name=\"up\"; filename=\"a.jpg\"\r\n\r\n\u{0}\u{0}"
    )
    .into_bytes();
    b.extend(vec![b'x'; at - 2]);
    b.extend_from_slice(inside.as_bytes());
    b.extend_from_slice(
        b"\r\n--b\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\nz\r\n--b--\r\n",
    );
    b
}
const HIDDEN: &str = "--b\r\nContent-Disposition: form-data; name=\"h\"; filename=\"s.php\"\r\n\
                      Content-Type: image/gif\r\n\r\n<?php system($_GET[1]);";
const CT_B: &[u8] = b"multipart/form-data; boundary=b";

#[test]
fn a_part_php_finds_inside_a_file_max_file_size_cancels() {
    // PHP: 5119 bytes are over the limit, one more read, then it looks for a
    // delimiter line: at byte 10238
    let f = scan(CT_B, &cut_form("1000", 10238, HIDDEN));
    assert_eq!(f.cancelled, 1);
    let names: Vec<_> = f
        .parts
        .iter()
        .map(|p| String::from_utf8_lossy(&p.name))
        .collect();
    assert_eq!(names, ["MAX_FILE_SIZE", "up", "h", "t"], "each part once");
    let h = &f.parts[2];
    assert!(h.file && h.mismatch && h.rule419(), "{h:?}");
    assert_eq!(h.ext.as_deref(), Some("php"));
    assert_eq!(hit_names(h), ["php_tag", "system", "sg_get"]);
    // the file itself is still reported whole, as before
    assert_eq!(f.parts[1].size, 10238 + HIDDEN.len() as u64);
    assert_eq!(hit_names(&f.parts[1]), ["php_tag", "system", "sg_get"]);
    assert!(f.closed && !f.garbled);
}

#[test]
fn no_limit_or_another_offset_is_no_hidden_part() {
    for (limit, at) in [
        ("0", 10238),
        ("", 10238),
        ("1000", 10237),
        ("1000", 10239),
        ("20000", 10238),
    ] {
        let f = scan(CT_B, &cut_form(limit, at, HIDDEN));
        assert_eq!(f.parts.len(), 3, "{limit} {at}");
    }
    // a form that simply sends a file over its limit: every part once
    let f = scan(CT_B, &cut_form("1000", 40000, ""));
    assert_eq!((f.cancelled, f.parts.len(), f.n_parts), (1, 3, 3));
}

#[test]
fn decoys_in_cancelled_files_are_bounded_and_hide_no_shell() {
    // every hidden file is itself cancelled and hides the next: three files with
    // 90 each, all with evidence that blocks nothing, then a shell hidden in a
    // fourth. More than the cap of 100 for such parts, in both ranks apart.
    let file = b"--b\r\nContent-Disposition: form-data; name=\"d\"; filename=\"d.txt\"\r\n\r\n";
    let quiet = "--b\r\nContent-Disposition: form-data; name=\"q\"; filename=\"q.txt\"\r\n\r\n";
    let fill = |n: usize| vec![b'x'; n];
    let mut b =
        b"--b\r\nContent-Disposition: form-data; name=\"MAX_FILE_SIZE\"\r\n\r\n1000\r\n".to_vec();
    for _ in 0..3 {
        b.extend_from_slice(file);
        b.extend(fill(10238));
        for _ in 0..90 {
            b.extend_from_slice(quiet.as_bytes());
            b.extend_from_slice(b"<?php 1;");
            b.extend(fill(10238 - 8));
        }
        b.extend_from_slice(b"\r\n");
    }
    b.extend_from_slice(file);
    b.extend(fill(10238));
    b.extend_from_slice(HIDDEN.replace("\"h\"", "\"last\"").as_bytes());
    b.extend_from_slice(b"\r\n--b--\r\n");
    let limits = cfm_body::Limits {
        max_parts: 16,
        php_max_file_uploads: 100,
        ..Default::default()
    };
    let mut s = cfm_body::Scanner::new(needles(), CT_B, limits, cfm_body::Policy::default());
    s.feed(&b);
    let f = s.finish();
    assert_eq!(f.n_parts, 1 + 4 + 3 * 90 + 1);
    assert!(f.parts.len() <= 16 + 3 * 100 + 48);
    assert!(
        f.unkept_evidence > 100,
        "the cap was reached: {}",
        f.unkept_evidence
    );
    assert!(f
        .parts
        .iter()
        .any(|p| p.name == b"last" && p.inside && p.rule419()));
    assert!(f.summary_max(4096).contains("F:last:.php"));
}

#[test]
fn a_hidden_part_displaces_no_other_from_the_line() {
    // 170 hidden files that rule 419 blocks on, then an ordinary one: the
    // ordinary one is written first
    let mut b = b"--b\r\nContent-Disposition: form-data; name=\"MAX_FILE_SIZE\"\r\n\r\n1000\r\n\
        --b\r\nContent-Disposition: form-data; name=\"up\"; filename=\"a.txt\"\r\n\r\n"
        .to_vec();
    b.extend(vec![b'x'; 10238]);
    for _ in 0..170 {
        b.extend_from_slice(b"--b\r\nContent-Disposition: form-data; name=\"decoy\"; filename=\"a.php\"\r\nContent-Type: image/gif\r\n\r\n\xff\xd8\xff<?php ");
        b.extend(vec![b'x'; 10238 - 9]);
    }
    b.extend_from_slice(b"\r\n--b\r\nContent-Disposition: form-data; name=\"real\"; filename=\"s.php\"\r\nContent-Type: image/gif\r\n\r\n<?php system($_GET[1]);\r\n--b--\r\n");
    let limits = cfm_body::Limits {
        php_max_file_uploads: 1000,
        ..Default::default()
    };
    let mut s = cfm_body::Scanner::new(needles(), CT_B, limits, cfm_body::Policy::default());
    s.feed(&b);
    let line = s.finish().summary_max(4096);
    assert!(
        line.contains("F:real:.php") && line.contains("drop="),
        "{line}"
    );
}

#[test]
fn a_part_php_does_not_read_takes_no_bytes_of_a_garbled_one() {
    // hidden: a file with an empty name, then garbled headers and PHP code
    let hidden = "--b\r\nContent-Disposition: form-data; name=\"none\"; filename=\"\"\r\n\r\nq\r\n\
                  x--b\r\n";
    let f = scan(CT_B, &cut_form("1000", 10238, hidden));
    assert!(f.parts.iter().any(|p| p.name == b"none" && p.size == 0));
    let mut c = vec![b'x'; 10238];
    c.extend_from_slice(
        b"--b\r\nContent-Disposition: form-data; name=\"none\"; filename=\"\"\r\n\r\n",
    );
    c.extend(vec![b'y'; 5120]); // one line to PHP, so the next starts here
    c.extend_from_slice(b"--b\r\nContent-Disposition: form-data; foo=1\r\n\r\n<?php system(1);");
    let mut b = b"--b\r\nContent-Disposition: form-data; name=\"MAX_FILE_SIZE\"\r\n\r\n9\r\n\
        --b\r\nContent-Disposition: form-data; name=\"up\"; filename=\"a\"\r\n\r\n"
        .to_vec();
    b.extend(c);
    b.extend_from_slice(b"\r\n--b--\r\n");
    let f = scan(CT_B, &b);
    let p = f.parts.iter().find(|p| p.name == b"none").unwrap();
    assert!(p.size == 0 && p.hits.is_empty(), "{p:?}");
}

#[test]
fn a_field_is_scanned_whatever_magic_it_starts_with() {
    let shell = b"<?php system($_GET[1]);";
    for magic in [
        &b"PK\x03\x04"[..],
        b"\x1f\x8b",
        b"BZh",
        b"\xfd7zXZ\0",
        b"Rar!\x1a\x07",
        b"7z\xbc\xaf\x27\x1c",
    ] {
        let v = [magic, &[b'A'; 40000], shell].concat();
        let f = scan(MP, &mp_body(&[("t", None, None, &v)]));
        assert_eq!(
            hit_names(&f.parts[0]),
            ["php_tag", "system", "sg_get"],
            "{magic:?}"
        );
        assert!(f.past);
        // a file keeps the skip: real archives are sent there
        let f = scan(MP, &mp_body(&[("t", Some("a.zip"), None, &v)]));
        assert!(!f.parts[0].scanned, "{magic:?}");
    }
    let mut ue = b"a=PK%03%04".to_vec();
    ue.extend(vec![b'A'; 40000]);
    ue.extend_from_slice(b"%3C?php+system($_GET[1])");
    let f = scan(b"application/x-www-form-urlencoded", &ue);
    assert_eq!(hit_names(&f.parts[0]), ["php_tag", "system", "sg_get"]);
}

/// `cut_form` with the file's bytes given: (parts, the names).
fn cut_names(limit: &str, content: &[u8]) -> Vec<String> {
    let mut b = format!(
        "--b\r\nContent-Disposition: form-data; name=\"MAX_FILE_SIZE\"\r\n\r\n{limit}\r\n\
         --b\r\nContent-Disposition: form-data; name=\"up\"; filename=\"a.jpg\"\r\n\r\n"
    )
    .into_bytes();
    b.extend_from_slice(content);
    b.extend_from_slice(b"\r\n--b--\r\n");
    let f = scan(CT_B, &b);
    f.parts[1..]
        .iter()
        .map(|p| String::from_utf8_lossy(&p.name).into_owned())
        .collect()
}

#[test]
fn the_start_of_a_delimiter_at_the_end_of_phps_buffer_moves_the_cut() {
    // the first read stops before what may be a delimiter (and its CR), so the
    // second ends earlier too: php -S agrees (tests/php_diff.rs)
    for (edge, at) in [
        ("\r\n-", 10236),
        ("\n-", 10237),
        ("\r\n", 10237),
        ("\n", 10238),
        ("\r", 10238),
    ] {
        let mut c = vec![b'x'; 5120 - edge.len()];
        c.extend_from_slice(edge.as_bytes());
        c.extend(vec![b'x'; 6000]);
        for try_at in 10230..10242 {
            let c = [&c[..try_at], HIDDEN.as_bytes()].concat();
            let want: &[&str] = if try_at == at { &["up", "h"] } else { &["up"] };
            assert_eq!(cut_names("1000", &c), want, "{edge:?} at {try_at}");
        }
    }
}

#[test]
fn a_hidden_limit_bounds_the_files_after_it() {
    let hidden = "--b\r\nContent-Disposition: form-data; name=\"MAX_FILE_SIZE\"\r\n\r\n";
    let file = "\r\n--b\r\nContent-Disposition: form-data; name=\"two\"; filename=\"q\"\r\n\r\n";
    for (limit, want) in [("0", 3), ("99999999", 3), ("7", 4)] {
        let c = [
            &[b'x'; 10238][..],
            hidden.as_bytes(),
            limit.as_bytes(),
            file.as_bytes(),
            &[b'y'; 10238],
            HIDDEN.as_bytes(),
        ]
        .concat();
        let n = cut_names("1000", &c);
        assert_eq!(n.len(), want, "{limit}: {n:?}");
    }
}

#[test]
fn a_hidden_part_never_stops_the_reading_of_a_later_file() {
    // a name whose brackets do not close, and a file that fills
    // max_file_uploads: PHP would skip the next file, but only if the cut is
    // where we think it is
    let last = b"\r\n--b\r\nContent-Disposition: form-data; name=\"last\"; filename=\"s.php\"\r\n\r\n\xff\xd8\xff<?php 1;";
    for hidden in [
        "name=\"bad[\"; filename=\"x\"",
        "name=\"h\"; filename=\"x\"",
    ] {
        let hidden = format!("--b\r\nContent-Disposition: form-data; {hidden}\r\n\r\nq");
        let mut b = cut_form("1000", 10238, &hidden);
        b.truncate(b.len() - 9);
        b.extend_from_slice(last);
        b.extend_from_slice(b"\r\n--b--\r\n");
        let limits = cfm_body::Limits {
            php_max_file_uploads: 2,
            ..Default::default()
        };
        let mut s = cfm_body::Scanner::new(needles(), CT_B, limits, cfm_body::Policy::default());
        s.feed(&b);
        let f = s.finish();
        let p = f.parts.iter().find(|p| p.name == b"last").unwrap();
        assert!(p.php_key.is_some() && p.rule419(), "{hidden}: {p:?}");
    }
}

#[test]
fn a_boundary_longer_than_phps_buffer_ends() {
    // 5117 bytes and more: what fills PHP's whole buffer may be the start of a
    // delimiter, and a read then takes nothing (the loop once never ended)
    for len in [5113, 5114, 5115, 5116, 5117, 5118, 5119, 5120, 8000, 60000] {
        let q = "q".repeat(len);
        for front in ["", "\r"] {
            for take in [5115usize, 5116, 5117, 5118, 5119, 5120, 9000] {
                let mut b = format!(
                    "--{q}\r\nContent-Disposition: form-data; name=\"MAX_FILE_SIZE\"\r\n\r\n99999999\r\n\
                     --{q}\r\nContent-Disposition: form-data; name=\"up\"; filename=\"a\"\r\n\r\n{front}\n--"
                )
                .into_bytes();
                b.extend(vec![b'q'; take.min(len - 1)]);
                b.extend_from_slice(b"zz");
                b.extend(vec![b'x'; 12000]);
                b.extend(format!("\r\n--{q}--\r\n").bytes());
                let ct = format!("multipart/form-data; boundary={q}");
                let f = scan(ct.as_bytes(), &b);
                assert_eq!((f.parts.len(), f.closed), (2, true), "{len} {take}");
            }
        }
    }
}

#[test]
fn the_bodys_own_delimiter_inside_an_archive_ends_the_skip() {
    // PHP's upload_max_filesize cancels a file where the edge cannot know, and
    // PHP reads the part glued there: an archive's first bytes must not hide it
    let mut c = b"PK\x03\x04".to_vec();
    c.extend(b"-".repeat(3));
    c.extend(vec![0u8; 40000]);
    let body = |content: &[u8]| {
        let mut b =
            b"--b-b-c\r\nContent-Disposition: form-data; name=\"up\"; filename=\"a.zip\"\r\n\r\n"
                .to_vec();
        b.extend_from_slice(content);
        b.extend_from_slice(b"\r\n--b-b-c--\r\n");
        b
    };
    let ct = b"multipart/form-data; boundary=b-b-c";
    let shell = b"\r\nContent-Disposition: form-data; name=\"h\"; filename=\"s.php\"\r\n\r\n<?php system($_GET[1]);";
    // a prefix that repeats itself: the search must not lose the match
    for lead in ["--b-b-c", "---b-b-c", "--b-b--b-b-c", "x--b--b-b-c"] {
        let whole = body(&[&c[..], lead.as_bytes(), shell].concat());
        let f = scan(ct, &whole);
        let p = &f.parts[0];
        assert!(p.scanned && f.past, "{lead}");
        assert_eq!(hit_names(p), ["php_tag", "system", "sg_get"], "{lead}");
        assert!(p
            .hits
            .iter()
            .all(|h| h.past && whole[..h.raw_end as usize].len() as u64 == h.raw_end));
        let tag = p.hits[0].raw_end as usize;
        assert_eq!(
            &whole[tag - 5..tag],
            b"<?php",
            "{lead}: the offset is the body's"
        );
        assert_eq!(
            scan_chunks(ct, &whole.chunks(1).collect::<Vec<_>>()),
            f,
            "{lead}"
        );
        assert_eq!(
            scan_chunks(ct, &whole.chunks(7).collect::<Vec<_>>()),
            f,
            "{lead}"
        );
    }
    // an ordinary archive, PHP inside included, is skipped as before
    let f = scan(ct, &body(&[&c[..], b"<?php system(1);--b-b-"].concat()));
    assert!(!f.parts[0].scanned && f.parts[0].hits.is_empty() && !f.past);
}

#[test]
fn spaces_in_front_of_a_name_hide_nothing() {
    // PHP drops them, however many; 64 KB of them filled the buffer the name
    // was kept in, the part had no key, and rule 419 did not read the file
    let folded = " ".repeat(4000) + "\r\n";
    let mut b = Vec::new();
    for i in 0..300 {
        b.extend(
            format!("--b\r\nContent-Disposition: form-data; name=\"d{i}\"\r\n\r\n<?php\r\n")
                .bytes(),
        );
    }
    b.extend_from_slice(b"--b\r\nContent-Disposition: form-data; filename=\"s.php\"; name=\"");
    b.extend(folded.repeat(18).bytes());
    b.extend_from_slice(
        b" up\"\r\nContent-Type: image/gif\r\n\r\nGIF89a<?php system($_GET[1]);\r\n--b--\r\n",
    );
    let f = scan(CT_B, &b);
    let p = f.parts.iter().find(|p| p.file).expect("the file is listed");
    assert!(p.rule419() && p.php_key.is_some());
    let ue = [
        &b" ".repeat(70000)[..],
        b"t=PK%03%04",
        &[b'A'; 600],
        b"<?php system(1)",
    ]
    .concat();
    let f = scan(b"application/x-www-form-urlencoded", &ue);
    assert_eq!(hit_names(&f.parts[0]), ["php_tag", "system"]);
    // but spaces in front are not nothing: ` MAX_FILE_SIZE` limits no file
    for n in [1usize, 255, 256, 257, 5000] {
        let name = " ".repeat(n) + "MAX_FILE_SIZE";
        let b = String::from_utf8_lossy(&cut_form("9", 10238, HIDDEN)).replacen(
            "MAX_FILE_SIZE",
            &name,
            1,
        );
        assert_eq!(scan(CT_B, b.as_bytes()).cancelled, 0, "{n}");
    }
}

#[test]
fn a_negative_limit_cancels_every_file() {
    // strtoll: PHP compares signed, so -1 is under any size
    for (limit, cut) in [
        ("-1", 1),
        (" -20000", 1),
        ("- 1", 0),
        ("+20000", 0),
        ("-99999999999999999999", 1),
    ] {
        assert_eq!(
            scan(CT_B, &cut_form(limit, 10238, HIDDEN)).cancelled,
            cut,
            "{limit}"
        );
    }
}

#[test]
fn inside_parts_have_places_of_their_own() {
    // PHP reads 4 files: two cancelled ones hide 3 and 2 that rule 419 blocks
    // on, one more than there are places for; the file after them has its own
    let hidden = "--b\r\nContent-Disposition: form-data; name=\"in\"; filename=\"s.php\"\r\nContent-Type: image/gif\r\n\r\n<?php 1;";
    let mut b =
        b"--b\r\nContent-Disposition: form-data; name=\"MAX_FILE_SIZE\"\r\n\r\n1000\r\n".to_vec();
    for inside in [3, 2] {
        b.extend_from_slice(
            b"--b\r\nContent-Disposition: form-data; name=\"o\"; filename=\"o\"\r\n\r\n",
        );
        b.extend(vec![b'x'; 10238]);
        for _ in 0..inside {
            b.extend_from_slice(hidden.as_bytes());
            b.extend(vec![b'x'; 10238 - 8]);
        }
        b.extend_from_slice(b"\r\n");
    }
    b.extend(hidden.replace("\"in\"", "\"out\"").bytes());
    b.extend_from_slice(b"\r\n--b--\r\n");
    let limits = cfm_body::Limits {
        max_parts: 0,
        php_max_file_uploads: 4,
        ..Default::default()
    };
    let mut s = cfm_body::Scanner::new(needles(), CT_B, limits, cfm_body::Policy::default());
    s.feed(&b);
    let f = s.finish();
    let n = |name: &[u8]| f.parts.iter().filter(|p| p.name == name).count();
    assert_eq!(
        (n(b"in"), n(b"o"), n(b"out"), f.unkept_evidence),
        (4, 2, 1, 1)
    );
}

#[test]
fn inside_is_said_of_the_last_part_too() {
    // open at the body's end, and one PHP does not read when the readings meet
    let mut b = cut_form("9", 10238, HIDDEN);
    b.truncate(b.windows(11).position(|w| w == b"<?php syste").unwrap() + 20);
    let f = scan(CT_B, &b);
    assert!(f.parts.iter().any(|p| p.name == b"h" && p.inside && p.open));
    let f = scan(
        CT_B,
        &cut_form(
            "9",
            10238,
            "--b\r\nContent-Disposition: form-data; name=\"h\"; filename=\"\"\r\n\r\nq",
        ),
    );
    assert!(f
        .parts
        .iter()
        .any(|p| p.name == b"h" && p.inside && p.no_file));
}

/// `n` files that look odd and block nothing, their tokens long, then `last`.
fn after_decoys(n: usize, last: &[u8]) -> cfm_body::Facts {
    let mut b = Vec::new();
    for i in 0..n {
        b.extend(format!("--b\r\nContent-Disposition: form-data; name=\"a_long_field_name_{i:030}\"; filename=\"a.abcdefghijklmnop\"\r\nContent-Type: {}\r\n\r\n\0\0\0\x18ftypmp42", "t".repeat(70)).bytes());
        b.extend(vec![b'x'; 34000 / n]);
        b.extend_from_slice(b"eval( assert( base64_decode gzinflate str_rot13 create_function shell_exec passthru( system( union select information_schema\r\n");
    }
    b.extend_from_slice(last);
    b.extend_from_slice(b"\r\n--b--\r\n");
    let limits = cfm_body::Limits {
        php_max_file_uploads: 1000,
        ..Default::default()
    };
    let mut s = cfm_body::Scanner::new(needles(), CT_B, limits, cfm_body::Policy::default());
    s.feed(&b);
    s.finish()
}

#[test]
fn odd_files_do_not_push_a_file_rule_418_blocks_on_off_the_line() {
    let shell = b"--b\r\nContent-Disposition: form-data; name=\"up\"; filename=\"shell.php\"\r\n\r\n<?php system($_GET[1]); ?>";
    for n in [1, 19, 120, 900] {
        let f = after_decoys(n, shell);
        let line = f.summary_max(4096);
        assert!(f.parts.last().unwrap().rule418());
        let t = line
            .split(' ')
            .find(|t| t.starts_with("F:up:.php:"))
            .unwrap_or_else(|| panic!("{n}: {line}"));
        assert!(t.contains("php_tag") && t.contains("past_php_tag"), "{t}");
        assert_eq!(n >= 19, line.contains(" drop="), "{n}: {line}");
    }
}

#[test]
fn the_line_gives_a_rank_up_after_enough_that_do_not_fit() {
    // plain evidence, not a rule's: 64 long tokens are tried, not 900
    let small = b"--b\r\nContent-Disposition: form-data; name=\"s\"; filename=\"s\"\r\n\r\n$_GET";
    let listed = |n| after_decoys(n, small).summary_max(4096).contains(" F:s:-:");
    let fit = after_decoys(900, small)
        .summary_max(4096)
        .matches(" F:")
        .count();
    assert!(
        listed(fit + cfm_body::LINE_MISSES - 1) && !listed(fit + cfm_body::LINE_MISSES + 8),
        "{fit}"
    );
}

#[test]
fn a_short_echo_after_the_delimiter_in_a_binary_file_counts() {
    // a bare `<?=` among binary bytes is chance, but not in the part PHP finds
    // behind the body's own delimiter
    for (magic, name) in [
        (&b"PK\x03\x04"[..], "a.zip"),
        (b"GIF89a", "a.gif"),
        (b"\xff\xd8\xff", "a.jpg"),
        (b"%PDF-1.4", "a.pdf"),
    ] {
        for code in ["<?=/**/`$_GET[1]`?>", "<?=[$_GET[0]($_GET[1])]?>"] {
            let mut c = magic.to_vec();
            c.extend(vec![1u8; 40000]);
            c.extend(format!("--b\r\nContent-Disposition: form-data; name=\"h\"; filename=\"s.php\"\r\n\r\n{code}").bytes());
            let f = scan(CT_B, &[format!("--b\r\nContent-Disposition: form-data; name=\"u\"; filename=\"{name}\"\r\n\r\n").as_bytes(), &c, b"\r\n--b--"].concat());
            let p = &f.parts[0];
            assert!(
                p.rule418() || p.rule419(),
                "{name} {code}: {:?}",
                hit_names(p)
            );
        }
    }
    // before the delimiter it stays chance, once and at the right place
    let mut c = b"GIF89a".to_vec();
    c.extend(vec![1u8; 600]);
    c.extend_from_slice(b"<?=\x02 --b<?php --b<?=");
    let head = b"--b\r\nContent-Disposition: form-data; name=\"u\"; filename=\"a.gif\"\r\n\r\n";
    let whole = [&head[..], &c, b"\r\n--b--"].concat();
    let f = scan(CT_B, &whole);
    assert_eq!(hit_names(&f.parts[0]), ["php_tag", "php_echo"]);
    for h in &f.parts[0].hits {
        let end = h.raw_end as usize;
        let n = if h.name() == "php_tag" {
            &b"<?php"[..]
        } else {
            b"<?="
        };
        assert_eq!((&whole[end - n.len()..end], h.count), (n, 1));
        assert_eq!(h.first_end + head.len() as u64, h.raw_end);
    }
    assert_eq!(scan_chunks(CT_B, &whole.chunks(1).collect::<Vec<_>>()), f);
}

#[test]
fn a_marker_in_escapes_is_placed_where_the_body_has_it() {
    let b = b"a=xy%3C%3fph%70+%73ystem(1)&b=%3C?php";
    let f = scan(b"application/x-www-form-urlencoded", b);
    let at = |p: usize, n: &str| f.parts[p].hits.iter().find(|h| h.name() == n).unwrap();
    assert_eq!(
        (at(0, "php_tag").raw_end, at(0, "php_tag").first_end),
        (15, 7)
    );
    assert_eq!(
        (at(0, "system").raw_end, at(0, "system").first_end),
        (25, 15)
    );
    assert_eq!(at(1, "php_tag").raw_end, b.len() as u64);
}

/// Two parts may read the same in a line that ran out of room: an empty file
/// whose name says something, shortened, and one whose name says nothing.
/// `hidden=` counts what the scanner knows, not what the line shows.
#[test]
fn a_short_line_counts_what_it_hides() {
    let file = |head: &str, content: &str| {
        format!("--b\r\nContent-Disposition: form-data; name=\"n\"; {head}\r\n\r\n{content}\r\n")
    };
    let shell = "<?php system($_GET[1]); ?>".repeat(3);
    let b = [
        file("filename=\"plain\"", ""),
        file("filename=\"<?php $_GET\"\r\nContent-Type: text/plain", ""),
        file("filename=\"x\"", &shell),
        "--b--\r\n".into(),
    ]
    .concat();
    let f = scan(CT_B, b.as_bytes());
    let evidence = f.parts.iter().filter(|p| p.evidence()).count();
    assert_eq!((f.parts.len(), evidence), (3, 2));
    assert_eq!(f.parts[1].token_compact(), f.parts[0].token());
    let short = f.summary_max(120);
    assert!(short.contains(" F:n:-:-:empty:0 "), "{short}");
    assert!(short.ends_with(" drop=2 hidden=1"), "{short}");
}
