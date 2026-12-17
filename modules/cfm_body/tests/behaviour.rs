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
