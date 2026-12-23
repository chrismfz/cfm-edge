//! A long body's summary line must not hide its evidence.
//!
//! ngx_cfm keeps `$cfm_body_facts` under 4 KB. It used to cut the line there,
//! so a request padded with ~100 plain fields pushed its last parts out of the
//! line, and CFM's rules 418 / 419 (which read only the parts the line lists)
//! never saw a `shell.php` sent as an image at the end. Past `max_parts` (256)
//! a part was not kept at all. `summary_max` drops whole parts, plain ones
//! first, and says how many (`drop=`) and how many of those carried evidence
//! (`hidden=`); the scanner keeps parts with evidence past `max_parts`, up to
//! `Limits::max_evidence_parts` more.
mod common;
use cfm_body::Limits;
use common::*;

const LINE_MAX: usize = 4096;

/// mp_body's part: name, filename, Content-Type, content.
type MpPart<'a> = (&'a str, Option<&'a str>, Option<&'a str>, &'a [u8]);

/// A plain field with a long name, as page builders send them (the token keeps
/// 40 bytes of a name, so ~55 bytes a field in the line).
fn pad_name(i: usize) -> String {
    format!("elementor_page_settings_field_{i:010}")
}

const SHELL: &[u8] = b"GIF89a\n<?php system($_GET['c']); ?>\n";

fn padded_mp(n_pad: usize, name: impl Fn(usize) -> String) -> Vec<u8> {
    let names: Vec<String> = (0..n_pad).map(&name).collect();
    let mut parts: Vec<MpPart> = names
        .iter()
        .map(|n| (n.as_str(), None, None, &b"1"[..]))
        .collect();
    parts.push(("upload", Some("shell.php"), Some("image/gif"), SHELL));
    mp_body(&parts)
}

/// The part tokens of a line, in order.
fn part_toks(line: &str) -> Vec<&str> {
    line.split(' ')
        .filter(|t| t.starts_with("F:") || t.starts_with("f:"))
        .collect()
}

fn field(line: &str, key: &str) -> Option<u64> {
    line.split(' ')
        .find_map(|t| t.strip_prefix(key).and_then(|v| v.strip_prefix('=')))
        .and_then(|v| v.parse().ok())
}

#[test]
fn padding_does_not_push_a_shell_out_of_the_line() {
    let body = padded_mp(100, pad_name);
    let f = scan(MP, &body);
    assert_eq!(f.n_parts, 101);
    let full = f.summary();
    assert!(
        full.len() > LINE_MAX,
        "the padding makes the full line {} bytes",
        full.len()
    );
    // the old cut at 4 KB: the shell was not in the line at all
    assert!(
        !full[..LINE_MAX].contains("F:upload:"),
        "the bypass this fixes"
    );

    let line = f.summary_max(LINE_MAX);
    assert!(line.len() <= LINE_MAX, "{} bytes", line.len());
    let toks = part_toks(&line);
    let shell = toks
        .iter()
        .find(|t| t.starts_with("F:upload:"))
        .expect("the shell's part is in the line");
    assert!(shell.contains("~mm"), "{shell}");
    assert!(shell.contains("!php_tag"), "{shell}");
    let dropped = field(&line, "drop").expect("drop= says parts were left out");
    assert_eq!(dropped as usize + toks.len(), 101);
    assert_eq!(
        field(&line, "hidden"),
        Some(0),
        "no part with evidence was left out"
    );
    assert!(
        !line.contains("cut=1"),
        "whole parts are dropped, none is cut"
    );
}

#[test]
fn a_line_that_fits_is_the_summary() {
    let body = padded_mp(3, pad_name);
    let f = scan(MP, &body);
    assert_eq!(f.summary_max(LINE_MAX), f.summary());
}

#[test]
fn kept_parts_stay_in_body_order() {
    // evidence first in the body, then padding, then more evidence
    let names: Vec<String> = (0..120).map(pad_name).collect();
    let mut parts: Vec<MpPart> = Vec::new();
    parts.push(("first", Some("a.php"), Some("image/jpeg"), SHELL));
    for n in &names {
        parts.push((n.as_str(), None, None, &b"1"[..]));
    }
    parts.push(("last", Some("b.php"), Some("image/png"), SHELL));
    let f = scan(MP, &mp_body(&parts));
    let line = f.summary_max(LINE_MAX);
    let toks = part_toks(&line);
    let first = toks
        .iter()
        .position(|t| t.starts_with("F:first:"))
        .expect("first kept");
    let last = toks
        .iter()
        .position(|t| t.starts_with("F:last:"))
        .expect("last kept");
    assert!(first < last);
    assert!(toks.len() > 2, "the budget left still holds plain fields");
    // the plain fields kept are the first ones, in order
    let pads: Vec<&&str> = toks
        .iter()
        .filter(|t| t.starts_with("f:elementor"))
        .collect();
    assert!(pads[0].starts_with(&format!("f:{}:", pad_name(0))));
}

#[test]
fn a_shell_past_max_parts_is_kept() {
    // 300 short plain fields: past max_parts (256) a part used to be counted
    // only, so a shell there was in no part at all
    let body = padded_mp(300, |i| format!("p{i}"));
    let f = scan(MP, &body);
    assert_eq!(f.n_parts, 301);
    assert!(f.parts.len() <= Limits::default().max_parts + Limits::default().max_evidence_parts);
    let shell = f
        .parts
        .iter()
        .find(|p| p.file)
        .expect("the shell's part is kept");
    assert!(shell.mismatch);
    let line = f.summary_max(LINE_MAX);
    assert!(
        part_toks(&line).iter().any(|t| t.starts_with("F:upload:")),
        "{line}"
    );
    assert_eq!(field(&line, "hidden"), Some(0));
}

const PHP_FIELD: &str = "%3C%3Fphp%20system(%24_GET%5Bc%5D)%3B";

#[test]
fn evidence_that_cannot_be_kept_is_counted() {
    // more PHP fields past max_parts than max_evidence_parts: the rest are
    // counted, and the line says so (fields: PHP stores only 20 files, and
    // reads none past them)
    let extra = Limits::default().max_evidence_parts + 8;
    let mut b = String::new();
    for i in 0..300 {
        b.push_str(&format!("p{i}=1&"));
    }
    for i in 0..extra {
        b.push_str(&format!("x{i}={PHP_FIELD}&"));
    }
    let f = scan(b"application/x-www-form-urlencoded", b.as_bytes());
    assert_eq!(f.unkept_evidence, 8);
    let line = f.summary_max(LINE_MAX);
    assert!(line.len() <= LINE_MAX);
    assert!(field(&line, "hidden").unwrap() >= 8, "{line}");
}

#[test]
fn evidence_over_the_budget_is_counted() {
    // 150 PHP fields with long names: their tokens alone are over 4 KB; the
    // line keeps what fits and counts the rest as hidden
    let mut b = String::new();
    for i in 0..150 {
        b.push_str(&format!("{}={PHP_FIELD}&", pad_name(i)));
    }
    b.pop(); // no empty field at the end
    let f = scan(b"application/x-www-form-urlencoded", b.as_bytes());
    assert_eq!(f.parts.len(), 150);
    let line = f.summary_max(LINE_MAX);
    assert!(line.len() <= LINE_MAX);
    let kept = part_toks(&line).len() as u64;
    assert!(kept > 0 && kept < 150);
    assert_eq!(field(&line, "drop"), Some(150 - kept));
    assert_eq!(field(&line, "hidden"), Some(150 - kept));
}

#[test]
fn urlencoded_padding_keeps_the_php_field() {
    let mut b = String::new();
    for i in 0..120 {
        b.push_str(&format!("{}=1&", pad_name(i)));
    }
    b.push_str(&format!("x={PHP_FIELD}"));
    let f = scan(b"application/x-www-form-urlencoded", b.as_bytes());
    let line = f.summary_max(LINE_MAX);
    assert!(line.len() <= LINE_MAX);
    assert!(
        part_toks(&line)
            .iter()
            .any(|t| t.starts_with("f:x:") && t.contains("!php_tag")),
        "{line}"
    );
}

#[test]
fn the_budget_is_never_exceeded() {
    // a budget below the head still yields a line no longer than the head
    let f = scan(MP, &padded_mp(100, pad_name));
    for budget in [0, 10, 60, 200, 1000, 4096] {
        let line = f.summary_max(budget);
        let head_len = f.summary_max(0).len();
        assert!(
            line.len() <= budget.max(head_len),
            "budget {budget}: {} bytes",
            line.len()
        );
        for t in part_toks(&line) {
            let f: Vec<&str> = t.split(':').collect();
            assert!(
                f.len() >= 6 && f[5].starts_with(|c: char| c.is_ascii_digit()),
                "a whole part token: {t}"
            );
        }
    }
}

// ── Decoys with evidence (the independent review, 2026-12-17) ────────────────
// Evidence 418 / 419 do not act on (`$_SERVER` alone, a name marker) used to
// rank with a shell's and fill the line, or take the slots past max_parts
// first. What 419 reads, a file PHP stores with evidence (at most 20:
// php_max_file_uploads), now ranks first, is always kept, and shrinks to a
// compact token rather than drop.

fn shell_in_line(line: &str) -> bool {
    part_toks(line).iter().any(|t| {
        t.starts_with("F:up") && t.contains(".php:") && t.contains("~mm") && t.contains("php_tag")
    })
}

#[test]
fn decoy_evidence_fields_do_not_push_the_shell_out() {
    let names: Vec<String> = (0..200).map(|i| format!("a{i}")).collect();
    let mut parts: Vec<MpPart> = names
        .iter()
        .map(|n| (n.as_str(), None, None, &b"$_SERVER"[..]))
        .collect();
    parts.push(("up", Some("shell.php"), Some("image/gif"), SHELL));
    let f = scan(MP, &mp_body(&parts));
    let line = f.summary_max(LINE_MAX);
    assert!(line.len() <= LINE_MAX);
    assert!(shell_in_line(&line), "{line}");
}

#[test]
fn decoys_past_max_parts_do_not_take_the_shells_slot() {
    let names: Vec<String> = (0..300).map(|i| format!("p{i}")).collect();
    let mut parts: Vec<MpPart> = Vec::new();
    for (i, n) in names.iter().enumerate() {
        let v: &[u8] = if i < 256 { b"1" } else { b"$_SERVER" };
        parts.push((n.as_str(), None, None, v));
    }
    parts.push(("up", Some("shell.php"), Some("image/gif"), SHELL));
    let f = scan(MP, &mp_body(&parts));
    assert!(
        f.parts.iter().any(|p| p.file && p.mismatch),
        "the shell is kept"
    );
    let line = f.summary_max(LINE_MAX);
    assert!(shell_in_line(&line), "{line}");
}

#[test]
fn twenty_files_with_long_tokens_all_fit() {
    // 19 decoy files whose tokens are as long as a sender can make them (a
    // 40-byte name, a 60-byte type, every marker), the shell as the 20th,
    // and 200 evidence fields in front: here all 20 files fit (they need not:
    // files with an extension of 16 letters are longer, and then the ones a
    // rule blocks on come first)
    let every: Vec<u8> = cfm_body::markers::NEEDLES
        .iter()
        .flat_map(|(_, n)| [n.as_bytes(), b" "].concat())
        .collect();
    let mut content = b"\x89PNG\r\n\x1a\n".to_vec();
    content.extend_from_slice(&every);
    let ct = "image/png-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let fnames: Vec<String> = (0..19)
        .map(|i| format!("decoy_file_with_a_long_name_{i:011}.php"))
        .collect();
    let names: Vec<String> = (0..200).map(|i| format!("a{i}")).collect();
    let mut parts: Vec<MpPart> = names
        .iter()
        .map(|n| (n.as_str(), None, None, &b"$_SERVER"[..]))
        .collect();
    for f in &fnames {
        parts.push((
            "upload_field_with_a_long_name_000000000",
            Some(f.as_str()),
            Some(ct),
            &content[..],
        ));
    }
    parts.push(("up", Some("shell.php"), Some("image/gif"), SHELL));
    let f = scan(MP, &mp_body(&parts));
    let full_files: usize = f.parts.iter().filter(|p| p.file).count();
    assert_eq!(full_files, 20);
    let line = f.summary_max(LINE_MAX);
    assert!(line.len() <= LINE_MAX, "{} bytes", line.len());
    assert_eq!(
        part_toks(&line)
            .iter()
            .filter(|t| t.starts_with("F:"))
            .count(),
        20,
        "{line}"
    );
    assert!(shell_in_line(&line), "{line}");
}

#[test]
fn empty_uploads_do_not_take_rank_0() {
    // a file part with an empty filename is not read by PHP and not counted
    // against max_file_uploads: with a marker in its name it must not join
    // rank 0, which is kept without a cap (found by the fuzzer)
    let names: Vec<String> = (0..300).map(|i| format!("p{i}")).collect();
    let mut parts: Vec<MpPart> = names
        .iter()
        .map(|n| (n.as_str(), None, None, &b"1"[..]))
        .collect();
    for _ in 0..200 {
        parts.push(("<?php", Some(""), None, &b""[..]));
    }
    let f = scan(MP, &mp_body(&parts));
    let l = Limits::default();
    assert_eq!(f.parts.iter().filter(|p| p.rank() == 0).count(), 0);
    assert!(
        f.parts.len() <= l.max_parts + l.max_evidence_parts + l.max_evidence_parts / 2,
        "{}",
        f.parts.len()
    );
}

// ── Hosts whose PHP reads more than 20 files (max_file_uploads) ─────────────
// earth's ea-php82 has 50 (2026-12-17). The scanner took a file past the 20th
// for one PHP skips, read none of it, and a shell sent as the 25th had no
// markers and no ~mm in the facts. ngx_cfm now skips no file by its number
// (Limits::ALL_FILES) unless cfm_body_max_uploads gives the host's, and the
// files rule 419 blocks on (cfm_body::rule419) rank before every other file.

fn scan_limits(ct: &[u8], body: &[u8], l: Limits) -> cfm_body::Facts {
    let mut s = cfm_body::Scanner::new(needles(), ct, l, cfm_body::Policy::default());
    s.feed(body);
    s.finish()
}

fn uploads(n: u32) -> Limits {
    Limits {
        php_max_file_uploads: n,
        ..Limits::default()
    }
}

const JPEG: &[u8] = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01photo bytes";

fn files_then_shell(n_before: usize) -> Vec<u8> {
    let names: Vec<String> = (0..n_before).map(|i| format!("p{i}.jpg")).collect();
    let mut parts: Vec<MpPart> = names
        .iter()
        .map(|n| ("gallery[]", Some(n.as_str()), Some("image/jpeg"), JPEG))
        .collect();
    parts.push(("up", Some("shell.php"), Some("image/gif"), SHELL));
    mp_body(&parts)
}

#[test]
fn a_shell_past_the_20th_file_is_read_where_php_reads_it() {
    let body = files_then_shell(29);
    // PHP's default: the 30th file is not read, by PHP or by the scanner
    let f = scan_limits(MP, &body, uploads(20));
    let shell = f.parts.iter().find(|p| p.name == b"up").unwrap();
    assert!(
        !shell.mismatch && shell.hits.is_empty(),
        "PHP 20: the 30th file is not read"
    );
    // a host whose PHP reads 50: the scanner reads it too
    let f = scan_limits(MP, &body, uploads(50));
    let shell = f.parts.iter().find(|p| p.name == b"up").unwrap();
    assert!(
        shell.mismatch && !shell.hits.is_empty(),
        "PHP 50: the 30th file is read"
    );
    assert_eq!(shell.rank(), 0);
    let line = f.summary_max(LINE_MAX);
    assert!(shell_in_line(&line), "{line}");
}

#[test]
fn where_phps_limit_is_not_known_no_file_is_skipped_by_its_number() {
    let l = uploads(Limits::ALL_FILES);
    for n in [999, 1000, 1001, 3000] {
        let f = scan_limits(MP, &files_then_shell(n), l.clone());
        let shell = f.parts.iter().find(|p| p.name == b"up").unwrap();
        assert!(shell.mismatch && !shell.hits.is_empty(), "{n}");
        assert_eq!((f.n_parts as usize, shell.rank()), (n + 1, 0));
        let line = f.summary_max(LINE_MAX);
        assert!(shell_in_line(&line), "{n}: {line}");
    }
    // what is kept stays bounded: files with evidence no rule blocks on past
    // their places are counted, and take no place of the shell's
    let decoys = l.max_parts + l.max_evidence_files + 50;
    let mut parts: Vec<MpPart> =
        vec![("d", Some("d.txt"), Some("text/plain"), b"$_SERVER"); decoys];
    parts.push(("up", Some("shell.php"), Some("image/gif"), SHELL));
    let f = scan_limits(MP, &mp_body(&parts), l.clone());
    assert_eq!(f.parts.len(), l.max_parts + l.max_evidence_files + 1);
    assert_eq!(f.unkept_evidence, 50);
    let line = f.summary_max(LINE_MAX);
    assert!(shell_in_line(&line), "{line}");
}

#[test]
fn many_decoy_files_keep_the_419_part_in_the_line() {
    // a host whose PHP reads 128 files: 127 decoys with evidence rule 419
    // does not block on (`$_SERVER` in a text file) and compact tokens
    // SHORTER than the shell's, more than 4 KB of them, then the shell. With
    // the files in one rank the greedy fill takes the decoys in body order
    // and the shell's longer token finds no room; ranked first, it is in.
    let names: Vec<String> = (0..127).map(|i| format!("d{i}.txt")).collect();
    let mut parts: Vec<MpPart> = names
        .iter()
        .map(|n| {
            (
                "upload_field_with_a_long_name_000000000",
                Some(n.as_str()),
                Some("text/plain"),
                &b"$_SERVER"[..],
            )
        })
        .collect();
    let shell: &[u8] =
        b"GIF89a\n<?php system($_GET['c']); eval($_POST['x']); shell_exec($_REQUEST['y']); ?>\n";
    parts.push(("up", Some("shell.php"), Some("image/gif"), shell));
    let f = scan_limits(MP, &mp_body(&parts), uploads(128));
    assert_eq!(f.parts.iter().filter(|p| p.file).count(), 128);
    assert!(
        f.parts[..127].iter().all(|p| p.evidence() && p.rank() == 1),
        "decoys: evidence, not 419"
    );
    let decoy = f.parts[0].token_compact().len();
    let sh = f.parts[127].token_compact().len();
    assert!(
        sh > decoy,
        "the shell's compact token ({sh}) is longer than a decoy's ({decoy})"
    );
    assert!(
        127 * (decoy + 1) > LINE_MAX,
        "the decoys alone are over the line"
    );
    let line = f.summary_max(LINE_MAX);
    assert!(line.len() <= LINE_MAX, "{} bytes", line.len());
    assert!(shell_in_line(&line), "{line}");
}

#[test]
fn rank_0_is_the_part_rule_419_blocks_on() {
    let f = scan(
        MP,
        &mp_body(&[
            (
                "a",
                Some("notes.txt"),
                Some("text/plain"),
                b"$_SERVER base64_decode",
            ),
            ("up", Some("shell.php"), Some("image/gif"), SHELL),
        ]),
    );
    assert_eq!(f.parts[0].rank(), 1, "a file with evidence 419 ignores");
    assert_eq!(f.parts[1].rank(), 0, "the disguised shell");
}

/// The class, extension, `~mm` and content markers a token says, as CFM's
/// parse_body_facts reads them, run through rule 419.
fn token_rule419(t: &str) -> bool {
    let t = t.split("!name:").next().unwrap();
    let f: Vec<&str> = t.splitn(6, ':').collect();
    let ext = f[2].strip_prefix('.');
    let last = f[5];
    let mm = last.contains("~mm");
    let hits: Vec<&str> = last
        .split_once('!')
        .map(|(_, h)| h.split('+').collect())
        .unwrap_or_default();
    cfm_body::rule419(f[4], ext, mm, &hits)
}

#[test]
fn a_compact_token_keeps_what_rule_419_needs() {
    // independent review, 2026-12-18: a POLYGLOT that qualifies only by a
    // call next to a superglobal, with the short tag and seven calls: the
    // compact token took eight markers in order (context, calls, then
    // superglobals) and lost the $_GET, so the part was in the line and
    // rule 419 did not block on it
    let body = b"GIF89a\n<? eval( assert( gzinflate( str_rot13( create_function shell_exec passthru( system( proc_open $_GET['c']\n";
    let f = scan(
        MP,
        &mp_body(&[("up", Some("pic.gif"), Some("image/gif"), &body[..])]),
    );
    let p = &f.parts[0];
    assert_eq!(p.rank(), 0, "rule 419 blocks on it");
    assert!(token_rule419(&p.token()), "the whole token: {}", p.token());
    assert!(
        token_rule419(&p.token_compact()),
        "the compact token: {}",
        p.token_compact()
    );
}
