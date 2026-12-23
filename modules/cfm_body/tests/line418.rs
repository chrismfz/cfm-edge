//! The facts line keeps what CFM's rule 418 blocks on: a file with PHP in it
//! and a marker past the window. What is asked here is asked of the LINE, read
//! as CFM's Lua reads it, not of the parts.
mod common;
use cfm_body::{Facts, Limits, Policy, Scanner};
use common::*;

const WIN: usize = 32 * 1024;
const LINE_MAX: usize = 4096;
const CT: &[u8] = b"multipart/form-data; boundary=b";
/// PHP names an early reader sees, no two of them the same marker.
const EARLY: &[u8] =
    b"%3c%3fphp \\u003c?php \\u003c\\u003fphp %3c%3f%3d b374k c99shell r57shell indoxploit 0byt3m1n1 weevely ";
const CALLS: &[u8] = b"file_put_contents move_uploaded_file create_function php://x union+select union%20select union select information_schema ";

fn file(name: &str, filename: &str, ct: &str, content: &[u8]) -> Vec<u8> {
    let mut b = format!("--b\r\nContent-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\nContent-Type: {ct}\r\n\r\n").into_bytes();
    b.extend_from_slice(content);
    b.extend_from_slice(b"\r\n");
    b
}

/// `n` files whose bytes are an mp4's, under names ending `ext`, with calls in
/// them and no PHP: 418 does not block on one, 419 does if `ext` is a script's.
fn decoys(n: usize, ext: &str) -> Vec<u8> {
    let content = [&b"\0\0\0\x18ftypmp42"[..], &[b'x'; 100], CALLS].concat();
    (0..n)
        .flat_map(|i| {
            file(
                &format!("decoy_file_n_{i:03}"),
                &format!("r.{ext}"),
                "image/gif",
                &content,
            )
        })
        .collect()
}

fn padding() -> Vec<u8> {
    let mut b = b"--b\r\nContent-Disposition: form-data; name=\"p\"\r\n\r\n".to_vec();
    b.extend(vec![b'x'; WIN + 100]);
    b.extend_from_slice(b"\r\n");
    b
}

fn facts(parts: &[&[u8]], limits: Limits) -> Facts {
    let mut s = Scanner::new(needles(), CT, limits, Policy::default());
    for p in parts {
        s.feed(p);
    }
    s.feed(b"--b--\r\n");
    s.finish()
}

/// Rules 419 and 418 (its block) on the parts a line lists.
fn rules(line: &str) -> (bool, bool) {
    let (mut r419, mut r418) = (false, false);
    for t in line.split(' ').filter(|t| t.starts_with("F:")) {
        let t = t.split("!name:").next().unwrap();
        let f: Vec<&str> = t.splitn(6, ':').collect();
        let hits: Vec<&str> = f[5]
            .split_once('!')
            .map(|(_, h)| h.split('+').collect())
            .unwrap_or_default();
        r419 |= cfm_body::rule419(f[4], f[2].strip_prefix('.'), f[5].contains("~mm"), &hits);
        r418 |= hits.iter().any(|h| h.starts_with("past_")) && cfm_body::rule418(f[4], &hits);
    }
    (r419, r418)
}

#[test]
fn a_compact_token_keeps_a_past_marker_when_the_late_one_is_the_ninth() {
    // ten PHP-looking names early, then the shell past 32 KB: its only past
    // marker came after the eight a compact token keeps (review, 2026-12-22)
    for late in [&b"<?=`id`?>"[..], b"<? include '/tmp/x';", b"base64_decode"] {
        let shell = file(
            "up",
            "x.txt",
            "text/plain",
            &[EARLY, &[b'x'; WIN + 100], late].concat(),
        );
        let f = facts(
            &[&shell, &decoys(19, "abcdefghijklmnop")],
            Limits::default(),
        );
        assert!(f.parts[0].rule418(), "{}", f.parts[0].token());
        let line = f.summary_max(LINE_MAX);
        assert!(line.contains(" drop="), "compact tokens are in use: {line}");
        assert_eq!(rules(&line), (false, true), "{line}");
        let t = f.parts[0].token_compact();
        let kept = t.split_once('!').unwrap().1.split('+');
        assert_eq!(kept.filter(|m| !m.starts_with("past_")).count(), 8, "{t}");
    }
}

#[test]
fn files_419_blocks_on_leave_room_for_one_418_blocks_on() {
    // a vhost may exclude 419: its files, ranked first, then pushed the file
    // rule 418 blocks on off the line (review, 2026-12-22)
    let shell = file(
        "upload_the_shell",
        "shell.php",
        "image/x",
        b"<?php system($_GET[1]); ?>",
    );
    let honest = file(
        "upload_the_shell",
        "shell.php",
        "text/plain",
        b"<?php system($_GET[1]); ?>",
    );
    for n in [1, 19, 60, 400] {
        for last in [&shell, &honest] {
            let limits = Limits {
                php_max_file_uploads: 1000,
                ..Limits::default()
            };
            let f = facts(&[&padding(), &decoys(n, "htaccess"), last], limits);
            assert!(f.parts.last().unwrap().rule418());
            let line = f.summary_max(LINE_MAX);
            assert!(line.len() <= LINE_MAX);
            assert_eq!(rules(&line), (true, true), "{n}: {line}");
            // one 418 file, in its place in the body, and the rest as before
            assert!(
                line.split(" drop=")
                    .next()
                    .unwrap()
                    .rsplit(' ')
                    .next()
                    .unwrap()
                    .starts_with("F:upload_the_shell"),
                "{line}"
            );
        }
    }
}

#[test]
fn a_file_with_php_and_nothing_past_is_not_418s() {
    // PHP within the window is the Lua rules': such a file must not take the
    // place kept for one 418 blocks on
    let early = file("a", "a.txt", "text/plain", b"<?php system($_GET[1]); ?>");
    let f = facts(&[&early, &padding()], Limits::default());
    assert!(!f.parts[0].rule418(), "{}", f.parts[0].token());
    let late = file("z", "z.txt", "text/plain", b"<?php system($_GET[1]); ?>");
    let f = facts(&[&early, &padding(), &late], Limits::default());
    assert!(!f.parts[0].rule418() && f.parts[2].rule418());
    // forty of them first, long tokens: the late file is the one listed first
    let many: Vec<u8> = (0..60)
        .flat_map(|i| {
            file(
                &format!("early_file_number_{i:03}"),
                "a.abcdefghijklmnop",
                "text/plain",
                &[&b"<?php eval( assert( system( $_GET "[..], CALLS].concat(),
            )
        })
        .collect();
    let limits = Limits {
        php_max_file_uploads: 1000,
        ..Limits::default()
    };
    let f = facts(&[&many, &padding(), &late], limits);
    assert!(f.parts.iter().filter(|p| p.rule418()).count() == 1);
    let line = f.summary_max(LINE_MAX);
    assert_eq!(rules(&line), (false, true), "{line}");
}

#[test]
fn markers_in_front_of_the_delimiter_in_the_same_chunk_count() {
    // an image holding the body's own delimiter: what stands before it in the
    // same chunk is read too
    let mut c = b"GIF89a".to_vec();
    c.extend(vec![1u8; 600]);
    c.extend_from_slice(b"system( <?php --b shell_exec");
    let b = file("u", "a.gif", "image/gif", &c);
    let whole = facts(&[&b], Limits::default());
    let names: Vec<&str> = whole.parts[0].hits.iter().map(|h| h.name()).collect();
    assert_eq!(names, ["system", "php_tag", "shell_exec"]);
    let bytes: Vec<&[u8]> = b.chunks(1).collect();
    assert_eq!(facts(&bytes, Limits::default()), whole);
}

#[test]
fn a_declared_type_is_cut_after_its_bytes_became_text() {
    // 256 bytes that are not UTF-8 are 768 as text
    let mut b =
        b"--b\r\nContent-Disposition: form-data; name=\"u\"; filename=\"a.gif\"\r\nContent-Type: "
            .to_vec();
    b.extend([0xff; 300]);
    b.extend_from_slice(b"\r\n\r\nGIF89a\r\n");
    let f = facts(&[&b], Limits::default());
    let ct = f.parts[0].ct.as_deref().unwrap();
    assert!((250..=256).contains(&ct.len()), "{}", ct.len());
}

#[test]
fn spaces_inside_a_long_name_are_kept() {
    // only the spaces in FRONT of a name are dropped past 256
    let name = format!("{} b  c", "a".repeat(400));
    let limits = Limits {
        max_name: 1000,
        ..Limits::default()
    };
    let f = facts(
        &[&file(&name, "a.gif", "image/gif", b"GIF89a")],
        limits.clone(),
    );
    assert_eq!(f.parts[0].name, name.as_bytes());
    let ue = b"application/x-www-form-urlencoded";
    let mut s = Scanner::new(needles(), ue, limits, Policy::default());
    s.feed(format!("{name}=1").as_bytes());
    assert_eq!(s.finish().parts[0].name, name.as_bytes());
}

#[test]
fn files_418_blocks_on_have_places_of_their_own_inside_a_cancelled_file() {
    // what PHP finds inside files MAX_FILE_SIZE cancels is counted apart, so
    // it takes no place of a file sent openly
    let shell = |name: &str| {
        format!("--b\r\nContent-Disposition: form-data; name=\"{name}\"; filename=\"s.txt\"\r\n\r\n<?php system(1);")
    };
    let mut b = padding();
    b.extend_from_slice(
        b"--b\r\nContent-Disposition: form-data; name=\"MAX_FILE_SIZE\"\r\n\r\n9\r\n",
    );
    for _ in 0..6 {
        let mut c = vec![b'x'; 10238];
        c.extend(shell("in").bytes());
        b.extend(file("o", "o.bin", "text/plain", &c));
    }
    b.extend(shell("out").bytes());
    b.extend_from_slice(b"\r\n");
    let limits = Limits {
        max_parts: 0,
        php_max_file_uploads: 7,
        ..Limits::default()
    };
    let f = facts(&[&b], limits);
    let n = |name: &[u8]| {
        f.parts
            .iter()
            .filter(|p| p.name == name && p.rule418())
            .count()
    };
    assert_eq!((n(b"o"), n(b"in"), n(b"out")), (6, 6, 1), "{}", f.summary());
}

#[test]
fn a_line_with_room_for_one_token_holds_the_right_one() {
    let many = Limits {
        php_max_file_uploads: 1000,
        ..Limits::default()
    };
    let names = |f: &Facts, max: usize| -> Vec<String> {
        let line = f.summary_max(max);
        (line.split(' ').filter(|t| t.starts_with("F:")))
            .map(|t| t.split(':').nth(1).unwrap().to_string())
            .collect()
    };
    // the shortest line that lists a file
    let first = |f: &Facts| {
        (60..LINE_MAX)
            .map(|max| names(f, max))
            .find(|n| !n.is_empty())
            .unwrap()
    };
    let shell = |name: &str| file(name, "s.txt", "text/plain", b"<?php system(1);");
    let odd = decoys(30, "abcdefghijklmnop");
    // 419's file before 418's, though it comes later in the body
    let disguised = [&b"\0\0\0\x18ftypmp42"[..], b"<?php system(1);"].concat();
    let disguised = file("dis", "s.txt", "text/plain", &disguised);
    let f = facts(&[&padding(), &shell("she"), &disguised, &odd], many.clone());
    assert!(f.parts[2].rule419() && f.parts[1].rule418() && !f.parts[1].rule419());
    let max = f.summary_max(LINE_MAX);
    assert_eq!(rules(&max), (true, true), "{max}");
    let dis = (60..LINE_MAX)
        .map(|m| names(&f, m))
        .find(|n| n.contains(&"dis".to_string()))
        .unwrap();
    assert!(!dis.contains(&"she".to_string()), "{dis:?}");
    // a file sent openly before one found inside a file PHP cancels
    let mut b = padding();
    b.extend_from_slice(
        b"--b\r\nContent-Disposition: form-data; name=\"MAX_FILE_SIZE\"\r\n\r\n9\r\n",
    );
    let mut c = vec![b'x'; 10238];
    c.extend_from_slice(b"--b\r\nContent-Disposition: form-data; name=\"hid\"; filename=\"s.txt\"\r\n\r\n<?php system(1);");
    b.extend(file("op", "o.bin", "text/plain", &c));
    b.extend(odd.iter());
    let f = facts(&[&b, &shell("out")], many.clone());
    let of = |name: &[u8]| f.parts.iter().find(|p| p.name == name && p.rule418());
    assert!(of(b"hid").unwrap().inside && !of(b"out").unwrap().inside);
    // (the three tokens are as long)
    let open = first(&f);
    assert!(open == ["op"] || open == ["out"], "{open:?}");
    // a token that does not fit does not keep out a shorter one behind it
    let long = file(
        "long_name_of_a_file",
        "s.abcdefghijklmnop",
        "text/plain",
        &[&b"<?php system( eval( assert( $_GET "[..], CALLS].concat(),
    );
    let short419: Vec<u8> = (0..30)
        .flat_map(|_| {
            file(
                "d",
                "r.htaccess",
                "image/gif",
                b"\0\0\0\x18ftypmp42 system(",
            )
        })
        .collect();
    let f = facts(&[&padding(), &long, &shell("s"), &short419], many);
    assert!(f.parts[1].rule418() && f.parts[2].rule418());
    assert!(f.parts[1].token_compact().len() > f.parts[3].token_compact().len());
    // from the first line with room for 419's token and the short one on
    let from = (60..1000).find(|m| rules(&f.summary_max(*m)) == (true, true));
    let from = from.unwrap();
    assert_eq!(names(&f, from), ["s", "d"]);
    for m in from..1000 {
        let line = f.summary_max(m);
        assert_eq!(rules(&line), (true, true), "{m}: {line}");
    }
}

#[test]
fn files_419_blocks_on_do_not_take_the_last_place_of_one_418_blocks_on() {
    // Past max_parts the files 419 blocks on have php_max_file_uploads places.
    // After a MAX_FILE_SIZE cancel PHP counts the fewer files of two readings,
    // so ten it stores can be twenty here: a shell after them was never listed
    // (independent review, 2026-12-23)
    let mp4 = b"\0\0\0\x18ftypmp42";
    let mut b: Vec<u8> = b"--b\r\nContent-Disposition: form-data; name=\"z\"\r\n\r\n1\r\n".repeat(256);
    let mfs = |n: u8| format!("--b\r\nContent-Disposition: form-data; name=\"MAX_FILE_SIZE\"\r\n\r\n{n}\r\n");
    b.extend(mfs(9).bytes());
    let decoy = |name: &str, size: usize| {
        let mut f = format!("--b\nContent-Disposition: form-data; name=\"{name}\"; filename=\"r.htaccess\"\nContent-Type: image/gif\n\n").into_bytes();
        let to = f.len() + size;
        f.extend_from_slice(mp4);
        f.resize(to.max(f.len()), b'x');
        f
    };
    for _ in 0..12 {
        b.extend(decoy("a", 10238));
        b.extend_from_slice(b"--b\nContent-Disposition: form-data; name=\"q\"\n");
        b.extend(decoy("b", 0));
        b.push(b'\n');
    }
    b.extend(mfs(0).bytes());
    let shell = file("she", "shell.php", "image/gif", b"<?php system($_GET[1]);");
    let limits = Limits {
        php_max_file_uploads: 20,
        ..Limits::default()
    };
    // one PHP does not store (its name) is not the file the rule needs
    let unstored = file("[x]", "shell.php", "image/gif", b"<?php system($_GET[1]);");
    let f = facts(&[&b, &unstored, &shell, &shell], limits);
    let hidden = f.unkept_evidence;
    let not_read = f.parts.iter().find(|p| p.name == b"[x]").unwrap();
    assert!(not_read.rule418() && not_read.rank() == 2);
    let shells = f.parts.iter().filter(|p| p.rank() <= 1 && p.rule418());
    let shells = shells.count();
    let decoys = (f.parts.iter()).filter(|p| p.rank() == 0 && !p.rule418());
    assert_eq!((decoys.count(), shells), (20, 1), "{}", f.summary());
    // one is all the rule needs: the second is counted
    assert!(hidden >= 1);
    let line = f.summary_max(LINE_MAX);
    assert_eq!(rules(&line), (true, true), "{line}");
}
