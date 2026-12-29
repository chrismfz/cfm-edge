//! The class of a body part from its first bytes. A port of
//! `cfm_body_facts.magic_class` (CFM's `configs/lua/cfm_body_facts.lua`): the
//! same table, read on the lowercased head, so the shadow Lua line and this
//! crate name a part the same way.

/// Bytes of a part looked at for its class.
pub const MAGIC_LEN: usize = 512;

/// Every class, in the Lua module's summary order (`MAGIC_NAMES`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Class {
    Zip,
    Gzip,
    Bzip2,
    Xz,
    Rar,
    SevenZ,
    Pdf,
    Ole,
    Rtf,
    Jpeg,
    Png,
    Gif,
    Webp,
    Tiff,
    Ico,
    HeifMp4,
    Riff,
    Mkv,
    Mp3,
    Ogg,
    Flac,
    Elf,
    Exe,
    Php,
    Xml,
    Svg,
    Html,
    /// PostScript (`.eps`, `.ps`, an old `.ai`): text whose images are ASCII85.
    Ps,
    /// A uuencoded file.
    Uu,
    Text,
    Bin,
    Empty,
}

impl Class {
    pub const ALL: [Class; 32] = [
        Class::Zip,
        Class::Gzip,
        Class::Bzip2,
        Class::Xz,
        Class::Rar,
        Class::SevenZ,
        Class::Pdf,
        Class::Ole,
        Class::Rtf,
        Class::Jpeg,
        Class::Png,
        Class::Gif,
        Class::Webp,
        Class::Tiff,
        Class::Ico,
        Class::HeifMp4,
        Class::Riff,
        Class::Mkv,
        Class::Mp3,
        Class::Ogg,
        Class::Flac,
        Class::Elf,
        Class::Exe,
        Class::Php,
        Class::Xml,
        Class::Svg,
        Class::Html,
        Class::Ps,
        Class::Uu,
        Class::Text,
        Class::Bin,
        Class::Empty,
    ];

    /// The name the Lua line uses.
    pub fn name(self) -> &'static str {
        match self {
            Class::Zip => "zip",
            Class::Gzip => "gzip",
            Class::Bzip2 => "bzip2",
            Class::Xz => "xz",
            Class::Rar => "rar",
            Class::SevenZ => "7z",
            Class::Pdf => "pdf",
            Class::Ole => "ole",
            Class::Rtf => "rtf",
            Class::Jpeg => "jpeg",
            Class::Png => "png",
            Class::Gif => "gif",
            Class::Webp => "webp",
            Class::Tiff => "tiff",
            Class::Ico => "ico",
            Class::HeifMp4 => "heif_mp4",
            Class::Riff => "riff",
            Class::Mkv => "mkv",
            Class::Mp3 => "mp3",
            Class::Ogg => "ogg",
            Class::Flac => "flac",
            Class::Elf => "elf",
            Class::Exe => "exe",
            Class::Php => "php",
            Class::Xml => "xml",
            Class::Svg => "svg",
            Class::Html => "html",
            Class::Ps => "ps",
            Class::Uu => "uu",
            Class::Text => "text",
            Class::Bin => "bin",
            Class::Empty => "empty",
        }
    }

    /// The group a declared type or an extension can promise: a binary one,
    /// or Script, the text a script extension's bytes are (PHP source opens
    /// with `<?php` or with HTML, a CGI script with text).
    pub fn group(self) -> Option<Group> {
        Some(match self {
            Class::Php | Class::Text | Class::Html | Class::Xml | Class::Svg => Group::Script,
            Class::Zip | Class::Gzip | Class::Bzip2 | Class::Xz | Class::Rar | Class::SevenZ => {
                Group::Archive
            }
            Class::Pdf => Group::Pdf,
            Class::Jpeg | Class::Png | Class::Gif | Class::Webp | Class::Tiff | Class::Ico => {
                Group::Image
            }
            Class::HeifMp4 | Class::Riff | Class::Mkv | Class::Mp3 | Class::Ogg | Class::Flac => {
                Group::Media
            }
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    Archive,
    Pdf,
    Image,
    Media,
    /// A server-side script: the extension or declared type a web server
    /// may run (PHP, CGI, ASP/JSP, `.htaccess`).
    Script,
}

impl Group {
    /// A binary format whose compressed or encoded bytes make a short
    /// marker such as `<?=` a chance match (the 2026-12-15 fleet reading:
    /// every `php_echo` hit in an image, a PDF or a zip was one).
    pub fn binary(self) -> bool {
        !matches!(self, Group::Script)
    }
}

// (prefix as the lowercased head reads it, class); first match wins.
const TABLE: &[(&[u8], Class)] = &[
    (b"pk\x03\x04", Class::Zip),
    (b"pk\x05\x06", Class::Zip),
    (b"pk\x07\x08", Class::Zip),
    (b"\x1f\x8b", Class::Gzip),
    (b"bzh", Class::Bzip2),
    (b"\xfd7zxz\x00", Class::Xz),
    (b"rar!\x1a\x07", Class::Rar),
    (b"7z\xbc\xaf\x27\x1c", Class::SevenZ),
    (b"%pdf-", Class::Pdf),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", Class::Ole),
    (b"{\\rtf", Class::Rtf),
    (b"\xff\xd8\xff", Class::Jpeg),
    (b"\x89png\r\n\x1a\n", Class::Png),
    (b"gif87a", Class::Gif),
    (b"gif89a", Class::Gif),
    (b"ii*\x00", Class::Tiff),
    (b"mm\x00*", Class::Tiff),
    (b"\x00\x00\x01\x00", Class::Ico),
    (b"\x1ae\xdf\xa3", Class::Mkv),
    (b"id3", Class::Mp3),
    (b"oggs", Class::Ogg),
    (b"flac", Class::Flac),
    (b"\x7felf", Class::Elf),
    (b"<?php", Class::Php),
    (b"<?=", Class::Php),
    (b"<?xml", Class::Xml),
    (b"<svg", Class::Svg),
    (b"<!doctype", Class::Html),
    (b"<html", Class::Html),
];

fn is_ctrl(b: u8) -> bool {
    // the Lua class [%z\1-\8\14-\26\28-\31]: NUL, the C0 controls but TAB / LF /
    // VT / FF / CR and ESC
    matches!(b, 0..=8 | 14..=26 | 28..=31)
}

/// The class of a part from its first bytes (any case; at most MAGIC_LEN are read).
pub fn classify(head: &[u8]) -> Class {
    if head.is_empty() {
        return Class::Empty;
    }
    let n = head.len().min(MAGIC_LEN);
    let mut lb = [0u8; MAGIC_LEN];
    for (d, s) in lb.iter_mut().zip(&head[..n]) {
        *d = s.to_ascii_lowercase();
    }
    let s = &lb[..n];
    // an ISO-BMFF box (mp4, heic, avif) first: its size field may be 00 00 01 00
    if s.len() >= 8 && &s[4..8] == b"ftyp" {
        return Class::HeifMp4;
    }
    for (p, c) in TABLE {
        if s.starts_with(p) {
            return *c;
        }
    }
    if s.starts_with(b"riff") {
        return if s.len() >= 12 && &s[8..12] == b"webp" {
            Class::Webp
        } else {
            Class::Riff
        };
    }
    // an MPEG audio frame with no ID3 tag in front (raw mp3 / mp2): the
    // 11-bit sync, a version that is not the reserved one, Layer III or II
    // (Layer I, `FF FE` / `FF FF`, is what a UTF-16LE byte-order mark looks
    // like, and no upload is Layer I), a bitrate and a sample rate that are
    // not the reserved values
    if s.len() >= 3
        && s[0] == 0xff
        && s[1] & 0xe0 == 0xe0
        && (s[1] >> 3) & 3 != 1
        && matches!((s[1] >> 1) & 3, 1 | 2)
        && s[2] >> 4 != 0xf
        && (s[2] >> 2) & 3 != 3
    {
        return Class::Mp3;
    }
    let ctrl = s.iter().any(|&b| is_ctrl(b));
    if s.starts_with(b"mz") && ctrl {
        return Class::Exe;
    }
    if ctrl {
        Class::Bin
    } else if s.starts_with(b"%!ps") {
        Class::Ps
    } else if uuencoded(s) {
        Class::Uu
    } else {
        Class::Text
    }
}

/// `begin 644 name`: the first line of a uuencoded file (three or four octal digits).
fn uuencoded(s: &[u8]) -> bool {
    let Some(mode) = s.strip_prefix(b"begin ") else {
        return false;
    };
    let n = mode.iter().take_while(|b| matches!(b, b'0'..=b'7')).count();
    matches!(n, 3 | 4) && mode.get(n) == Some(&b' ')
}

/// A file name that says what the first line does (`Ps`, `Uu`), with no script
/// extension anywhere in it (`a.php2.eps`, `a.php;.eps`). Any case. Not a name
/// over 255 bytes: its front may be cut off, and no file has one.
pub fn encoded_name(class: Class, basename: &[u8]) -> bool {
    let n = basename.to_ascii_lowercase();
    let mut comps = n.rsplit(|&c| c == b'.');
    let ext = comps.next().unwrap_or_default();
    let says = match class {
        Class::Ps => matches!(ext, b"eps" | b"epsf" | b"epsi" | b"ps" | b"ai"),
        Class::Uu => matches!(ext, b"uu" | b"uue"),
        _ => false,
    };
    let script = |c: &[u8]| {
        let l = c.iter().take_while(|b| b.is_ascii_alphanumeric()).count();
        let word = std::str::from_utf8(&c[..l]).unwrap_or_default();
        ext_group(word) == Some(Group::Script)
    };
    // the first component is the name itself: `php.eps`, `inc.eps`
    let inner: Vec<&[u8]> = comps.collect();
    says && basename.len() <= 255
        && !inner.is_empty()
        && !inner.iter().rev().skip(1).any(|c| script(c))
}

/// The group an extension promises (lowercase, without the dot).
pub fn ext_group(ext: &str) -> Option<Group> {
    Some(match ext {
        "zip" | "gz" | "tgz" | "bz2" | "xz" | "rar" | "7z" => Group::Archive,
        "pdf" => Group::Pdf,
        "jpg" | "jpeg" | "jpe" | "png" | "gif" | "webp" | "tif" | "tiff" | "ico" => Group::Image,
        "heic" | "heif" | "avif" | "mp4" | "m4a" | "mov" | "3gp" | "webm" | "mkv" | "mp3"
        | "ogg" | "wav" | "flac" | "avi" => Group::Media,
        // a server-side script: what a web server runs, whatever the bytes
        "php" | "php2" | "php3" | "php4" | "php5" | "php6" | "php7" | "php8" | "phtml" | "pht"
        | "phps" | "phar" | "inc" | "shtml" | "cgi" | "pl" | "asp" | "aspx" | "jsp" | "jspx"
        | "htaccess" => Group::Script,
        _ => return None,
    })
}

/// A file name a web server runs whatever its last extension says: a
/// script extension before it (`shell.php.jpg`, which Apache runs as PHP
/// under an `AddHandler` mapping), or PHP's per-directory ini (`.user.ini`,
/// `php.ini`: `auto_prepend_file` makes any upload run as PHP). Any case.
pub fn script_name(basename: &[u8]) -> bool {
    let n = basename.to_ascii_lowercase();
    if n == b".user.ini" || n == b"php.ini" {
        return true;
    }
    // inside the name: PHP's own extensions, and the other handlers an
    // AddHandler mapping runs (pl, cgi, shtml, inc). `logo.pl.png` (a
    // language code) is caught too; 0 such names in the uploads of titan,
    // virgo and earth (2026-12-16), and the cost is a scan, not a block
    let comps: Vec<&[u8]> = n.split(|&c| c == b'.').collect();
    comps.len() > 2
        && comps[1..comps.len() - 1].iter().any(|c| {
            matches!(
                *c,
                b"php"
                    | b"php3"
                    | b"php4"
                    | b"php5"
                    | b"php7"
                    | b"php8"
                    | b"phtml"
                    | b"pht"
                    | b"phar"
                    | b"pl"
                    | b"cgi"
                    | b"shtml"
                    | b"inc"
            )
        })
}

/// The group a declared media type promises (lowercase, no parameters).
pub fn ct_group(ct: &str) -> Option<Group> {
    match ct {
        "image/svg+xml" | "image/bmp" | "image/x-ms-bmp" => None,
        "image/heic" | "image/heif" | "image/avif" => Some(Group::Media),
        "application/pdf" => Some(Group::Pdf),
        "application/x-php"
        | "application/x-httpd-php"
        | "application/php"
        | "text/x-php"
        | "text/php" => Some(Group::Script),
        "application/zip"
        | "application/x-zip-compressed"
        | "application/gzip"
        | "application/x-gzip"
        | "application/x-rar-compressed"
        | "application/x-7z-compressed" => Some(Group::Archive),
        _ if ct.starts_with("image/") => Some(Group::Image),
        _ if ct.starts_with("video/") || ct.starts_with("audio/") => Some(Group::Media),
        _ => None,
    }
}
