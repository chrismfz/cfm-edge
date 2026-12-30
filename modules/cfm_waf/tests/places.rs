//! CFM's rule 447: a PHP file asked for in a folder that holds data, or code that only others
//! include. No Lua was ever behind it.
use cfm_waf::{form, Asked, RuleSet};

const R447: &str = include_str!("fixtures/rule-447.json");

fn load() -> RuleSet {
    let s = RuleSet::load(format!(r#"{{"version": 1, "window": 32768, "rules": [{R447}]}}"#).as_bytes());
    assert!(s.error.is_none() && s.not_loaded.is_empty(), "{}", s.summary());
    s
}

/// The tag of its hit, `-` for none. The path as nginx hands it over: decoded once.
fn ask(s: &RuleSet, raw: &str) -> String {
    let (path, query) = raw.split_once('?').unwrap_or((raw, ""));
    let uri = form::decode(path.as_bytes());
    let a = s.ask(&Asked {
        method: b"GET",
        uri: Some(&uri),
        raw_uri: Some(raw.as_bytes()),
        query: Some(query.as_bytes()),
        body: Some(b""),
        body_budget: 8192,
        headers: &[],
        ..Asked::default()
    });
    assert!(a.unread.is_empty() && a.faults.is_empty(), "{a:?}");
    assert!(a.hits.len() < 2, "{a:?}");
    a.hits.first().map_or("-".into(), |h| h.tag.to_string())
}

#[test]
fn a_php_file_in_a_folder_of_data() {
    let s = load();
    for (tag, paths) in [
        ("UPLOADS", &["/wp-content/uploads/x.php", "/wp-content/uploads/2026/12/a.phtml", "/wp-content/uploads/a.phtm", "/cpsess1/wp-content/uploads/x.php", "/blog/wp-content/uploads/x.php?c=id", "/wp-content/uploads/index.php"][..]),
        ("CACHE", &["/wp-content/cache/x.php", "/wp-content/cache/min/1/a.php7", "/wp-content/cache/autoptimize/shell.php", "/wp-content/cache/autoptimize/autoptimize_1.php/x"]),
        ("MU_PLUGINS", &["/wp-content/mu-plugins/x.php", "/wp-content/mu-plugins/a/b.php"]),
        ("CONTENT_DATA", &["/wp-content/languages/x.php", "/wp-content/upgrade/a/x.php", "/wp-content/fonts/x.pht", "/wp-content/backups-dup-lite/x.php", "/wp-content/blogs.dir/2/files/x.php"]),
        ("CONTENT", &["/wp-content/shop.php", "/wp-content/index.php", "/wp-content/webpc-passthru.php/x", "/wp-content/xwebpc-passthru.php"]),
        ("INCLUDES", &["/wp-includes/ID3/about.php", "/wp-includes/version.php", "/a/b/wp-includes/js/tinymce/themes/home.php", "/wp-includes/js/tinymce/wp-tinymce.php/x"]),
        ("ADMIN", &["/wp-admin/images/admin.php", "/wp-admin/css/colors/x.php", "/wp-admin/js/x.phar", "/wp-admin/includes/class-ftp.php", "/wp-admin/maint/x.php"]),
        ("WELL_KNOWN", &["/.well-known/file.php", "/.well-known/acme-challenge/x.php", "/.well-known/pki-validation/x.php?a=1"]),
        ("SITE_DIR", &["/images/x.php", "/images/a/b.php", "/tmp/x.php", "/temp/x.php", "/files/x.php", "/uploads/x.php", "/logs/x.php", "/backup/x.php", "/temp/wp-admin/admin-ajax.php", "/sites/default/files/x.php"]),
    ] {
        for p in paths {
            assert_eq!(ask(&s, p), tag, "{p}");
        }
    }
}

/// The ways to write such a path that still reach the file.
#[test]
fn however_it_is_written() {
    let s = load();
    for p in [
        "/wp-content/uploads/x.PHP", "/WP-Content/Uploads/x.php", "/wp%2Dcontent/uploads/x%2Ephp", "/wp-content/uploads/x.php/",
        "/wp-content/uploads/x.php/a/b.css", "/wp-content/uploads/x.php/a.jpg?c=id", "/wp-content/uploads/%0Ax.php", "/wp-content/uploads/%FF.php",
        "/wp-content/uploads/a.php/b.php", "/wp-content/uploads/x.php5", "/wp-content/uploads/x.php81",
    ] {
        assert_eq!(ask(&s, p), "UPLOADS", "{p}");
    }
}

#[test]
fn what_sites_are_asked_for() {
    let s = load();
    for p in [
        "/", "/index.php", "/wp-login.php", "/wp-admin/admin-ajax.php", "/wp-admin/load-styles.php?c=1", "/wp-admin/network/admin.php", "/wp-admin/user/index.php", "/wp-cron.php", "/xmlrpc.php",
        // PHP that visitors do run: scripts and styles through Autoptimize, images through WebP Converter
        "/wp-content/cache/autoptimize/autoptimize_single_0a1b2c.php", "/wp-content/cache/autoptimize/js/autoptimize_0a1b.php?ver=1",
        "/wp-content/cache/autoptimize/2/css/autoptimize_0a1b.php", "/wp-content/webpc-passthru.php?src=/wp-content/uploads/a.jpg",
        "/wp-content/webp-express/webp-on-demand.php", "/wp-admin/maint/repair.php", "/wp-includes/js/tinymce/wp-tinymce.php?c=1",
        // of plugins and themes
        "/wp-content/plugins/a/uploads/x.php", "/wp-content/plugins/a/images/x.php", "/wp-content/plugins/litespeed-cache/guest.vary.php", "/wp-content/themes/a/css/style.php", "/wp-content/plugins/a/cache/x.php",
        // of Joomla and others: media, cache, a template's folders, and these names further down
        "/media/plugin_googlemap2/site/googlemaps/googlemaps.css.php", "/cache/js-0a1b.php", "/templates/a/images/x.php", "/modules/a/tmp/x.php", "/img/index.php", "/shop/images/x.php",
        // not a script
        "/wp-content/uploads/2026/12/a.jpg", "/wp-content/uploads/", "/wp-content/uploads/x.php.jpg", "/wp-content/uploads/a.phpx", "/wp-content/uploads/php/a.png", "/images/a.png?x=/images/a.php", "/wp-includes/js/jquery/jquery.min.js", "/.well-known/acme-challenge/token",
        "/wp-content-old/uploads/x.php",
        // another script runs, and has the rest as its path
        "/index.php/wp-content/uploads/x.php", "/remote.php/dav/files/a/wp-content/uploads/x.php", "/pluginfile.php/1/a/files/x.php", "/index.php/.well-known/x.php",
    ] {
        assert_eq!(ask(&s, p), "-", "{p}");
    }
}

/// A folder's name is no way around it: only a script in front of it is.
#[test]
fn a_folder_called_like_a_script() {
    let s = load();
    assert_eq!(ask(&s, "/wp-content/uploads/a.php/wp-content/plugins/x.php"), "UPLOADS");
    assert_eq!(ask(&s, "/wp-content/uploads/a.php/wp-content/uploads/x.php"), "UPLOADS");
    assert_eq!(ask(&s, "/images/a.php/wp-content/plugins/x.php"), "SITE_DIR");
    // nor is one of the scripts let through, behind another
    assert_eq!(ask(&s, "/wp-content/cache/a.php/wp-content/cache/autoptimize/autoptimize_1.php"), "CACHE");
    assert_eq!(ask(&s, "/wp-content/a.php/wp-content/webpc-passthru.php"), "CONTENT");
    assert_eq!(ask(&s, "/wp-admin/css/a.php/wp-admin/maint/repair.php"), "ADMIN");
    assert_eq!(ask(&s, "/blog/wp-content/cache/autoptimize/autoptimize_1.php"), "-");
}

/// Whatever stands behind a script, the hit's tag is its own folder's or one before it in the rule:
/// so a step up by tag, in this order, cannot be taken back by the client.
#[test]
fn a_tag_is_never_one_further_down() {
    let s = load();
    let folders = [
        ("UPLOADS", "wp-content/uploads"), ("CACHE", "wp-content/cache"), ("MU_PLUGINS", "wp-content/mu-plugins"), ("CONTENT_DATA", "wp-content/fonts"),
        ("INCLUDES", "wp-includes"), ("ADMIN", "wp-admin/css"), ("WELL_KNOWN", ".well-known"), ("SITE_DIR", "images"), ("CONTENT", "wp-content"),
    ];
    for (i, (_, own)) in folders.iter().enumerate() {
        for (_, other) in &folders {
            let p = format!("/{own}/x.php/{other}/");
            let tag = ask(&s, &p);
            let at = folders.iter().position(|f| f.0 == tag);
            assert!(at.is_some_and(|n| n <= i), "{p}: {tag}");
        }
    }
}

/// Long paths, written against its patterns.
#[test]
fn what_it_costs_at_worst() {
    let s = load();
    for p in ["/wp-content/uploads/", "/wp-content/cache/autoptimize/autoptimize_", ".php", "/a.ph", "/wp-admin/css/.phtm", "/.well-known/.pha"] {
        let raw = format!("/images/wp-content/{}", p.repeat(8000 / p.len()));
        let started = std::time::Instant::now();
        for _ in 0..200 {
            ask(&s, &raw);
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(4), "{p}: {:?}", started.elapsed());
    }
}
