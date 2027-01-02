//! The Site Cache's rules on any bytes, three ways: as a policy file (its checksum put right),
//! refused or answered from; as a request and an answer under a site's policy, no panic, and a `why`
//! that is fit for a log; and what may never be stored is not, whatever stands around it.
#![no_main]
use cfm_cache::answered::{Deed, From, Look, Said, deed, version};
use cfm_cache::{key, page, for_everyone, set_cookie, store, wrote, Answer, Done, Line, Policies, Request, Wrote};
use libfuzzer_sys::fuzz_target;

fn sum(_: &[u8]) -> Option<[u8; 32]> {
    Some([0xab; 32])
}

fn open(rest: &[u8]) -> Result<Policies, String> {
    Policies::open(&[b"CFMCACHE1 1 2 ", "ab".repeat(32).as_bytes(), b"\n", rest].concat(), sum)
}

fn log_fit(r: Result<(), String>) -> bool {
    r.err().is_none_or(|w| w.len() <= 144 && w.bytes().all(|c| c.is_ascii_alphanumeric() || b"_.:-".contains(&c)))
}

fuzz_target!(|d: &[u8]| {
    let _ = Policies::open(d, sum);
    if let Ok(p) = open(d) {
        p.counts();
        for h in d.split(|&c| c == b' ' || c == b'\n') {
            p.of(h);
        }
    }
    let f: Vec<&[u8]> = d.split(|&c| c == b'\n').collect();
    let at = |i: usize| f.get(i).copied().unwrap_or_default();
    let name = at(0);
    let d = Done { method: b"POST", path: at(1), args: at(2), cookie: at(4), authorization: at(5), status: 200, location: at(6) };
    let _ = wrote(&d);
    assert!(wrote(&Done { method: b"GET", ..d }) == Wrote::No && wrote(&Done { status: 403, ..d }) == Wrote::No);
    let file = [&b"h a.test 7 1 30 1\na "[..], name, b"\nt ", name, b"*\nr 1\nend 1\n"].concat();
    let plain = open(b"h a.test 7 1 30 0\nend 1\n").unwrap();
    let own = open(&file).unwrap_or_default();
    for ps in [&plain, &own] {
        let Some(p) = ps.of(b"a.test") else { continue };
        let q = Request { method: b"GET", path: at(1), args: at(2), host: at(3), cookie: at(4), accept: at(5), ..Default::default() };
        assert!(log_fit(page(p, &q)));
        // let in with what is hidden hidden: none of it goes to the site
        if page(p, &Request { hidden: true, ..q }).is_ok() {
            let sent = for_everyone(at(4)).unwrap_or(at(4).to_vec());
            assert!(!sent.split(|&c| c == b';').any(|c| {
                let k = key(c.split(|&c| c == b'=').next().unwrap().trim_ascii());
                k.starts_with(b"cmplz_") || k.starts_with(b"wp_consent_") || k == b"woocommerce_recently_viewed"
            }));
        }
        // a session next to it is seen, however the rest reads
        for session in [&b"PHPSESSID=1"[..], b"wordpress_logged_in_x=1", b"__Host-my_session=1"] {
            let cookie = [at(4), b";", session].concat();
            assert!(page(p, &Request { cookie: &cookie, hidden: true, ..q }).is_err());
        }
        assert!(page(p, &Request { authorization: b"x", ..q }).is_err());
        // a trial says no to what would be let in, and the same as ever to the rest
        let mut trial = p.clone();
        trial.trial = true;
        assert_eq!(page(&trial, &q), page(p, &q).and(Err("trial".into())));
        let line = set_cookie(at(6), at(7), p, true, false);
        if let Line::Site(Some(n)) = &line {
            assert!(key(n).len() <= n.len());
        }
        let a = Answer {
            status: 200,
            cache_control: at(1),
            vary: at(2),
            accel_expires: at(3),
            accel_buffering: at(4),
            length: at(5),
            cookie: Some(&line),
            ..Default::default()
        };
        assert!(log_fit(store(&a)));
        // what follows: nothing opens the cache to an answer with the visitor's own cookie, and the header is one line
        let (may, v) = (store(&a), version(at(0), b"t2"));
        let own = matches!(line, Line::Site(_));
        let d = deed(From::Expired, 200, Some(&Said { yes: may.is_ok(), own, secs: 60, old: 5 }));
        assert!(!own || Deed { drop: true, ..Deed::default() } == d);
        assert!(v >= 0);
        let why = page(p, &q).err();
        let l = Look { asset: true, page: Some((60, 5)), version: v as u64, status: b"MISS", stored: Some(may.as_ref().map(|()| ()).map_err(|w| &w[..])), why: why.as_deref() };
        assert!(l.text().bytes().all(|c| (b' '..=b'~').contains(&c)));
        let cc = [at(1), b"PRIVATE", at(2)].concat();
        assert!(store(&Answer { cache_control: &cc, ..a }).is_err());
        let session = b"PHPSESSID=1; path=/";
        if !at(7).split(|&c| c == b'\n').any(|l| l == session) {
            assert!(store(&Answer { cookie: Some(&set_cookie(session, at(7), p, true, true)), ..a }).is_err());
        }
    }
});
