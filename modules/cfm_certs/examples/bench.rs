//! cargo run --release --example bench [file]: load time of a dump (a
//! generated titan-sized one when no file is given).
use std::time::Instant;

fn main() {
    let input = match std::env::args().nth(1) {
        Some(p) => std::fs::read(p).expect("read"),
        None => {
            let body = "A".repeat(64);
            let pem: String = (0..60).map(|_| format!("{body}\\n")).collect();
            let mut s = String::from(r#"{"version":"bench","complete":true,"exact":["#);
            for i in 0..3420 {
                if i > 0 {
                    s.push(',');
                }
                s.push_str(&format!(r#"{{"host":"h{i}.example.gr","cert_pem":"-----BEGIN CERTIFICATE-----\n{pem}-----END CERTIFICATE-----\n{pem}","key_pem":"-----BEGIN PRIVATE KEY-----\n{pem}-----END PRIVATE KEY-----\n","fingerprint":"{i:064x}"}}"#));
            }
            s.push_str(r#"],"wild":["#);
            for i in 0..83 {
                if i > 0 {
                    s.push(',');
                }
                s.push_str(&format!(r#"{{"suffix":"w{i}.gr","cert_pem":"-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----\n","key_pem":"-----BEGIN PRIVATE KEY-----\nY\n-----END PRIVATE KEY-----\n"}}"#));
            }
            s.push_str("]}");
            s.into_bytes()
        }
    };
    let t = Instant::now();
    let (_, ix, st, blob) = cfm_certs::load(&input, cfm_certs::Limits::default()).expect("load");
    let load = t.elapsed();
    let t = Instant::now();
    let bad = cfm_certs::self_check(&ix, &blob).expect("check");
    println!(
        "input={}B exact={} wild={} ok={} fail={} blob={}B load={:?} self_check={:?} bad={}",
        input.len(),
        ix.exact.len(),
        ix.wild.len(),
        st.ok,
        st.fail,
        blob.len(),
        load,
        t.elapsed(),
        bad
    );
}
