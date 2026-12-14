fn main() {
    let ct = std::env::args().nth(1).unwrap();
    let body = std::fs::read(std::env::args().nth(2).unwrap()).unwrap();
    let n = cfm_body::markers::Needles::new();
    let f = cfm_body::scan(&n, ct.as_bytes(), &body);
    println!("{}", f.summary());
    for p in &f.parts {
        println!(
            "{:?} key={:?} file={} fname={:?} size={} open={}",
            String::from_utf8_lossy(&p.name),
            p.php_key
                .as_ref()
                .map(|k| String::from_utf8_lossy(k).into_owned()),
            p.file,
            p.filename
                .as_ref()
                .map(|k| String::from_utf8_lossy(k).into_owned()),
            p.size,
            p.open
        );
    }
}
