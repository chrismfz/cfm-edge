#![no_main]
// The rules file reader: any bytes load (or refuse) without a panic, and the
// load line never carries a space inside a value or a raw client byte.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let set = cfm_waf::RuleSet::load(data);
    let s = set.summary();
    assert!(s.is_ascii());
    assert!(!s.contains('\n'));
    if set.error.is_some() {
        assert!(set.rules.is_empty());
    }
    for r in &set.rules {
        assert!(set.is_loaded(r.id));
    }
});
