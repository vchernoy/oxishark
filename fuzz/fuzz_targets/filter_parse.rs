#![no_main]
use libfuzzer_sys::fuzz_target;
use oxishark_core::Fields;
use oxishark_filter::Filter;

// Any text may be a display filter: parsing must not panic or hang, and a filter that parses must
// evaluate without panicking on both a populated and an empty frame.
fuzz_target!(|data: &[u8]| {
    let Ok(src) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(f) = Filter::parse(src) {
        let mut fields = Fields::default();
        fields.0 = vec![
            ("ip.version", "4".to_string()),
            ("ip.src", "10.1.2.3".to_string()),
            ("ip.ttl", "64".to_string()),
            ("tcp.srcport", "1234".to_string()),
            ("tcp.flags", "0x0012".to_string()),
            ("dns.qry.name", "a.example".to_string()),
            ("eth.src", "00:11:22:33:44:55".to_string()),
        ];
        let _ = f.matches_reference(1, &fields);
        let _ = f.matches_reference(2, &Fields::default());
    }
});
