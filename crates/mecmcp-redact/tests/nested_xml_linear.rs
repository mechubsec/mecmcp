//! Whether a value is secret depends on every open element, but the cost per
//! value must not grow with their number or the length of their names. Devices
//! supply this input.

#![allow(clippy::unwrap_used)]

use mecmcp_redact::{Profile, junos, redact_xml_str, redact_xml_str_with_profile};
use std::time::{Duration, Instant};

const DEPTH: usize = 20_000;

/// Time one pass over `open` repeated `DEPTH` times, then check the output.
fn assert_fast(open: &str, close: &str, redact: &dyn Fn(&str) -> String, expected_open: &str) {
    let close = close.repeat(DEPTH);
    let input = format!("{}{close}", open.repeat(DEPTH));
    let start = Instant::now();
    let got = redact(&input);
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "{} bytes of {open} took {elapsed:?}",
        input.len()
    );
    assert!(
        got == format!("{}{close}", expected_open.repeat(DEPTH)),
        "output changed for {open}"
    );
}

#[test]
fn nested_text_stays_fast() {
    assert_fast("<a>x", "</a>", &|xml| redact_xml_str(xml).unwrap(), "<a>x");
}

#[test]
fn nested_attributes_stay_fast() {
    let open = "<a b=\"c\">";
    assert_fast(open, "</a>", &|xml| redact_xml_str(xml).unwrap(), open);
}

#[test]
fn nested_exempt_names_stay_fast() {
    let open = "<flow-session>1";
    let close = "</flow-session>";
    assert_fast(open, close, &|xml| junos::redact_xml(xml).unwrap(), open);
}

#[test]
fn nested_profile_exemptions_stay_fast() {
    const PROFILE: Profile = Profile::new(&[], &[])
        .with_bgp_route_communities()
        .with_session_config_values();
    let redact = |xml: &str| redact_xml_str_with_profile(xml, &PROFILE).unwrap();
    let open = "<bgp><limit-session>1</limit-session>";
    assert_fast(open, "</bgp>", &redact, open);
}

/// Many values under one very long name, also where the community exemption
/// has to look at the innermost name.
#[test]
fn long_names_stay_fast() {
    const PROFILE: Profile = Profile::new(&[], &[]).with_bgp_route_communities();
    let name = "n".repeat(400_000);
    let attributes: String = (0..40_000).map(|i| format!(" a{i}=\"\"")).collect();
    for (outer, value) in [("p", "x"), ("bgp><community", "[REDACTED]")] {
        let outer_close = outer.replace("bgp><community", "community></bgp");
        let texts = "1:2<!---->".repeat(40_000);
        let kept = if value == "x" { "1:2" } else { value };
        let input =
            format!("<{outer}><{name}{attributes}/><{name}>{texts}</{name}></{outer_close}>");
        let start = Instant::now();
        let got = redact_xml_str_with_profile(&input, &PROFILE).unwrap();
        let elapsed = start.elapsed();
        assert!(elapsed < Duration::from_secs(5), "{outer} took {elapsed:?}");
        assert_eq!(
            got.matches(kept).count(),
            if value == "x" { 40_000 } else { 80_000 }
        );
    }
}
