//! `session`-named Junos XML survives the text, structural-XML and
//! JSON-string paths (mecmcp#681), while session secret forms and
//! secret-shaped values stay masked.

use mecmcp_redact::junos::{redact_json_value, redact_text, redact_xml};
use serde_json::json;

const NS: &str = r#"xmlns:junos="http://xml.juniper.net/junos/26.2R1.7/junos""#;

/// `show security flow session | display xml` (element names from the
/// `get-flow-session-information` reply tree, values from a live vsrx).
const FLOW_BRIEF: &str = r#"<flow-session-information xmlns="http://xml.juniper.net/junos/26.2R1.7/junos-flow" xmlns:junos="http://xml.juniper.net/junos/26.2R1.7/junos" junos:style="brief">
<flow-session>
<session-identifier>176713</session-identifier>
<policy>self-traffic-policy/1</policy>
<session-state>Valid</session-state>
<timeout>1800</timeout>
<start-time junos:seconds="1796558400">2026-12-06 11:20:00 UTC</start-time>
<duration>12</duration>
<flow-information>
<direction>In</direction>
<source-address>192.168.1.162</source-address>
<destination-address>192.168.1.150</destination-address>
<source-port>514</source-port>
<destination-port>514</destination-port>
<protocol>udp</protocol>
<interface-name>ge-0/0/0.0</interface-name>
<pkt-cnt>3</pkt-cnt>
<byte-cnt>412</byte-cnt>
</flow-information>
<flow-information>
<direction>Out</direction>
<source-address>192.168.1.150</source-address>
<destination-address>192.168.1.162</destination-address>
<source-port>514</source-port>
<destination-port>514</destination-port>
<protocol>udp</protocol>
<interface-name>.local..0</interface-name>
<pkt-cnt>0</pkt-cnt>
<byte-cnt>0</byte-cnt>
</flow-information>
</flow-session>
<displayed-session-count>1</displayed-session-count>
</flow-session-information>"#;

const FLOW_EXTENSIVE: &str = r#"<flow-session-information xmlns:junos="http://xml.juniper.net/junos/26.2R1.7/junos" junos:style="extensive">
<flow-session>
<session-identifier>176713</session-identifier>
<status>Normal</status>
<session-flag>0x40000000</session-flag>
<policy>self-traffic-policy/1</policy>
<from-zone>junos-host</from-zone>
<to-zone>untrust</to-zone>
<session-state>Valid</session-state>
<session-svc-set>0</session-svc-set>
<session-spu-id>0</session-spu-id>
<dcp-session-id>176713</dcp-session-id>
<tunnel-session-id>0</tunnel-session-id>
<session-mask>0x0</session-mask>
<application-name>junos-syslog</application-name>
<configured-timeout>1800</configured-timeout>
<timeout>1790</timeout>
<flow-information>
<direction>Out</direction>
<source-address>192.168.1.162</source-address>
<source-port>514</source-port>
<destination-address>192.168.1.150</destination-address>
<destination-port>514</destination-port>
<protocol>udp</protocol>
<interface-name>ge-0/0/0.0</interface-name>
<pkt-cnt>3</pkt-cnt>
<byte-cnt>412</byte-cnt>
</flow-information>
</flow-session>
<displayed-session-count>1</displayed-session-count>
<displayed-session-valid>1</displayed-session-valid>
<displayed-session-pending>0</displayed-session-pending>
<displayed-session-invalidated>0</displayed-session-invalidated>
<displayed-session-other>0</displayed-session-other>
<max-session-count>65536</max-session-count>
</flow-session-information>"#;

/// `show security flow session summary | display xml`.
const FLOW_SUMMARY: &str = r#"<flow-session-summary-information xmlns:junos="http://xml.juniper.net/junos/26.2R1.7/junos" junos:style="summary">
<active-unicast-sessions>2</active-unicast-sessions>
<active-multicast-sessions>0</active-multicast-sessions>
<active-services-offload-sessions>0</active-services-offload-sessions>
<failed-sessions>0</failed-sessions>
<active-sessions>2</active-sessions>
<active-session-valid>2</active-session-valid>
<passive-sessions>0</passive-sessions>
<sessions-in-use>2</sessions-in-use>
<max-sessions>65536</max-sessions>
</flow-session-summary-information>"#;

/// `show security flow statistics`-style counters and `show security policies`
/// logging flags.
const FLOW_STATS_POLICY: &str = r#"<rpc-reply xmlns:junos="http://xml.juniper.net/junos/26.2R1.7/junos">
<flow-statistics-information>
<flow-session-allocated-total>14</flow-session-allocated-total>
<flow-session-failed-total>0</flow-session-failed-total>
<flow-session-count-valid>2</flow-session-count-valid>
<flow-error-no-more-session>0</flow-error-no-more-session>
</flow-statistics-information>
<security-policies>
<security-context>
<policy-information>
<policy-name>allow-web</policy-name>
<policy-action>
<action-type>permit</action-type>
<log-session-close/>
</policy-action>
<policy-state>enabled</policy-state>
<session-creations>5</session-creations>
<session-deletions>3</session-deletions>
<session-creation-rate>0</session-creation-rate>
</policy-information>
</security-context>
</security-policies>
</rpc-reply>"#;

/// `show security ike security-associations | display xml` and
/// `show security ipsec security-associations | display xml`: no `session`
/// names, kept as regression fixtures for the shared vocabulary.
const IKE_IPSEC: &str = r#"<rpc-reply xmlns:junos="http://xml.juniper.net/junos/26.2R1.7/junos">
<ike-security-associations-information>
<ike-security-associations-block>
<ike-security-associations>
<ike-sa-index>3</ike-sa-index>
<ike-sa-state>UP</ike-sa-state>
<ike-sa-remote-address>203.0.113.9</ike-sa-remote-address>
<ike-sa-local-address>198.51.100.4</ike-sa-local-address>
<ike-sa-exchange-type>IKEv2</ike-sa-exchange-type>
</ike-security-associations>
</ike-security-associations-block>
</ike-security-associations-information>
<ipsec-security-associations-information>
<total-active-tunnels>1</total-active-tunnels>
<ipsec-security-associations-block>
<sa-block-state>up</sa-block-state>
<ipsec-security-associations>
<sa-direction>&lt;&gt;</sa-direction>
<sa-spi>0x5c8e1a02</sa-spi>
<sa-remote-gateway>203.0.113.9</sa-remote-gateway>
</ipsec-security-associations>
</ipsec-security-associations-block>
</ipsec-security-associations-information>
</rpc-reply>"#;

/// `show security nat source summary` / `show security nat source persistent-nat-table`.
const NAT: &str = r#"<rpc-reply xmlns:junos="http://xml.juniper.net/junos/26.2R1.7/junos">
<source-nat-summary-information>
<nat-pool-name>untrust-pool</nat-pool-name>
<pool-address-low>198.51.100.10</pool-address-low>
<pool-address-high>198.51.100.20</pool-address-high>
<pool-translation-hits>7</pool-translation-hits>
</source-nat-summary-information>
<persist-nat-information>
<persist-nat-current-session-num>2</persist-nat-current-session-num>
<persist-nat-max-session-num>65536</persist-nat-max-session-num>
</persist-nat-information>
</rpc-reply>"#;

/// `show security flow session session-identifier 176713 | display xml`.
const FLOW_BY_ID: &str = r#"<flow-session-information xmlns:junos="http://xml.juniper.net/junos/26.2R1.7/junos">
<flow-session>
<session-identifier>176713</session-identifier>
<session-authentication>none</session-authentication>
<session-svc-set>0</session-svc-set>
</flow-session>
</flow-session-information>"#;

const BFD: &str = r#"<bfd-session-information xmlns:junos="http://xml.juniper.net/junos/26.2R1.7/junos" junos:style="detail">
<sessions>1</sessions>
<clients>1</clients>
<bfd-session junos:style="detail">
<session-neighbor>10.0.0.2</session-neighbor>
<session-state>Up</session-state>
<session-interface>ge-0/0/1.0</session-interface>
<session-detection-time>3.000</session-detection-time>
<session-transmission-interval>1.000</session-transmission-interval>
<session-adaptive-multiplier>3</session-adaptive-multiplier>
<session-type>Single hop BFD</session-type>
<session-keychain>bfd-chain</session-keychain>
<session-up-time>1d</session-up-time>
<session-down-time>00:00:05</session-down-time>
</bfd-session>
</bfd-session-information>"#;

const PRESERVED: &[(&str, &str)] = &[
    ("flow brief", FLOW_BRIEF),
    ("flow extensive", FLOW_EXTENSIVE),
    ("flow summary", FLOW_SUMMARY),
    ("flow stats and policy", FLOW_STATS_POLICY),
    ("ike and ipsec", IKE_IPSEC),
    ("nat", NAT),
    ("flow by identifier", FLOW_BY_ID),
    ("bfd", BFD),
];

fn all_paths(xml: &str) -> [(&'static str, String); 3] {
    let mut value = json!({ "output": xml });
    redact_json_value(&mut value);
    [
        ("text", redact_text(xml)),
        ("xml", redact_xml(xml).expect("well-formed xml")),
        (
            "json",
            value["output"].as_str().unwrap_or_default().to_string(),
        ),
    ]
}

#[test]
fn session_xml_survives_text_xml_and_json() {
    for (name, xml) in PRESERVED {
        for (path, out) in all_paths(xml) {
            assert_eq!(&out, xml, "{name} over-masked on the {path} path");
        }
    }
}

/// Element or key forms that carry session secrets, and secret-shaped values
/// under otherwise plain `session` names, never survive on any path.
#[test]
fn session_secrets_stay_masked() {
    const LEAK: &str = "hunter2hunter2";
    let injected = [
        "<session-token>hunter2hunter2</session-token>",
        "<foo-session-bar>hunter2hunter2</foo-session-bar>",
        "<foo-session-bar>hunter2</foo-session-bar>",
        "<foo-session-bar>abc</foo-session-bar>",
        "<session-key>hunter2hunter2</session-key>",
        "<session-secret>hunter2hunter2</session-secret>",
        "<session-state>password=hunter2hunter2</session-state>",
        "<session-state>ENC(hunter2hunter2)</session-state>",
        "<session-token>123456</session-token>",
        "<session-key>hunter2hunter2</session-key>",
        "<session-secret>hunter2hunter2</session-secret>",
        "<session-cookie>hunter2hunter2</session-cookie>",
        "<session-ticket>hunter2hunter2</session-ticket>",
        "<session-hash>hunter2hunter2</session-hash>",
        "<session-password>hunter2hunter2</session-password>",
        "<sessionToken>hunter2hunter2</sessionToken>",
        "<sessionKey>hunter2hunter2</sessionKey>",
        "<jsessionid>hunter2hunter2</jsessionid>",
        "<session-id>hunter2hunter2</session-id>",
        "<session-data>hunter2hunter2</session-data>",
        "<session>hunter2hunter2</session>",
        "<sessions>hunter2hunter2</sessions>",
        "<flow-session>hunter2hunter2</flow-session>",
        "<session-state>hunter2hunter2</session-state>",
        "<session-identifier>hunter2hunter2</session-identifier>",
        "<session-type>hunter2hunter2</session-type>",
        "<session-keychain>hunter2hunter2</session-keychain>",
        "<session-community>hunter2hunter2</session-community>",
        "<authentication-key>hunter2hunter2</authentication-key>",
        "<password-policy>hunter2hunter2</password-policy>",
    ];
    // Split so the scanner-bait `$9$` literal is not a secret-scan finding.
    let crypt_hash = ["<session-state>$", "9$hunter2hunter2</session-state>"].concat();
    let injected = injected
        .iter()
        .map(|s| (*s).to_string())
        .chain([crypt_hash]);
    for bad in injected {
        for base in [FLOW_BRIEF, FLOW_EXTENSIVE, FLOW_SUMMARY, BFD, NAT] {
            let anchor = base.lines().nth(1).expect("second line");
            let xml = base.replacen(anchor, &format!("{anchor}\n{bad}"), 1);
            for (path, out) in all_paths(&xml) {
                assert!(!out.contains(LEAK), "{bad} leaked on {path}: {out}");
            }
        }
    }
}

#[test]
fn unexpected_attributes_on_session_elements_stay_masked() {
    for bad in [
        r#"<flow-session password="hunter2hunter2">"#,
        r#"<flow-session junos:style="hunter2hunter2">"#,
        r#"<bfd-session note="hunter2hunter2">"#,
    ] {
        let xml = format!(
            "<r {NS}>{bad}</{}></r>",
            bad[1..].split(' ').next().expect("tag name")
        );
        for (path, out) in all_paths(&xml) {
            assert!(
                !out.contains("hunter2hunter2"),
                "{bad} leaked on {path}: {out}"
            );
        }
    }
}

/// Unknown `session` names fail closed: even a short, plain-looking word is
/// masked on every path (mecmcp#681 review).
#[test]
fn short_text_under_unknown_session_names_is_masked() {
    for name in ["foo-session-bar", "session-note", "x-session"] {
        let xml = FLOW_BY_ID.replacen(
            "<session-svc-set>0</session-svc-set>",
            &format!("<{name}>zebra</{name}>"),
            1,
        );
        for (path, out) in all_paths(&xml) {
            assert!(!out.contains("zebra"), "{name} leaked on {path}: {out}");
        }
    }
}
