//! Ordinary words that merely contain or equal a secret keyword (`session`,
//! `secret`, a bare `key`) must survive Junos text redaction, while every
//! keyword followed by a value is still masked.

use mecmcp_redact::junos::{redact_json_value, redact_text};
use serde_json::json;

const KEPT: &[&str] = &[
    "show security flow session",
    "show security flow session extensive",
    "request security flow session",
    "Session ID: 1234, Policy name: allow-web/4, Timeout: 1800, Valid",
    "Session ID: 6, Policy name: self-traffic-policy/1, Timeout: 54, Session State: Valid",
    "Session State: Invalid",
    "JUNOS Key Manager [20260619.173755_builder_junos_262_r1]",
    "JUNOS Key Manager [20251216.154259_builder_junos_254_r1]",
    "  In: 10.0.0.1/1234 --> 192.0.2.5/443;tcp, Conn Tag: 0x0, If: ge-0/0/1.0, Pkts: 5, Bytes: 300,",
    "Jan  1 00:00:00 srx RT_FLOW: RT_FLOW_SESSION_CREATE: session created 10.0.0.1/1234->192.0.2.5/443 0x0 junos-https 1.1.1.1/1234->192.0.2.5/443 source-nat None 6 allow-web trust untrust 12345 N/A(N/A) ge-0/0/1.0 UNKNOWN UNKNOWN UNKNOWN",
    "RT_FLOW_SESSION_CLOSE: session closed TCP FIN: 10.0.0.1/1234->192.0.2.5/443 0x0 junos-https",
    "RT_FLOW_SESSION_DENY: session denied 10.0.0.1/1234->192.0.2.5/443 0x0 junos-https",
    "IKE negotiation failed: pre-shared key mismatch",
    "no secret configured",
    "the PSK is pinned key rotated",
    "pinned key mismatch",
];

/// `(line, value that must not appear)`.
const MASKED: &[(&str, &str)] = &[
    (
        "pre-shared-key ascii-text \"$9$abcdefghijkl\"; ## SECRET-DATA", // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key
        "abcdefghijkl",
    ),
    ("secret \"$9$abcdefghijkl\";", "abcdefghijkl"), // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key
    ("secret hunter2hunter2;", "hunter2hunter2"),
    ("authentication-key \"$9$abcdefghijkl\";", "abcdefghijkl"), // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key
    ("authentication-key hunter2hunter2", "hunter2hunter2"),
    (
        "encrypted-password \"$6$abc$defghijklmnop\";",
        "defghijklmnop",
    ),
    (
        "set snmp community s3cr3tcomm authorization read-only",
        "s3cr3tcomm",
    ),
    ("community s3cr3tcomm {", "s3cr3tcomm"),
    (
        "set security ike policy p pre-shared-key ascii-text hunter2hunter2",
        "hunter2hunter2",
    ),
    (
        "set system ntp authentication-key 1 type md5 value hunter2hunter2",
        "hunter2hunter2",
    ),
    ("key \"hunter2hunter2\";", "hunter2hunter2"),
    (
        "set security ipsec policy p key hunter2hunter2",
        "hunter2hunter2",
    ),
    (
        "set system login user a authentication ssh-rsa key hunter2hunter2",
        "hunter2hunter2",
    ),
    ("password: secret", "secret"),
    ("password secret", "secret"),
    ("psk configured", "configured"),
    (
        "set protocols ospf area 0 interface x authentication md5 1 key secret",
        "secret",
    ),
    ("token=abc123xyz secret", "abc123xyz"),
    ("secret mismatch hunter2hunter2", "hunter2hunter2"),
    ("pre-shared key hunter2hunter2", "hunter2hunter2"),
    ("secret: configured", "configured"),
    ("secret=mismatch", "mismatch"),
    (
        "RT_FLOW_SESSION_CREATE: session created password=hunter2hunter2",
        "hunter2hunter2",
    ),
    (
        "Session ID: abcdef0123456789, Policy name: x",
        "abcdef0123456789",
    ),
    ("Session ID: 1234 password hunter2hunter2", "hunter2hunter2"),
    ("session hunter2hunter2", "hunter2hunter2"),
    ("Session State: hunter2hunter2", "hunter2hunter2"),
    (
        "Session State: Valid password hunter2hunter2",
        "hunter2hunter2",
    ),
    ("key manager hunter2hunter2", "hunter2hunter2"),
    ("Key Manager [x] hunter2hunter2", "hunter2hunter2"),
    ("Key Manager hunter2hunter2", "hunter2hunter2"),
    (
        "show security flow session hunter2hunter2",
        "hunter2hunter2",
    ),
];

#[test]
fn ordinary_words_survive_as_text_and_json() {
    for line in KEPT {
        assert_eq!(redact_text(line), *line, "over-masked");
        let mut value = json!({ "output": line });
        redact_json_value(&mut value);
        assert_eq!(value["output"], *line, "over-masked in json");
    }
}

#[test]
fn secret_values_stay_masked() {
    for (line, secret) in MASKED {
        let out = redact_text(line);
        assert!(!out.contains(secret), "leaked in: {line} -> {out}");
    }
}
