//! A PEM private key is masked whole wherever its header sits on the line.
//!
//! FortiOS and Junos open the key inside a quoted value, so the header is not a
//! line of its own. Only that line used to be masked, and the body leaked.

const BODY: &str = "MIIFAKEBODY1abc\nQQFAKEBODY2def\nFAKEBODY3==";

/// Every text entry point.
fn outputs(input: &str) -> [String; 3] {
    [
        mecmcp_redact::redact_text(input),
        mecmcp_redact::junos::redact_text(input),
        mecmcp_redact::junos::redact_log_artefact(input).expect("redacted"),
    ]
}

/// The key body is gone, and what follows the key is still there.
fn assert_masked(input: &str) {
    for output in outputs(input) {
        assert!(!output.contains("FAKEBODY"), "{input}\n=>\n{output}");
        assert!(output.contains("hostname after"), "{input}\n=>\n{output}");
    }
}

#[test]
fn a_key_opened_inside_a_value_is_masked_whole() {
    // gitleaks:allow -- fabricated key material throughout
    for (open, close) in [
        ("set private-key \"", "\"\n"),                 // FortiOS
        ("    certificate \"", "\"; ## SECRET-DATA\n"), // Junos
        ("  \"", "\";\n"),
        ("blob = '", "'\n"),
        ("12: ", "\n"),
        ("", "\"\n"),
    ] {
        for kind in ["RSA PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "PRIVATE KEY"] {
            for eol in ["\n", "\r\n", "\\\n"] {
                let body = BODY.replace('\n', eol);
                assert_masked(&format!(
                    "{open}-----BEGIN {kind}-----{eol}{body}{eol}-----END {kind}-----{close}hostname after"
                ));
            }
        }
    }
}

/// The Junos pass used to hide `KEY-----` from the scan, which then missed the
/// header and showed the body of any private key.
#[test]
fn a_plain_key_is_masked() {
    for kind in ["RSA PRIVATE KEY", "OPENSSH PRIVATE KEY", "PRIVATE KEY"] {
        assert_masked(&format!(
            "-----BEGIN {kind}-----\n{BODY}\n-----END {kind}-----\nhostname after"
        ));
    }
}

#[test]
fn a_key_on_one_line_is_masked() {
    for body in [
        "MIIFAKEBODY1abc",
        "\\nMIIFAKEBODY1\\nQQFAKEBODY2\\n",
        " MIIFAKEBODY1 QQFAKEBODY2 ",
    ] {
        for open in ["", "blob=", "note \"", "x "] {
            assert_masked(&format!(
                "{open}-----BEGIN PRIVATE KEY-----{body}-----END PRIVATE KEY-----\nhostname after" // gitleaks:allow -- fabricated PEM fixture, not a real key
            ));
        }
    }
}

/// A second key can start on the line that ends the first.
#[test]
fn back_to_back_keys_are_both_masked() {
    let key = format!("-----BEGIN PRIVATE KEY-----\n{BODY}\n-----END PRIVATE KEY-----");
    assert_masked(&format!("set a \"{key}{key}\"\nhostname after"));
    assert_masked(&format!("set a \"{key}\" \"{key}\"\nhostname after"));
}

/// The body may begin right behind the header, and a secret may follow the end.
#[test]
fn text_around_the_markers_is_still_scanned() {
    assert_masked(
        "set a \"-----BEGIN PRIVATE KEY-----MIIFAKEBODY1\nQQFAKEBODY2\n-----END PRIVATE KEY-----\" password FAKEBODY9\nhostname after", // gitleaks:allow -- fabricated PEM fixture, not a real key
    );
}

/// Nothing normally follows the marker, but text there used to skip the scan.
#[test]
fn text_after_a_secret_data_marker_is_scanned() {
    let key = format!("-----BEGIN PRIVATE KEY-----\n{BODY}\n-----END PRIVATE KEY-----");
    assert_masked(&format!("a b; ## SECRET-DATA {key}\nhostname after"));
    assert_masked("a b; ## SECRET-DATA password FAKEBODY1\nhostname after");
    assert_masked("a b; ## SECRET-DATA ## SECRET-DATA FAKEBODY1\nhostname after");
}

/// Output cut off in the middle of a key shows nothing of it.
#[test]
fn an_unterminated_key_is_masked_to_the_end() {
    for output in outputs(&format!(
        "set private-key \"-----BEGIN PRIVATE KEY-----\n{BODY}" // gitleaks:allow -- fabricated PEM fixture, not a real key
    )) {
        assert!(!output.contains("FAKEBODY"), "{output}");
    }
}

/// The body sits at column 0, which ends the indented block it was opened in.
#[test]
fn a_key_opened_inside_a_secret_block_is_masked() {
    let key = format!("-----BEGIN PRIVATE KEY-----\n{BODY}\n-----END PRIVATE KEY-----");
    assert_masked(&format!("secrets:\n  tls: \"{key}\"\nhostname after"));
    assert_masked(&format!("secrets:\n# old \"{key}\"\nhostname after"));
}

/// Text that only resembles an end marker does not end the key.
#[test]
fn an_odd_end_marker_does_not_end_the_key() {
    let key = "\"-----BEGIN PRIVATE KEY-----\n-----END X\n-----END FAKEBODY1 abc-----\nFAKEBODY2"; // gitleaks:allow -- fabricated PEM fixture, not a real key
    assert_masked(&format!(
        "{key}\n-----END PRIVATE KEY-----\"\nhostname after"
    ));
}

/// Text that only mentions a key must not hide the rest of the output.
#[test]
fn a_mention_of_a_marker_does_not_hide_what_follows() {
    for line in [
        "log: saw -----BEGIN marker in upload",
        "match \"-----BEGIN \";",
        "x -----BEGIN  -----BEGIN PRIVATE KEY-----AA-----END PRIVATE KEY-----", // gitleaks:allow -- fabricated PEM fixture, not a real key
        "error: no -----BEGIN CERTIFICATE----- found",
        "log: -----BEGIN PRIVATE KEY----- and -----END PRIVATE KEY----- are missing",
    ] {
        for output in outputs(&format!("{line}\nhostname after")) {
            assert!(output.contains("hostname after"), "{line} => {output}");
        }
    }
}

#[test]
fn a_block_with_an_unusual_label_ends_at_its_marker() {
    for label in ["X9.42 DH PARAMETERS", "Private-Key", "SSH_KEY 2"] {
        assert_masked(&format!(
            "a \"-----BEGIN {label}-----\n{BODY}\n-----END {label}-----\"\nhostname after"
        ));
    }
}

/// Damaged input: text glued to a marker, and markers that share their dashes.
#[test]
fn body_text_glued_to_a_marker_is_masked() {
    assert_masked(
        "-----BEGIN PRIVATE KEY-----\nFAKEBODY1\n-----END PRIVATE KEY----- FAKEBODY2\nhostname after", // gitleaks:allow -- fabricated PEM fixture, not a real key
    );
    assert_masked(
        " :FAKEBODY1-----BEGIN PRIVATE KEY-----;\n-----END PRIVATE KEY-----\nhostname after",
    );
    assert_masked(
        "-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----BEGIN PRIVATE KEY-----\nFAKEBODY1\n-----END PRIVATE KEY-----\nhostname after", // gitleaks:allow -- fabricated PEM fixture, not a real key
    );
    assert_masked(
        "x -----BEGIN CERTIFICATE-----AA-----END CERTIFICATE-----BEGIN PRIVATE KEY-----FAKEBODY1-----END PRIVATE KEY-----\nhostname after",
    );
}

/// Doubtful cases are masked: what looks like more of the key may be just that.
#[test]
fn doubtful_text_near_a_key_is_masked() {
    let end = "-----END PRIVATE KEY-----";
    for text in [
        // A mention in front of the real header.
        format!("-----BEGIN CERTIFICATE----- required -----BEGIN PRIVATE KEY-----\n{BODY}\n{end}"), // gitleaks:allow -- fabricated PEM fixture, not a real key
        // An end marker inside the body.
        format!("-----BEGIN PRIVATE KEY-----\nAA\n{end} FAKEBODY1\nFAKEBODY2\n{end}"),
        format!("-----BEGIN PRIVATE KEY-----\nAA\n{end}+FAKEBODY1"), // gitleaks:allow -- fabricated PEM fixture, not a real key
        format!("-----BEGIN PRIVATE KEY-----\nAA\n{end}/FAKEBODY1"),
        // Text glued to the header.
        format!("x=FAKEBODY1!-----BEGIN PRIVATE KEY-----\nAA\n{end}"), // gitleaks:allow -- fabricated PEM fixture, not a real key
        // Unusual labels.
        "-----BEGIN PRIVATE KEY -----\nFAKEBODY1\n-----END PRIVATE KEY -----".to_owned(),
        "-----BEGIN PRIVATE\tKEY-----\nFAKEBODY1\n-----END PRIVATE\tKEY-----".to_owned(),
    ] {
        assert_masked(&format!("{text}\nhostname after"));
    }
    // Cut off, or closed by the wrong marker: masked to the end.
    for text in [
        "-----BEGIN PRIVATE KEY----- MIIa\nFAKEBODY1", // gitleaks:allow -- fabricated PEM fixture, not a real key
        "-----BEGIN PRIVATE KEY----- abc\nFAKEBODY1\n-----END x\n-----END PRIVATE KEY-----",
        "-----BEGIN PRIVATE KEY----- MIIa\nFAKEBODY1\n-----END CERTIFICATE-----\nFAKEBODY2",
    ] {
        for output in outputs(text) {
            assert!(!output.contains("FAKEBODY"), "{text} => {output}");
        }
    }
}
