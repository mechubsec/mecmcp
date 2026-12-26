//! End-to-end: a server configured with a signing key produces a segment
//! whose signature is embedded automatically (MEC-457's `with_signing_key`),
//! and `mecmcp-verify` accepts that embedded signature without a separate
//! `.sig` file. Tampering the embedded signature must be caught.
//!
//! This drives the real `mecmcp-verify` binary as a subprocess rather than
//! calling its internals directly, so it also proves the CLI wiring (finding
//! 4 of the MEC-457 review: nothing previously read `ClosedSegment.signature`
//! at all).

#![allow(clippy::unwrap_used)]

use mecmcp_audit::recorder::{EvidenceRecorder, RecorderConfig};
use mecmcp_audit::signing::{encode_verifying_key, generate_keypair};
use std::fs;
use std::io::Write;
use std::process::Command;
use tempfile::TempDir;

const SERVER_ID: &str = "verify-e2e";
const RUN_ID: &str = "run-verify-e2e";

/// Produces a real, auto-signed `ClosedSegment` the way a deployed server
/// would: append a record, close the segment, and let `roll` sign it because
/// a key was configured — no manual `sign_head` call.
fn signed_segment(
    signing_key: mecmcp_audit::signing::SigningKey,
) -> mecmcp_audit::evidence::ClosedSegment {
    let recorder = EvidenceRecorder::new(RecorderConfig {
        server_id: SERVER_ID.to_string(),
        run_id: RUN_ID.to_string(),
        resume_from: None,
        records_per_segment: 8,
    })
    .with_signing_key(signing_key);

    recorder.proposal(
        "req-e2e-1",
        "cs-e2e-1",
        "vsrx-e2e",
        "agent:e2e-test",
        "sha256:3333333333333333333333333333333333333333333333333333333333333333",
    );

    recorder
        .close_current()
        .expect("a non-empty segment closes")
}

/// Lays out a `--chains`/`--pubkeys`/`--manifest` directory tree around one
/// already-closed segment, embedding its signature in the chain file rather
/// than writing a `<server>_seg<N>.sig` file.
struct Fixture {
    _dir: TempDir,
    chains_dir: std::path::PathBuf,
    pubkeys_dir: std::path::PathBuf,
    manifest_path: std::path::PathBuf,
}

fn build_fixture(
    segment: &mecmcp_audit::evidence::ClosedSegment,
    verifying_key: &mecmcp_audit::signing::VerifyingKey,
) -> Fixture {
    let dir = TempDir::new().unwrap();
    let chains_dir = dir.path().join("chains");
    let pubkeys_dir = dir.path().join("pubkeys");
    fs::create_dir(&chains_dir).unwrap();
    fs::create_dir(&pubkeys_dir).unwrap();

    fs::write(
        pubkeys_dir.join(format!("{SERVER_ID}.pub")),
        encode_verifying_key(verifying_key),
    )
    .unwrap();

    let mut chain_file = fs::File::create(chains_dir.join(format!("{SERVER_ID}.jsonl"))).unwrap();
    writeln!(chain_file, "{}", serde_json::to_string(segment).unwrap()).unwrap();

    let manifest_path = dir.path().join("manifest.json");
    let manifest = serde_json::json!({
        "run_id": RUN_ID,
        "cutoff": "2026-09-28T00:00:00Z",
        "servers": [{
            "server_id": SERVER_ID,
            "segments": [{
                "segment_seq": segment.segment_seq,
                "final_seq": 0,
                "head_hash": segment.head_hash,
            }],
        }],
    });
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();

    Fixture {
        _dir: dir,
        chains_dir,
        pubkeys_dir,
        manifest_path,
    }
}

fn run_verify(fixture: &Fixture) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_mecmcp-verify"))
        .arg("--run")
        .arg(RUN_ID)
        .arg("--chains")
        .arg(&fixture.chains_dir)
        .arg("--manifest")
        .arg(&fixture.manifest_path)
        .arg("--pubkeys")
        .arg(&fixture.pubkeys_dir)
        .output()
        .expect("mecmcp-verify runs")
}

#[test]
fn auto_signed_segment_verifies_with_no_sig_file() {
    let (signing_key, verifying_key) = generate_keypair();
    let segment = signed_segment(signing_key);
    assert!(
        segment.signature.is_some(),
        "roll() must sign the segment automatically when a key is configured"
    );

    let fixture = build_fixture(&segment, &verifying_key);
    assert!(
        !fixture
            .chains_dir
            .join(format!("{SERVER_ID}_seg0.sig"))
            .exists(),
        "this test's whole point is that no detached .sig file exists"
    );

    let output = run_verify(&fixture);
    assert!(
        output.status.success(),
        "verification of an embedded, auto-signed segment must pass with exit 0: \
         stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn tampered_embedded_signature_is_rejected() {
    let (signing_key, verifying_key) = generate_keypair();
    let mut segment = signed_segment(signing_key);

    // Flip one byte of the base64-encoded embedded signature.
    let sig = segment.signature.as_mut().expect("segment is signed");
    let mut bytes = sig.clone().into_bytes();
    let flip_at = bytes.len() / 2;
    bytes[flip_at] = if bytes[flip_at] == b'A' { b'B' } else { b'A' };
    *sig = String::from_utf8(bytes).unwrap();

    let fixture = build_fixture(&segment, &verifying_key);
    let output = run_verify(&fixture);

    assert_eq!(
        output.status.code(),
        Some(1),
        "a tampered embedded signature must fail verification (exit 1), not pass or error out: \
         stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Signature") || stdout.contains("signature"),
        "the report should name the signature as the problem: {stdout}"
    );
}

/// Runs the verifier and asserts that it fails, naming `violation_type`.
fn assert_fails_with(fixture: &Fixture, violation_type: &str) {
    let output = run_verify(fixture);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(1), "{stdout}");
    assert!(!stdout.contains("PASSED"), "{stdout}");
    assert!(stdout.contains(violation_type), "{stdout}");
}

/// Replaces the manifest's server list.
fn write_servers(fixture: &Fixture, servers: serde_json::Value) {
    let manifest = serde_json::json!({
        "run_id": RUN_ID,
        "cutoff": "2026-09-28T00:00:00Z",
        "servers": servers,
    });
    fs::write(&fixture.manifest_path, manifest.to_string()).unwrap();
}

/// Anyone can write a chain that is consistent in itself. Only the signature
/// shows who wrote it, so a chain no key can check has not been verified.
#[test]
fn a_chain_without_a_public_key_fails() {
    let (signing_key, verifying_key) = generate_keypair();
    let signed = signed_segment(signing_key);
    let mut unsigned = signed.clone();
    unsigned.signature = None;

    for segment in [signed, unsigned] {
        let fixture = build_fixture(&segment, &verifying_key);
        let key = fixture.pubkeys_dir.join(format!("{SERVER_ID}.pub"));

        // Misnamed, as an operator slip would leave it.
        fs::rename(&key, fixture.pubkeys_dir.join("other-server.pub")).unwrap();
        assert_fails_with(&fixture, "No public key");

        fs::remove_file(fixture.pubkeys_dir.join("other-server.pub")).unwrap();
        assert_fails_with(&fixture, "No public key");
    }
}

#[test]
fn an_unsigned_segment_fails_when_the_key_is_known() {
    let (signing_key, verifying_key) = generate_keypair();
    let mut segment = signed_segment(signing_key);
    segment.signature = None;
    let fixture = build_fixture(&segment, &verifying_key);
    assert_fails_with(&fixture, "Signature");
}

/// A manifest that expects nothing cannot show that anything is intact.
#[test]
fn a_manifest_that_lists_nothing_fails() {
    let (signing_key, verifying_key) = generate_keypair();
    let fixture = build_fixture(&signed_segment(signing_key), &verifying_key);

    write_servers(&fixture, serde_json::json!([]));
    assert_fails_with(&fixture, "lists no servers");

    write_servers(
        &fixture,
        serde_json::json!([{"server_id": SERVER_ID, "segments": []}]),
    );
    assert_fails_with(&fixture, "lists no segments");
}

/// Records can be cut from a signed segment without touching its signature: the
/// signature covers the head hash, and an empty or shortened segment can be
/// given the same head. The record count in the manifest is what gives it away.
#[test]
fn deleted_or_edited_records_fail() {
    let (signing_key, verifying_key) = generate_keypair();
    let recorder = EvidenceRecorder::new(RecorderConfig {
        server_id: SERVER_ID.to_string(),
        run_id: RUN_ID.to_string(),
        resume_from: None,
        records_per_segment: 8,
    })
    .with_signing_key(signing_key);
    for request in ["req-1", "req-2", "req-3"] {
        recorder.proposal(request, "cs", "dev", "agent:e2e-test", "sha256:33");
    }
    let whole = serde_json::to_value(recorder.close_current().unwrap()).unwrap();
    let manifest = |segments: serde_json::Value| serde_json::json!([{"server_id": SERVER_ID, "segments": segments}]);
    let expected = serde_json::json!({
        "segment_seq": 0, "final_seq": 2, "head_hash": whole["head_hash"],
    });

    let mut emptied = whole.clone();
    emptied["prev_hash"] = whole["head_hash"].clone();
    emptied["records"] = serde_json::json!([]);

    let mut shortened = whole.clone();
    shortened["prev_hash"] = whole["records"][2]["prev_hash"].clone();
    shortened["records"] = serde_json::json!([whole["records"][2]]);

    let mut relabelled = whole.clone();
    relabelled["records"][0]["server_id"] = "someone-else".into();

    let mut other_server = emptied.clone();
    other_server["server_id"] = "someone-else".into();

    for (chain, violation) in [
        (&whole, None),
        (&emptied, Some("Record count")),
        (&shortened, Some("Record count")),
        (&relabelled, Some("Record hash mismatch")),
        (&other_server, Some("belongs to someone-else")),
    ] {
        let segment = serde_json::from_value(chain.clone()).unwrap();
        let fixture = build_fixture(&segment, &verifying_key);
        write_servers(&fixture, manifest(serde_json::json!([expected])));
        match violation {
            Some(violation) => assert_fails_with(&fixture, violation),
            None => assert!(run_verify(&fixture).status.success()),
        }
    }

    // A signed head replayed in an empty segment the manifest does not list.
    let mut replayed = emptied;
    replayed["segment_seq"] = 1.into();
    let segment = serde_json::from_value(whole.clone()).unwrap();
    let fixture = build_fixture(&segment, &verifying_key);
    write_servers(&fixture, manifest(serde_json::json!([expected])));
    fs::write(
        fixture.chains_dir.join(format!("{SERVER_ID}.jsonl")),
        format!("{whole}\n{replayed}\n"),
    )
    .unwrap();
    assert_fails_with(&fixture, "Record count");

    // Listing an entry twice would inflate the counts.
    let segment = serde_json::from_value(whole).unwrap();
    let fixture = build_fixture(&segment, &verifying_key);
    let server = manifest(serde_json::json!([expected]))[0].clone();
    for servers in [
        serde_json::json!([server, server]),
        manifest(serde_json::json!([expected, expected])),
    ] {
        write_servers(&fixture, servers);
        let output = run_verify(&fixture);
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains("twice"));
    }
}
