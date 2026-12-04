//! Read-only reachability probe for the evidence transport.
//!
//! Answers one question that no unit test can: does this transport complete a
//! TLS handshake with the real ClickHouse, using SSDF's private CA as the
//! anchor? Everything else about the pipeline can be right while this is
//! wrong, and it was wrong until now — the previous transport refused
//! `https://` outright.
//!
//! Sends `GET /ping`, which ClickHouse answers without authentication, so this
//! carries no credential and writes nothing.
//!
//!     cargo run -p mecmcp-transport --example evidence_probe -- \
//!         https://192.0.2.31:8443 /path/to/ssdf-ca.crt
#![allow(deprecated)] // rustls 0.23.48: ring::default_provider lacks PQ kx; test rig only

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let endpoint = args
        .next()
        .ok_or("usage: evidence_probe <endpoint> <ca.pem>")?;
    let ca = args
        .next()
        .ok_or("usage: evidence_probe <endpoint> <ca.pem>")?;

    // The whole point is the handshake. An `http://` endpoint takes the
    // plaintext branch and prints `ok` having proved nothing, which is a
    // reassuring result for a probe that did not run.
    if !endpoint.starts_with("https://") {
        return Err(format!("endpoint must be https:// to probe TLS, got: {endpoint}").into());
    }

    let transport = mecmcp_transport::evidence_transport::EvidenceHttpTransport::new(
        Some(ca.as_ref()),
        std::sync::Arc::new(rustls::crypto::ring::default_provider()),
    )?;
    let body = mecmcp_audit::sinks::ssdf::HttpTransport::send(
        &transport,
        &mecmcp_audit::sinks::ssdf::HttpRequest {
            url: format!("{endpoint}/ping"),
            method: "GET".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        },
    )?;
    println!("ok: {}", body.trim());
    Ok(())
}
