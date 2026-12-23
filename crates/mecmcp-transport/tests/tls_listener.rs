//! A real TLS handshake through `serve_router`'s axum-server listener.
//!
//! The other integration tests pass `tls: None`, and the `tls` module's own
//! tests handshake against a bare `TlsAcceptor`, so nothing else would notice
//! a dependency bump breaking the `Some(config)` path of the listener.

use std::sync::Arc;

use mecmcp_auth::NoGrant;
use mecmcp_transport::test_harness::{ServedPlan, serve_on_loopback_tls};
use mecmcp_transport::{
    HostOriginPolicy, HttpTransportConfig, LimitsConfig, NoAuthAcknowledgement, TransportIdentity,
    build_streamable_http_router, load_tls, load_tls_reloadable,
};
use rmcp::ServerHandler;
use rmcp::model::{Implementation, ServerCapabilities, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
struct TestServer;

impl ServerHandler for TestServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("test-server", "0.1"))
    }
}

/// The TLS listener completes a handshake and serves HTTP over it.
#[tokio::test]
async fn tls_listener_completes_handshake_and_serves_http() {
    let issued =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("self signed");
    let directory = tempfile::tempdir().expect("tempdir");
    let cert_path = directory.path().join("cert.pem");
    let key_path = directory.path().join("key.pem");
    std::fs::write(&cert_path, issued.cert.pem()).expect("cert");
    std::fs::write(&key_path, issued.signing_key.serialize_pem()).expect("key");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).expect("mode");
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_config = load_tls(&cert_path, &key_path, provider).expect("TLS config");

    let shutdown = CancellationToken::new();
    let config = HttpTransportConfig::<NoGrant>::unauthenticated(
        TransportIdentity::new("testmcp", "test", "test", ["device"]),
        LimitsConfig::default(),
        HostOriginPolicy::enforced(Vec::<String>::new(), Vec::<String>::new()),
        shutdown.clone(),
        NoAuthAcknowledgement::operator_allowed_no_auth(),
    );
    let plan = build_streamable_http_router(|| Ok::<_, std::io::Error>(TestServer), config)
        .expect("router build failed");

    // Keep the bound listener: re-binding a released port races other tests.
    let ServedPlan { address, serving } = serve_on_loopback_tls(plan, server_config).await;

    let mut roots = rustls::RootCertStore::empty();
    roots.add(issued.cert.der().clone()).expect("trust anchor");
    let client_config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
    let stream = tokio::net::TcpStream::connect(address)
        .await
        .expect("connect");
    let server_name = rustls::pki_types::ServerName::try_from("localhost").expect("server name");
    let mut tls = connector
        .connect(server_name, stream)
        .await
        .expect("TLS handshake through the axum-server listener");

    tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write");
    let mut response = Vec::new();
    // A missing close_notify makes read_to_end error; the status line is enough.
    let _ = tls.read_to_end(&mut response).await;
    assert!(
        response.starts_with(b"HTTP/1.1 "),
        "expected an HTTP response over TLS, got {:?}",
        String::from_utf8_lossy(&response)
    );

    shutdown.cancel();
    serving
        .await
        .expect("serving task failed")
        .expect("serve_router failed");
}

type ClientTls = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

fn write_pair(
    directory: &std::path::Path,
    issued: &rcgen::CertifiedKey<rcgen::KeyPair>,
) -> (std::path::PathBuf, std::path::PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let (cert_path, key_path) = (directory.join("cert.pem"), directory.join("key.pem"));
    std::fs::write(&cert_path, issued.cert.pem()).expect("cert");
    std::fs::write(&key_path, issued.signing_key.serialize_pem()).expect("key");
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).expect("mode");
    (cert_path, key_path)
}

/// A reload changes the certificate for new handshakes, leaves an open
/// connection working, and keeps the old pair when the new one is unusable.
#[tokio::test]
async fn reload_swaps_the_served_certificate_without_dropping_connections() {
    let first = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("first");
    let second = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("second");
    let directory = tempfile::tempdir().expect("tempdir");
    let (cert_path, key_path) = write_pair(directory.path(), &first);
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let (server_config, reloader) =
        load_tls_reloadable(&cert_path, &key_path, None, provider).expect("TLS config");

    let shutdown = CancellationToken::new();
    let config = HttpTransportConfig::<NoGrant>::unauthenticated(
        TransportIdentity::new("testmcp", "test", "test", ["device"]),
        LimitsConfig::default(),
        HostOriginPolicy::enforced(Vec::<String>::new(), Vec::<String>::new()),
        shutdown.clone(),
        NoAuthAcknowledgement::operator_allowed_no_auth(),
    );
    let plan = build_streamable_http_router(|| Ok::<_, std::io::Error>(TestServer), config)
        .expect("router build failed");
    let ServedPlan { address, serving } = serve_on_loopback_tls(plan, server_config).await;

    let mut roots = rustls::RootCertStore::empty();
    roots.add(first.cert.der().clone()).expect("first anchor");
    roots.add(second.cert.der().clone()).expect("second anchor");
    // A fresh client config per dial, so no handshake is a session resumption.
    let dial = || async {
        let client_config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
        let stream = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect");
        let name = rustls::pki_types::ServerName::try_from("localhost").expect("server name");
        tokio_rustls::TlsConnector::from(Arc::new(client_config))
            .connect(name, stream)
            .await
            .expect("handshake")
    };
    let served = |tls: &ClientTls| tls.get_ref().1.peer_certificates().expect("peer")[0].clone();

    let mut open_connection = dial().await;
    assert_eq!(&served(&open_connection), first.cert.der());

    // Certificate replaced, key not yet: refused, and the old pair still serves.
    std::fs::write(&cert_path, second.cert.pem()).expect("cert");
    reloader.reload().expect_err("mismatched pair");
    assert_eq!(&served(&dial().await), first.cert.der());

    write_pair(directory.path(), &second);
    reloader.reload().expect("reload");
    assert_eq!(&served(&dial().await), second.cert.der());

    open_connection
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write on the pre-reload connection");
    let mut response = Vec::new();
    let _ = open_connection.read_to_end(&mut response).await;
    assert!(response.starts_with(b"HTTP/1.1 "));

    shutdown.cancel();
    serving
        .await
        .expect("serving task failed")
        .expect("serve_router failed");
}
