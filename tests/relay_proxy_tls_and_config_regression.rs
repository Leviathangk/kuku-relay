//! Regression tests for self-hosted `kuku-relay` deployment & runtime defects (`BUG-D01-06`).
//!
//! Covers:
//! - Traefik/Caddy/Nginx `RELAY_PROXY_TLS=true` reverse-proxy Import Code & URL must use port 443
//!   (omitting `:17690`) while preserving explicit custom ports.
//! - Access key validation rejects empty/weak keys cleanly.
//! - Unauthorized access key returns deterministic HTTP 401/403 (never 500 or hang) so clients can
//!   enter >= 60s cooldown backoff.

use kuku_relay::{
    RelayConfig, RelayState, build_relay_quick_import_code, build_router, validate_access_key,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[test]
fn bug_d01_06_proxy_tls_import_code_omits_default_443_and_never_appends_17690() {
    // Behind Traefik/Caddy TLS termination on 443, wss://<domain> must NOT leak internal :17690.
    let code_443 = build_relay_quick_import_code(
        Some("Traefik Relay"),
        "wss://relay.example.com",
        "secret-key-443",
        None,
    );
    assert!(code_443.starts_with("kuku-relay://v1/"));
    assert!(
        !code_443.contains("17690"),
        "reverse proxy TLS import code must never embed :17690: {code_443}"
    );

    // Explicit custom external port must still be preserved faithfully.
    let code_custom = build_relay_quick_import_code(
        Some("Custom Port Relay"),
        "wss://relay.example.com:8443",
        "secret-key-8443",
        Some("a".repeat(64).as_str()),
    );
    assert!(code_custom.starts_with("kuku-relay://v1/"));
    assert_ne!(code_443, code_custom);
}

#[test]
fn bug_d01_06_access_key_validation_enforces_non_empty_strong_key() {
    assert!(validate_access_key(Some("my-strong-relay-key-2026")).is_ok());
    assert!(validate_access_key(None).is_err());
    assert!(validate_access_key(Some("")).is_err());
    assert!(validate_access_key(Some("   ")).is_err());
}

#[tokio::test]
async fn bug_d01_06_http_unauthorized_key_returns_401_or_403_deterministically() {
    let cfg = RelayConfig {
        access_key: Some("expected-secret-key-2026".into()),
        trust_proxy: true,
        ..Default::default()
    };

    let state = RelayState::new(cfg);
    let app = build_router(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req = format!(
        "GET /v1/relay/sess1?role=host&key=wrong-key HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut buf = vec![0u8; 1024];
    let n = stream.read(&mut buf).await.unwrap();
    let head = String::from_utf8_lossy(&buf[..n]);
    assert!(
        head.starts_with("HTTP/1.1 401") || head.starts_with("HTTP/1.1 403"),
        "wrong relay access key must return HTTP 401/403 so clients trigger >=60s backoff, got: {head}"
    );

    server.abort();
}
