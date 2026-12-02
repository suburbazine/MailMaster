//! Strict TLS 1.3/1.2 (`rustls` + `ring` + `webpki-roots`) and optional SPKI certificate pinning.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio::time::{timeout, Duration};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TlsHandshakeInfo {
    pub protocol_version: String,
    pub leaf_cert_sha256: String,
    pub pin_matched: Option<bool>,
}

/// Install the pure-Rust `ring` crypto provider once per process.
pub fn ensure_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Build a hardened `rustls::ClientConfig` enforcing TLS 1.2+ and optional leaf certificate SHA-256 pinning.
pub fn build_tls_config(pinned_cert_sha256: Option<String>) -> Arc<ClientConfig> {
    ensure_crypto_provider();
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    if let Some(pin) = pinned_cert_sha256.filter(|p| !p.trim().is_empty()) {
        let base_verifier =
            rustls::client::WebPkiServerVerifier::builder(Arc::new(roots))
                .build()
                .expect("valid webpki verifier");
        let pin_verifier = Arc::new(PinnedCertVerifier {
            inner: base_verifier,
            expected_sha256: pin.trim().to_ascii_lowercase(),
        });
        let cfg = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(pin_verifier)
            .with_no_client_auth();
        Arc::new(cfg)
    } else {
        let cfg = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Arc::new(cfg)
    }
}

/// Connect over TCP (dual-stack IPv4/IPv6/NAT64) and perform an immediate TLS handshake.
pub async fn connect_implicit_tls(
    host: &str,
    port: u16,
    pinned_cert_sha256: Option<String>,
    timeout_secs: u64,
) -> Result<(TlsStream<TcpStream>, TlsHandshakeInfo), String> {
    let tcp = timeout(
        Duration::from_secs(timeout_secs),
        TcpStream::connect((host, port)),
    )
    .await
    .map_err(|_| format!("TCP connection to {host}:{port} timed out after {timeout_secs}s"))?
    .map_err(|e| format!("TCP connect to {host}:{port} failed: {e}"))?;

    upgrade_to_tls(tcp, host, pinned_cert_sha256, timeout_secs).await
}

/// Upgrade an existing TCP stream to TLS (used for IMAPS/SMTPS or post-STARTTLS).
pub async fn upgrade_to_tls(
    tcp: TcpStream,
    host: &str,
    pinned_cert_sha256: Option<String>,
    timeout_secs: u64,
) -> Result<(TlsStream<TcpStream>, TlsHandshakeInfo), String> {
    let cfg = build_tls_config(pinned_cert_sha256.clone());
    let connector = TlsConnector::from(cfg);
    let server_name = ServerName::try_from(host.to_owned())
        .map_err(|_| format!("Invalid TLS server hostname: {host}"))?;

    let stream = timeout(
        Duration::from_secs(timeout_secs),
        connector.connect(server_name, tcp),
    )
    .await
    .map_err(|_| format!("TLS handshake with {host} timed out"))?
    .map_err(|e| format!("TLS handshake with {host} failed: {e}"))?;

    let (_, conn) = stream.get_ref();
    let proto = conn
        .protocol_version()
        .map(|v| format!("{v:?}"))
        .unwrap_or_else(|| "Unknown".into());

    let leaf_sha = conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|c| {
            let mut h = Sha256::new();
            h.update(c.as_ref());
            hex::encode(h.finalize())
        })
        .unwrap_or_default();

    let pin_matched = pinned_cert_sha256
        .filter(|p| !p.trim().is_empty())
        .map(|p| p.trim().eq_ignore_ascii_case(&leaf_sha));

    Ok((
        stream,
        TlsHandshakeInfo {
            protocol_version: proto,
            leaf_cert_sha256: leaf_sha,
            pin_matched,
        },
    ))
}

#[derive(Debug)]
struct PinnedCertVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    expected_sha256: String,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        // First require standard CA chain & hostname validation
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)?;
        // Then verify the pinned SHA-256 fingerprint
        let mut hasher = Sha256::new();
        hasher.update(end_entity.as_ref());
        let actual = hex::encode(hasher.finalize());
        if actual != self.expected_sha256 {
            return Err(TlsError::General(format!(
                "TLS certificate pin mismatch: expected {}, got {}",
                self.expected_sha256, actual
            )));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}
