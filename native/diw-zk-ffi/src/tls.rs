//! The holder's own query of a zkTLS verification page (Kotlin ZkTlsDirect) on computers and iOS: one TLS connection
//! with rustls (ring), checked against the platform's trust store (rustls-platform-verifier) and, when that refuses
//! the site, against the extra roots alone, with the host name always checked. The request is sent only after the
//! handshake. Android keeps its JSSE client, so there the export reports `Unsupported { platform }`.
//!
//! Errors: `InvalidInput` with `unreachable: <detail>` when no connection was made, `untrusted: <detail>` when the
//! handshake failed, otherwise `io: <detail>`.

use crate::ZkError;

#[derive(uniffi::Record)]
pub struct TlsFetchResult {
    /// The whole response, at most `max_recv + 1` bytes (more means the page is over the profile's limit).
    pub received: Vec<u8>,
    /// The server's certificates, leaf first, DER.
    pub cert_chain: Vec<Vec<u8>>,
    /// IANA name of the negotiated suite (TLS_AES_128_GCM_SHA256), as JSSE reports it.
    pub cipher_suite: Option<String>,
    /// TLSv1.2 or TLSv1.3.
    pub protocol: Option<String>,
}

/// Sends `request` to `host:port` over TLS and reads the response until the server closes or more than `max_recv`
/// bytes came. `extra_roots` (DER) are tried only when the platform's trust store refuses the site.
#[uniffi::export]
pub fn tls_fetch(
    host: String,
    port: u16,
    request: Vec<u8>,
    max_recv: u64,
    extra_roots: Vec<Vec<u8>>,
    timeout_millis: u64,
) -> Result<TlsFetchResult, ZkError> {
    #[cfg(target_os = "android")]
    {
        let _ = (host, port, request, max_recv, extra_roots, timeout_millis);
        Err(ZkError::Unsupported { reason: "platform".into() })
    }
    #[cfg(not(target_os = "android"))]
    {
        client::fetch(&host, port, &request, max_recv, &extra_roots, timeout_millis)
    }
}

#[cfg(not(target_os = "android"))]
mod client {
    use super::TlsFetchResult;
    use crate::ZkError;
    use rustls::client::WebPkiServerVerifier;
    use rustls::pki_types::{CertificateDer, ServerName};
    use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
    use std::io::{ErrorKind, Read, Write};
    use std::net::{TcpStream, ToSocketAddrs};
    use std::sync::Arc;
    use std::time::Duration;

    fn failed(kind: &str, detail: impl std::fmt::Display) -> ZkError {
        ZkError::InvalidInput { reason: format!("{kind}: {detail}") }
    }

    #[allow(deprecated)]
    fn provider() -> Arc<rustls::crypto::CryptoProvider> {
        // ring, as for the C2PA client (fetch.rs): aws-lc-rs would need CMake and NASM on every platform.
        Arc::new(rustls::crypto::ring::default_provider())
    }

    fn config(extra: Option<&[Vec<u8>]>) -> Result<ClientConfig, ZkError> {
        let provider = provider();
        let builder = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| failed("untrusted", e))?;
        let config = match extra {
            None => {
                let verifier = rustls_platform_verifier::Verifier::new(provider).map_err(|e| failed("untrusted", e))?;
                builder.dangerous().with_custom_certificate_verifier(Arc::new(verifier)).with_no_client_auth()
            }
            Some(roots) => {
                let mut store = RootCertStore::empty();
                for der in roots {
                    store.add(CertificateDer::from(der.clone())).map_err(|e| failed("untrusted", e))?;
                }
                let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(store), provider)
                    .build()
                    .map_err(|e| failed("untrusted", e))?;
                builder.with_webpki_verifier(verifier).with_no_client_auth()
            }
        };
        Ok(config)
    }

    fn connect(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, ZkError> {
        let mut last = None;
        for address in (host, port).to_socket_addrs().map_err(|e| failed("unreachable", e))? {
            match TcpStream::connect_timeout(&address, timeout) {
                Ok(stream) => {
                    stream.set_read_timeout(Some(timeout)).map_err(|e| failed("io", e))?;
                    stream.set_write_timeout(Some(timeout)).map_err(|e| failed("io", e))?;
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
                Err(e) => last = Some(e),
            }
        }
        Err(failed("unreachable", last.map(|e| e.to_string()).unwrap_or_else(|| "no address".into())))
    }

    /// A completed handshake over a new connection with `config`.
    fn handshake(
        host: &str,
        port: u16,
        config: ClientConfig,
        timeout: Duration,
    ) -> Result<StreamOwned<ClientConnection, TcpStream>, ZkError> {
        let name = ServerName::try_from(host.to_owned()).map_err(|e| failed("unreachable", e))?;
        let connection = ClientConnection::new(Arc::new(config), name).map_err(|e| failed("untrusted", e))?;
        let mut stream = StreamOwned::new(connection, connect(host, port, timeout)?);
        while stream.conn.is_handshaking() {
            stream.conn.complete_io(&mut stream.sock).map_err(|e| failed("untrusted", e))?;
        }
        Ok(stream)
    }

    fn suite_name(stream: &StreamOwned<ClientConnection, TcpStream>) -> Option<String> {
        let name = format!("{:?}", stream.conn.negotiated_cipher_suite()?.suite());
        Some(name.strip_prefix("TLS13_").map(|rest| format!("TLS_{rest}")).unwrap_or(name))
    }

    fn protocol_name(stream: &StreamOwned<ClientConnection, TcpStream>) -> Option<String> {
        Some(
            match stream.conn.protocol_version()? {
                rustls::ProtocolVersion::TLSv1_3 => "TLSv1.3",
                rustls::ProtocolVersion::TLSv1_2 => "TLSv1.2",
                other => return Some(format!("{other:?}")),
            }
            .to_owned(),
        )
    }

    pub fn fetch(
        host: &str,
        port: u16,
        request: &[u8],
        max_recv: u64,
        extra_roots: &[Vec<u8>],
        timeout_millis: u64,
    ) -> Result<TlsFetchResult, ZkError> {
        let timeout = Duration::from_millis(timeout_millis.clamp(1_000, 120_000));
        let mut stream = match handshake(host, port, config(None)?, timeout) {
            Ok(s) => s,
            Err(platform) if !extra_roots.is_empty() => match handshake(host, port, config(Some(extra_roots))?, timeout) {
                Ok(s) => s,
                Err(_) => return Err(platform),
            },
            Err(e) => return Err(e),
        };
        let chain = stream
            .conn
            .peer_certificates()
            .map(|c| c.iter().map(|d| d.as_ref().to_vec()).collect())
            .unwrap_or_default();
        let (cipher_suite, protocol) = (suite_name(&stream), protocol_name(&stream));
        stream.write_all(request).map_err(|e| failed("io", e))?;
        stream.flush().map_err(|e| failed("io", e))?;
        let cap = max_recv.saturating_add(1);
        let mut received = Vec::new();
        let mut buffer = vec![0u8; 16384];
        while (received.len() as u64) <= cap {
            match stream.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => received.extend_from_slice(&buffer[..n]),
                // A server that closes without close_notify still ended its response.
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(failed("io", e)),
            }
        }
        Ok(TlsFetchResult { received, cert_chain: chain, cipher_suite, protocol })
    }
}
