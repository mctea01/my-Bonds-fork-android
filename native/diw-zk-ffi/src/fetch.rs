//! Retrieval of C2PA external data (C2PA 2.5 14.10.5.3) on computers and iOS, with ureq over rustls (ring) and the
//! platform's trust store (rustls-platform-verifier). Android keeps the JVM client, so there the export reports
//! `Unsupported { platform }`, as the Kotlin side falls back to its own client wherever this library does.
//!
//! The countermeasures: https only and no userinfo (14.10.5.3.1); no cookies, Authorization or client certificates
//! (14.10.5.3.2); every resolved address checked against the address policy by the resolver, so the connection is
//! only ever made to an address that passed (14.10.5.3.3); at most `max_redirects` redirects, never to http, each
//! target resolved and checked like the first (14.10.5.3.4); gzip, deflate and br content codings removed here, at
//! most two chained (14.10.5.3.5); encoded and decoded byte limits and one deadline for the whole operation
//! (14.10.5.3.6). No proxy is used, so the hostname goes to the system resolver.
//!
//! Errors: `InvalidInput` with `too_large: <detail>` when the representation is longer than the limit, otherwise
//! `refused: <detail>` for a retrieval that failed or that a countermeasure aborted.

use crate::ZkError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(uniffi::Record)]
pub struct C2paFetchOptions {
    /// The most decoded bytes.
    pub max_bytes: u64,
    /// One deadline for the whole operation, redirects included.
    pub deadline_millis: u64,
    pub max_redirects: u32,
    /// Addresses the operator permits although the policy refuses them (an enterprise network), as IP literals.
    pub allow: Vec<String>,
    /// For tests: DER certificates trusted instead of the platform's trust store.
    pub roots: Vec<Vec<u8>>,
    /// For tests: `host=address` pairs answered instead of the system resolver.
    pub resolve: Vec<String>,
}

#[derive(uniffi::Record)]
pub struct C2paFetchResult {
    pub body: Vec<u8>,
    pub content_type: Option<String>,
}

fn refused(detail: impl Into<String>) -> ZkError {
    ZkError::InvalidInput { reason: format!("refused: {}", detail.into()) }
}

fn too_large(max: u64) -> ZkError {
    ZkError::InvalidInput { reason: format!("too_large: larger than {max} bytes") }
}

/// True for an address routable on the public internet: not loopback, link-local, private-use, unique-local, shared
/// (100.64.0.0/10), documentation, benchmarking, multicast or reserved, nor such an IPv4 address inside an
/// IPv4-mapped, NAT64 (64:ff9b::/96) or 6to4 IPv6 address.
pub fn is_public(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(v4) => v4_public(v4),
        IpAddr::V6(v6) => v6_public(v6),
    }
}

fn v4_public(a: Ipv4Addr) -> bool {
    let x = a.octets();
    !(x[0] == 0
        || x[0] == 10
        || x[0] == 127
        || x[0] >= 224
        || (x[0] == 100 && (64..=127).contains(&x[1]))
        || (x[0] == 169 && x[1] == 254)
        || (x[0] == 172 && (16..=31).contains(&x[1]))
        || (x[0] == 192 && x[1] == 168)
        || (x[0] == 192 && x[1] == 0 && (x[2] == 0 || x[2] == 2))
        || (x[0] == 192 && x[1] == 88 && x[2] == 99)
        || (x[0] == 198 && (x[1] == 18 || x[1] == 19))
        || (x[0] == 198 && x[1] == 51 && x[2] == 100)
        || (x[0] == 203 && x[1] == 0 && x[2] == 113))
}

fn v6_public(a: Ipv6Addr) -> bool {
    let x = a.octets();
    let zero = |from: usize, to: usize| x[from..to].iter().all(|b| *b == 0);
    let v4 = |at: usize| v4_public(Ipv4Addr::new(x[at], x[at + 1], x[at + 2], x[at + 3]));
    if zero(0, 10) && x[10] == 0xFF && x[11] == 0xFF {
        v4(12)
    } else if zero(0, 12) {
        false
    } else if x[..4] == [0x00, 0x64, 0xFF, 0x9B] {
        zero(4, 12) && v4(12)
    } else if x[0] == 0x01 && x[1] == 0x00 && zero(2, 8) {
        false
    } else if x[0] == 0x20 && x[1] == 0x01 && x[2] == 0x00 && x[3] < 0x02 {
        false
    } else if x[..4] == [0x20, 0x01, 0x0D, 0xB8] {
        false
    } else if x[0] == 0x20 && x[1] == 0x02 {
        v4(2)
    } else if x[0] == 0x3F && x[1] == 0xFF && x[2] < 0x10 {
        false
    } else {
        !(x[0] & 0xFE == 0xFC || (x[0] == 0xFE && x[1] & 0xC0 == 0x80) || (x[0] == 0xFE && x[1] & 0xC0 == 0xC0) || x[0] == 0xFF)
    }
}

/// Retrieves `url` with the countermeasures above: at most `options.max_bytes` decoded bytes.
#[uniffi::export]
pub fn c2pa_fetch(url: String, options: C2paFetchOptions) -> Result<C2paFetchResult, ZkError> {
    #[cfg(target_os = "android")]
    {
        let _ = (url, options);
        Err(ZkError::Unsupported { reason: "platform".into() })
    }
    #[cfg(not(target_os = "android"))]
    {
        client::fetch(&url, &options)
    }
}

#[cfg(not(target_os = "android"))]
mod client {
    use super::{is_public, refused, too_large, C2paFetchOptions, C2paFetchResult};
    use crate::ZkError;
    use std::io::Read;
    use std::net::{IpAddr, SocketAddr};
    use std::sync::Arc;
    use std::time::Duration;
    use ureq::config::Config;
    use ureq::http::Uri;
    use ureq::tls::{Certificate, RootCerts, TlsConfig, TlsProvider};
    use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
    use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

    /// The system resolver (or the test answers), keeping only addresses the policy or the operator permits; with none
    /// left the connection is never attempted.
    #[derive(Debug)]
    struct PolicyResolver {
        system: DefaultResolver,
        allow: Vec<IpAddr>,
        answers: Vec<(String, IpAddr)>,
    }

    impl Resolver for PolicyResolver {
        fn resolve(&self, uri: &Uri, config: &Config, timeout: NextTimeout) -> Result<ResolvedSocketAddrs, ureq::Error> {
            let host = uri.host().unwrap_or("").trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
            let port = uri.port_u16().unwrap_or(443);
            let found: Vec<SocketAddr> = match self.answers.iter().filter(|(h, _)| *h == host).map(|(_, a)| SocketAddr::new(*a, port)).collect::<Vec<_>>() {
                v if !v.is_empty() => v,
                _ => self.system.resolve(uri, config, timeout)?.iter().copied().collect(),
            };
            let mut out = self.empty();
            for a in found.iter().filter(|a| is_public(a.ip()) || self.allow.contains(&a.ip())) {
                if out.try_push(*a).is_err() {
                    break;
                }
            }
            if out.is_empty() {
                let list: Vec<String> = found.iter().map(|a| a.ip().to_string()).collect();
                return Err(ureq::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("address not allowed: {}", list.join(", ")),
                )));
            }
            Ok(out)
        }
    }

    fn checked_url(raw: &str) -> Result<url::Url, ZkError> {
        let u = url::Url::parse(raw).map_err(|_| refused("not a URI"))?;
        if u.scheme() != "https" {
            return Err(refused(format!("scheme {} is not https", u.scheme())));
        }
        if !u.username().is_empty() || u.password().is_some() {
            return Err(refused("userinfo in URI"));
        }
        if u.host_str().map_or(true, str::is_empty) {
            return Err(refused("no host"));
        }
        Ok(u)
    }

    fn describe(e: ureq::Error) -> ZkError {
        match e {
            ureq::Error::Io(io) => refused(io.to_string()),
            ureq::Error::TooManyRedirects => refused("too many redirects"),
            ureq::Error::RequireHttpsOnly(_) => refused("redirect to http"),
            ureq::Error::Timeout(_) => refused("deadline exceeded"),
            ureq::Error::HostNotFound => refused("cannot resolve host"),
            other => refused(other.to_string()),
        }
    }

    pub fn fetch(raw: &str, o: &C2paFetchOptions) -> Result<C2paFetchResult, ZkError> {
        let u = checked_url(raw)?;
        let allow = o.allow.iter().map(|a| a.parse::<IpAddr>().map_err(|_| refused("bad allowed address"))).collect::<Result<Vec<_>, _>>()?;
        let answers = o
            .resolve
            .iter()
            .map(|p| {
                let (h, a) = p.split_once('=').ok_or_else(|| refused("bad resolve entry"))?;
                Ok((h.to_ascii_lowercase(), a.parse::<IpAddr>().map_err(|_| refused("bad resolve entry"))?))
            })
            .collect::<Result<Vec<_>, ZkError>>()?;
        let roots = if o.roots.is_empty() {
            RootCerts::PlatformVerifier
        } else {
            RootCerts::Specific(Arc::new(o.roots.iter().map(|d| Certificate::from_der(d).to_owned()).collect()))
        };
        // ring rather than aws-lc-rs: it builds with only a C compiler for every target of this library (llvm-mingw,
        // the iOS SDK, Zig); its lack of post-quantum key exchange does not matter for retrieving public files.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(roots)
            .unversioned_rustls_crypto_provider(Arc::new(provider))
            .build();
        let deadline = Duration::from_millis(o.deadline_millis.max(1));
        let config = Config::builder()
            .tls_config(tls)
            .proxy(None)
            .https_only(true)
            .http_status_as_error(false)
            .max_redirects(o.max_redirects)
            .max_redirects_will_error(true)
            .save_redirect_history(false)
            .user_agent("DIW-Wallet-C2PA")
            .max_idle_connections(0)
            .timeout_global(Some(deadline))
            .timeout_connect(Some(deadline.min(Duration::from_secs(10))))
            .build();
        let agent = ureq::Agent::with_parts(config, DefaultConnector::default(), PolicyResolver { system: DefaultResolver::default(), allow, answers });
        let mut response = agent
            .get(u.as_str())
            .header("Accept", "*/*")
            .header("Accept-Encoding", "gzip, deflate, br")
            .call()
            .map_err(describe)?;
        let code = response.status().as_u16();
        if !(200..300).contains(&code) || code == 204 || code == 206 {
            return Err(refused(format!("HTTP {code}")));
        }
        let header = |name: &str| -> Option<String> {
            let values: Vec<&str> = response.headers().get_all(name).iter().filter_map(|v| v.to_str().ok()).collect();
            if values.is_empty() { None } else { Some(values.join(", ")) }
        };
        let content_type = header("content-type");
        let codings: Vec<String> = header("content-encoding")
            .unwrap_or_default()
            .split(',')
            .map(|c| c.trim().to_ascii_lowercase())
            .filter(|c| !c.is_empty() && c != "identity")
            .collect();
        if codings.len() > 2 {
            return Err(refused("more than two content codings"));
        }
        let encoded_limit = o.max_bytes + o.max_bytes / 8 + 65_536;
        if let Some(n) = header("content-length") {
            let n = n.split(',').map(str::trim).collect::<std::collections::BTreeSet<_>>();
            let n = if n.len() == 1 { n.into_iter().next().and_then(|v| v.parse::<u64>().ok()) } else { None };
            match n {
                Some(n) if n > encoded_limit => return Err(too_large(o.max_bytes)),
                Some(_) => {}
                None => return Err(refused("bad Content-Length")),
            }
        }
        let mut body = Vec::new();
        response
            .body_mut()
            .as_reader()
            .take(encoded_limit + 1)
            .read_to_end(&mut body)
            .map_err(|e| match e.get_ref().and_then(|r| r.downcast_ref::<ureq::Error>()) {
                Some(ureq::Error::Timeout(_)) => refused("deadline exceeded"),
                _ => refused(format!("truncated body: {e}")),
            })?;
        if body.len() as u64 > encoded_limit {
            return Err(too_large(o.max_bytes));
        }
        for c in codings.iter().rev() {
            body = decode(c, &body, o.max_bytes)?;
        }
        if body.len() as u64 > o.max_bytes {
            return Err(too_large(o.max_bytes));
        }
        Ok(C2paFetchResult { body, content_type })
    }

    /// At most `max` + 1 bytes of `r`: one byte more than allowed tells the caller the limit was passed.
    fn bounded(mut r: impl Read, max: u64) -> Result<Vec<u8>, std::io::Error> {
        let mut out = Vec::new();
        (&mut r).take(max + 1).read_to_end(&mut out)?;
        Ok(out)
    }

    /// Removes one content coding, reading at most `max` + 1 bytes of its output.
    fn decode(coding: &str, data: &[u8], max: u64) -> Result<Vec<u8>, ZkError> {
        let out = match coding {
            "gzip" | "x-gzip" => bounded(flate2::read::MultiGzDecoder::new(data), max).map_err(|_| refused("invalid gzip content"))?,
            "deflate" => match bounded(flate2::read::ZlibDecoder::new(data), max) {
                Ok(v) => v,
                Err(_) => bounded(flate2::read::DeflateDecoder::new(data), max).map_err(|_| refused("invalid deflate content"))?,
            },
            "br" => match crate::brotli::brotli_decode(data.to_vec(), max) {
                Ok(v) => v,
                Err(ZkError::InvalidInput { reason }) if reason == "too_large" => return Err(too_large(max)),
                Err(_) => return Err(refused("invalid Brotli content")),
            },
            other => return Err(refused(format!("content coding {other}"))),
        };
        if out.len() as u64 > max {
            return Err(too_large(max));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_policy() {
        let refused = [
            "127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
            "224.0.0.1", "255.255.255.255", "198.18.0.1", "192.0.2.10", "::1", "::", "fe80::1", "fc00::1", "fd12:3456::1", "ff02::1",
            "::ffff:127.0.0.1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "2002:a00:1::1", "2001:db8::1", "2001::1",
        ];
        let allowed = ["8.8.8.8", "1.1.1.1", "172.32.0.1", "100.128.0.1", "2606:4700:4700::1111", "::ffff:8.8.8.8", "64:ff9b::808:808", "2002:808:808::1"];
        for a in refused {
            assert!(!is_public(a.parse().unwrap()), "{a}");
        }
        for a in allowed {
            assert!(is_public(a.parse().unwrap()), "{a}");
        }
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn refuses_before_connecting() {
        let o = |allow: Vec<String>| C2paFetchOptions {
            max_bytes: 1000,
            deadline_millis: 5000,
            max_redirects: 5,
            allow,
            roots: vec![],
            resolve: vec!["example.test=127.0.0.1".into()],
        };
        let reason = |r: Result<C2paFetchResult, ZkError>| match r {
            Err(ZkError::InvalidInput { reason }) => reason,
            _ => panic!("expected a refusal"),
        };
        assert!(reason(c2pa_fetch("http://example.test/x".into(), o(vec![]))).contains("not https"));
        assert!(reason(c2pa_fetch("https://u:p@example.test/x".into(), o(vec![]))).contains("userinfo"));
        assert!(reason(c2pa_fetch("https://example.test:1/x".into(), o(vec![]))).contains("address not allowed"));
        assert!(reason(c2pa_fetch("https://[::1]:1/x".into(), o(vec![]))).contains("address not allowed"));
    }
}
