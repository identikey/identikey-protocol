//! How a request reaches a server: a trait, and blocking HTTP over it.

use std::{sync::Arc, time::Duration};

/// GET or POST: the only methods the profile uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
}

/// A status and a body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Nothing came back from the server: the client treats it as
/// `unavailable` (profile 2.1, section 7).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("unavailable: {0}")]
pub struct TransportError(pub String);

/// One request, one response. A transport never turns a status into an
/// error: the caller reads the `Error` map.
pub trait Transport {
    fn request(
        &self,
        method: Method,
        url: &str,
        body: Option<&[u8]>,
    ) -> Result<Response, TransportError>;
}

/// The most bytes read from any response. A log is one bundle and v1 has no
/// partial fetch (profile 5.4), so this is generous.
pub const MAX_RESPONSE: u64 = 64 * 1024 * 1024;

/// Whether a base URL is acceptable: `https`, or `http` to a loopback
/// address (profile 2.1).
pub fn check_base(url: &str) -> Result<(), String> {
    if url.ends_with('/') {
        return Err(format!("{url}: a base URL has no trailing slash"));
    }
    if url.starts_with("https://") {
        return Ok(());
    }
    let Some(rest) = url.strip_prefix("http://") else {
        return Err(format!(
            "{url}: the scheme must be https (http only to a loopback address)"
        ));
    };
    let authority = rest.split('/').next().unwrap_or_default();
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next().unwrap_or_default()
    } else {
        authority.rsplit_once(':').map_or(authority, |(h, _)| h)
    };
    let loopback = host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    if loopback {
        Ok(())
    } else {
        Err(format!("{url}: plain http is for a loopback address only"))
    }
}

/// Blocking HTTP with `ureq`, TLS by rustls with the operating system's
/// roots.
pub struct Http {
    agent: ureq::Agent,
}

impl Http {
    pub fn new() -> Http {
        let mut roots = Vec::new();
        for der in rustls_native_certs::load_native_certs().certs {
            roots.push(ureq::tls::Certificate::from_der(der.as_ref()).to_owned());
        }
        let tls = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .root_certs(ureq::tls::RootCerts::new_with_certs(&roots))
            .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .build();
        let config = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(60)))
            .tls_config(tls)
            .build();
        Http {
            agent: config.into(),
        }
    }
}

impl Default for Http {
    fn default() -> Self {
        Http::new()
    }
}

impl Transport for Http {
    fn request(
        &self,
        method: Method,
        url: &str,
        body: Option<&[u8]>,
    ) -> Result<Response, TransportError> {
        let err = |e: ureq::Error| TransportError(e.to_string());
        let mut resp = match method {
            Method::Get => self
                .agent
                .get(url)
                .header("accept", "application/cbor")
                .call()
                .map_err(err)?,
            Method::Post => self
                .agent
                .post(url)
                .header("content-type", "application/cbor")
                .header("accept", "application/cbor")
                .send(body.unwrap_or_default())
                .map_err(err)?,
        };
        let status = resp.status().as_u16();
        let body = resp
            .body_mut()
            .with_config()
            .limit(MAX_RESPONSE)
            .read_to_vec()
            .map_err(err)?;
        Ok(Response { status, body })
    }
}

#[cfg(test)]
mod tests {
    use super::check_base;

    #[test]
    fn plain_http_only_on_loopback() {
        assert!(check_base("https://auth.example/r").is_ok());
        assert!(check_base("http://127.0.0.1:8080/r").is_ok());
        assert!(check_base("http://localhost/w").is_ok());
        assert!(check_base("http://[::1]:9/w").is_ok());
        assert!(check_base("http://example.com/r").is_err());
        assert!(check_base("ftp://127.0.0.1/r").is_err());
        assert!(check_base("https://a.example/r/").is_err());
    }
}
