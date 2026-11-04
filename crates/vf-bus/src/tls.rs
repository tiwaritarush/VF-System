//! The local interception CA for the recording proxy.
//!
//! vf generates its own CA on first use and keeps it in a directory you choose (`ca.key.pem` is 0600).
//! You trust it **only in the browser profile you point at the proxy**. For each in-scope host the proxy
//! mints a leaf certificate signed by this CA, so it can read the browser's HTTPS traffic and send it on
//! through the kernel. The connection from vf to the target is a separate TLS session that `vf-http`
//! verifies normally; this CA plays no part in it.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

#[derive(Debug, thiserror::Error)]
pub enum CaError {
    #[error("certificate: {0}")]
    Cert(#[from] rcgen::Error),
    #[error("tls: {0}")]
    Tls(#[from] rustls::Error),
    #[error("{0}: {1}")]
    Io(String, std::io::Error),
}

pub struct InterceptionCa {
    cert_pem: String,
    cert_der: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
    cache: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

fn ca_params() -> CertificateParams {
    let mut p = CertificateParams::default();
    p.distinguished_name.push(DnType::CommonName, "vf interception CA (local, testing only)");
    p.distinguished_name.push(DnType::OrganizationName, "vf");
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    let now = time_now();
    p.not_before = now - std::time::Duration::from_secs(3600);
    p.not_after = now + std::time::Duration::from_secs(365 * 24 * 3600);
    p
}

fn time_now() -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc()
}

impl InterceptionCa {
    /// A fresh CA, in memory.
    pub fn generate() -> Result<Self, CaError> {
        let key = KeyPair::generate()?;
        let params = ca_params();
        let cert = params.self_signed(&key)?;
        Ok(Self {
            cert_pem: cert.pem(),
            cert_der: cert.der().clone(),
            issuer: Issuer::new(params, key),
            cache: Mutex::new(HashMap::new()),
        })
    }

    /// Load the CA from `dir`, or create it there (key file 0600) if it doesn't exist.
    pub fn load_or_create(dir: &Path) -> Result<Self, CaError> {
        let (kp, cp) = (dir.join("ca.key.pem"), dir.join("ca.cert.pem"));
        let io = |p: &Path, e| CaError::Io(p.display().to_string(), e);
        if kp.exists() && cp.exists() {
            let key = KeyPair::from_pem(&std::fs::read_to_string(&kp).map_err(|e| io(&kp, e))?)?;
            let cert_pem = std::fs::read_to_string(&cp).map_err(|e| io(&cp, e))?;
            let issuer = Issuer::from_ca_cert_pem(&cert_pem, key)?;
            let der = rustls_pem_to_der(&cert_pem).ok_or(rcgen::Error::CouldNotParseCertificate)?;
            return Ok(Self { cert_pem, cert_der: der, issuer, cache: Mutex::new(HashMap::new()) });
        }
        std::fs::create_dir_all(dir).map_err(|e| io(dir, e))?;
        let key = KeyPair::generate()?;
        let params = ca_params();
        let cert = params.self_signed(&key)?;
        write_private(&kp, &key.serialize_pem()).map_err(|e| io(&kp, e))?;
        std::fs::write(&cp, cert.pem()).map_err(|e| io(&cp, e))?;
        Ok(Self {
            cert_pem: cert.pem(),
            cert_der: cert.der().clone(),
            issuer: Issuer::new(params, key),
            cache: Mutex::new(HashMap::new()),
        })
    }

    /// The CA certificate to import into the browser profile you use with the proxy.
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// A TLS server config presenting a leaf certificate for `host`, signed by this CA. Cached per host.
    pub fn server_config(&self, host: &str) -> Result<Arc<ServerConfig>, CaError> {
        if let Some(c) = self.cache.lock().unwrap_or_else(|p| p.into_inner()).get(host) {
            return Ok(c.clone());
        }
        let mut params = CertificateParams::new(vec![host.to_string()])?;
        params.distinguished_name.push(DnType::CommonName, host);
        let now = time_now();
        params.not_before = now - std::time::Duration::from_secs(3600);
        params.not_after = now + std::time::Duration::from_secs(30 * 24 * 3600);
        let key = KeyPair::generate()?;
        let leaf = params.signed_by(&key, &self.issuer)?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone(), self.cert_der.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )?;
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let cfg = Arc::new(cfg);
        self.cache.lock().unwrap_or_else(|p| p.into_inner()).insert(host.to_string(), cfg.clone());
        Ok(cfg)
    }
}

fn rustls_pem_to_der(pem: &str) -> Option<CertificateDer<'static>> {
    use rustls::pki_types::pem::PemObject;
    CertificateDer::from_pem_slice(pem.as_bytes()).ok()
}

#[cfg(unix)]
fn write_private(p: &Path, contents: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(p)?.write_all(contents.as_bytes())
}

#[cfg(not(unix))]
fn write_private(p: &Path, contents: &str) -> std::io::Result<()> {
    std::fs::write(p, contents)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_reloads_and_signs_leaves() {
        let dir = std::env::temp_dir().join(format!("vf-ca-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let a = InterceptionCa::load_or_create(&dir).unwrap();
        let b = InterceptionCa::load_or_create(&dir).unwrap();
        assert_eq!(a.cert_pem(), b.cert_pem(), "the same CA is reloaded, not regenerated");
        assert!(b.server_config("localhost").is_ok());
        assert!(b.server_config("127.0.0.1").is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("ca.key.pem")).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "the CA key is private");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
