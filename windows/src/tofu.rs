use std::fmt;
use std::sync::Mutex;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertMismatch {
    pub expected: String,
    pub actual: String,
}

impl fmt::Display for CertMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "certificate fingerprint mismatch (expected {}, got {})",
            format_fingerprint(&self.expected),
            format_fingerprint(&self.actual)
        )
    }
}

pub fn sha256_hex(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn format_fingerprint(hex64: &str) -> String {
    let upper = hex64.trim().to_ascii_uppercase();
    let bytes = upper.as_bytes();
    let mut out = String::with_capacity(upper.len() + upper.len() / 2);
    for (idx, chunk) in bytes.chunks(2).enumerate() {
        if idx > 0 {
            out.push(':');
        }
        if let Ok(s) = std::str::from_utf8(chunk) {
            out.push_str(s);
        }
    }
    out
}

#[derive(Debug)]
pub struct TofuVerifier {
    pinned: Option<String>,
    observed: Mutex<Option<String>>,
    mismatch: Mutex<Option<CertMismatch>>,
    algs: WebPkiSupportedAlgorithms,
}

impl TofuVerifier {
    pub fn new(pinned: Option<String>) -> Self {
        let normalized = pinned
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        Self {
            pinned: normalized,
            observed: Mutex::new(None),
            mismatch: Mutex::new(None),
            algs: rustls::crypto::ring::default_provider().signature_verification_algorithms,
        }
    }

    pub fn observed_sha256(&self) -> Option<String> {
        self.observed.lock().ok().and_then(|g| g.clone())
    }

    pub fn mismatch(&self) -> Option<CertMismatch> {
        self.mismatch.lock().ok().and_then(|g| g.clone())
    }
}

impl ServerCertVerifier for TofuVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let actual = sha256_hex(end_entity.as_ref());
        if let Ok(mut guard) = self.observed.lock() {
            *guard = Some(actual.clone());
        }
        if let Some(expected) = &self.pinned {
            if expected != &actual {
                if let Ok(mut guard) = self.mismatch.lock() {
                    *guard = Some(CertMismatch {
                        expected: expected.clone(),
                        actual: actual.clone(),
                    });
                }
                return Err(TlsError::General(format!(
                    "certificate fingerprint mismatch: expected {expected}, got {actual}"
                )));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn format_fingerprint_groups_uppercase_hex() {
        let hex64 = "0123456789abcdef".repeat(4);
        let formatted = format_fingerprint(&hex64);
        assert!(formatted.starts_with("01:23:45:67:89:AB:CD:EF:"));
        assert_eq!(formatted.len(), 64 + 31);
    }

    #[test]
    fn tofu_verifier_probe_captures_sha256_and_pinned_rejects_mismatch() {
        let cert_a = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let cert_b = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let fp_a = sha256_hex(cert_a.cert.der().as_ref());
        let fp_b = sha256_hex(cert_b.cert.der().as_ref());
        assert_ne!(fp_a, fp_b);
        assert_eq!(fp_a.len(), 64);

        let name = ServerName::from(IpAddr::from([127, 0, 0, 1]));
        let now = UnixTime::now();

        let probe = TofuVerifier::new(None);
        probe
            .verify_server_cert(cert_a.cert.der(), &[], &name, &[], now)
            .unwrap();
        assert_eq!(probe.observed_sha256().as_deref(), Some(fp_a.as_str()));
        assert_eq!(probe.mismatch(), None);

        let pinned = TofuVerifier::new(Some(fp_a.clone()));
        pinned
            .verify_server_cert(cert_a.cert.der(), &[], &name, &[], now)
            .unwrap();
        assert_eq!(pinned.mismatch(), None);

        let err = pinned
            .verify_server_cert(cert_b.cert.der(), &[], &name, &[], now)
            .unwrap_err();
        assert!(err.to_string().contains("mismatch"));
        assert_eq!(
            pinned.mismatch(),
            Some(CertMismatch {
                expected: fp_a,
                actual: fp_b,
            })
        );
    }
}
