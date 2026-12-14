use anyhow::{Context, Result};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use time::macros::datetime;

const CA_CN: &str = "OF-PS Launcher Local CA";

/// rcgen defaults to 1975..4096. Wine's CryptoAPI rejects such certificates on
/// some builds, and a decade-long window is plenty for a local MITM CA.
fn set_validity(params: &mut CertificateParams) {
    params.not_before = datetime!(2025-01-01 00:00:00 UTC);
    params.not_after = datetime!(2035-01-01 00:00:00 UTC);
    // Also drop a KeyUsage extension inherited from an old CA PEM. Leaf certs
    // add their own KeyUsage after calling this helper.
    params.key_usages.clear();
}

/// A persistent per-user CA. Leaf certificates for intercepted hosts are signed by this CA.
#[derive(Clone)]
pub struct LocalCa {
    cert: Arc<Certificate>,
    key: Arc<KeyPair>,
    /// The CA certificate in DER form, byte-for-byte as stored on disk.
    /// This is the identity presented to clients (TLS chain, Wine store):
    /// it must never be re-derived from a re-signed certificate, or the
    /// SHA-1 thumbprint changes on every launch.
    cert_der: Vec<u8>,
    #[allow(dead_code)]
    cert_pem: String,
    key_pem: String,
}

impl LocalCa {
    pub fn load_or_create(data_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(data_dir)
            .with_context(|| format!("failed to create {}", data_dir.display()))?;

        let cert_path = data_dir.join("ca-cert.pem");
        let key_path = data_dir.join("ca-key.pem");

        if cert_path.exists() && key_path.exists() {
            let cert_pem = std::fs::read_to_string(&cert_path)
                .with_context(|| format!("failed to read {}", cert_path.display()))?;
            let key_pem = std::fs::read_to_string(&key_path)
                .with_context(|| format!("failed to read {}", key_path.display()))?;

            // Decode the stored certificate to its original DER bytes and
            // keep them byte-for-byte: they are the CA identity (SHA-1
            // thumbprint) that was installed into trust stores. The rebuild
            // below re-signs with a fresh random ECDSA signature, so the DER
            // it would produce differs on every launch — it must never be
            // used as the presented certificate.
            let pem_block =
                pem::parse(&cert_pem).context("failed to decode stored CA certificate")?;
            if pem_block.tag() != "CERTIFICATE" {
                anyhow::bail!(
                    "stored CA certificate has unexpected PEM tag {}",
                    pem_block.tag()
                );
            }
            let cert_der = pem_block.contents().to_vec();

            // rcgen 0.13 cannot deserialize a `Certificate` directly from PEM. Rebuild
            // the signer from the parsed CA params + stored key; subject/public key stay
            // identical, so leaf certs still chain to the CA that was installed. The
            // rebuilt certificate is used ONLY as a signer — never as the presented
            // CA certificate, and the stored PEM on disk is left untouched.
            let mut params = CertificateParams::from_ca_cert_pem(&cert_pem)
                .context("failed to parse existing CA certificate")?;
            set_validity(&mut params);
            let key =
                KeyPair::from_pem(&key_pem).context("failed to parse existing CA private key")?;
            let cert = params
                .self_signed(&key)
                .context("failed to rebuild existing CA signer")?;

            log::info!("Loaded local CA from {}", data_dir.display());
            return Ok(Self {
                cert: Arc::new(cert),
                key: Arc::new(key),
                cert_pem,
                cert_der,
                key_pem,
            });
        }

        let alg = &PKCS_ECDSA_P256_SHA256;
        let key = KeyPair::generate_for(alg).context("failed to generate CA key")?;

        let mut params =
            CertificateParams::new(Vec::<String>::new()).context("failed to create CA params")?;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        set_validity(&mut params);
        // No KeyUsage extension: rcgen encodes the BIT STRING with a trailing
        // 0x00 byte that Wine's CRYPT_KeyUsageValid misreads, causing
        // CERT_E_WRONG_USAGE. BasicConstraints alone is enough for a CA.

        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, CA_CN);
        dn.push(DnType::OrganizationName, "OF-PS Launcher");
        params.distinguished_name = dn;

        let cert = params.self_signed(&key).context("failed to self-sign CA")?;
        let cert_pem = cert.pem();
        let key_pem = key.serialize_pem();
        let cert_der = cert.der().to_vec();

        std::fs::write(&cert_path, &cert_pem)
            .with_context(|| format!("failed to write {}", cert_path.display()))?;
        std::fs::write(&key_path, &key_pem)
            .with_context(|| format!("failed to write {}", key_path.display()))?;

        log::info!("Generated new local CA at {}", data_dir.display());
        Ok(Self {
            cert: Arc::new(cert),
            key: Arc::new(key),
            cert_pem,
            cert_der,
            key_pem,
        })
    }

    /// The stored CA certificate, byte-for-byte. Stable across launches.
    pub fn cert_der(&self) -> Vec<u8> {
        self.cert_der.clone()
    }

    #[allow(dead_code)]
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    #[allow(dead_code)]
    pub fn key_pem(&self) -> &str {
        &self.key_pem
    }

    /// Export the CA certificate as DER (`.cer`) for Wine `certutil -addstore`.
    pub fn export_der(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        std::fs::write(path, &self.cert_der)
            .with_context(|| format!("failed to write {}", path.display()))?;
        Ok(())
    }

    pub fn ca_cer_path(data_dir: &Path) -> PathBuf {
        data_dir.join("ca-cert.cer")
    }

    /// Export the CA certificate to a path users/tools can read (mainly for Linux).
    #[allow(dead_code)]
    pub fn export_pem(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        std::fs::write(path, &self.cert_pem)
            .with_context(|| format!("failed to write {}", path.display()))?;
        Ok(())
    }

    #[allow(dead_code)]
    pub fn ca_pem_path(data_dir: &Path) -> PathBuf {
        data_dir.join("ca-cert.pem")
    }

    /// Issue a leaf certificate for a host, signed by the local CA.
    pub fn issue_leaf(&self, host: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        self.issue_leaf_for_hosts(&[host])
    }

    /// Issue a leaf certificate covering several DNS names. Used by the direct
    /// listener: a client that connects by IP may send no SNI, so the single
    /// certificate must already list every redirected SDK hostname.
    pub fn issue_leaf_for_hosts(&self, hosts: &[&str]) -> Result<(Vec<u8>, Vec<u8>)> {
        let alg = &PKCS_ECDSA_P256_SHA256;
        let leaf_key = KeyPair::generate_for(alg).context("failed to generate leaf key")?;

        let names: Vec<String> = hosts.iter().map(|host| (*host).to_string()).collect();
        let mut params = CertificateParams::new(names)
            .context("failed to create leaf params for SDK hosts")?;
        set_validity(&mut params);
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        let mut dn = DistinguishedName::new();
        dn.push(
            DnType::CommonName,
            hosts.first().copied().unwrap_or("OF-PS Launcher"),
        );
        dn.push(DnType::OrganizationName, "OF-PS Launcher");
        params.distinguished_name = dn;

        let leaf = params
            .signed_by(&leaf_key, self.cert.as_ref(), self.key.as_ref())
            .context("failed to sign leaf cert for SDK hosts")?;

        Ok((leaf.der().to_vec(), leaf_key.serialize_der()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issues_leaf_with_multiple_sans() {
        let dir = std::env::temp_dir().join(format!("ofps-multisan-cert-test-{}", std::process::id()));
        let ca = LocalCa::load_or_create(&dir).unwrap();
        let (cert, key) = ca
            .issue_leaf_for_hosts(&["*.inutan.com", "sdkapi-of-global.inutan.com"])
            .unwrap();
        assert!(!cert.is_empty());
        assert!(!key.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ca_has_sane_validity_and_no_key_usage() {
        let dir = std::env::temp_dir().join(format!("ofps-ca-validity-test-{}", std::process::id()));
        let ca = LocalCa::load_or_create(&dir).unwrap();
        let params = CertificateParams::from_ca_cert_pem(ca.cert_pem()).unwrap();
        assert_eq!(params.not_before.year(), 2025);
        assert_eq!(params.not_after.year(), 2035);
        assert!(
            params.key_usages.is_empty(),
            "KeyUsage extension must be absent for Wine compatibility"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ca_der_is_stable_across_loads() {
        let dir =
            std::env::temp_dir().join(format!("ofps-ca-stable-der-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let first = LocalCa::load_or_create(&dir).unwrap();
        let first_der = first.cert_der();
        assert!(!first_der.is_empty());

        // Simulate a second launcher start loading the same stored CA: the
        // DER (and therefore the SHA-1 thumbprint installed in trust stores)
        // must be byte-identical, otherwise every launch installs a new CA
        // and the registry accumulates stale thumbprints.
        let second = LocalCa::load_or_create(&dir).unwrap();
        assert_eq!(
            first_der,
            second.cert_der(),
            "CA DER must be byte-identical across loads"
        );

        // Loading must not rewrite the stored PEM: the on-disk bytes are the
        // source of truth for the DER above.
        let pem_on_disk = std::fs::read_to_string(dir.join("ca-cert.pem")).unwrap();
        assert_eq!(pem_on_disk, first.cert_pem());

        // The reloaded CA must still be usable as a signer.
        let (leaf, _) = second
            .issue_leaf_for_hosts(&["sdkapi-of-global.inutan.com"])
            .unwrap();
        assert!(!leaf.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

