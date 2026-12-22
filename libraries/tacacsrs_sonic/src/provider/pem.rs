//! Convert one bounded file snapshot to provider-neutral DER material.

use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use x509_cert::{Certificate, der::Decode};
use zeroize::Zeroizing;

use tacacsrs_credential_resolution::{
    CertificateBagMaterial, CertificateWithKeyMaterial, CredentialValidity,
    NamedCertificateMaterial, PrivateKeyFormat, ProviderErrorKind, PublicBytes, ResolvedCredential,
    SecretBytes,
};
use ProviderErrorKind::InvalidMaterial;

pub(super) fn authorities(bytes: &[u8]) -> Result<ResolvedCredential, ProviderErrorKind> {
    let mut certificates = Vec::new();
    for item in CertificateDer::pem_slice_iter(bytes) {
        let der = item.map_err(|_| InvalidMaterial)?;
        Certificate::from_der(der.as_ref()).map_err(|_| InvalidMaterial)?;
        certificates.push(NamedCertificateMaterial {
            name: format!("ca-{}", certificates.len()),
            certificate: PublicBytes::new(der.as_ref().to_vec()),
        });
    }
    if certificates.is_empty() {
        return Err(InvalidMaterial);
    }
    Ok(ResolvedCredential::CaCertificateBag(CertificateBagMaterial {
        validity: CredentialValidity::unbounded(),
        certificates,
    }))
}

pub(super) fn identity(
    chain: &[u8],
    key: Option<&[u8]>,
) -> Result<ResolvedCredential, ProviderErrorKind> {
    let mut validity = CredentialValidity::unbounded();
    let mut certificates = Vec::new();
    for item in CertificateDer::pem_slice_iter(chain) {
        let der = item.map_err(|_| InvalidMaterial)?;
        let cert = Certificate::from_der(der.as_ref()).map_err(|_| InvalidMaterial)?;
        let dates = cert.tbs_certificate().validity();
        let interval = CredentialValidity::new(
            Some(dates.not_before.to_system_time()),
            Some(dates.not_after.to_system_time()),
        )
        .map_err(|_| InvalidMaterial)?;
        validity = validity.intersect(interval).map_err(|_| InvalidMaterial)?;
        certificates.push(PublicBytes::new(der.as_ref().to_vec()));
    }
    let mut chain_der = certificates.into_iter();
    let certificate = chain_der.next().ok_or(InvalidMaterial)?;
    let mut keys = PrivateKeyDer::pem_slice_iter(key.unwrap_or(chain));
    let private_key = Zeroizing::new(
        keys.next()
            .ok_or(InvalidMaterial)?
            .map_err(|_| InvalidMaterial)?,
    );
    if keys.next().map(|item| item.map(Zeroizing::new)).is_some()
        || (key.is_some()
            && PrivateKeyDer::pem_slice_iter(chain)
                .next()
                .map(|item| item.map(Zeroizing::new))
                .is_some())
    {
        return Err(InvalidMaterial);
    }
    let private_key_format = match &*private_key {
        PrivateKeyDer::Pkcs1(_) => PrivateKeyFormat::RsaPrivateKeyFormat,
        PrivateKeyDer::Sec1(_) => PrivateKeyFormat::EcPrivateKeyFormat,
        PrivateKeyDer::Pkcs8(_) => PrivateKeyFormat::OneAsymmetricKeyFormat,
        _ => return Err(InvalidMaterial),
    };
    Ok(ResolvedCredential::CertificateWithKey(CertificateWithKeyMaterial {
        validity,
        public_key: None,
        public_key_format: None,
        private_key_format,
        certificate,
        intermediates: chain_der.collect(),
        private_key: SecretBytes::new(private_key.secret_der().to_vec()),
    }))
}
