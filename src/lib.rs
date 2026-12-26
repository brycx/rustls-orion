//! A [rustls] `CryptoProvider` backed by [orion].
//!
//! Supports TLS 1.3 exclusively, using post-quantum key exchange and signatures only.
//!
//! - `TLS13_CHACHA20_POLY1305_SHA256` and QUIC
//! - `X25519MLKEM768`, `MLKEM512`, `MLKEM768`, `MLKEM1024`
//! - ML-DSA-44 / ML-DSA-65 / ML-DSA-87 (PKCS#8, RFC 9881)
//!
//! Configs are required to be built with `builder_with_protocol_versions(&[&rustls::version::TLS13])`
//! (or [`provider`] + `with_safe_default_protocol_versions()`, which automatically only gives TLS 1.3 since
//! no TLS 1.2 suite is implemented).

pub mod aead;
mod der;
pub mod hash;
pub mod hmac;
pub mod kx;
pub mod quic;
pub mod sign;
pub mod verify;

use rustls::crypto::{CryptoProvider, GetRandomFailed, KeyProvider, SecureRandom};
use rustls::pki_types::PrivateKeyDer;
use rustls::{Error, SupportedCipherSuite};
use std::sync::Arc;

/// The Orion-backed provider with default PQC algorithms.
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: ALL_CIPHER_SUITES.to_vec(),
        kx_groups: DEFAULT_KX_GROUPS.to_vec(),
        signature_verification_algorithms: verify::SUPPORTED_SIG_ALGS,
        secure_random: &OrionRandom,
        key_provider: &OrionKeyProvider,
    }
}

/// All cipher suites supported by this provider.
/// Only `TLS13_CHACHA20_POLY1305_SHA256`.
pub static ALL_CIPHER_SUITES: &[SupportedCipherSuite] = &[aead::TLS13_CHACHA20_POLY1305_SHA256];

/// Default key-exchange groups, in preference order.
pub static DEFAULT_KX_GROUPS: &[&dyn rustls::crypto::SupportedKxGroup] =
    &[kx::X25519MLKEM768, kx::MLKEM768, kx::MLKEM1024];

/// All key-exchange groups supported by this provider.
pub static ALL_KX_GROUPS: &[&dyn rustls::crypto::SupportedKxGroup] = &[
    kx::X25519MLKEM768,
    kx::MLKEM768,
    kx::MLKEM1024,
    kx::MLKEM512,
];

#[derive(Debug)]
/// A wrapper around `getrandom` crate.
struct OrionRandom;

impl SecureRandom for OrionRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        if buf.is_empty() {
            return Ok(());
        }
        orion::util::secure_rand_bytes(buf).map_err(|_| GetRandomFailed)
    }
}

#[derive(Debug)]
struct OrionKeyProvider;

impl KeyProvider for OrionKeyProvider {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn rustls::sign::SigningKey>, Error> {
        sign::any_supported_key(&key_der)
    }
}
