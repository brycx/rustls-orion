//! TLS 1.3 cipher suite `TLS13_CHACHA20_POLY1305_SHA256`

use orion::hazardous::aead::chacha20poly1305::{ChaCha20Poly1305, Nonce, SecretKey, Tag};
use rustls::crypto::CipherSuiteCommon;
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter, MessageEncrypter,
    Nonce as TlsNonce, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload,
    Tls13AeadAlgorithm, UnsupportedOperationError, make_tls13_aad,
};
use rustls::crypto::tls13::HkdfUsingHmac;
use rustls::{
    CipherSuite, ConnectionTrafficSecrets, ContentType, Error, ProtocolVersion,
    SupportedCipherSuite, Tls13CipherSuite,
};

pub(crate) use orion::hazardous::mac::poly1305::POLY1305_OUTSIZE as TAG_LEN;
pub(crate) use orion::hazardous::stream::chacha20::CHACHA_KEYSIZE as KEY_LEN;

/// Supported cipher-suite `TLS13_CHACHA20_POLY1305_SHA256`.
pub static TLS13_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(TLS13_CHACHA20_POLY1305_SHA256_INTERNAL);

pub static TLS13_CHACHA20_POLY1305_SHA256_INTERNAL: &Tls13CipherSuite = &Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        hash_provider: &crate::hash::SHA256,
        // ChaCha20-Poly1305 has no practical confidentiality limit and this is the recommended
        // limit by rustls.
        confidentiality_limit: u64::MAX,
    },
    hkdf_provider: &HkdfUsingHmac(&crate::hmac::HMAC_SHA256),
    aead_alg: &Chacha20Poly1305Aead,
    quic: Some(&crate::quic::CHACHA20_POLY1305_QUIC),
};

/// Just a wrapper for the existing one.
struct Chacha20Poly1305Aead;

impl Tls13AeadAlgorithm for Chacha20Poly1305Aead {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(Tls13Cipher {
            key: SecretKey::try_from(key.as_ref()).expect("ChaCha20 key was not 32 bytes."),
            iv,
        })
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(Tls13Cipher {
            key: SecretKey::try_from(key.as_ref()).expect("ChaCha20 key was not 32 bytes."),
            iv,
        })
    }

    fn key_len(&self) -> usize {
        KEY_LEN
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv })
    }

    fn fips(&self) -> bool {
        false
    }
}

struct Tls13Cipher {
    key: SecretKey,
    iv: Iv,
}

impl MessageEncrypter for Tls13Cipher {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total_len);

        let nonce = TlsNonce::new(&self.iv, seq).0;
        let aad = make_tls13_aad(total_len);
        payload.extend_from_chunks(&msg.payload);
        payload.extend_from_slice(&msg.typ.to_array());

        let tag = ChaCha20Poly1305::seal_inplace(
            &self.key,
            &Nonce::from(nonce),
            Some(&aad),
            payload.as_mut(),
        )
        .map_err(|_| Error::EncryptError)?;
        payload.extend_from_slice(tag.unprotected_as_ref());

        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            // Middleboxes...
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + TAG_LEN
    }
}

impl MessageDecrypter for Tls13Cipher {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let payload = &mut msg.payload;
        if payload.len() < TAG_LEN {
            return Err(Error::DecryptError);
        }

        let nonce = TlsNonce::new(&self.iv, seq).0;
        let aad = make_tls13_aad(payload.len());
        let plain_len = payload.len() - TAG_LEN;
        let (ct, tag) = payload.split_at_mut(plain_len);
        let tag = Tag::try_from(tag.as_ref()).map_err(|_| Error::DecryptError)?;
        ChaCha20Poly1305::open_inplace(&self.key, &Nonce::from(nonce), &tag, Some(&aad), ct)
            .map_err(|_| Error::DecryptError)?;
        payload.truncate(plain_len);
        msg.into_tls13_unpadded_message()
    }
}
