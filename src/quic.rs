//! QUIC packet protection with `TLS13_CHACHA20_POLY1305_SHA256`

use orion::hazardous::aead::chacha20poly1305::{ChaCha20Poly1305, SecretKey};
use orion::hazardous::stream::chacha20::{ChaCha20, Nonce};
use rustls::Error;
use rustls::crypto::cipher::{AeadKey, Iv, Nonce as TlsNonce};
use rustls::quic::{Algorithm, HeaderProtectionKey, PacketKey, Tag};

use crate::aead::{KEY_LEN, TAG_LEN};

pub(crate) static CHACHA20_POLY1305_QUIC: ChaChaQuic = ChaChaQuic;

pub(crate) struct ChaChaQuic;

impl Algorithm for ChaChaQuic {
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn PacketKey> {
        Box::new(ChaChaPacketKey {
            key: SecretKey::try_from(key.as_ref()).expect("ChaCha20 key was not 32 bytes."),
            iv,
        })
    }

    fn header_protection_key(&self, key: AeadKey) -> Box<dyn HeaderProtectionKey> {
        Box::new(ChaChaHeaderKey(
            SecretKey::try_from(key.as_ref()).expect("ChaCha20 key was not 32 bytes."),
        ))
    }

    fn aead_key_len(&self) -> usize {
        KEY_LEN
    }
}

struct ChaChaPacketKey {
    key: SecretKey,
    iv: Iv,
}

impl PacketKey for ChaChaPacketKey {
    fn encrypt_in_place(&self, pn: u64, header: &[u8], payload: &mut [u8]) -> Result<Tag, Error> {
        let tag = ChaCha20Poly1305::seal_inplace(
            &self.key,
            &Nonce::from(TlsNonce::new(&self.iv, pn).0),
            Some(header),
            payload,
        )
        .map_err(|_| Error::EncryptError)?;

        Ok(Tag::from(tag.unprotected_as_ref()))
    }

    fn encrypt_in_place_for_path(
        &self,
        path_id: u32,
        pn: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<Tag, Error> {
        let tag = ChaCha20Poly1305::seal_inplace(
            &self.key,
            &Nonce::from(TlsNonce::for_path(path_id, &self.iv, pn).0),
            Some(header),
            payload,
        )
        .map_err(|_| Error::EncryptError)?;
        Ok(Tag::from(tag.unprotected_as_ref()))
    }

    fn decrypt_in_place<'a>(
        &self,
        pn: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        decrypt(&self.key, TlsNonce::new(&self.iv, pn).0, header, payload)
    }

    fn decrypt_in_place_for_path<'a>(
        &self,
        path_id: u32,
        pn: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        decrypt(
            &self.key,
            TlsNonce::for_path(path_id, &self.iv, pn).0,
            header,
            payload,
        )
    }

    fn tag_len(&self) -> usize {
        TAG_LEN
    }

    fn confidentiality_limit(&self) -> u64 {
        u64::MAX
    }

    fn integrity_limit(&self) -> u64 {
        1 << 36
    }
}

fn decrypt<'a>(
    key: &SecretKey,
    nonce: [u8; 12],
    header: &[u8],
    payload: &'a mut [u8],
) -> Result<&'a [u8], Error> {
    let plain_len = payload
        .len()
        .checked_sub(TAG_LEN)
        .ok_or(Error::DecryptError)?;
    let (ct, tag) = payload.split_at_mut(plain_len);
    let tag = orion::hazardous::mac::poly1305::Tag::try_from(tag.as_ref())
        .map_err(|_| Error::DecryptError)?;
    ChaCha20Poly1305::open_inplace(key, &Nonce::from(nonce), &tag, Some(header), ct)
        .map_err(|_| Error::DecryptError)?;
    Ok(&payload[..plain_len])
}

struct ChaChaHeaderKey(SecretKey);

impl ChaChaHeaderKey {
    const SAMPLE_LEN: usize = 16;

    /// RFC 9001 §5.4.4: counter = sample[0..4] (LE), nonce = sample[4..16], mask = ChaCha20(5 zero bytes).
    fn mask(&self, sample: &[u8]) -> Result<[u8; 5], Error> {
        if sample.len() != Self::SAMPLE_LEN {
            return Err(Error::General("sample of invalid length".into()));
        }
        let ctr = u32::from_le_bytes(sample[..4].try_into().unwrap());
        let nonce = Nonce::try_from(&sample[4..]).map_err(|_| Error::EncryptError)?;
        let key =
            orion::hazardous::stream::chacha20::SecretKey::try_from(self.0.unprotected_as_ref())
                .map_err(|_| Error::EncryptError)?;
        let mut cc = ChaCha20::new(&key, &nonce);
        cc.set_position(ctr);
        let mut mask = [0u8; 5];
        cc.xor_keystream_into(&mut mask)
            .map_err(|_| Error::EncryptError)?;
        Ok(mask)
    }

    fn xor_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
        masked: bool,
    ) -> Result<(), Error> {
        if packet_number.len() > 4 {
            return Err(Error::General("packet number too long".into()));
        }
        let mask = self.mask(sample)?;
        // Long header (bit 7 set) protects 4 bits, short header 5 bits.
        const LONG_HEADER_FORM: u8 = 0x80;
        let bits = if *first & LONG_HEADER_FORM == LONG_HEADER_FORM {
            0x0f
        } else {
            0x1f
        };
        let first_plain = if masked {
            *first ^ (mask[0] & bits)
        } else {
            *first
        };
        let pn_len = (first_plain & 0x03) as usize + 1;
        *first ^= mask[0] & bits;
        for (dst, m) in packet_number.iter_mut().zip(&mask[1..]).take(pn_len) {
            *dst ^= m;
        }
        Ok(())
    }
}

impl HeaderProtectionKey for ChaChaHeaderKey {
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        self.xor_in_place(sample, first, packet_number, false)
    }

    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        self.xor_in_place(sample, first, packet_number, true)
    }

    fn sample_len(&self) -> usize {
        Self::SAMPLE_LEN
    }
}
