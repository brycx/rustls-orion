//! HMAC-SHA256 used in TLS 1.3 key schedule

use orion::hazardous::hash::sha2::sha256::SHA256_OUTSIZE;
use orion::hazardous::mac::hmac::sha256::{HmacSha256 as OrionHmac, SecretKey};
use rustls::crypto::hmac::{Hmac, Key, Tag};

pub struct HmacSha256;

pub static HMAC_SHA256: HmacSha256 = HmacSha256;

impl Hmac for HmacSha256 {
    fn with_key(&self, key: &[u8]) -> Box<dyn Key> {
        let key = SecretKey::try_from(key).expect("HMAC keys of any length are accepted");
        Box::new(HmacSha256Key(OrionHmac::new(&key)))
    }

    fn hash_output_len(&self) -> usize {
        SHA256_OUTSIZE
    }
}

struct HmacSha256Key(OrionHmac);

impl Key for HmacSha256Key {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> Tag {
        let mut ctx = self.0.clone();
        ctx.update(first).expect("hmac update");
        for m in middle {
            ctx.update(m).expect("hmac update");
        }
        ctx.update(last).expect("hmac update");
        let tag = ctx.finalize().expect("hmac finalize");
        Tag::new(tag.unprotected_as_ref())
    }

    fn tag_len(&self) -> usize {
        SHA256_OUTSIZE
    }
}
