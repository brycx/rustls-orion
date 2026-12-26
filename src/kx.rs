//! PQ key exchange groups.
//!
//! * `MLKEM512`, `MLKEM768` and `MLKEM1024`: pure ML-KEM (draft-ietf-tls-mlkem).
//! * `X25519MLKEM768``: hybrid (draft-ietf-tls-ecdhe-mlkem).

use orion::KP;
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};

macro_rules! mlkem_group {
    ($static_name:ident, $ty:ident, $active:ident, $module:ident, $group:expr) => {
        pub static $static_name: &dyn SupportedKxGroup = &$ty;

        #[derive(Debug)]
        pub struct $ty;

        impl SupportedKxGroup for $ty {
            fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
                use orion::hazardous::kem::$module::KeyPair;

                let kp = KeyPair::generate().map_err(|_| Error::FailedToGetRandomBytes)?;
                let pub_key = kp.public().as_ref().to_vec();

                Ok(Box::new($active { kp, pub_key }))
            }

            fn start_and_complete(
                &self,
                client_share: &[u8],
            ) -> Result<CompletedKeyExchange, Error> {
                use orion::hazardous::kem::$module::EncapsulationKey;

                let ek = EncapsulationKey::try_from(client_share)
                    .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
                let (ss, ct) = ek.encap().map_err(|_| Error::FailedToGetRandomBytes)?;

                Ok(CompletedKeyExchange {
                    group: $group,
                    pub_key: ct.as_ref().to_vec(),
                    secret: SharedSecret::from(ss.unprotected_as_ref()),
                })
            }

            fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
                None
            }

            fn name(&self) -> NamedGroup {
                $group
            }

            fn usable_for_version(&self, version: ProtocolVersion) -> bool {
                version == ProtocolVersion::TLSv1_3
            }
        }

        struct $active {
            kp: orion::hazardous::kem::$module::KeyPair,
            pub_key: Vec<u8>,
        }

        impl ActiveKeyExchange for $active {
            fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
                use orion::hazardous::kem::$module::Ciphertext;

                let ct = Ciphertext::try_from(peer_pub_key)
                    .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
                let ss = self
                    .kp
                    .decap(&ct)
                    .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;

                Ok(SharedSecret::from(ss.unprotected_as_ref()))
            }

            fn pub_key(&self) -> &[u8] {
                &self.pub_key
            }

            fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
                None
            }

            fn group(&self) -> NamedGroup {
                $group
            }
        }
    };
}

mlkem_group!(
    MLKEM512,
    MlKem512,
    ActiveMlKem512,
    mlkem512,
    NamedGroup::MLKEM512
);
mlkem_group!(
    MLKEM768,
    MlKem768,
    ActiveMlKem768,
    mlkem768,
    NamedGroup::MLKEM768
);
mlkem_group!(
    MLKEM1024,
    MlKem1024,
    ActiveMlKem1024,
    mlkem1024,
    NamedGroup::MLKEM1024
);

mod x25519 {
    use orion::hazardous::ecc::x25519::{PrivateKey, PublicKey, key_agreement};

    use super::*;

    pub(super) const SHARE_LEN: usize = 32;

    pub(super) fn generate() -> Result<(PrivateKey, [u8; SHARE_LEN]), Error> {
        let sk = PrivateKey::generate().map_err(|_| Error::FailedToGetRandomBytes)?;
        let pk = PublicKey::try_from(&sk).map_err(|_| Error::FailedToGetRandomBytes)?;
        let mut out = [0u8; SHARE_LEN];
        out.copy_from_slice(pk.as_ref());

        Ok((sk, out))
    }

    pub(super) fn agree(sk: &PrivateKey, peer: &[u8]) -> Result<SharedSecret, Error> {
        let pk = PublicKey::try_from(peer)
            .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        // all-zero output check included in this function
        let ss = key_agreement(sk, &pk)
            .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;

        Ok(SharedSecret::from(ss.unprotected_as_ref()))
    }
}

pub static X25519MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768;

const MLKEM768_EK: usize = orion::hazardous::kem::mlkem768::EK_SIZE;
const MLKEM768_CT: usize = orion::hazardous::kem::mlkem768::CIPHERTEXT_SIZE;

#[derive(Debug)]
pub struct X25519MlKem768;

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let pq = MLKEM768.start()?;
        let (x_sk, x_pk) = x25519::generate()?;
        let pub_key = [pq.pub_key(), &x_pk[..]].concat();

        Ok(Box::new(ActiveX25519MlKem768 { pq, x_sk, pub_key }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != MLKEM768_EK + x25519::SHARE_LEN {
            return Err(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare));
        }
        let (pq_share, x_share) = client_share.split_at(MLKEM768_EK);

        let pq = MLKEM768.start_and_complete(pq_share)?;
        let (x_sk, x_pk) = x25519::generate()?;
        let x_ss = x25519::agree(&x_sk, x_share)?;

        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key: [&pq.pub_key[..], &x_pk[..]].concat(),
            secret: SharedSecret::from([pq.secret.secret_bytes(), x_ss.secret_bytes()].concat()),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveX25519MlKem768 {
    pq: Box<dyn ActiveKeyExchange>,
    x_sk: orion::hazardous::ecc::x25519::PrivateKey,
    pub_key: Vec<u8>,
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if peer_pub_key.len() != MLKEM768_CT + x25519::SHARE_LEN {
            return Err(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare));
        }
        let (pq_share, x_share) = peer_pub_key.split_at(MLKEM768_CT);
        let x_ss = x25519::agree(&self.x_sk, x_share)?;
        let pq_ss = self.pq.complete(pq_share)?;
        
        Ok(SharedSecret::from(
            [pq_ss.secret_bytes(), x_ss.secret_bytes()].concat(),
        ))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}
