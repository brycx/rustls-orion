//! ML-DSA signing keys loaded from PKCS#8 (RFC 9881 `seed`, `expandedKey`, `both`).

use std::fmt;
use std::sync::Arc;

use rustls::pki_types::{AlgorithmIdentifier, PrivateKeyDer, SubjectPublicKeyInfoDer, alg_id};
use rustls::sign::{Signer, SigningKey, public_key_to_spki};
use rustls::{Error, SignatureAlgorithm, SignatureScheme};

use pkcs8::der::Decode;
use pkcs8::{ObjectIdentifier, PrivateKeyInfoRef};

use crate::der::{self, MlDsaPrivateKey};

/// RFC 9881 OIDs (NIST CSOR `sigAlgs`).
const ID_ML_DSA_44: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.17");
const ID_ML_DSA_65: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
const ID_ML_DSA_87: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");

/// Load any supported (ML-DSA) private key.
pub fn any_supported_key(der: &PrivateKeyDer<'_>) -> Result<Arc<dyn SigningKey>, Error> {
    let PrivateKeyDer::Pkcs8(pkcs8) = der else {
        return Err(Error::General(
            "only PKCS#8 ML-DSA private keys are supported".into(),
        ));
    };
    let p8 = PrivateKeyInfoRef::from_der(pkcs8.secret_pkcs8_der())
        .map_err(|_| Error::General("malformed PKCS#8 private key".into()))?;

    // RFC 9881 §2: the parameters field MUST be absent.
    if p8.algorithm.parameters.is_some() {
        return Err(Error::General(
            "malformed PKCS#8 private key: ML-DSA parameters must be absent".into(),
        ));
    }
    let private_key = p8.private_key.as_bytes();
    match p8.algorithm.oid {
        ID_ML_DSA_44 => Ok(Arc::new(MlDsa44Key::load(private_key)?)),
        ID_ML_DSA_65 => Ok(Arc::new(MlDsa65Key::load(private_key)?)),
        ID_ML_DSA_87 => Ok(Arc::new(MlDsa87Key::load(private_key)?)),
        _ => Err(Error::General(
            "unsupported private key algorithm (only ML-DSA-44/65/87)".into(),
        )),
    }
}

macro_rules! mldsa_key {
    ($ty:ident, $signer:ident, $module:ident, $scheme:expr, $alg:expr) => {
        pub struct $ty {
            key: Arc<orion::hazardous::dsa::$module::SigningKey>,
            public: Vec<u8>,
        }

        impl $ty {
            fn load(private_key: &[u8]) -> Result<Self, Error> {
                use orion::hazardous::dsa::$module::{Seed, SigningKey, VerifyingKey};
                let bad = |what: &str| Error::General(format!("invalid ML-DSA key: {what}"));

                let from_seed = |seed: &[u8]| -> Result<SigningKey, Error> {
                    let seed = Seed::try_from(seed).map_err(|_| bad("seed must be 32 bytes"))?;
                    SigningKey::try_from(&seed).map_err(|_| bad("key generation failed"))
                };

                let parsed = der::parse_mldsa_private_key(private_key)
                    .ok_or_else(|| Error::General("malformed ML-DSA private key".into()))?;
                let sk = match parsed {
                    MlDsaPrivateKey::Seed(seed) => from_seed(seed)?,
                    MlDsaPrivateKey::Expanded(expanded) => {
                        SigningKey::try_from(expanded).map_err(|_| bad("expanded key rejected"))?
                    }
                    MlDsaPrivateKey::Both { seed, expanded } => {
                        let sk = from_seed(seed)?;
                        // RFC 9881 §6: the expanded key MUST match the one derived from the seed.
                        if sk != expanded {
                            return Err(bad("seed and expandedKey are inconsistent"));
                        }
                        sk
                    }
                };
                let vk =
                    VerifyingKey::try_from(&sk).map_err(|_| bad("cannot derive public key"))?;
                Ok(Self {
                    public: vk.as_ref().to_vec(),
                    key: Arc::new(sk),
                })
            }
        }

        impl SigningKey for $ty {
            fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
                offered
                    .contains(&$scheme)
                    .then(|| Box::new($signer(self.key.clone())) as Box<dyn Signer>)
            }

            fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
                let alg: AlgorithmIdentifier = $alg;
                Some(public_key_to_spki(&alg, &self.public))
            }

            fn algorithm(&self) -> SignatureAlgorithm {
                // No TLS SignatureAlgorithm code point exists for ML-DSA.
                SignatureAlgorithm::Unknown(0)
            }
        }

        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($ty)).finish_non_exhaustive()
            }
        }

        struct $signer(Arc<orion::hazardous::dsa::$module::SigningKey>);

        impl Signer for $signer {
            fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
                // Hedged (randomised) ML-DSA, empty context.
                self.0
                    .sign(message, b"")
                    .map(|sig| sig.as_ref().to_vec())
                    .map_err(|_| Error::General("ML-DSA signing failed".into()))
            }

            fn scheme(&self) -> SignatureScheme {
                $scheme
            }
        }

        impl fmt::Debug for $signer {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($signer))
                    .field("scheme", &$scheme)
                    .finish_non_exhaustive()
            }
        }
    };
}

mldsa_key!(
    MlDsa44Key,
    MlDsa44Signer,
    mldsa44,
    SignatureScheme::ML_DSA_44,
    alg_id::ML_DSA_44
);
mldsa_key!(
    MlDsa65Key,
    MlDsa65Signer,
    mldsa65,
    SignatureScheme::ML_DSA_65,
    alg_id::ML_DSA_65
);
mldsa_key!(
    MlDsa87Key,
    MlDsa87Signer,
    mldsa87,
    SignatureScheme::ML_DSA_87,
    alg_id::ML_DSA_87
);
