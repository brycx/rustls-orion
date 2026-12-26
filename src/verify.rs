//! ML-DSA signature verification for certificates and `CertificateVerify`: draft-ietf-tls-mldsa.

use rustls::SignatureScheme;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{
    AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id,
};

pub static ML_DSA_44: &dyn SignatureVerificationAlgorithm = &MlDsa44Verify;
pub static ML_DSA_65: &dyn SignatureVerificationAlgorithm = &MlDsa65Verify;
pub static ML_DSA_87: &dyn SignatureVerificationAlgorithm = &MlDsa87Verify;

pub static SUPPORTED_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[ML_DSA_87, ML_DSA_65, ML_DSA_44],
    mapping: &[
        (SignatureScheme::ML_DSA_87, &[ML_DSA_87]),
        (SignatureScheme::ML_DSA_65, &[ML_DSA_65]),
        (SignatureScheme::ML_DSA_44, &[ML_DSA_44]),
    ],
};

macro_rules! mldsa_verify {
    ($ty:ident, $module:ident, $alg:expr) => {
        #[derive(Debug)]
        struct $ty;

        impl SignatureVerificationAlgorithm for $ty {
            fn verify_signature(
                &self,
                public_key: &[u8],
                message: &[u8],
                signature: &[u8],
            ) -> Result<(), InvalidSignature> {
                use orion::hazardous::dsa::$module::{Signature, VerifyingKey};

                let vk = VerifyingKey::try_from(public_key).map_err(|_| InvalidSignature)?;
                let sig = Signature::try_from(signature).map_err(|_| InvalidSignature)?;

                // Uses empty context string
                vk.verify(message, b"", &sig).map_err(|_| InvalidSignature)
            }

            fn public_key_alg_id(&self) -> AlgorithmIdentifier {
                $alg
            }

            fn signature_alg_id(&self) -> AlgorithmIdentifier {
                $alg
            }

            fn fips(&self) -> bool {
                false
            }
        }
    };
}

mldsa_verify!(MlDsa44Verify, mldsa44, alg_id::ML_DSA_44);
mldsa_verify!(MlDsa65Verify, mldsa65, alg_id::ML_DSA_65);
mldsa_verify!(MlDsa87Verify, mldsa87, alg_id::ML_DSA_87);
