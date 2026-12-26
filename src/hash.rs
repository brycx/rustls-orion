//! SHA-256 for transcript hashing.

use orion::hazardous::hash::sha2::sha256::{SHA256_OUTSIZE, Sha256 as OrionSha256};
use rustls::crypto::hash::{Context, Hash, HashAlgorithm, Output};

pub struct Sha256;

pub static SHA256: Sha256 = Sha256;

impl Hash for Sha256 {
    fn start(&self) -> Box<dyn Context> {
        Box::new(Sha256Context(OrionSha256::new()))
    }

    fn hash(&self, data: &[u8]) -> Output {
        let d = OrionSha256::digest(data).expect("SHA-256 input length within limits");
        Output::new(d.as_ref())
    }

    fn output_len(&self) -> usize {
        SHA256_OUTSIZE
    }

    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA256
    }
}

struct Sha256Context(OrionSha256);

impl Context for Sha256Context {
    fn fork_finish(&self) -> Output {
        let mut s = self.0.clone();
        Output::new(s.finalize().expect("finalize once").as_ref())
    }

    fn fork(&self) -> Box<dyn Context> {
        Box::new(Sha256Context(self.0.clone()))
    }

    fn finish(mut self: Box<Self>) -> Output {
        Output::new(self.0.finalize().expect("finalize once").as_ref())
    }

    fn update(&mut self, data: &[u8]) {
        self.0
            .update(data)
            .expect("SHA-256 input length within limits");
    }
}
