use once_cell::sync::Lazy;
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::session::Session;

static SECRET: Lazy<[u8; 32]> = Lazy::new(|| {
    let mut secret = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut secret);
    secret
});

pub fn token(session: &Session) -> String {
    let mut hasher = Sha256::new();
    hasher.update(SECRET.as_slice());
    hasher.update(session.id.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn valid(session: &Session, submitted: &str) -> bool {
    let expected = token(session);
    let submitted = submitted.trim();
    if expected.len() != submitted.len() {
        return false;
    }
    expected
        .bytes()
        .zip(submitted.bytes())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}
