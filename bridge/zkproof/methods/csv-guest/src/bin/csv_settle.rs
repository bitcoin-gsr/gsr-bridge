//! Shielded CSV settlement guest (zkproof/csv/src/settle.rs), the bridge's image. Input frames: one batch
//! (`csv_core::settle::parse`), then the host's lift_x hints for the nullifier signatures. Each operator burn's
//! step is verified with `env::verify` against the step image the root fixes. Journal: pi. An invalid batch, or a
//! wrong hint, panics: no receipt exists for it.
use csv_core::{settle, Verify};
use risc0_zkvm::{guest::env, sha::Digest};

struct Assume;

impl Verify for Assume {
    fn verify(&mut self, image: &[u8; 32], journal: &[u8; 32]) {
        env::verify(Digest::from_bytes(*image), journal).unwrap();
    }
}

fn main() {
    let input = env::read_frame();
    let hints: Vec<[u8; 32]> = env::read_frame().chunks_exact(32).map(|c| c.try_into().unwrap()).collect();
    let pi = settle::journal_of(&input, &mut Assume, &hints).unwrap_or_else(|r| panic!("rejected: {}", r.0));
    env::commit_slice(&pi);
}
