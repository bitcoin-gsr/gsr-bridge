//! Shielded CSV client step guest (zkproof/csv/src/step.rs). Input frame: one step (`csv_core::step::parse_step`),
//! which names this guest's own image ID. Each input label's step is verified with `env::verify` (an assumption the
//! host resolves with that step's succinct receipt). Journal: H(id ‖ out_root), 32 bytes. An invalid step panics:
//! no receipt exists for it.
use csv_core::{step, Verify};
use risc0_zkvm::{guest::env, sha::Digest};

struct Assume;

impl Verify for Assume {
    fn verify(&mut self, image: &[u8; 32], journal: &[u8; 32]) {
        env::verify(Digest::from_bytes(*image), journal).unwrap();
    }
}

fn main() {
    let input = env::read_frame();
    let out = step::parse_step(&input)
        .and_then(|s| step::run_step(&s, &mut Assume))
        .unwrap_or_else(|r| panic!("rejected: {}", r.0));
    env::commit_slice(&out.journal);
}
