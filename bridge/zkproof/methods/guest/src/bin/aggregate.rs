//! Q13 aggregation guest: one proof for the settlements of a shared verifier transaction V (SPEC §5.1), of any
//! bridges and modules. Input frame: m records image_id ‖ pi (32 bytes each: a settlement guest's image ID and its
//! journal). For each record it requires a receipt of that guest with that journal (`env::verify`: an assumption the
//! host resolves with the settlement's succinct receipt) and commits h = SHA-256(image_id ‖ pi), the claim a
//! certificate stands for. Journal: h_1 ‖ … ‖ h_m, whose SHA-256 V's verify_m leaf computes as the journal digest.
use risc0_zkvm::{guest::env, sha::Digest};

fn main() {
    let input = env::read_frame();
    assert!(!input.is_empty() && input.len() % 64 == 0, "input: m records of 64 bytes");
    for rec in input.chunks_exact(64) {
        let (image_id, pi) = rec.split_at(32);
        env::verify(Digest::from_bytes(image_id.try_into().unwrap()), pi).unwrap();
        env::commit_slice(&bridge_core::sha(&[rec]));
    }
}
