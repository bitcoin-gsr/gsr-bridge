//! gsr-bridge/v1 transition guest. Input frame: the batches (`bridge_core::parse`). Journal:
//! pi_1 ‖ … ‖ pi_m, one per bridge, so SHA-256(journal) is the PI that the verifier transaction V
//! computes from its certificates. An invalid batch panics: no receipt exists for it.
use risc0_zkvm::guest::env;

fn main() {
    let input = env::read_frame();
    let journal = bridge_core::journal(&input).unwrap_or_else(|r| panic!("rejected: {}", r.0));
    env::commit_slice(&journal);
}
