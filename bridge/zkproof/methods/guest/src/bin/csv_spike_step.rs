//! Phase 0 spike A (docs/notes/shielded-csv.md): the shape of a Shielded CSV client step. The guest takes its own
//! image ID as input (it cannot embed it), verifies the previous steps' receipts with `env::verify` (assumptions the
//! prover resolves), does the predicate's hashing and one secp256k1 signature check, and commits
//! journal = SHA-256(image_id ‖ out_root). Every verifier checks that the journal names the image it verified.
//!
//! Input frame: image_id(32) ‖ u32 nodes ‖ u8 schnorr ‖ k × out_root(32), the out_roots of the k previous steps.
use risc0_zkvm::{guest::env, sha::Digest};

fn main() {
    let input = env::read_frame();
    let (id, rest) = input.split_at(32);
    let nodes = u32::from_le_bytes(rest[..4].try_into().unwrap());
    let schnorr = rest[4];
    let prevs = &rest[5..];
    assert!(prevs.len() % 32 == 0);
    let image = Digest::from_bytes(id.try_into().unwrap());
    let mut acc = bridge_core::sha(&[b"csv-spike"]);
    for out_root in prevs.chunks_exact(32) {
        // the previous step's journal names this image: a receipt of another program cannot stand in
        env::verify(image, &bridge_core::sha(&[id, out_root])).unwrap();
        acc = bridge_core::sha(&[&acc, out_root]);
    }
    // Merkle paths of the predicate (label paths, nullifier membership, root-log prefix, spent-set insert): one
    // 64-byte node per step, hashed as the module's tagged hash does (a cached tag midstate, then the node and its
    // padding from one word-aligned buffer: two compressions, no allocation)
    for i in 0..nodes {
        acc = node(&acc, i);
    }
    if schnorr == 1 {
        // a BIP 340 signature (two scalar multiplications): the cost of opening a sign-to-contract R is about half
        let (pk, sig, msg) = fixture();
        assert!(bridge_core::verify_schnorr(&pk, &sig, &msg));
    }
    env::commit_slice(&bridge_core::sha(&[id, &acc]));
}

#[repr(C, align(4))]
struct Blocks([u8; 128]);

fn node(acc: &[u8; 32], i: u32) -> [u8; 32] {
    use sha2::digest::generic_array::{typenum::U64, GenericArray};
    let mut b = Blocks([0; 128]);
    b.0[..32].copy_from_slice(acc);
    b.0[32..36].copy_from_slice(&i.to_le_bytes());
    b.0[64] = 0x80;
    b.0[120..].copy_from_slice(&((128u64 + 64) * 8).to_be_bytes());
    let mut st = MIDSTATE;
    // SAFETY: GenericArray<u8, U64> has the layout of [u8; 64]
    let blocks = unsafe { std::slice::from_raw_parts(b.0.as_ptr() as *const GenericArray<u8, U64>, 2) };
    sha2::compress256(&mut st, blocks);
    let mut out = [0u8; 32];
    for (c, w) in out.chunks_exact_mut(4).zip(st) {
        c.copy_from_slice(&w.to_be_bytes());
    }
    out
}

/// Any fixed state stands in for the tag's midstate (the cost does not depend on it).
const MIDSTATE: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

/// A valid BIP 340 test vector (bip-0340/test-vectors.csv, index 1).
fn fixture() -> ([u8; 32], [u8; 64], [u8; 32]) {
    let h = |s: &str| -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() };
    (
        h("DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659").try_into().unwrap(),
        h("6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE33418906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A")
            .try_into()
            .unwrap(),
        h("243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89").try_into().unwrap(),
    )
}
