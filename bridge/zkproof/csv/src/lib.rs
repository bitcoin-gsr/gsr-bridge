//! The Shielded CSV module (branch `shielded-csv`, docs/notes/shielded-csv.md): Shielded CSV (Nick, Eagen and
//! Linus, ePrint 2025/068) as a side system of the generic peg.
//!
//! * `step`: the client's compliance predicate, one RISC Zero step per payment (`csv_step` guest). It verifies the
//!   previous steps' receipts with `env::verify` and commits journal = H(STEP_ID ‖ out_root).
//! * `settle`: the settlement program (`csv_settle` guest, the bridge's image): it inserts the nullifiers of a batch
//!   (first occurrence), records mints, pays burns after verifying their steps, and honours or rejects every request.
//! * `btc`: the transaction parsing and taproot forms the forced burn's certificate check needs.
//!
//! Everything is tagged SHA-256 ("gsr-bridge/v1/csv/…"); the trees are those of the notes module (branch
//! `privacy`, notes.rs): an append-only tree and an indexed (sorted, linked) tree, both of depth 32.
use std::collections::BTreeMap;

use sha2::digest::generic_array::{typenum::U64, GenericArray};

pub use bridge_core::{sha, standard_dest, verify_schnorr, verify_schnorr_batch, BatchRejected, Lift, DUST};

pub mod btc;
pub mod settle;
pub mod step;

pub type H = [u8; 32];
pub type R<T> = Result<T, BatchRejected>;
pub const ZERO: H = [0; 32];
pub const DEPTH: u32 = 32;
/// Nullifier key ids are 16 bytes of H(P), zero-padded in the tree (docs/notes/shielded-csv.md §3).
pub const ID_LEN: usize = 16;
/// The coin index of a fee output; refused for any other output.
pub const FEE_IDX: u16 = 0xffff;
/// Depth of a step's output tree: up to 16 labels (state, fee, 14 coins).
pub const OUT_DEPTH: usize = 4;
/// The head's value at genesis: no coin backs it, so no burn can take it (as the notes module's anchor).
pub const ANCHOR: u64 = 330;

pub fn ensure(c: bool, why: &'static str) -> R<()> {
    if c {
        Ok(())
    } else {
        Err(BatchRejected(why))
    }
}

pub fn u32b(n: u32) -> [u8; 4] {
    n.to_le_bytes()
}

pub fn u64b(n: u64) -> [u8; 8] {
    n.to_le_bytes()
}

/// Unsigned LEB128, as the other modules write it.
pub fn varint(out: &mut Vec<u8>, mut n: u64) {
    while n >= 0x80 {
        out.push(n as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

/// Payouts as OP_TX COLLATE serializes them: (amount u64 ‖ spk_len u8 ‖ spk)*.
pub fn collate(outs: &[(u64, Vec<u8>)]) -> R<Vec<u8>> {
    let mut b = Vec::new();
    for (a, spk) in outs {
        ensure(spk.len() < 0xfd, "long scriptPubKey")?;
        b.extend_from_slice(&u64b(*a));
        b.push(spk.len() as u8);
        b.extend_from_slice(spk);
    }
    Ok(b)
}

// ---------------------------------------------------------------------------------------------
// Tagged hashing

/// A BIP 340-style tagged hash H(H(tag) ‖ H(tag) ‖ data) with tag "gsr-bridge/v1/csv/" ‖ name. The state after the
/// first block is computed at compile time (`const fn` SHA-256 below), and data of up to 247 bytes goes to the
/// compression function from one word-aligned buffer of just the blocks it needs (the zkVM's sha2 copies unaligned
/// blocks to the heap). A tree node has a path of its own: one data block and a constant padding block.
pub struct Tag {
    tag: H,
    mid: [u32; 8],
}

#[repr(C, align(4))]
struct Blocks<const N: usize>([u8; N]);

const IV: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
const PREFIX: &[u8] = b"gsr-bridge/v1/csv/";

fn compress(st: &mut [u32; 8], blocks: &[u8]) {
    // SAFETY: GenericArray<u8, U64> has the layout of [u8; 64]; blocks.len() is a multiple of 64
    let b = unsafe { std::slice::from_raw_parts(blocks.as_ptr() as *const GenericArray<u8, U64>, blocks.len() / 64) };
    sha2::compress256(st, b);
}

fn digest(st: [u32; 8]) -> H {
    let mut out = [0u8; 32];
    for (c, w) in out.chunks_exact_mut(4).zip(st) {
        c.copy_from_slice(&w.to_be_bytes());
    }
    out
}

/// Data (n bytes, k blocks) after the tag's first block: write it, the padding and the length, compress.
fn finish<const N: usize>(mut st: [u32; 8], parts: &[&[u8]], n: usize) -> H {
    let mut b = Blocks([0u8; N]);
    let mut o = 0;
    for p in parts {
        b.0[o..o + p.len()].copy_from_slice(p);
        o += p.len();
    }
    b.0[n] = 0x80;
    b.0[N - 8..].copy_from_slice(&(((64 + n) as u64) * 8).to_be_bytes());
    compress(&mut st, &b.0);
    digest(st)
}

impl Tag {
    pub const fn new(name: &[u8]) -> Self {
        let tag = cs::tag_hash(name);
        let mut b = [0u8; 64];
        let mut i = 0;
        while i < 32 {
            b[i] = tag[i];
            b[32 + i] = tag[i];
            i += 1;
        }
        Tag { tag, mid: cs::compress(IV, &b) }
    }

    pub fn hash(&self, parts: &[&[u8]]) -> H {
        let n: usize = parts.iter().map(|p| p.len()).sum();
        match (n + 9).div_ceil(64) {
            1 => finish::<64>(self.mid, parts, n),
            2 => finish::<128>(self.mid, parts, n),
            3 => finish::<192>(self.mid, parts, n),
            4 => finish::<256>(self.mid, parts, n),
            _ => {
                let mut all: Vec<&[u8]> = vec![&self.tag, &self.tag];
                all.extend_from_slice(parts);
                sha(&all)
            }
        }
    }
}

/// SHA-256 as `const fn`, for the tag midstates and the empty subtrees at compile time.
mod cs {
    use super::{H, IV, PREFIX};

    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
        0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
        0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
        0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
        0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
        0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    pub const fn compress(st: [u32; 8], b: &[u8; 64]) -> [u32; 8] {
        let mut w = [0u32; 64];
        let mut i = 0;
        while i < 16 {
            w[i] = u32::from_be_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]);
            i += 1;
        }
        while i < 64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
            i += 1;
        }
        let [mut a, mut b_, mut c, mut d, mut e, mut f, mut g, mut h] = st;
        i = 0;
        while i < 64 {
            let t1 = h
                .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
                .wrapping_add((e & f) ^ (!e & g))
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let t2 = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22)).wrapping_add((a & b_) ^ (a & c) ^ (b_ & c));
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b_;
            b_ = a;
            a = t1.wrapping_add(t2);
            i += 1;
        }
        [
            st[0].wrapping_add(a),
            st[1].wrapping_add(b_),
            st[2].wrapping_add(c),
            st[3].wrapping_add(d),
            st[4].wrapping_add(e),
            st[5].wrapping_add(f),
            st[6].wrapping_add(g),
            st[7].wrapping_add(h),
        ]
    }

    pub const fn digest(st: [u32; 8]) -> H {
        let mut out = [0u8; 32];
        let mut i = 0;
        while i < 8 {
            let w = st[i].to_be_bytes();
            out[4 * i] = w[0];
            out[4 * i + 1] = w[1];
            out[4 * i + 2] = w[2];
            out[4 * i + 3] = w[3];
            i += 1;
        }
        out
    }

    /// H(PREFIX ‖ name), for a name short enough to fit one block with the prefix.
    pub const fn tag_hash(name: &[u8]) -> H {
        let n = PREFIX.len() + name.len();
        assert!(n <= 55, "tag too long");
        let mut b = [0u8; 64];
        let mut i = 0;
        while i < PREFIX.len() {
            b[i] = PREFIX[i];
            i += 1;
        }
        while i < n {
            b[i] = name[i - PREFIX.len()];
            i += 1;
        }
        b[n] = 0x80;
        let bits = (n as u64 * 8).to_be_bytes();
        i = 0;
        while i < 8 {
            b[56 + i] = bits[i];
            i += 1;
        }
        digest(compress(IV, &b))
    }

    /// data (two blocks' worth at most) hashed after a tag's midstate.
    pub const fn after(mid: [u32; 8], data: &[u8]) -> H {
        let n = data.len();
        let mut b = [0u8; 192];
        let mut i = 0;
        while i < n {
            b[i] = data[i];
            i += 1;
        }
        b[n] = 0x80;
        let k = (n + 9).div_ceil(64);
        let bits = (((64 + n) as u64) * 8).to_be_bytes();
        i = 0;
        while i < 8 {
            b[64 * k - 8 + i] = bits[i];
            i += 1;
        }
        let mut st = mid;
        let mut j = 0;
        while j < k {
            let mut blk = [0u8; 64];
            i = 0;
            while i < 64 {
                blk[i] = b[64 * j + i];
                i += 1;
            }
            st = compress(st, &blk);
            j += 1;
        }
        digest(st)
    }
}

/// The padding block after a node's 64 data bytes (the message is the tag block and the data: 1,024 bits).
static NODE_PAD: Blocks<64> = {
    let mut b = [0u8; 64];
    b[0] = 0x80;
    b[62] = 0x04;
    Blocks(b)
};

pub static T_NODE: Tag = Tag::new(b"node");
pub static T_LEAF: Tag = Tag::new(b"indexed-leaf");
pub static T_ROOT: Tag = Tag::new(b"root");
pub static T_MINT: Tag = Tag::new(b"mint");
pub static T_ADDR: Tag = Tag::new(b"address");
pub static T_BURN: Tag = Tag::new(b"burn");
pub static T_ID: Tag = Tag::new(b"key-id");
pub static T_TXC: Tag = Tag::new(b"tx-commitment");
pub static T_TX: Tag = Tag::new(b"tx");
pub static T_NULLIFY: Tag = Tag::new(b"nullify");
pub static T_STATE: Tag = Tag::new(b"state");
pub static T_COIN: Tag = Tag::new(b"coin");
pub static T_FEE: Tag = Tag::new(b"fee");
pub static T_JOURNAL: Tag = Tag::new(b"journal");
pub static T_EMPTY: Tag = Tag::new(b"empty-slot");

/// address = H(account ID ‖ randomness): a hiding commitment to the account (the paper's address).
pub fn address(acct: &H, rand: &H) -> H {
    T_ADDR.hash(&[acct, rand])
}

/// The address of a peg-out to dest: no account opens it (another tag).
pub fn burn_address(bid: &H, dest: &[u8]) -> H {
    T_BURN.hash(&[bid, &[dest.len() as u8], dest])
}

/// A nullifier key's id: the first 16 bytes of H(P), zero-padded to a tree key.
pub fn key_id(p: &H) -> H {
    let mut k = T_ID.hash(&[p]);
    k[ID_LEN..].fill(0);
    k
}

/// The transaction commitment a nullifier carries.
pub fn tx_commitment(tx_hash: &H) -> H {
    T_TXC.hash(&[tx_hash])
}

/// What the nullifier key signs (BIP 340): the commitment, under this bridge.
pub fn nullify_msg(bid: &H, c: &H) -> H {
    T_NULLIFY.hash(&[bid, c])
}

pub fn journal(image: &H, out_root: &H) -> H {
    T_JOURNAL.hash(&[image, out_root])
}

pub fn mint_leaf(outpoint: &[u8; 36], amount: u64, addr: &H) -> H {
    T_MINT.hash(&[outpoint, &u64b(amount), addr])
}

/// The part every label of one step shares: the step's transaction, the id of the nullifier key it spends with and
/// the root it worked against. A label is valid once the nullifier `id ↦ H(tx_hash)` is in a root that has r_init in
/// its history (the paper's finalize, done by whoever consumes the label).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Partial {
    pub tx_hash: H,
    pub id: [u8; ID_LEN],
    pub r_init: H,
}

/// An account state: the account ID, the balance, the nullifier key that spends it, and the account's set of spent
/// coins (an indexed tree of coin keys and its leaf count).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Essence {
    pub a: H,
    pub bal: u64,
    pub nk: H,
    pub spent_root: H,
    pub spent_count: u32,
}

pub fn state_label(e: &Essence, p: &Partial) -> H {
    T_STATE.hash(&[&e.a, &u64b(e.bal), &e.nk, &e.spent_root, &u32b(e.spent_count), &p.tx_hash, &p.id, &p.r_init])
}

pub fn coin_label(addr: &H, amount: u64, idx: u16, p: &Partial) -> H {
    T_COIN.hash(&[addr, &u64b(amount), &idx.to_le_bytes(), &p.tx_hash, &p.id, &p.r_init])
}

pub fn fee_label(amount: u64, p: &Partial) -> H {
    T_FEE.hash(&[&u64b(amount), &p.tx_hash, &p.id, &p.r_init])
}

/// The 16-byte id of a key, as a label carries it.
pub fn id16(nk: &H) -> [u8; ID_LEN] {
    key_id(nk)[..ID_LEN].try_into().unwrap()
}

pub fn pad(id: &[u8; ID_LEN]) -> H {
    let mut k = ZERO;
    k[..ID_LEN].copy_from_slice(id);
    k
}

/// Step modes: a new account (no state input), a state input, or a state input whose transaction is void in this
/// history (the no-op of the paper's conditional NAV).
pub const MODE_NEW: u8 = 0;
pub const MODE_STATE: u8 = 1;
pub const MODE_NOOP: u8 = 2;

/// The coins of a step: up to 14 (index, address, amount), coin idx in output slot 2 + idx of its out tree. The sender
/// picks the indices at random, so a receiver's index says nothing about how many coins the transaction has.
pub const MAX_COINS: usize = (1 << OUT_DEPTH) - 2;
pub type Coin = (u16, H, u64);
pub const MAX_MONEY: u64 = 21_000_000 * 100_000_000;

/// A transaction: everything its outputs are a function of. A nullifier commits to exactly one, so one state has one
/// set of outputs, against one root. `in_label` is the state label it spends (zero for a new account).
#[allow(clippy::too_many_arguments)]
pub fn tx_hash(r_init: &H, mode: u8, nk_in: &H, in_label: &H, e: &Essence, fee: u64, coins: &[Coin], rand: &H) -> H {
    let mut b = Vec::with_capacity(246 + 42 * coins.len());
    for p in [&r_init[..], &[mode], nk_in, in_label, &e.a, &u64b(e.bal), &e.nk, &e.spent_root, &u32b(e.spent_count)] {
        b.extend_from_slice(p);
    }
    b.extend_from_slice(&u64b(fee));
    b.push(coins.len() as u8);
    for (i, a, v) in coins {
        b.extend_from_slice(&i.to_le_bytes());
        b.extend_from_slice(a);
        b.extend_from_slice(&u64b(*v));
    }
    b.extend_from_slice(rand);
    T_TX.hash(&[&b])
}

/// The node of an output subtree that holds no label (at level l, position j): a value only the transaction's sender
/// can compute (its randomness is private), so a receiver's path cannot tell an empty subtree from other receivers'
/// coins, and no label opens it.
pub fn empty_node(rand: &H, l: u8, j: usize) -> H {
    T_EMPTY.hash(&[rand, &[l, j as u8]])
}

/// The root of a step's output tree: 16 slots (state, fee, coins), of which `used` (a bit per slot) hold labels. A
/// subtree without a label is its `empty_node`, so only the paths of the labels are hashed.
pub fn out_root(labels: &[H; 1 << OUT_DEPTH], used: u16, rand: &H) -> H {
    let mut cur = *labels;
    let (mut u, mut n, mut l) = (used, 1usize << OUT_DEPTH, 0u8);
    while n > 1 {
        let mut up = 0u16;
        for j in 0..n / 2 {
            let (a, b) = (u >> (2 * j) & 1 != 0, u >> (2 * j + 1) & 1 != 0);
            if a || b {
                let left = if a { cur[2 * j] } else { empty_node(rand, l, 2 * j) };
                let right = if b { cur[2 * j + 1] } else { empty_node(rand, l, 2 * j + 1) };
                cur[j] = node(&left, &right);
                up |= 1 << j;
            }
        }
        (u, n, l) = (up, n / 2, l + 1);
    }
    cur[0]
}

pub fn node(l: &H, r: &H) -> H {
    let mut st = T_NODE.mid;
    let mut b = Blocks([0u8; 64]);
    b.0[..32].copy_from_slice(l);
    b.0[32..].copy_from_slice(r);
    compress(&mut st, &b.0);
    compress(&mut st, &NODE_PAD.0);
    digest(st)
}

/// The root of an empty subtree at each level (compile time).
pub static EMPTY: [H; DEPTH as usize + 1] = {
    let mut e = [ZERO; DEPTH as usize + 1];
    let mut i = 1;
    while i <= DEPTH as usize {
        let mut d = [0u8; 64];
        let mut j = 0;
        while j < 32 {
            d[j] = e[i - 1][j];
            d[32 + j] = e[i - 1][j];
            j += 1;
        }
        e[i] = cs::after(T_NODE.mid, &d);
        i += 1;
    }
    e
};

pub fn empty() -> &'static [H] {
    &EMPTY
}

/// The root from a leaf at index i and its siblings, lowest first.
pub fn fold(leaf: &H, mut i: u64, path: &[H]) -> H {
    let mut h = *leaf;
    for s in path {
        h = if i & 1 == 0 { node(&h, s) } else { node(s, &h) };
        i >>= 1;
    }
    h
}

// ---------------------------------------------------------------------------------------------
// The module root

/// The opening of a module root: the five structures and the two parameters fixed at genesis (the step image, whose
/// receipts burns carry, and the shared verifier's VERIFY_ROOT, which forced burns are certified under).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Root {
    pub bid: H,
    pub epoch: u32,
    pub nf_root: H,
    pub nf_count: u32,
    pub log_root: H,
    pub mint_root: H,
    pub mint_count: u32,
    pub burn_root: H,
    pub burn_count: u32,
    pub step_id: H,
    pub vroot: H,
}

impl Root {
    pub fn hash(&self) -> H {
        T_ROOT.hash(&[
            &self.bid,
            &u32b(self.epoch),
            &self.nf_root,
            &u32b(self.nf_count),
            &self.log_root,
            &self.mint_root,
            &u32b(self.mint_count),
            &self.burn_root,
            &u32b(self.burn_count),
            &self.step_id,
            &self.vroot,
        ])
    }

    pub fn read(c: &mut Cur) -> R<Self> {
        Ok(Root {
            bid: c.arr()?,
            epoch: c.u32()?,
            nf_root: c.arr()?,
            nf_count: c.u32()?,
            log_root: c.arr()?,
            mint_root: c.arr()?,
            mint_count: c.u32()?,
            burn_root: c.arr()?,
            burn_count: c.u32()?,
            step_id: c.arr()?,
            vroot: c.arr()?,
        })
    }
}

/// r_k is in the history of an opened root: it is the root itself, or leaf k of its log. Each root commits to its
/// epoch and its own log, so this shows that the opened root's history up to k is r_k's (IsPrefix).
pub fn prefix(r_k: &H, of: &Root, of_hash: &H, k: u32, path: &[H]) -> R<()> {
    if r_k == of_hash {
        return Ok(());
    }
    ensure(k < of.epoch && path.len() == DEPTH as usize, "root not in the history")?;
    ensure(fold(r_k, k as u64, path) == of.log_root, "root not in the history")
}

// ---------------------------------------------------------------------------------------------
// Trees

/// A Merkle tree of depth 32 over 32-byte leaves (an empty leaf is 0^32), given as its touched leaves and the
/// siblings off their paths; `root` hashes the touched part once, level by level (notes.rs `PartialTree`).
#[derive(Clone)]
pub struct PartialTree {
    sibs: Vec<Vec<(u64, H)>>,
    leaves: BTreeMap<u32, H>,
}

impl PartialTree {
    pub fn from_witness(leaves: &[(u32, H)], sibs: &[(u8, u32, H)]) -> R<Self> {
        let d = DEPTH;
        let mut t = PartialTree { sibs: vec![Vec::new(); d as usize + 1], leaves: BTreeMap::new() };
        let mut last = None;
        for (lvl, pos, h) in sibs {
            ensure(last.map_or(true, |p| (*lvl, *pos) > p), "siblings not ascending")?;
            ensure((*lvl as u32) <= d && (*pos as u64) < (1u64 << (d - *lvl as u32)), "sibling out of range")?;
            t.sibs[*lvl as usize].push((*pos as u64, *h));
            last = Some((*lvl, *pos));
        }
        let mut last: Option<u32> = None;
        for (i, h) in leaves {
            ensure(last.map_or(true, |p| *i > p), "leaf indices not ascending")?;
            t.leaves.insert(*i, *h);
            last = Some(*i);
        }
        Ok(t)
    }

    pub fn leaf(&self, i: u32) -> R<H> {
        self.leaves.get(&i).copied().ok_or(BatchRejected("leaf not in the witness"))
    }

    pub fn set(&mut self, i: u32, h: H) {
        self.leaves.insert(i, h);
    }

    fn sib(&self, lvl: usize, pos: u64) -> H {
        let v = &self.sibs[lvl];
        v.binary_search_by_key(&pos, |(p, _)| *p).map_or(empty()[lvl], |k| v[k].1)
    }

    pub fn root(&self) -> H {
        let mut cur: Vec<(u64, H)> = self.leaves.iter().map(|(i, h)| (*i as u64, *h)).collect();
        if cur.is_empty() {
            return self.sib(DEPTH as usize, 0);
        }
        for lvl in 0..DEPTH as usize {
            let mut next = Vec::with_capacity((cur.len() + 1) / 2);
            let mut k = 0;
            while k < cur.len() {
                let (pos, h) = cur[k];
                let (l, r) = if pos % 2 == 1 {
                    (self.sib(lvl, pos - 1), h)
                } else if k + 1 < cur.len() && cur[k + 1].0 == pos + 1 {
                    k += 1;
                    (h, cur[k].1)
                } else {
                    (h, self.sib(lvl, pos + 1))
                };
                next.push((pos / 2, node(&l, &r)));
                k += 1;
            }
            cur = next;
        }
        cur[0].1
    }

    /// Appends at count (which must be an empty slot of the witness).
    pub fn append(&mut self, count: &mut u32, h: H) -> R<u32> {
        let i = *count;
        ensure(i < u32::MAX && self.leaf(i)? == ZERO, "append slot taken")?;
        self.set(i, h);
        *count += 1;
        Ok(i)
    }
}

/// A leaf of an indexed tree: a key, the next larger key (0^32: none) and its index, and two payload fields (for
/// a nullifier: its transaction commitment c and the fee address f; zero in the spent and burn sets). Index 0 holds
/// the sentinel (0, 0, 0); an empty slot is None and hashes to 0^32.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct IdxLeaf {
    pub key: H,
    pub next: H,
    pub next_idx: u32,
    pub c: H,
    pub f: H,
}

pub fn idx_hash(l: &Option<IdxLeaf>) -> H {
    l.map_or(ZERO, |l| T_LEAF.hash(&[&l.key, &l.next, &u32b(l.next_idx), &l.c, &l.f]))
}

/// An indexed (sorted, linked) Merkle tree, given as its touched leaves and siblings (notes.rs `NfTree`).
pub struct IdxTree {
    t: PartialTree,
    open: BTreeMap<u32, Option<IdxLeaf>>,
    pub count: u32,
}

impl IdxTree {
    pub fn from_witness(count: u32, leaves: &[(u32, Option<IdxLeaf>)], sibs: &[(u8, u32, H)]) -> R<Self> {
        ensure(count >= 1, "no sentinel")?;
        let hashed: Vec<(u32, H)> = leaves.iter().map(|(i, l)| (*i, idx_hash(l))).collect();
        Ok(IdxTree { t: PartialTree::from_witness(&hashed, sibs)?, open: leaves.iter().copied().collect(), count })
    }

    pub fn get(&self, i: u32) -> R<Option<IdxLeaf>> {
        self.open.get(&i).copied().ok_or(BatchRejected("indexed leaf not in the witness"))
    }

    fn set(&mut self, i: u32, l: Option<IdxLeaf>) {
        self.open.insert(i, l);
        self.t.set(i, idx_hash(&l));
    }

    pub fn root(&self) -> H {
        self.t.root()
    }

    /// Is key absent, with `low` the leaf whose interval holds it? `Ok(false)` if `low` holds key itself; an error if
    /// `low` proves neither (a wrong witness).
    pub fn absent(&self, key: &H, low: u32) -> R<bool> {
        let l = self.get(low)?.ok_or(BatchRejected("low leaf empty"))?;
        if l.key == *key && low != 0 {
            return Ok(false);
        }
        ensure(l.key < *key && (l.next == ZERO || *key < l.next), "wrong low leaf")?;
        Ok(true)
    }

    /// Inserts key after the low leaf, whose interval must hold it: a key already present has no such leaf, so a
    /// second insert fails here. Returns the new leaf's index. The payload of a leaf never changes afterwards.
    pub fn insert(&mut self, key: H, c: H, f: H, low: u32) -> R<u32> {
        ensure(key != ZERO, "zero key")?;
        ensure(self.absent(&key, low)?, "key present")?;
        let l = self.get(low)?.unwrap();
        let i = self.count;
        ensure(i < u32::MAX, "tree full")?;
        ensure(self.get(i)?.is_none(), "slot taken")?;
        self.set(i, Some(IdxLeaf { key, next: l.next, next_idx: l.next_idx, c, f }));
        self.set(low, Some(IdxLeaf { next: key, next_idx: i, ..l }));
        self.count += 1;
        Ok(i)
    }
}

/// The root of an indexed tree with only its sentinel, the empty set (compile time).
pub static EMPTY_IDX_ROOT: H = {
    let mut h = cs::after(T_LEAF.mid, &[0u8; 132]);
    let mut i = 0;
    while i < DEPTH as usize {
        let mut d = [0u8; 64];
        let mut j = 0;
        while j < 32 {
            d[j] = h[j];
            d[32 + j] = EMPTY[i][j];
            j += 1;
        }
        h = cs::after(T_NODE.mid, &d);
        i += 1;
    }
    h
};

pub fn empty_idx_root() -> H {
    EMPTY_IDX_ROOT
}

/// The key of a spent or burned coin in the spent and burn sets: kind ‖ position (big-endian, so keys sort by
/// creation) ‖ index. Coins made by a nullifier: kind 1, the nullifier's leaf index, the coin index (FEE_IDX for the
/// fee). Mints: kind 2, the mint's leaf index, 0.
pub fn coin_key(kind: u8, pos: u32, idx: u16) -> H {
    let mut k = ZERO;
    k[0] = kind;
    k[1..5].copy_from_slice(&pos.to_be_bytes());
    k[5..7].copy_from_slice(&idx.to_be_bytes());
    k
}

// ---------------------------------------------------------------------------------------------
// Receipts

/// Where `env::verify` goes: the guest's assumptions, or a list natively (the host checks it against receipts).
pub trait Verify {
    fn verify(&mut self, image: &H, journal: &H);
}

/// Natively: record each claim (image, journal).
#[derive(Default)]
pub struct Claims(pub Vec<(H, H)>);

impl Verify for Claims {
    fn verify(&mut self, image: &H, journal: &H) {
        self.0.push((*image, *journal));
    }
}

// ---------------------------------------------------------------------------------------------
// Input parsing (all integers little-endian)

pub struct Cur<'a>(pub &'a [u8]);

impl<'a> Cur<'a> {
    pub fn take(&mut self, n: usize) -> R<&'a [u8]> {
        ensure(self.0.len() >= n, "truncated input")?;
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    pub fn arr<const N: usize>(&mut self) -> R<[u8; N]> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    pub fn u8(&mut self) -> R<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> R<u16> {
        Ok(u16::from_le_bytes(self.arr()?))
    }
    pub fn u32(&mut self) -> R<u32> {
        Ok(u32::from_le_bytes(self.arr()?))
    }
    pub fn u64(&mut self) -> R<u64> {
        Ok(u64::from_le_bytes(self.arr()?))
    }
    pub fn bytes(&mut self) -> R<Vec<u8>> {
        let n = self.u32()? as usize;
        Ok(self.take(n)?.to_vec())
    }
    pub fn list<T>(&mut self, f: impl Fn(&mut Self) -> R<T>) -> R<Vec<T>> {
        let n = self.u32()?;
        ensure(n as usize <= self.0.len(), "list too long")?;
        (0..n).map(|_| f(self)).collect()
    }
    pub fn path(&mut self, n: usize) -> R<Vec<H>> {
        (0..n).map(|_| self.arr()).collect()
    }
    pub fn sibs(&mut self) -> R<Vec<(u8, u32, H)>> {
        self.list(|c| Ok((c.u8()?, c.u32()?, c.arr()?)))
    }
    pub fn idx_leaves(&mut self) -> R<Vec<(u32, Option<IdxLeaf>)>> {
        self.list(|c| {
            let (i, present) = (c.u32()?, c.u8()?);
            let l = IdxLeaf { key: c.arr()?, next: c.arr()?, next_idx: c.u32()?, c: c.arr()?, f: c.arr()? };
            ensure(present <= 1, "presence flag")?;
            ensure(present == 1 || l == IdxLeaf { key: ZERO, next: ZERO, next_idx: 0, c: ZERO, f: ZERO }, "empty leaf")?;
            Ok((i, if present == 1 { Some(l) } else { None }))
        })
    }
    pub fn end(&self) -> R<()> {
        ensure(self.0.is_empty(), "trailing input")
    }
}
