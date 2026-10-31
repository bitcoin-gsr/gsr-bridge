//! Phase 0 spike B (docs/notes/shielded-csv.md): the cost of one Poseidon-Goldilocks permutation in a RISC Zero
//! guest, the hash a Plonky2 verifier spends most of its time in. The operation sequence is Plonky2's native
//! `Poseidon::poseidon` for Goldilocks (width 12, 4 + 22 + 4 rounds, x^7, the circulant MDS with Plonky2's small
//! coefficients, the fast partial rounds with their precomputed matrices). The round constants and partial-round
//! matrices are placeholders from a PRNG: the arithmetic does not branch on values, so the cycle count is the same.
//!
//! Input frame: u32 n. Journal: the cycles spent on n permutations (u64), then the final state.
use risc0_zkvm::guest::env;

const P: u64 = 0xffff_ffff_0000_0001;
const EPS: u64 = 0xffff_ffff;
const W: usize = 12;
const HALF_FULL: usize = 4;
const PARTIAL: usize = 22;
const MDS_CIRC: [u64; 12] = [17, 15, 41, 16, 2, 28, 13, 13, 39, 18, 34, 20];
const MDS_DIAG: [u64; 12] = [8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

#[inline(always)]
fn add(a: u64, b: u64) -> u64 {
    let (s, c) = a.overflowing_add(b);
    let (s, c2) = s.overflowing_add(if c { EPS } else { 0 });
    if c2 {
        s + EPS
    } else {
        s
    }
}

/// Plonky2's reduce128 for Goldilocks.
#[inline(always)]
fn reduce128(x: u128) -> u64 {
    let (lo, hi) = (x as u64, (x >> 64) as u64);
    let (hi_hi, hi_lo) = (hi >> 32, hi & EPS);
    let (mut t0, borrow) = lo.overflowing_sub(hi_hi);
    if borrow {
        t0 = t0.wrapping_sub(EPS);
    }
    let t1 = hi_lo * EPS;
    let (t2, c) = t0.overflowing_add(t1);
    t2.wrapping_add(if c { EPS } else { 0 })
}

#[inline(always)]
fn mul(a: u64, b: u64) -> u64 {
    reduce128(a as u128 * b as u128)
}

/// x^7
#[inline(always)]
fn sbox(x: u64) -> u64 {
    let x2 = mul(x, x);
    let x4 = mul(x2, x2);
    let x3 = mul(x, x2);
    mul(x3, x4)
}

/// Plonky2's from_noncanonical_u96 for a sum below 2^96.
#[inline(always)]
fn reduce96(x: u128) -> u64 {
    let (lo, hi) = (x as u64, (x >> 64) as u64);
    let t = hi * EPS;
    add(lo % P, t)
}

fn mds(s: &[u64; W]) -> [u64; W] {
    let mut out = [0u64; W];
    for r in 0..W {
        let mut acc: u128 = (s[r] as u128) * (MDS_DIAG[r] as u128);
        for i in 0..W {
            acc += (s[(i + r) % W] as u128) * (MDS_CIRC[i] as u128);
        }
        out[r] = reduce96(acc);
    }
    out
}

struct Consts {
    rc: [u64; W * (2 * HALF_FULL + PARTIAL)],
    first: [u64; W],
    init: [[u64; W - 1]; W - 1],
    fast_rc: [u64; PARTIAL],
    w_hat: [[u64; W - 1]; PARTIAL],
    vs: [[u64; W - 1]; PARTIAL],
}

fn consts() -> Consts {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % P
    };
    let mut c = Consts {
        rc: [0; W * (2 * HALF_FULL + PARTIAL)],
        first: [0; W],
        init: [[0; W - 1]; W - 1],
        fast_rc: [0; PARTIAL],
        w_hat: [[0; W - 1]; PARTIAL],
        vs: [[0; W - 1]; PARTIAL],
    };
    c.rc.iter_mut().for_each(|v| *v = next());
    c.first.iter_mut().for_each(|v| *v = next());
    c.init.iter_mut().flatten().for_each(|v| *v = next());
    c.fast_rc.iter_mut().for_each(|v| *v = next());
    c.w_hat.iter_mut().flatten().for_each(|v| *v = next());
    c.vs.iter_mut().flatten().for_each(|v| *v = next());
    c
}

fn full_rounds(s: &mut [u64; W], c: &Consts, ctr: &mut usize) {
    for _ in 0..HALF_FULL {
        for i in 0..W {
            s[i] = sbox(add(s[i], c.rc[W * *ctr + i]));
        }
        *s = mds(s);
        *ctr += 1;
    }
}

fn partial_rounds(s: &mut [u64; W], c: &Consts, ctr: &mut usize) {
    for i in 0..W {
        s[i] = add(s[i], c.first[i]);
    }
    // mds_partial_layer_init
    let mut r = [0u64; W];
    r[0] = s[0];
    for row in 1..W {
        for col in 1..W {
            r[col] = add(r[col], mul(s[row], c.init[row - 1][col - 1]));
        }
    }
    *s = r;
    for k in 0..PARTIAL {
        s[0] = sbox(s[0]);
        if k < PARTIAL - 1 {
            s[0] = add(s[0], c.fast_rc[k]);
        }
        // mds_partial_layer_fast
        let mut d = mul(s[0], MDS_CIRC[0] + MDS_DIAG[0]);
        for i in 1..W {
            d = add(d, mul(s[i], c.w_hat[k][i - 1]));
        }
        let s0 = s[0];
        s[0] = d;
        for i in 1..W {
            s[i] = add(mul(s0, c.vs[k][i - 1]), s[i]);
        }
    }
    *ctr += PARTIAL;
}

fn permute(s: &mut [u64; W], c: &Consts) {
    let mut ctr = 0;
    full_rounds(s, c, &mut ctr);
    partial_rounds(s, c, &mut ctr);
    full_rounds(s, c, &mut ctr);
}

fn main() {
    let n = u32::from_le_bytes(env::read_frame()[..4].try_into().unwrap());
    let c = consts();
    let mut s: [u64; W] = core::array::from_fn(|i| i as u64 + 1);
    let t0 = env::cycle_count();
    for _ in 0..n {
        permute(&mut s, &c);
    }
    let cycles = env::cycle_count() - t0;
    env::commit_slice(&cycles.to_le_bytes());
    for v in s {
        env::commit_slice(&v.to_le_bytes());
    }
}
