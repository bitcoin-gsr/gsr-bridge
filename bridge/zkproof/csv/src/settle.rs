//! The settlement program (the bridge's image): one transition of the module root. In order: the nullifiers of the
//! DA (first occurrence, each signed by its key), the deposits (mint records), the operator's burns (each verified
//! with `env::verify` against the step image fixed at genesis), the requests (honoured or rejected from their own
//! bytes and the chain data they fix by hash), the bond mint to the beneficiary, and the old root appended to the
//! log. A wrong witness is an error (no receipt: the operator can always supply the right one); a request that
//! does not fit is rejected and its bond kept.
use bridge_core::Transition;

use crate::btc::{certified, Chain};
use crate::*;

pub use bridge_core::DEP_LEN;
/// The request record (`bridge/shielded.py`): the framework's 111 bytes (bid, refund key, 12 free bytes,
/// dest_len, dest padded to 34), then the kind and its fields.
pub const REQ_LEN: usize = 407;
pub const KIND_NULLIFY: u8 = 1;
pub const KIND_BURN: u8 = 2;

pub struct Nullifier {
    pub p: H,
    pub sig: [u8; 64],
    pub c: H,
    pub low: u32,
}

pub struct Deposit {
    pub outpoint: [u8; 36],
    pub amount: u64,
    pub dep: Vec<u8>,
}

/// An operator burn's r_init in the old root's history: the root itself (None), or leaf k of its log and its path.
pub type Pre = Option<(u32, Vec<H>)>;

pub struct Burn {
    pub amount: u64,
    pub idx: u16,
    pub p: Partial,
    pub dest: Vec<u8>,
    pub out: Vec<H>,
    pub loc: u32,
    pub pre: Pre,
    pub low: u32,
}

/// What the operator adds to a request: the leaves that decide it and the chain data its record fixes by hash.
#[derive(Default)]
pub struct Aux {
    pub nf: u32,
    pub burn: u32,
    pub log: Option<(H, Vec<H>)>,
    pub x: Vec<u8>,
    pub v: Vec<u8>,
    pub g: Vec<u8>,
}

pub struct Request {
    pub outpoint: [u8; 36],
    pub bond: u64,
    pub req: Vec<u8>,
    pub aux: Aux,
}

pub struct Batch {
    pub bid: H,
    pub old_value: u64,
    pub seq: u32,
    pub root: Root,
    pub nf_leaves: Vec<(u32, Option<IdxLeaf>)>,
    pub nf_sibs: Vec<(u8, u32, H)>,
    pub log_sibs: Vec<(u8, u32, H)>,
    pub mint_sibs: Vec<(u8, u32, H)>,
    pub burn_leaves: Vec<(u32, Option<IdxLeaf>)>,
    pub burn_sibs: Vec<(u8, u32, H)>,
    pub nullifiers: Vec<Nullifier>,
    pub deposits: Vec<Deposit>,
    pub burns: Vec<Burn>,
    pub requests: Vec<Request>,
    pub beneficiary: H,
}

/// The forced burn's fields in a request record (offsets from 111).
pub struct BurnReq<'a> {
    pub amount: u64,
    pub idx: u16,
    pub p: Partial,
    pub out: Vec<H>,
    pub k: u32,
    pub via_t: Option<u32>,
    pub ppk: H,
    pub j: u32,
    pub cr: H,
    pub dest: &'a [u8],
}

fn rd<const N: usize>(r: &[u8], o: usize) -> [u8; N] {
    r[o..o + N].try_into().unwrap()
}

/// None if the record cannot be a forced burn (an unknown mode).
pub fn burn_req(r: &[u8]) -> Option<BurnReq<'_>> {
    let dl = r[76] as usize;
    let via_t = match r[334] {
        0 => None,
        1 => Some(u32::from_le_bytes(rd(r, 335))),
        _ => return None,
    };
    Some(BurnReq {
        amount: u64::from_le_bytes(rd(r, 112)),
        idx: u16::from_le_bytes(rd(r, 120)),
        p: Partial { tx_hash: rd(r, 122), id: rd(r, 154), r_init: rd(r, 170) },
        out: (0..OUT_DEPTH).map(|k| rd(r, 202 + 32 * k)).collect(),
        k: u32::from_le_bytes(rd(r, 330)),
        via_t,
        ppk: rd(r, 339),
        j: u32::from_le_bytes(rd(r, 371)),
        cr: rd(r, 375),
        dest: &r[77..77 + dl.min(34)],
    })
}

struct St<'a, V: Verify> {
    b: &'a Batch,
    old_hash: H,
    nf: IdxTree,
    burn: IdxTree,
    seen: Vec<H>,
    v: &'a mut V,
}

impl<V: Verify> St<'_, V> {
    /// r_init in the old root's history, from a path the operator supplies (an operator burn: an error if not).
    fn prefix(&self, r_init: &H, pre: &Pre) -> R<()> {
        match pre {
            None => ensure(*r_init == self.old_hash, "root not in the history"),
            Some((k, path)) => {
                ensure(path.len() == DEPTH as usize, "log path")?;
                prefix(r_init, &self.b.root, &self.old_hash, *k, path)
            }
        }
    }

    fn operator_burn(&mut self, x: &Burn, wds: &mut Vec<(u64, Vec<u8>)>, burned: &mut Vec<(u32, u16)>) -> R<()> {
        let b = self.b;
        ensure(x.amount >= DUST && x.dest.len() <= 34 && standard_dest(&x.dest), "non-standard burn")?;
        ensure((x.idx as usize) < MAX_COINS && x.out.len() == OUT_DEPTH, "burn label")?;
        let label = coin_label(&burn_address(&b.bid, &x.dest), x.amount, x.idx, &x.p);
        let root = fold(&label, 2 + x.idx as u64, &x.out);
        if !self.seen.contains(&root) {
            self.v.verify(&b.root.step_id, &journal(&b.root.step_id, &root));
            self.seen.push(root);
        }
        let l = self.nf.get(x.loc)?.ok_or(BatchRejected("burn's nullifier missing"))?;
        ensure(l.key == pad(&x.p.id) && l.c == tx_commitment(&x.p.tx_hash), "burn's nullifier missing")?;
        self.prefix(&x.p.r_init, &x.pre)?;
        self.burn.insert(coin_key(1, x.loc, x.idx), ZERO, ZERO, x.low)?;
        wds.push((x.amount, x.dest.clone()));
        burned.push((x.loc, x.idx));
        Ok(())
    }

    /// A forced nullifier: Ok(Some((id, c))) if inserted.
    fn forced_nullifier(&mut self, r: &[u8], aux: &Aux) -> R<Option<([u8; ID_LEN], H)>> {
        let b = self.b;
        let (p, sig, c): (H, [u8; 64], H) = (rd(r, 112), rd(r, 144), rd(r, 208));
        let id = key_id(&p);
        if id == ZERO || !verify_schnorr(&p, &sig, &nullify_msg(&b.bid, &c)) {
            return Ok(None);
        }
        if !self.nf.absent(&id, aux.nf)? {
            return Ok(None);
        }
        self.nf.insert(id, c, b.beneficiary, aux.nf)?;
        Ok(Some((id16(&p), c)))
    }

    /// A forced burn: Ok(Some((loc, idx, amount, dest))) if honoured. `value` is what the head would hold before it.
    fn forced_burn(&mut self, q: &Request, value: u64) -> R<Option<(u32, u16, u64, Vec<u8>)>> {
        let b = self.b;
        let Some(f) = burn_req(&q.req) else { return Ok(None) };
        if q.req[76] > 34 || f.amount < DUST || !standard_dest(f.dest) || (f.idx as usize) >= MAX_COINS || f.p.id == [0; ID_LEN] {
            return Ok(None);
        }
        if value.checked_sub(f.amount).map_or(true, |v| v < ANCHOR) {
            return Ok(None);
        }
        let label = coin_label(&burn_address(&b.bid, f.dest), f.amount, f.idx, &f.p);
        let root = fold(&label, 2 + f.idx as u64, &f.out);
        let h = sha(&[&b.root.step_id, &journal(&b.root.step_id, &root)]);
        let txid: H = q.outpoint[..32].try_into().unwrap();
        let ch = Chain { x: &q.aux.x, v: &q.aux.v, g: &q.aux.g };
        if !certified(&txid, f.via_t, &ch, &f.ppk, &b.root.vroot, f.j, &h, &f.cr)? {
            return Ok(None);
        }
        // the nullifier: present (at aux.nf) with this transaction's commitment
        let key = pad(&f.p.id);
        if self.nf.absent(&key, q.aux.nf)? {
            return Ok(None);
        }
        let l = self.nf.get(q.aux.nf)?.unwrap();
        if l.c != tx_commitment(&f.p.tx_hash) {
            return Ok(None);
        }
        // r_init in the history: the old root, or leaf k of its log
        if f.p.r_init != self.old_hash {
            if f.k >= b.root.epoch {
                return Ok(None);
            }
            let (leaf, path) = q.aux.log.as_ref().ok_or(BatchRejected("forced burn's log leaf"))?;
            ensure(path.len() == DEPTH as usize && fold(leaf, f.k as u64, path) == b.root.log_root, "forced burn's log leaf")?;
            if *leaf != f.p.r_init {
                return Ok(None);
            }
        }
        let key = coin_key(1, q.aux.nf, f.idx);
        if !self.burn.absent(&key, q.aux.burn)? {
            return Ok(None);
        }
        self.burn.insert(key, ZERO, ZERO, q.aux.burn)?;
        Ok(Some((q.aux.nf, f.idx, f.amount, f.dest.to_vec())))
    }
}

pub fn run_program(b: &Batch, v: &mut impl Verify, lift: &mut Lift) -> R<Transition> {
    let old = &b.root;
    // the genesis root holds nothing and names no bridge (the framework fixes it before bid exists)
    ensure(old.bid == if old.epoch == 0 { ZERO } else { b.bid }, "root of another bridge")?;
    let old_hash = old.hash();
    let nf = IdxTree::from_witness(old.nf_count, &b.nf_leaves, &b.nf_sibs)?;
    ensure(nf.root() == old.nf_root, "nullifier witness")?;
    let burn = IdxTree::from_witness(old.burn_count, &b.burn_leaves, &b.burn_sibs)?;
    ensure(burn.root() == old.burn_root, "burn witness")?;
    let mut log = PartialTree::from_witness(&[(old.epoch, ZERO)], &b.log_sibs)?;
    ensure(log.root() == old.log_root, "log witness")?;
    let n_mints = b.deposits.len() as u64 + b.requests.iter().any(|q| q.bond > 0) as u64;
    ensure(old.mint_count as u64 + n_mints < u32::MAX as u64, "mint tree full")?;
    let slots: Vec<(u32, H)> = (0..n_mints as u32).map(|i| (old.mint_count + i, ZERO)).collect();
    let mut mint = PartialTree::from_witness(&slots, &b.mint_sibs)?;
    ensure(mint.root() == old.mint_root, "mint witness")?;
    let mut mint_count = old.mint_count;
    let mut st = St { b, old_hash, nf, burn, seen: Vec::new(), v };

    // 1. the DA's nullifiers
    let mut nfs: Vec<([u8; ID_LEN], H)> = Vec::new();
    let mut sigs = Vec::new();
    for x in &b.nullifiers {
        let id = key_id(&x.p);
        st.nf.insert(id, x.c, b.beneficiary, x.low)?;
        sigs.push((x.p, nullify_msg(&b.bid, &x.c), x.sig));
        nfs.push((id16(&x.p), x.c));
    }
    ensure(verify_schnorr_batch(&sigs, lift), "bad nullifier signature")?;
    // 2. deposits
    let mut dep_recs = Vec::new();
    let mut dsum: u64 = 0;
    for d in &b.deposits {
        ensure(d.dep.len() == DEP_LEN && d.dep[0..32] == b.bid, "deposit record")?;
        mint.append(&mut mint_count, mint_leaf(&d.outpoint, d.amount, &d.dep[32..64].try_into().unwrap()))?;
        dep_recs.extend_from_slice(&d.outpoint);
        dep_recs.extend_from_slice(&u64b(d.amount));
        dep_recs.extend_from_slice(&d.dep);
        dsum = dsum.checked_add(d.amount).ok_or(BatchRejected("deposit overflow"))?;
    }
    // 3. the operator's burns
    let mut wds: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut burned: Vec<(u32, u16)> = Vec::new();
    for x in &b.burns {
        st.operator_burn(x, &mut wds, &mut burned)?;
    }
    // 4. requests
    let mut req_recs = Vec::new();
    let mut rsum: u64 = 0;
    let mut honoured = Vec::new();
    let mut wd_total = wds.iter().try_fold(0u64, |s, (a, _)| s.checked_add(*a)).ok_or(BatchRejected("burn overflow"))?;
    for q in &b.requests {
        let r = &q.req;
        ensure(r.len() == REQ_LEN, "request length")?;
        rsum = rsum.checked_add(q.bond).ok_or(BatchRejected("bond overflow"))?;
        let value = (b.old_value as u128 + dsum as u128 + rsum as u128).saturating_sub(wd_total as u128);
        let value = u64::try_from(value).map_err(|_| BatchRejected("value out of range"))?;
        let ok = if r[0..32] != b.bid {
            false
        } else if r[111] == KIND_NULLIFY {
            st.forced_nullifier(r, &q.aux)?.map(|n| nfs.push(n)).is_some()
        } else if r[111] == KIND_BURN {
            st.forced_burn(q, value)?
                .map(|(loc, idx, amount, dest)| {
                    burned.push((loc, idx));
                    wd_total += amount;
                    wds.push((amount, dest));
                })
                .is_some()
        } else {
            false
        };
        honoured.push(ok);
        req_recs.extend_from_slice(&q.outpoint);
        req_recs.extend_from_slice(&u64b(q.bond));
        req_recs.extend_from_slice(r);
    }
    // 5. the bonds, minted to the beneficiary
    if rsum > 0 {
        mint.append(&mut mint_count, mint_leaf(&[0; 36], rsum, &b.beneficiary))?;
    }
    // 6. the old root joins the log
    log.set(old.epoch, old_hash);
    let new = Root {
        bid: b.bid,
        epoch: old.epoch.checked_add(1).ok_or(BatchRejected("epoch overflow"))?,
        nf_root: st.nf.root(),
        nf_count: st.nf.count,
        log_root: log.root(),
        mint_root: mint.root(),
        mint_count,
        burn_root: st.burn.root(),
        burn_count: st.burn.count,
        step_id: old.step_id,
        vroot: old.vroot,
    };
    let new_value = (b.old_value as i128) + (dsum as i128) + (rsum as i128) - (wd_total as i128);
    ensure((ANCHOR as i128..=u64::MAX as i128).contains(&new_value), "value out of range")?;
    let payouts = collate(&wds)?;
    let wd_hash = if wds.is_empty() { ZERO } else { sha(&[&payouts]) };
    let da = da_blob(&nfs, &burned);
    let mut t_rest = Vec::with_capacity(32 * 7 + 28);
    for p in [
        &old_hash[..],
        &new.hash(),
        &u64b(b.old_value),
        &u64b(new_value as u64),
        &u32b(b.seq),
        &sha(&[&dep_recs]),
        &sha(&[&req_recs]),
        &wd_hash,
        &u64b(wd_total),
        &sha(&[&da]),
        &b.beneficiary,
    ] {
        t_rest.extend_from_slice(p);
    }
    let th = sha(&[&t_rest]);
    Ok(Transition { pi: sha(&[&b.bid, &th]), th, t_rest, honoured, da, payouts })
}

/// The on-chain data: varint(n) ‖ (id ‖ c) × n, the nullifiers in insertion order (the DA's, then forced ones);
/// varint(m) ‖ (loc u32 ‖ idx u16) × m, the burned coins. With the deposit records, the bonds and the beneficiary
/// (all in S), anyone replays the root (`bridge/shielded.py::apply_da`).
pub fn da_blob(nfs: &[([u8; ID_LEN], H)], burned: &[(u32, u16)]) -> Vec<u8> {
    let mut da = Vec::with_capacity(4 + nfs.len() * 48 + burned.len() * 6);
    varint(&mut da, nfs.len() as u64);
    for (id, c) in nfs {
        da.extend_from_slice(id);
        da.extend_from_slice(c);
    }
    varint(&mut da, burned.len() as u64);
    for (loc, idx) in burned {
        da.extend_from_slice(&u32b(*loc));
        da.extend_from_slice(&idx.to_le_bytes());
    }
    da
}

// ---------------------------------------------------------------------------------------------
// Input encoding (bridge/shielded.py `encode`), all integers little-endian:
//   bid[32] u64 old_value u32 seq  root  nf: idx_leaves sibs  log: sibs  mint: sibs  burn: idx_leaves sibs
//   u32 n, n × (P[32] sig[64] c[32] u32 low)                                   the DA's nullifiers
//   u32 n, n × (outpoint[36] u64 amount u32 len dep[len])                     deposits
//   u32 n, n × (u64 amount u16 idx partial u32 len dest 4 × H u32 loc pre u32 low)   the operator's burns
//   u32 n, n × (outpoint[36] u64 bond u32 len req[len] aux)                   requests
//   beneficiary[32]
// aux: u32 nf u32 burn, u8 0 | u8 1 leaf[32] 32 × H, u32 len X, u32 len V, u32 len G.

pub fn parse(input: &[u8]) -> R<Batch> {
    let c = &mut Cur(input);
    let partial = |c: &mut Cur| -> R<Partial> { Ok(Partial { tx_hash: c.arr()?, id: c.arr()?, r_init: c.arr()? }) };
    let b = Batch {
        bid: c.arr()?,
        old_value: c.u64()?,
        seq: c.u32()?,
        root: Root::read(c)?,
        nf_leaves: c.idx_leaves()?,
        nf_sibs: c.sibs()?,
        log_sibs: c.sibs()?,
        mint_sibs: c.sibs()?,
        burn_leaves: c.idx_leaves()?,
        burn_sibs: c.sibs()?,
        nullifiers: c.list(|c| Ok(Nullifier { p: c.arr()?, sig: c.arr()?, c: c.arr()?, low: c.u32()? }))?,
        deposits: c.list(|c| Ok(Deposit { outpoint: c.arr()?, amount: c.u64()?, dep: c.bytes()? }))?,
        burns: c.list(|c| {
            Ok(Burn {
                amount: c.u64()?,
                idx: c.u16()?,
                p: partial(c)?,
                dest: c.bytes()?,
                out: c.path(OUT_DEPTH)?,
                loc: c.u32()?,
                pre: match c.u8()? {
                    0 => None,
                    1 => Some((c.u32()?, c.path(DEPTH as usize)?)),
                    _ => return Err(BatchRejected("prefix flag")),
                },
                low: c.u32()?,
            })
        })?,
        requests: c.list(|c| {
            Ok(Request {
                outpoint: c.arr()?,
                bond: c.u64()?,
                req: c.bytes()?,
                aux: Aux {
                    nf: c.u32()?,
                    burn: c.u32()?,
                    log: match c.u8()? {
                        0 => None,
                        _ => Some((c.arr()?, c.path(DEPTH as usize)?)),
                    },
                    x: c.bytes()?,
                    v: c.bytes()?,
                    g: c.bytes()?,
                },
            })
        })?,
        beneficiary: c.arr()?,
    };
    c.end()?;
    Ok(b)
}

/// The journal, pi, for the guest; `hints` gives the host the lift_x hints of its signature check.
pub fn journal_of(input: &[u8], v: &mut impl Verify, hints: &[[u8; 32]]) -> R<H> {
    Ok(run_program(&parse(input)?, v, &mut Lift::Hint(hints.iter()))?.pi)
}

pub fn hints(input: &[u8]) -> Vec<[u8; 32]> {
    let mut lift = Lift::Sqrt(Vec::new());
    let _ = parse(input).and_then(|b| run_program(&b, &mut Claims::default(), &mut lift));
    match lift {
        Lift::Sqrt(ys) => ys,
        Lift::Hint(_) => unreachable!(),
    }
}
