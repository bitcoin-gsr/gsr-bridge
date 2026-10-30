//! gsr-bridge/v1 side-system transition: a line-by-line port of `bridge/ledger.py::run_program`.
//!
//! Shared by the RISC Zero guest (`methods/guest`) and native tests. Every check and every byte that
//! reaches the public input follows the Python reference; the only differences are stricter input
//! rules that the Python program never needs because its tree is built by itself (see `AccountTree::from_leaves`
//! and `parse`). Python exceptions (KeyError, struct overflow, assertion) are `BatchRejected`s here.
use std::collections::BTreeMap;

use k256::elliptic_curve::{
    group::Group,
    ops::{LinearCombination, Reduce},
    point::{AffineCoordinates, DecompactPoint},
    PrimeField,
};
use k256::{AffinePoint, FieldBytes, ProjectivePoint, Scalar, U256};
use sha2::{Digest, Sha256};

mod consts;
pub use consts::{N_W, W_ROOT};

pub const FANOUT: usize = 8;
pub const DUST: u64 = 330;
pub const DEP_LEN: usize = 100;
pub const REQ_LEN: usize = 175;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchRejected(pub &'static str);

type R<T> = Result<T, BatchRejected>;

fn ensure(c: bool, why: &'static str) -> R<()> {
    if c {
        Ok(())
    } else {
        Err(BatchRejected(why))
    }
}

pub fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn tagged(tag: &[u8], data: &[&[u8]]) -> [u8; 32] {
    let t = sha(&[tag]);
    let mut parts: Vec<&[u8]> = vec![&t, &t];
    parts.extend_from_slice(data);
    sha(&parts)
}

// ---------------------------------------------------------------------------------------------
// secp256k1 (test_framework.key semantics)

/// `verify_schnorr` of Bitcoin Core's test framework (BIP 340). Written out instead of k256's
/// `schnorr::Signature`, which also rejects r = 0 and s = 0 where BIP 340 does not.
pub fn verify_schnorr(pk: &[u8; 32], sig: &[u8; 64], msg: &[u8; 32]) -> bool {
    let Some(p) = Option::<AffinePoint>::from(AffinePoint::decompact(FieldBytes::from_slice(pk))) else {
        return false;
    };
    // r >= field size can never equal a canonical x coordinate, so the comparison below rejects it.
    let Some(s) = Option::<Scalar>::from(Scalar::from_repr(*FieldBytes::from_slice(&sig[32..]))) else {
        return false;
    };
    let e = <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(tagged(b"BIP0340/challenge", &[&sig[..32], pk, msg])));
    let r = ProjectivePoint::lincomb(&ProjectivePoint::GENERATOR, &s, &ProjectivePoint::from(p), &-e);
    if bool::from(r.is_identity()) {
        return false;
    }
    let r = r.to_affine();
    !bool::from(r.y_is_odd()) && r.x().as_slice() == &sig[..32]
}

/// `tweak_add_pubkey(key, tweak)[0]`: x(lift_x(key) + tweak·G); None where Python returns None.
fn tweak_add(key: &[u8; 32], tweak: &[u8; 32]) -> Option<[u8; 32]> {
    let p = Option::<AffinePoint>::from(AffinePoint::decompact(FieldBytes::from_slice(key)))?;
    let t = Option::<Scalar>::from(Scalar::from_repr(*FieldBytes::from_slice(tweak)))?;
    let q = ProjectivePoint::GENERATOR * t + ProjectivePoint::from(p);
    if bool::from(q.is_identity()) {
        return None;
    }
    Some(q.to_affine().x().into())
}

/// `covenants.w_spk(kh)` = 0x5120 ‖ TAPTWEAK(DATATWEAK(N_W, kh), W_ROOT).
pub fn w_spk(kh: &[u8]) -> R<Vec<u8>> {
    let k = tweak_add(&N_W, &sha(&[&N_W, kh])).ok_or(BatchRejected("datatweak"))?;
    let q = tweak_add(&k, &tagged(b"TapTweak", &[&k, &W_ROOT])).ok_or(BatchRejected("taptweak"))?;
    let mut spk = vec![0x51, 0x20];
    spk.extend_from_slice(&q);
    Ok(spk)
}

// ---------------------------------------------------------------------------------------------
// Account sum tree (SPEC §7.1)

fn u32b(n: u32) -> [u8; 4] {
    n.to_le_bytes()
}

fn u64b(n: u64) -> [u8; 8] {
    n.to_le_bytes()
}

pub fn leaf_hash(pk: &[u8; 32], bal: u64, nonce: u32) -> [u8; 32] {
    sha(&[&[0], pk, &u64b(bal), &u32b(nonce)])
}

pub fn node_hash(l: &[u8; 32], r: &[u8; 32], sl: u64, sr: u64) -> [u8; 32] {
    sha(&[&[1], l, r, &u64b(sl), &u64b(sr)])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Leaf {
    pub pk: [u8; 32],
    pub bal: u64,
    pub nonce: u32,
}

type Node = ([u8; 32], u64);

#[derive(Clone)]
pub struct AccountTree {
    d: u32,
    empty: Vec<Node>,
    nodes: Vec<BTreeMap<u64, Node>>,
    pub leaves: BTreeMap<u32, Leaf>,
    by_pk: BTreeMap<[u8; 32], u32>,
}

impl AccountTree {
    pub fn new(d: u32) -> R<Self> {
        ensure(d <= 32, "depth")?;
        let mut empty = vec![(leaf_hash(&[0; 32], 0, 0), 0)];
        for _ in 0..d {
            let (h, _) = *empty.last().unwrap();
            empty.push((node_hash(&h, &h, 0, 0), 0));
        }
        Ok(AccountTree { d, empty, nodes: vec![BTreeMap::new(); d as usize + 1], leaves: BTreeMap::new(), by_pk: BTreeMap::new() })
    }

    /// The tree before the batch. The root binds only in-range leaves, so indices must be < 2^D
    /// (a leaf beyond would count in `total` but not in the root). Strictly ascending indices and
    /// distinct keys make the leaf set, and with it `by_pk`, a function of the input; Python's
    /// trees satisfy both because every account is created by `credit`.
    pub fn from_leaves(d: u32, leaves: &[(u32, Leaf)]) -> R<Self> {
        let mut t = AccountTree::new(d)?;
        let mut last: Option<u32> = None;
        for (i, l) in leaves {
            ensure(last.map_or(true, |p| *i > p), "leaf indices not ascending")?;
            ensure((*i as u64) < (1u64 << d), "leaf index beyond depth")?;
            ensure(!t.by_pk.contains_key(&l.pk), "duplicate account key")?;
            t.set(*i, l.pk, l.bal, l.nonce)?;
            last = Some(*i);
        }
        Ok(t)
    }

    fn get(&self, lvl: usize, i: u64) -> Node {
        *self.nodes[lvl].get(&i).unwrap_or(&self.empty[lvl])
    }

    pub fn set(&mut self, idx: u32, pk: [u8; 32], bal: u64, nonce: u32) -> R<()> {
        ensure((idx as u64) < (1u64 << self.d), "leaf index beyond depth")?;
        self.leaves.insert(idx, Leaf { pk, bal, nonce });
        self.by_pk.entry(pk).or_insert(idx);
        let mut cur: Node = (leaf_hash(&pk, bal, nonce), bal);
        let mut i = idx as u64;
        self.nodes[0].insert(i, cur);
        for lvl in 0..self.d as usize {
            let sib = self.get(lvl, i ^ 1);
            let (l, r) = if i % 2 == 0 { (cur, sib) } else { (sib, cur) };
            let s = l.1.checked_add(r.1).ok_or(BatchRejected("sum overflow"))?;
            cur = (node_hash(&l.0, &r.0, l.1, r.1), s);
            i /= 2;
            self.nodes[lvl + 1].insert(i, cur);
        }
        Ok(())
    }

    pub fn root(&self) -> Node {
        self.get(self.d as usize, 0)
    }

    fn free_index(&self) -> R<u32> {
        let mut i: u64 = 0;
        while self.leaves.contains_key(&(i as u32)) {
            i += 1;
        }
        ensure(i < (1u64 << self.d), "tree full")?;
        Ok(i as u32)
    }

    pub fn total(&self) -> R<u64> {
        self.leaves.values().try_fold(0u64, |a, l| a.checked_add(l.bal)).ok_or(BatchRejected("total overflow"))
    }

    fn leaf(&self, idx: u32) -> R<Leaf> {
        self.leaves.get(&idx).copied().ok_or(BatchRejected("unknown account"))
    }
}

fn credit(t: &mut AccountTree, pk: [u8; 32], amount: u64) -> R<()> {
    match t.by_pk.get(&pk).copied().filter(|i| t.leaves.contains_key(i)) {
        Some(i) => {
            let l = t.leaf(i)?;
            t.set(i, l.pk, l.bal.checked_add(amount).ok_or(BatchRejected("balance overflow"))?, l.nonce)
        }
        None => {
            let i = t.free_index()?;
            t.set(i, pk, amount, 0)
        }
    }
}

/// Dust floor (review 2b M-1): a debit leaving 0 < rest < DUST takes the whole balance.
fn sweep(bal: u64, amount: u64) -> u64 {
    let rest = bal - amount;
    if 0 < rest && rest < DUST {
        bal
    } else {
        amount
    }
}

pub fn standard_dest(spk: &[u8]) -> bool {
    (spk.len() == 22 && spk[..2] == [0x00, 0x14]) || (spk.len() == 34 && (spk[..2] == [0x00, 0x20] || spk[..2] == [0x51, 0x20]))
}

// ---------------------------------------------------------------------------------------------
// L2 messages

pub fn transfer_msg(bid: &[u8; 32], frm: u32, to_pk: &[u8; 32], amount: u64, nonce: u32) -> [u8; 32] {
    sha(&[b"gsr-bridge/v1/transfer", bid, &u32b(frm), to_pk, &u64b(amount), &u32b(nonce)])
}

pub fn withdraw_msg(bid: &[u8; 32], frm: u32, amount: u64, dest: &[u8], nonce: u32) -> R<[u8; 32]> {
    ensure(dest.len() <= 255, "destination too long")?;
    Ok(sha(&[b"gsr-bridge/v1/withdraw", bid, &u32b(frm), &u64b(amount), &[dest.len() as u8], dest, &u32b(nonce)]))
}

// ---------------------------------------------------------------------------------------------
// Withdrawal tree (SPEC §6)

struct WithdrawalNode {
    outs: Vec<(u64, Vec<u8>)>,
    children: Vec<Option<WithdrawalNode>>,
}

fn collate(outs: &[(u64, Vec<u8>)]) -> R<Vec<u8>> {
    let mut b = Vec::new();
    for (a, spk) in outs {
        ensure(spk.len() < 0xfd, "long scriptPubKey")?;
        b.extend_from_slice(&u64b(*a));
        b.push(spk.len() as u8);
        b.extend_from_slice(spk);
    }
    Ok(b)
}

impl WithdrawalNode {
    fn kh(&self) -> R<Vec<u8>> {
        let mut k = vec![self.outs.len() as u8];
        k.extend_from_slice(&sha(&[&collate(&self.outs)?]));
        Ok(k)
    }

    fn total(&self) -> R<u64> {
        self.outs.iter().try_fold(0u64, |s, (a, _)| s.checked_add(*a)).ok_or(BatchRejected("withdrawal overflow"))
    }
}

fn build_wtree(wds: Vec<(u64, Vec<u8>)>) -> R<WithdrawalNode> {
    let mut level: Vec<(u64, Vec<u8>, Option<WithdrawalNode>)> = wds.into_iter().map(|(a, s)| (a, s, None)).collect();
    loop {
        if level.len() <= FANOUT {
            let (outs, children) = level.into_iter().map(|(a, s, c)| ((a, s), c)).unzip();
            return Ok(WithdrawalNode { outs, children });
        }
        let mut nxt = Vec::new();
        let mut it = level.into_iter().peekable();
        while it.peek().is_some() {
            let chunk: Vec<_> = it.by_ref().take(FANOUT).collect();
            let (outs, children) = chunk.into_iter().map(|(a, s, c)| ((a, s), c)).unzip();
            let n = WithdrawalNode { outs, children };
            let spk = w_spk(&n.kh()?)?;
            nxt.push((n.total()?, spk, Some(n)));
        }
        level = nxt;
    }
}

fn wtree_layout(root: &WithdrawalNode) -> Vec<u8> {
    let mut out = Vec::new();
    let mut q = std::collections::VecDeque::from([root]);
    while let Some(n) = q.pop_front() {
        out.push(n.outs.len() as u8);
        for (a, s) in &n.outs {
            out.extend_from_slice(&u64b(*a));
            out.push(s.len() as u8);
            out.extend_from_slice(s);
        }
        q.extend(n.children.iter().flatten());
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Program

pub struct Deposit {
    pub outpoint: [u8; 36],
    pub amount: u64,
    pub dep: Vec<u8>,
}

pub struct Request {
    pub outpoint: [u8; 36],
    pub bond: u64,
    pub req: Vec<u8>,
}

pub struct Transfer {
    pub frm: u32,
    pub to_pk: [u8; 32],
    pub amount: u64,
    pub nonce: u32,
    pub sig: [u8; 64],
}

pub struct Withdrawal {
    pub frm: u32,
    pub amount: u64,
    pub dest: Vec<u8>,
    pub nonce: u32,
    pub sig: [u8; 64],
}

/// One bridge's batch: `run_program(bid, tree, old_value, seq, batch)`.
pub struct BridgeBatch {
    pub bid: [u8; 32],
    pub depth: u32,
    pub old_value: u64,
    pub seq: u32,
    pub leaves: Vec<(u32, Leaf)>,
    pub deposits: Vec<Deposit>,
    pub transfers: Vec<Transfer>,
    pub withdrawals: Vec<Withdrawal>,
    pub requests: Vec<Request>,
    pub beneficiary: [u8; 32],
}

pub struct Transition {
    pub t_rest: Vec<u8>,
    pub th: [u8; 32],
    /// pi = H(bridge_id ‖ th) = H(c) with c = bridge_id ‖ th (SPEC §4.6, §5.1)
    pub pi: [u8; 32],
    pub honoured: Vec<bool>,
    /// The DA blob (SPEC §8): changed leaves, then the withdrawal-tree layout. Its hash is in t_rest.
    pub da: Vec<u8>,
}

pub fn run_program(b: &BridgeBatch) -> R<Transition> {
    let bid = &b.bid;
    let mut t = AccountTree::from_leaves(b.depth, &b.leaves)?;
    ensure(t.total()? == b.old_value, "old value mismatch")?;
    let old_root = t.root().0;
    let before = t.leaves.clone();
    let mut wds: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut dep_recs = Vec::new();
    let mut dsum: u64 = 0;
    for d in &b.deposits {
        ensure(d.dep.len() == DEP_LEN, "deposit length")?;
        ensure(&d.dep[0..32] == bid, "deposit for another bridge")?;
        credit(&mut t, d.dep[32..64].try_into().unwrap(), d.amount)?;
        dep_recs.extend_from_slice(&d.outpoint);
        dep_recs.extend_from_slice(&u64b(d.amount));
        dep_recs.extend_from_slice(&d.dep);
        dsum = dsum.checked_add(d.amount).ok_or(BatchRejected("deposit overflow"))?;
    }
    for x in &b.transfers {
        let l = t.leaf(x.frm)?;
        ensure(
            x.nonce == l.nonce && l.bal >= x.amount && verify_schnorr(&l.pk, &x.sig, &transfer_msg(bid, x.frm, &x.to_pk, x.amount, x.nonce)),
            "bad transfer",
        )?;
        t.set(x.frm, l.pk, l.bal - x.amount, l.nonce.checked_add(1).ok_or(BatchRejected("nonce overflow"))?)?;
        credit(&mut t, x.to_pk, x.amount)?;
    }
    for w in &b.withdrawals {
        let l = t.leaf(w.frm)?;
        let ok = w.nonce == l.nonce && l.bal >= w.amount;
        ensure(ok && verify_schnorr(&l.pk, &w.sig, &withdraw_msg(bid, w.frm, w.amount, &w.dest, w.nonce)?), "bad withdrawal")?;
        ensure(w.amount >= DUST && standard_dest(&w.dest), "non-standard withdrawal")?;
        let amount = sweep(l.bal, w.amount);
        t.set(w.frm, l.pk, l.bal - amount, l.nonce.checked_add(1).ok_or(BatchRejected("nonce overflow"))?)?;
        wds.push((amount, w.dest.clone()));
    }
    let mut req_recs = Vec::new();
    let mut rsum: u64 = 0;
    let mut honoured = Vec::new();
    for q in &b.requests {
        let r = &q.req;
        ensure(r.len() == REQ_LEN, "request length")?;
        let pk: [u8; 32] = r[32..64].try_into().unwrap();
        let amount = u64::from_le_bytes(r[64..72].try_into().unwrap());
        let nonce = u32::from_le_bytes(r[72..76].try_into().unwrap());
        let dl = r[76] as usize;
        let dest = &r[77..77 + dl.min(98)]; // Python slices req[77:77+dl]; dl > 34 is refused below anyway
        let sig: [u8; 64] = r[111..175].try_into().unwrap();
        let mut ok = &r[0..32] == bid
            && dl <= 34
            && standard_dest(dest)
            && amount >= DUST
            && verify_schnorr(&pk, &sig, &sha(&[b"gsr-bridge/v1/request", &r[..111]]));
        let mut target = None;
        match t.by_pk.get(&pk).copied().filter(|i| t.leaves.contains_key(i)) {
            Some(i) if ok => {
                let l = t.leaf(i)?;
                ok = nonce == l.nonce && l.bal >= amount;
                target = Some((i, l));
            }
            _ => ok = false,
        }
        if ok {
            let (i, l) = target.unwrap();
            let amount = sweep(l.bal, amount);
            t.set(i, l.pk, l.bal - amount, l.nonce.checked_add(1).ok_or(BatchRejected("nonce overflow"))?)?;
            wds.push((amount, dest.to_vec()));
        }
        honoured.push(ok);
        req_recs.extend_from_slice(&q.outpoint);
        req_recs.extend_from_slice(&u64b(q.bond));
        req_recs.extend_from_slice(r);
        rsum = rsum.checked_add(q.bond).ok_or(BatchRejected("bond overflow"))?;
    }
    if rsum != 0 {
        credit(&mut t, b.beneficiary, rsum)?;
    }
    let wd_total = wds.iter().try_fold(0u64, |s, (a, _)| s.checked_add(*a)).ok_or(BatchRejected("withdrawal overflow"))?;
    let wtree = if wds.is_empty() { None } else { Some(build_wtree(wds)?) };
    let wd_kh = match &wtree {
        Some(w) => w.kh()?,
        None => vec![0; 33],
    };
    let new_value = (b.old_value as i128) + (dsum as i128) + (rsum as i128) - (wd_total as i128);
    ensure((0..=u64::MAX as i128).contains(&new_value), "value out of range")?;
    let new_value = new_value as u64;
    ensure(t.total()? == new_value, "value mismatch")?;
    let changed: Vec<u32> = t.leaves.iter().filter(|(i, l)| before.get(i) != Some(l)).map(|(i, _)| *i).collect();
    ensure(!changed.iter().any(|i| (1..DUST).contains(&t.leaves[i].bal)), "dust balance")?;
    let mut da = u32b(changed.len() as u32).to_vec();
    for i in &changed {
        let l = &t.leaves[i];
        da.extend_from_slice(&u32b(*i));
        da.extend_from_slice(&l.pk);
        da.extend_from_slice(&u64b(l.bal));
        da.extend_from_slice(&u32b(l.nonce));
    }
    if let Some(w) = &wtree {
        da.extend_from_slice(&wtree_layout(w));
    }
    let mut t_rest = Vec::with_capacity(32 * 6 + 33 + 28);
    for p in [
        &old_root[..],
        &t.root().0,
        &u64b(b.old_value),
        &u64b(new_value),
        &u32b(b.seq),
        &sha(&[&dep_recs]),
        &sha(&[&req_recs]),
        &wd_kh,
        &u64b(wd_total),
        &sha(&[&da]),
        &b.beneficiary,
    ] {
        t_rest.extend_from_slice(p);
    }
    let th = sha(&[&t_rest]);
    Ok(Transition { pi: sha(&[bid, &th]), th, t_rest, honoured, da })
}

// ---------------------------------------------------------------------------------------------
// Input encoding (written by `bridge/zkproof/difftest.py::encode`), all integers little-endian:
//   u32 m, then m times:
//   bid[32] u8 D u64 old_value u32 seq
//   u32 n, n × (u32 idx, pk[32], u64 bal, u32 nonce)            leaves, ascending idx
//   u32 n, n × (outpoint[36], u64 amount, u32 len, dep[len])     deposits
//   u32 n, n × (u32 frm, to_pk[32], u64 amount, u32 nonce, sig[64])
//   u32 n, n × (u32 frm, u64 amount, u32 len, dest[len], u32 nonce, sig[64])
//   u32 n, n × (outpoint[36], u64 bond, u32 len, req[len])       requests
//   beneficiary[32]
// and nothing after the last batch.

struct Cur<'a>(&'a [u8]);

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> R<&'a [u8]> {
        ensure(self.0.len() >= n, "truncated input")?;
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn arr<const N: usize>(&mut self) -> R<[u8; N]> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    fn u8(&mut self) -> R<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> R<u32> {
        Ok(u32::from_le_bytes(self.arr()?))
    }
    fn u64(&mut self) -> R<u64> {
        Ok(u64::from_le_bytes(self.arr()?))
    }
    fn bytes(&mut self) -> R<Vec<u8>> {
        let n = self.u32()? as usize;
        Ok(self.take(n)?.to_vec())
    }
    fn list<T>(&mut self, f: impl Fn(&mut Self) -> R<T>) -> R<Vec<T>> {
        let n = self.u32()?;
        (0..n).map(|_| f(self)).collect()
    }
}

pub fn parse(input: &[u8]) -> R<Vec<BridgeBatch>> {
    let mut c = Cur(input);
    let batches = c.list(|c| {
        Ok(BridgeBatch {
            bid: c.arr()?,
            depth: c.u8()? as u32,
            old_value: c.u64()?,
            seq: c.u32()?,
            leaves: c.list(|c| Ok((c.u32()?, Leaf { pk: c.arr()?, bal: c.u64()?, nonce: c.u32()? })))?,
            deposits: c.list(|c| Ok(Deposit { outpoint: c.arr()?, amount: c.u64()?, dep: c.bytes()? }))?,
            transfers: c.list(|c| {
                Ok(Transfer { frm: c.u32()?, to_pk: c.arr()?, amount: c.u64()?, nonce: c.u32()?, sig: c.arr()? })
            })?,
            withdrawals: c.list(|c| {
                Ok(Withdrawal { frm: c.u32()?, amount: c.u64()?, dest: c.bytes()?, nonce: c.u32()?, sig: c.arr()? })
            })?,
            requests: c.list(|c| Ok(Request { outpoint: c.arr()?, bond: c.u64()?, req: c.bytes()? }))?,
            beneficiary: c.arr()?,
        })
    })?;
    ensure(c.0.is_empty(), "trailing input")?;
    ensure(!batches.is_empty(), "no batch")?;
    Ok(batches)
}

/// The journal: pi_1 ‖ … ‖ pi_m. Its SHA-256 is V's PI = H(H(c_1) ‖ … ‖ H(c_m)), which is exactly the
/// journal digest inside RISC Zero's ReceiptClaim, so V derives the claim from PI with no extra hashing.
pub fn journal(input: &[u8]) -> R<Vec<u8>> {
    let mut j = Vec::new();
    for b in parse(input)? {
        j.extend_from_slice(&run_program(&b)?.pi);
    }
    Ok(j)
}
