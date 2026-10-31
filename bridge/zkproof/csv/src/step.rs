//! The client step: the compliance predicate of one transaction of one account (the paper's payment_init, with the
//! finalize of each input done here, lazily, and the conditional NAV's no-op). Every input is a label of an earlier
//! step, verified with one `env::verify` per distinct output root, or a mint record of the bridge. The step commits
//! journal = H(id ‖ out_root) under its own image id; verifiers check that id is STEP_ID, so by induction every
//! earlier step ran this program.
//!
//! A step works against one root r of the bridge (its own claim; nothing here shows it is the bridge's) and checks
//! each input against it: the input's nullifier `id ↦ H(tx_hash)` is in r's nullifier tree and the input's r_init is
//! in r's history. Its outputs carry r as their r_init, so whoever consumes them checks r against its own root in
//! turn, and a step against a root that is not in the bridge's history makes outputs nobody accepts.
//!
//! The leaves a step reads from r (nullifier leaves, log leaves, mint leaves) are checked at the end against one
//! multi-proof per tree, so inputs that share a root or sit near each other in a tree share their path.
use std::collections::BTreeMap;

use crate::*;

/// `id ↦ c` in a root's nullifier tree: the leaf and its index (its path is in the nullifier multi-proof).
pub struct Fin {
    pub loc: u32,
    pub leaf: IdxLeaf,
}

/// r_init is in the history of the working root: it is the root itself (None), or leaf k of its log (in the log
/// multi-proof).
pub type Pre = Option<u32>;

pub struct TxBody {
    pub mode: u8,
    pub nk_in: H,
    pub in_label: H,
    pub fee: u64,
    pub coins: Vec<Coin>,
    pub rand: H,
}

/// One void transaction t of a no-op's chain: the state t made (None for the first link, whose state is the one the
/// no-op spends), t, the root it worked against, the working root's log leaf at that root's epoch (None when it is
/// the working root's own epoch) and t's nullifier.
pub struct Link {
    pub state: Option<(Essence, Partial)>,
    pub t: TxBody,
    pub r_t: Root,
    pub distinct: Option<H>,
    pub fin_t: Fin,
}

/// The no-op: the state it spends (verified by its receipt), the chain of void transactions that leads back from it,
/// and the state the last of them spent (None if it created the account).
pub struct Noop {
    pub e: Essence,
    pub p: Partial,
    pub out: Vec<H>,
    pub links: Vec<Link>,
    pub base: Option<(Essence, Partial, Fin, Pre)>,
}

pub enum Base {
    New { a: H },
    State { e: Essence, p: Partial, out: Vec<H>, fin: Fin, pre: Pre },
    Noop(Box<Noop>),
}

pub enum In {
    Coin { amount: u64, idx: u16, p: Partial, rand: H, out: Vec<H>, fin: Fin, pre: Pre, low: u32 },
    Fee { amount: u64, p: Partial, rand: H, out: Vec<H>, fin: Fin, pre: Pre, low: u32 },
    Mint { outpoint: [u8; 36], amount: u64, rand: H, m: u32, low: u32 },
}

pub struct StepIn {
    pub id: H,
    pub r: Root,
    pub base: Base,
    pub spent_leaves: Vec<(u32, Option<IdxLeaf>)>,
    pub spent_sibs: Vec<(u8, u32, H)>,
    pub ins: Vec<In>,
    pub nk_new: H,
    pub coins: Vec<Coin>,
    pub fee: u64,
    pub rand: H,
    pub nf_sibs: Vec<(u8, u32, H)>,
    pub log_sibs: Vec<(u8, u32, H)>,
    pub mint_sibs: Vec<(u8, u32, H)>,
}

pub struct StepOut {
    pub journal: H,
    pub out_root: H,
    /// the labels (0^32 where a slot holds none)
    pub slots: [H; 1 << OUT_DEPTH],
    pub essence: Essence,
    pub partial: Partial,
}

/// The leaves a step reads from the working root's nullifier tree, log and mint tree, by index.
#[derive(Default)]
pub struct Reads {
    nf: BTreeMap<u32, H>,
    log: BTreeMap<u32, H>,
    mint: BTreeMap<u32, H>,
}

fn read(m: &mut BTreeMap<u32, H>, i: u32, h: H) -> R<()> {
    match m.insert(i, h) {
        Some(o) => ensure(o == h, "two leaves at one index"),
        None => Ok(()),
    }
}

/// The leaves read from one tree, against its root: one pass over the touched part (`PartialTree`).
fn multiproof(m: &BTreeMap<u32, H>, sibs: &[(u8, u32, H)], root: &H, why: &'static str) -> R<()> {
    if m.is_empty() {
        return Ok(());
    }
    let leaves: Vec<(u32, H)> = m.iter().map(|(i, h)| (*i, *h)).collect();
    ensure(PartialTree::from_witness(&leaves, sibs)?.root() == *root, why)
}

/// Checks `id ↦ H(tx_hash)` in r's nullifier tree and r_init in r's history (`pre` None: not checked); returns the
/// leaf (its f is a fee coin's address, its index the coin's position). The tree paths are checked at the end.
pub fn finalized(r: &Root, rh: &H, p: &Partial, fin: &Fin, pre: Option<&Pre>, rd: &mut Reads) -> R<IdxLeaf> {
    let l = &fin.leaf;
    ensure(fin.loc < r.nf_count, "nullifier path")?;
    ensure(l.key == pad(&p.id) && l.c == tx_commitment(&p.tx_hash), "nullifier of another transaction")?;
    read(&mut rd.nf, fin.loc, idx_hash(&Some(*l)))?;
    match pre {
        None => {}
        Some(_) if p.r_init == *rh => {}
        Some(None) => return Err(BatchRejected("root not in the history")),
        Some(Some(k)) => {
            ensure(*k < r.epoch, "root not in the history")?;
            read(&mut rd.log, *k, p.r_init)?
        }
    }
    Ok(*l)
}

/// One output root verified once, however many inputs it holds.
struct Outs<'a, V: Verify> {
    id: H,
    seen: Vec<H>,
    v: &'a mut V,
}

impl<V: Verify> Outs<'_, V> {
    fn check(&mut self, label: &H, slot: usize, path: &[H]) -> R<()> {
        ensure(path.len() == OUT_DEPTH, "output path")?;
        let root = fold(label, slot as u64, path);
        if !self.seen.contains(&root) {
            self.v.verify(&self.id, &journal(&self.id, &root));
            self.seen.push(root);
        }
        Ok(())
    }
}

/// The no-op's chain. The state n spends was made by a transaction t_k, which spent a state made by t_(k-1), and so
/// on back to a base B. Every t_i is void in this history (its root is not in it: DistinctElement) but published (its
/// nullifier is in it), so no state between B and the one n spends can be spent directly, and none of their outputs
/// is final. B is final, or the chain starts with the account's creation. Returns B's balance and spent set.
fn void_chain(r: &Root, rh: &H, n: &Noop, rd: &mut Reads) -> R<(u64, (H, u32))> {
    ensure(!n.links.is_empty(), "no transaction to void")?;
    let (mut e, mut p) = (n.e, n.p);
    for (j, l) in n.links.iter().enumerate() {
        if j > 0 {
            let (e2, p2) = l.state.ok_or(BatchRejected("link state"))?;
            ensure(state_label(&e2, &p2) == n.links[j - 1].t.in_label && e2.a == n.e.a, "not the state's input")?;
            (e, p) = (e2, p2);
        }
        let t = &l.t;
        let th = tx_hash(&p.r_init, t.mode, &t.nk_in, &t.in_label, &e, t.fee, &t.coins, &t.rand);
        ensure(th == p.tx_hash && id16(&t.nk_in) == p.id, "not the state's transaction")?;
        // DistinctElement: t's root is not in this history...
        ensure(l.r_t.hash() == p.r_init, "t's root")?;
        if l.r_t.epoch == r.epoch {
            ensure(p.r_init != *rh, "t's root is in the history")?;
        } else {
            ensure(l.r_t.epoch < r.epoch, "t's root is newer")?;
            let leaf = l.distinct.ok_or(BatchRejected("no distinct proof"))?;
            ensure(leaf != p.r_init, "t's root is in the history")?;
            read(&mut rd.log, l.r_t.epoch, leaf)?;
        }
        // ...but its nullifier is, so the state t spent cannot be spent again directly
        finalized(r, rh, &p, &l.fin_t, None, rd)?;
    }
    let t = &n.links[n.links.len() - 1].t;
    match (&n.base, t.mode) {
        (None, MODE_NEW) => {
            ensure(t.in_label == ZERO && t.nk_in == n.e.a, "t's account")?;
            Ok((0, (empty_idx_root(), 1)))
        }
        (Some((e0, p0, fin0, pre0)), MODE_STATE | MODE_NOOP) => {
            ensure(state_label(e0, p0) == t.in_label && e0.a == n.e.a, "t's input")?;
            finalized(r, rh, p0, fin0, Some(pre0), rd)?;
            Ok((e0.bal, (e0.spent_root, e0.spent_count)))
        }
        _ => Err(BatchRejected("t's input")),
    }
}

pub fn run_step(s: &StepIn, v: &mut impl Verify) -> R<StepOut> {
    let r = &s.r;
    let rh = r.hash();
    let mut outs = Outs { id: s.id, seen: Vec::new(), v };
    let mut rd = Reads::default();
    let empty_spent = (empty_idx_root(), 1u32);
    // (account, balance, spent set, the key this transaction spends with, the label it spends, mode)
    let (a, bal0, (spent_root, spent_count), nk_in, in_label, mode) = match &s.base {
        Base::New { a } => (*a, 0, empty_spent, *a, ZERO, MODE_NEW),
        Base::State { e, p, out, fin, pre } => {
            let label = state_label(e, p);
            outs.check(&label, 0, out)?;
            finalized(r, &rh, p, fin, Some(pre), &mut rd)?;
            (e.a, e.bal, (e.spent_root, e.spent_count), e.nk, label, MODE_STATE)
        }
        Base::Noop(n) => {
            let label = state_label(&n.e, &n.p);
            outs.check(&label, 0, &n.out)?;
            let (bal, spent) = void_chain(r, &rh, n, &mut rd)?;
            (n.e.a, bal, spent, n.e.nk, label, MODE_NOOP)
        }
    };
    let mut spent = IdxTree::from_witness(spent_count, &s.spent_leaves, &s.spent_sibs)?;
    ensure(spent.root() == spent_root, "spent set witness")?;
    let mut total = bal0;
    for i in &s.ins {
        let (amount, key, low) = match i {
            In::Coin { amount, idx, p, rand, out, fin, pre, low } => {
                ensure((*idx as usize) < MAX_COINS, "coin index")?;
                outs.check(&coin_label(&address(&a, rand), *amount, *idx, p), 2 + *idx as usize, out)?;
                finalized(r, &rh, p, fin, Some(pre), &mut rd)?;
                (*amount, coin_key(1, fin.loc, *idx), *low)
            }
            In::Fee { amount, p, rand, out, fin, pre, low } => {
                outs.check(&fee_label(*amount, p), 1, out)?;
                let l = finalized(r, &rh, p, fin, Some(pre), &mut rd)?;
                ensure(l.f == address(&a, rand), "fee for another account")?;
                (*amount, coin_key(1, fin.loc, FEE_IDX), *low)
            }
            In::Mint { outpoint, amount, rand, m, low } => {
                ensure(*m < r.mint_count, "mint path")?;
                read(&mut rd.mint, *m, mint_leaf(outpoint, *amount, &address(&a, rand)))?;
                (*amount, coin_key(2, *m, 0), *low)
            }
        };
        spent.insert(key, ZERO, ZERO, low)?;
        total = total.checked_add(amount).ok_or(BatchRejected("input overflow"))?;
    }
    multiproof(&rd.nf, &s.nf_sibs, &r.nf_root, "nullifier not in the root")?;
    multiproof(&rd.log, &s.log_sibs, &r.log_root, "root not in the history")?;
    multiproof(&rd.mint, &s.mint_sibs, &r.mint_root, "mint not in the root")?;
    ensure(s.coins.len() <= MAX_COINS, "too many coins")?;
    ensure(s.nk_new != nk_in, "nullifier key reused")?;
    let mut paid = s.fee;
    let mut used = 0u16;
    for (idx, _, v) in &s.coins {
        ensure((*idx as usize) < MAX_COINS && used & (1 << idx) == 0, "coin index")?;
        used |= 1 << idx;
        ensure((1..=MAX_MONEY).contains(v), "coin amount")?;
        paid = paid.checked_add(*v).ok_or(BatchRejected("output overflow"))?;
    }
    ensure(paid <= total, "outputs exceed inputs")?;
    let essence = Essence { a, bal: total - paid, nk: s.nk_new, spent_root: spent.root(), spent_count: spent.count };
    let th = tx_hash(&rh, mode, &nk_in, &in_label, &essence, s.fee, &s.coins, &s.rand);
    let partial = Partial { tx_hash: th, id: id16(&nk_in), r_init: rh };
    let mut slots = [ZERO; 1 << OUT_DEPTH];
    slots[0] = state_label(&essence, &partial);
    let mut used = 1u16;
    if s.fee > 0 {
        slots[1] = fee_label(s.fee, &partial);
        used |= 2;
    }
    for (idx, addr, v) in &s.coins {
        slots[2 + *idx as usize] = coin_label(addr, *v, *idx, &partial);
        used |= 1 << (2 + idx);
    }
    let root = out_root(&slots, used, &s.rand);
    Ok(StepOut { journal: journal(&s.id, &root), out_root: root, slots, essence, partial })
}

// ---------------------------------------------------------------------------------------------
// Input encoding (bridge/shielded.py `step_input`), all integers little-endian:
//   id[32] root  u8 mode  base  spent: idx_leaves sibs  u32 n, n × input  nk_new[32]  coins  u64 fee  rand[32]
//   nf_sibs log_sibs mint_sibs
// root: the Root fields in order; essence: a[32] u64 bal nk[32] spent_root[32] u32 spent_count; partial:
// tx_hash[32] id[16] r_init[32]; fin: u32 loc, the leaf (key next u32 next_idx c f); pre: u8 0 (r_init is the root)
// | u8 1, u32 k; coins: u32 n, n × (u16 idx, addr[32], u64 amount). Inputs: u8 1 coin | 2 fee | 3 mint, then their
// fields as `In` lists them. The base: mode 0: a[32]; mode 1: essence partial 4 × H fin pre; mode 2: essence partial
// 4 × H, u32 n links (each: essence partial, except the first; t's body: u8 mode, nk_in, in_label, u64 fee, coins,
// rand; t's root; u8 0 | u8 1 leaf; fin), then u8 0 | u8 1 essence partial fin pre (the base).

fn essence(c: &mut Cur) -> R<Essence> {
    Ok(Essence { a: c.arr()?, bal: c.u64()?, nk: c.arr()?, spent_root: c.arr()?, spent_count: c.u32()? })
}

fn partial(c: &mut Cur) -> R<Partial> {
    Ok(Partial { tx_hash: c.arr()?, id: c.arr()?, r_init: c.arr()? })
}

fn idx_leaf(c: &mut Cur) -> R<IdxLeaf> {
    Ok(IdxLeaf { key: c.arr()?, next: c.arr()?, next_idx: c.u32()?, c: c.arr()?, f: c.arr()? })
}

fn fin(c: &mut Cur) -> R<Fin> {
    Ok(Fin { loc: c.u32()?, leaf: idx_leaf(c)? })
}

fn pre(c: &mut Cur) -> R<Pre> {
    Ok(match c.u8()? {
        0 => None,
        1 => Some(c.u32()?),
        _ => return Err(BatchRejected("prefix flag")),
    })
}

fn coins(c: &mut Cur) -> R<Vec<Coin>> {
    c.list(|c| Ok((c.u16()?, c.arr()?, c.u64()?)))
}

fn link(c: &mut Cur, first: bool) -> R<Link> {
    let state = if first { None } else { Some((essence(c)?, partial(c)?)) };
    let t = TxBody { mode: c.u8()?, nk_in: c.arr()?, in_label: c.arr()?, fee: c.u64()?, coins: coins(c)?, rand: c.arr()? };
    let r_t = Root::read(c)?;
    let distinct = match c.u8()? {
        0 => None,
        1 => Some(c.arr()?),
        _ => return Err(BatchRejected("distinct flag")),
    };
    Ok(Link { state, t, r_t, distinct, fin_t: fin(c)? })
}

pub fn parse_step(input: &[u8]) -> R<StepIn> {
    let c = &mut Cur(input);
    let id = c.arr()?;
    let r = Root::read(c)?;
    let base = match c.u8()? {
        MODE_NEW => Base::New { a: c.arr()? },
        MODE_STATE => Base::State { e: essence(c)?, p: partial(c)?, out: c.path(OUT_DEPTH)?, fin: fin(c)?, pre: pre(c)? },
        MODE_NOOP => {
            let (e, p, out) = (essence(c)?, partial(c)?, c.path(OUT_DEPTH)?);
            let n = c.u32()?;
            ensure(n as usize <= c.0.len(), "list too long")?;
            let links = (0..n).map(|j| link(c, j == 0)).collect::<R<Vec<_>>>()?;
            let base = match c.u8()? {
                0 => None,
                1 => Some((essence(c)?, partial(c)?, fin(c)?, pre(c)?)),
                _ => return Err(BatchRejected("base flag")),
            };
            Base::Noop(Box::new(Noop { e, p, out, links, base }))
        }
        _ => return Err(BatchRejected("mode")),
    };
    let spent_leaves = c.idx_leaves()?;
    let spent_sibs = c.sibs()?;
    let ins = c.list(|c| {
        Ok(match c.u8()? {
            1 => In::Coin {
                amount: c.u64()?,
                idx: c.u16()?,
                p: partial(c)?,
                rand: c.arr()?,
                out: c.path(OUT_DEPTH)?,
                fin: fin(c)?,
                pre: pre(c)?,
                low: c.u32()?,
            },
            2 => In::Fee {
                amount: c.u64()?,
                p: partial(c)?,
                rand: c.arr()?,
                out: c.path(OUT_DEPTH)?,
                fin: fin(c)?,
                pre: pre(c)?,
                low: c.u32()?,
            },
            3 => In::Mint { outpoint: c.arr()?, amount: c.u64()?, rand: c.arr()?, m: c.u32()?, low: c.u32()? },
            _ => return Err(BatchRejected("input kind")),
        })
    })?;
    let (nk_new, coins, fee, rand) = (c.arr()?, coins(c)?, c.u64()?, c.arr()?);
    let s = StepIn {
        id,
        r,
        base,
        spent_leaves,
        spent_sibs,
        ins,
        nk_new,
        coins,
        fee,
        rand,
        nf_sibs: c.sibs()?,
        log_sibs: c.sibs()?,
        mint_sibs: c.sibs()?,
    };
    c.end()?;
    Ok(s)
}
