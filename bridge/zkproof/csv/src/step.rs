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
use crate::*;

/// `id ↦ c` in a root's nullifier tree: the leaf, its index and its path.
pub struct Fin {
    pub loc: u32,
    pub leaf: IdxLeaf,
    pub path: Vec<H>,
}

/// r_init is in the history of the working root: it is the root itself (None), or leaf k of its log.
pub type Pre = Option<(u32, Vec<H>)>;

pub struct TxBody {
    pub mode: u8,
    pub nk_in: H,
    pub in_label: H,
    pub fee: u64,
    pub coins: Vec<(H, u64)>,
    pub rand: H,
}

pub struct Noop {
    /// the state S' being spent, from transaction t
    pub e1: Essence,
    pub p1: Partial,
    pub out1: Vec<H>,
    /// t's transaction (with S' as its new state) and the root it worked against
    pub t: TxBody,
    pub r_t: Root,
    /// when r_t is older than the working root: the working root's log leaf at r_t's epoch, and its path
    pub distinct: Option<(H, Vec<H>)>,
    /// t's nullifier, published in this history
    pub fin_t: Fin,
    /// the state t spent (none if t created the account), and its finalization in this history
    pub s0: Option<(Essence, Partial, Fin, Pre)>,
}

pub enum Base {
    New { a: H },
    State { e: Essence, p: Partial, out: Vec<H>, fin: Fin, pre: Pre },
    Noop(Box<Noop>),
}

pub enum In {
    Coin { amount: u64, idx: u16, p: Partial, rand: H, out: Vec<H>, fin: Fin, pre: Pre, low: u32 },
    Fee { amount: u64, p: Partial, rand: H, out: Vec<H>, fin: Fin, pre: Pre, low: u32 },
    Mint { outpoint: [u8; 36], amount: u64, rand: H, m: u32, path: Vec<H>, low: u32 },
}

pub struct StepIn {
    pub id: H,
    pub r: Root,
    pub base: Base,
    pub spent_leaves: Vec<(u32, Option<IdxLeaf>)>,
    pub spent_sibs: Vec<(u8, u32, H)>,
    pub ins: Vec<In>,
    pub nk_new: H,
    pub coins: Vec<(H, u64)>,
    pub fee: u64,
    pub rand: H,
}

pub struct StepOut {
    pub journal: H,
    pub out_root: H,
    pub slots: [H; 1 << OUT_DEPTH],
    pub essence: Essence,
    pub partial: Partial,
}

/// Checks `id ↦ H(tx_hash)` in r's nullifier tree and r_init in r's history; returns the leaf (its f is a fee coin's
/// address, its index the coin's position).
pub fn finalized(r: &Root, rh: &H, p: &Partial, fin: &Fin, pre: Option<&Pre>) -> R<IdxLeaf> {
    let l = &fin.leaf;
    ensure(fin.path.len() == DEPTH as usize && fin.loc < r.nf_count, "nullifier path")?;
    ensure(fold(&idx_hash(&Some(*l)), fin.loc as u64, &fin.path) == r.nf_root, "nullifier not in the root")?;
    ensure(l.key == pad(&p.id) && l.c == tx_commitment(&p.tx_hash), "nullifier of another transaction")?;
    match pre {
        None => {}
        Some(None) => ensure(p.r_init == *rh, "root not in the history")?,
        Some(Some((k, path))) => {
            ensure(path.len() == DEPTH as usize, "log path")?;
            prefix(&p.r_init, r, rh, *k, path)?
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

pub fn run_step(s: &StepIn, v: &mut impl Verify) -> R<StepOut> {
    let r = &s.r;
    let rh = r.hash();
    let mut outs = Outs { id: s.id, seen: Vec::new(), v };
    let empty_spent = (empty_idx_root(), 1u32);
    // (account, balance, spent set, the key this transaction spends with, the label it spends, mode)
    let (a, bal0, (spent_root, spent_count), nk_in, in_label, mode) = match &s.base {
        Base::New { a } => (*a, 0, empty_spent, *a, ZERO, MODE_NEW),
        Base::State { e, p, out, fin, pre } => {
            let label = state_label(e, p);
            outs.check(&label, 0, out)?;
            finalized(r, &rh, p, fin, Some(pre))?;
            (e.a, e.bal, (e.spent_root, e.spent_count), e.nk, label, MODE_STATE)
        }
        Base::Noop(n) => {
            let label = state_label(&n.e1, &n.p1);
            outs.check(&label, 0, &n.out1)?;
            // t is S's transaction, and t was not itself a no-op (one level: see docs/notes/shielded-csv.md)
            let t = &n.t;
            let th = tx_hash(&n.p1.r_init, t.mode, &t.nk_in, &t.in_label, &n.e1, t.fee, &t.coins, &t.rand);
            ensure(th == n.p1.tx_hash && id16(&t.nk_in) == n.p1.id && t.mode != MODE_NOOP, "not the state's transaction")?;
            // DistinctElement: t's root is not in this history...
            ensure(n.r_t.hash() == n.p1.r_init, "t's root")?;
            if n.r_t.epoch == r.epoch {
                ensure(n.p1.r_init != rh, "t's root is in the history")?;
            } else {
                ensure(n.r_t.epoch < r.epoch, "t's root is newer")?;
                let (leaf, path) = n.distinct.as_ref().ok_or(BatchRejected("no distinct proof"))?;
                ensure(path.len() == DEPTH as usize, "log path")?;
                ensure(fold(leaf, n.r_t.epoch as u64, path) == r.log_root, "log leaf not in the root")?;
                ensure(*leaf != n.p1.r_init, "t's root is in the history")?;
            }
            // ...but its nullifier is, so S0 cannot be spent again directly
            finalized(r, &rh, &n.p1, &n.fin_t, None)?;
            let base = match (&n.s0, t.mode) {
                (None, MODE_NEW) => {
                    ensure(t.in_label == ZERO && t.nk_in == n.e1.a, "t's account")?;
                    (n.e1.a, 0, empty_spent)
                }
                (Some((e0, p0, fin0, pre0)), MODE_STATE) => {
                    ensure(state_label(e0, p0) == t.in_label && e0.a == n.e1.a, "t's input")?;
                    finalized(r, &rh, p0, fin0, Some(pre0))?;
                    (e0.a, e0.bal, (e0.spent_root, e0.spent_count))
                }
                _ => return Err(BatchRejected("t's input")),
            };
            (base.0, base.1, base.2, n.e1.nk, label, MODE_NOOP)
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
                finalized(r, &rh, p, fin, Some(pre))?;
                (*amount, coin_key(1, fin.loc, *idx), *low)
            }
            In::Fee { amount, p, rand, out, fin, pre, low } => {
                outs.check(&fee_label(*amount, p), 1, out)?;
                let l = finalized(r, &rh, p, fin, Some(pre))?;
                ensure(l.f == address(&a, rand), "fee for another account")?;
                (*amount, coin_key(1, fin.loc, FEE_IDX), *low)
            }
            In::Mint { outpoint, amount, rand, m, path, low } => {
                ensure(path.len() == DEPTH as usize && *m < r.mint_count, "mint path")?;
                let leaf = mint_leaf(outpoint, *amount, &address(&a, rand));
                ensure(fold(&leaf, *m as u64, path) == r.mint_root, "mint not in the root")?;
                (*amount, coin_key(2, *m, 0), *low)
            }
        };
        spent.insert(key, ZERO, ZERO, low)?;
        total = total.checked_add(amount).ok_or(BatchRejected("input overflow"))?;
    }
    ensure(s.coins.len() <= MAX_COINS, "too many coins")?;
    ensure(s.nk_new != nk_in, "nullifier key reused")?;
    let mut paid = s.fee;
    for (_, v) in &s.coins {
        ensure((1..=MAX_MONEY).contains(v), "coin amount")?;
        paid = paid.checked_add(*v).ok_or(BatchRejected("output overflow"))?;
    }
    ensure(paid <= total, "outputs exceed inputs")?;
    let essence = Essence { a, bal: total - paid, nk: s.nk_new, spent_root: spent.root(), spent_count: spent.count };
    let th = tx_hash(&rh, mode, &nk_in, &in_label, &essence, s.fee, &s.coins, &s.rand);
    let partial = Partial { tx_hash: th, id: id16(&nk_in), r_init: rh };
    let mut slots = [ZERO; 1 << OUT_DEPTH];
    slots[0] = state_label(&essence, &partial);
    if s.fee > 0 {
        slots[1] = fee_label(s.fee, &partial);
    }
    for (k, (addr, v)) in s.coins.iter().enumerate() {
        slots[2 + k] = coin_label(addr, *v, k as u16, &partial);
    }
    let root = out_root(&slots);
    Ok(StepOut { journal: journal(&s.id, &root), out_root: root, slots, essence, partial })
}

// ---------------------------------------------------------------------------------------------
// Input encoding (bridge/shielded.py `step_input`), all integers little-endian:
//   id[32] root  u8 mode  base  spent: idx_leaves sibs  u32 n, n × input  nk_new[32]  u32 n, n × (addr[32] u64)
//   u64 fee  rand[32]
// root: the Root fields in order; essence: a[32] u64 bal nk[32] spent_root[32] u32 spent_count; partial:
// tx_hash[32] id[16] r_init[32]; fin: u32 loc, the leaf (key next u32 next_idx c f), 32 × H; pre: u8 0 (r_init
// is the root) | u8 1, u32 k, 32 × H. Inputs: u8 1 coin | 2 fee | 3 mint, then their fields as `In` lists them.
// The base: mode 0: a[32]; mode 1: essence partial 4 × H fin pre; mode 2: essence partial 4 × H, t's body (u8
// mode, nk_in, in_label, u64 fee, coins, rand), t's root, u8 0 | u8 1 leaf 32 × H, fin, u8 0 | u8 1 essence partial
// fin pre.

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
    Ok(Fin { loc: c.u32()?, leaf: idx_leaf(c)?, path: c.path(DEPTH as usize)? })
}

fn pre(c: &mut Cur) -> R<Pre> {
    Ok(match c.u8()? {
        0 => None,
        1 => Some((c.u32()?, c.path(DEPTH as usize)?)),
        _ => return Err(BatchRejected("prefix flag")),
    })
}

fn coins(c: &mut Cur) -> R<Vec<(H, u64)>> {
    c.list(|c| Ok((c.arr()?, c.u64()?)))
}

pub fn parse_step(input: &[u8]) -> R<StepIn> {
    let c = &mut Cur(input);
    let id = c.arr()?;
    let r = Root::read(c)?;
    let base = match c.u8()? {
        MODE_NEW => Base::New { a: c.arr()? },
        MODE_STATE => Base::State { e: essence(c)?, p: partial(c)?, out: c.path(OUT_DEPTH)?, fin: fin(c)?, pre: pre(c)? },
        MODE_NOOP => {
            let (e1, p1, out1) = (essence(c)?, partial(c)?, c.path(OUT_DEPTH)?);
            let t = TxBody { mode: c.u8()?, nk_in: c.arr()?, in_label: c.arr()?, fee: c.u64()?, coins: coins(c)?, rand: c.arr()? };
            let r_t = Root::read(c)?;
            let distinct = match c.u8()? {
                0 => None,
                _ => Some((c.arr()?, c.path(DEPTH as usize)?)),
            };
            let fin_t = fin(c)?;
            let s0 = match c.u8()? {
                0 => None,
                _ => Some((essence(c)?, partial(c)?, fin(c)?, pre(c)?)),
            };
            Base::Noop(Box::new(Noop { e1, p1, out1, t, r_t, distinct, fin_t, s0 }))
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
            3 => In::Mint {
                outpoint: c.arr()?,
                amount: c.u64()?,
                rand: c.arr()?,
                m: c.u32()?,
                path: c.path(DEPTH as usize)?,
                low: c.u32()?,
            },
            _ => return Err(BatchRejected("input kind")),
        })
    })?;
    let s = StepIn { id, r, base, spent_leaves, spent_sibs, ins, nk_new: c.arr()?, coins: coins(c)?, fee: c.u64()?, rand: c.arr()? };
    c.end()?;
    Ok(s)
}
