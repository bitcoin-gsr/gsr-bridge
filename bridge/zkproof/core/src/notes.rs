//! The notes module (branch `privacy`, docs/notes/notes-module.md): a shielded pool of notes as a side system of the
//! generic peg. The chain sees nullifiers and note commitments; the operator, who proves each batch, sees the
//! openings (v1: private to the chain, not to the operator). The state is an append-only commitment tree and an
//! indexed nullifier tree (Aztec style), both of depth 32, given as the part a batch touches, as Q12 does for
//! accounts. T_rest, pi, deposits, request records and payouts are the framework's (SPEC §4.6).
use std::collections::BTreeMap;
use std::sync::OnceLock;

use sha2::digest::generic_array::{typenum::U64, GenericArray};

use super::{
    collate, ensure, sha, standard_dest, u32b, u64b, varint, verify_schnorr, verify_schnorr_batch, BatchRejected, Cur,
    Lift, Transition, DEP_LEN, DUST, R,
};

pub const DEPTH: u32 = 32;
/// bid(32) ‖ pk(32) ‖ value u64 ‖ pos u32 ‖ dest_len u8 ‖ dest(34) ‖ sig(64) ‖ rho(32) ‖ nk(32): the framework's
/// request prefix (bid, pk, amount, dest at their offsets) with the note's opening appended.
pub const REQ_LEN: usize = 239;
type H = [u8; 32];
const ZERO: H = [0; 32];
/// Nullifiers are 16 bytes (zero-padded in the tree): blocking someone's note takes a 2^128 second preimage.
/// Commitments stay 32: a 16-byte one would bind a note's value only to a 2^64 collision search.
pub const NF_LEN: usize = 16;

/// A BIP 340-style tagged hash H(H(tag) ‖ H(tag) ‖ data). The state after H(tag) ‖ H(tag) (one block) is kept, and
/// the data and padding go to the compression function from one word-aligned buffer, in one accelerator call (the
/// zkVM's sha2 copies unaligned blocks to the heap): a tree node is two blocks and no allocation.
struct Tag(&'static [u8], OnceLock<[u32; 8]>);

#[repr(C, align(4))]
struct Blocks([u8; 192]);

const IV: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

fn compress(st: &mut [u32; 8], blocks: &[u8]) {
    // SAFETY: GenericArray<u8, U64> has the layout of [u8; 64]; blocks.len() is a multiple of 64
    let b = unsafe { std::slice::from_raw_parts(blocks.as_ptr() as *const GenericArray<u8, U64>, blocks.len() / 64) };
    sha2::compress256(st, b);
}

impl Tag {
    const fn new(t: &'static [u8]) -> Self {
        Tag(t, OnceLock::new())
    }

    fn hash(&self, parts: &[&[u8]]) -> H {
        let n: usize = parts.iter().map(|p| p.len()).sum();
        let k = (n + 9).div_ceil(64);
        if k > 3 {
            let t = sha(&[self.0]);
            let mut all: Vec<&[u8]> = vec![&t, &t];
            all.extend_from_slice(parts);
            return sha(&all);
        }
        let mut st = *self.1.get_or_init(|| {
            let t = sha(&[self.0]);
            let mut b = Blocks([0; 192]);
            b.0[..32].copy_from_slice(&t);
            b.0[32..64].copy_from_slice(&t);
            let mut st = IV;
            compress(&mut st, &b.0[..64]);
            st
        });
        let mut b = Blocks([0; 192]);
        let mut o = 0;
        for p in parts {
            b.0[o..o + p.len()].copy_from_slice(p);
            o += p.len();
        }
        b.0[n] = 0x80;
        b.0[64 * k - 8..64 * k].copy_from_slice(&(((64 + n) as u64) * 8).to_be_bytes());
        compress(&mut st, &b.0[..64 * k]);
        let mut out = [0u8; 32];
        for (c, w) in out.chunks_exact_mut(4).zip(st) {
            c.copy_from_slice(&w.to_be_bytes());
        }
        out
    }
}

static T_NK: Tag = Tag::new(b"gsr-bridge/v1/notes/nk");
static T_NOTE: Tag = Tag::new(b"gsr-bridge/v1/notes/note");
static T_NF: Tag = Tag::new(b"gsr-bridge/v1/notes/nullifier");
static T_NODE: Tag = Tag::new(b"gsr-bridge/v1/notes/node");
static T_NFLEAF: Tag = Tag::new(b"gsr-bridge/v1/notes/nullifier-leaf");
static T_STATE: Tag = Tag::new(b"gsr-bridge/v1/notes/state");
static T_SPEND: Tag = Tag::new(b"gsr-bridge/v1/notes/spend");
static T_REQ: Tag = Tag::new(b"gsr-bridge/v1/notes/request");
static EMPTY: OnceLock<Vec<H>> = OnceLock::new();

/// An address is (pk, nkc): the spend key and the commitment to the nullifier key nk.
pub fn nk_commit(nk: &H) -> H {
    T_NK.hash(&[nk])
}

pub fn commitment(bid: &H, value: u64, pk: &H, nkc: &H, rho: &H) -> H {
    T_NOTE.hash(&[bid, &u64b(value), pk, nkc, rho])
}

/// Only the holder of nk can compute it, so the sender of a note cannot tell when it is spent.
pub fn nullifier(nk: &H, cm: &H, pos: u32) -> H {
    let mut n = T_NF.hash(&[nk, cm, &u32b(pos)]);
    n[NF_LEN..].fill(0);
    n
}

pub fn state_root(cm_root: &H, cm_count: u32, nf_root: &H, nf_count: u32) -> H {
    T_STATE.hash(&[cm_root, &u32b(cm_count), nf_root, &u32b(nf_count)])
}

pub fn spend_msg(bid: &H, nfs: &[H], cms: &[H], wd: u64, dest: &[u8]) -> H {
    let mut parts: Vec<&[u8]> = vec![bid];
    parts.extend(nfs.iter().map(|n| &n[..NF_LEN]));
    parts.extend(cms.iter().map(|c| &c[..]));
    let (w, dl) = (u64b(wd), [dest.len() as u8]);
    parts.extend([&w[..], &dl[..], dest]);
    T_SPEND.hash(&parts)
}

fn node(l: &H, r: &H) -> H {
    T_NODE.hash(&[l, r])
}

/// The root of an empty subtree at each level, computed once.
fn empty() -> &'static [H] {
    EMPTY.get_or_init(|| {
        let mut e = vec![ZERO];
        for _ in 0..DEPTH {
            let x = *e.last().unwrap();
            e.push(node(&x, &x));
        }
        e
    })
}

/// A Merkle tree of depth d over 32-byte leaves (an empty leaf is 0^32), given as its touched leaves and the
/// siblings off their paths; `root` hashes the touched part once, level by level (as `AccountTree`).
#[derive(Clone)]
pub struct PartialTree {
    d: u32,
    empty: &'static [H],
    sibs: Vec<Vec<(u64, H)>>,
    leaves: BTreeMap<u32, H>,
}

impl PartialTree {
    pub fn from_witness(d: u32, leaves: &[(u32, H)], sibs: &[(u8, u32, H)]) -> R<Self> {
        ensure(d <= DEPTH, "depth")?;
        let mut t = PartialTree { d, empty: empty(), sibs: vec![Vec::new(); d as usize + 1], leaves: BTreeMap::new() };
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
            ensure((*i as u64) < (1u64 << d), "leaf index beyond depth")?;
            t.leaves.insert(*i, *h);
            last = Some(*i);
        }
        Ok(t)
    }

    pub fn leaf(&self, i: u32) -> R<H> {
        self.leaves.get(&i).copied().ok_or(BatchRejected("leaf not in the witness"))
    }

    fn set(&mut self, i: u32, h: H) {
        self.leaves.insert(i, h);
    }

    fn sib(&self, lvl: usize, pos: u64) -> H {
        let v = &self.sibs[lvl];
        v.binary_search_by_key(&pos, |(p, _)| *p).map_or(self.empty[lvl], |k| v[k].1)
    }

    pub fn root(&self) -> H {
        let mut cur: Vec<(u64, H)> = self.leaves.iter().map(|(i, h)| (*i as u64, *h)).collect();
        if cur.is_empty() {
            return self.sib(self.d as usize, 0);
        }
        for lvl in 0..self.d as usize {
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
}

/// A leaf of the indexed nullifier tree: a nullifier and the next larger one (0^32: none) with its index. Index 0
/// holds the sentinel (0, 0, 0); an empty slot is None and hashes to 0^32.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NfLeaf {
    pub value: H,
    pub next: H,
    pub next_idx: u32,
}

fn nf_hash(l: &Option<NfLeaf>) -> H {
    l.map_or(ZERO, |l| T_NFLEAF.hash(&[&l.value, &l.next, &u32b(l.next_idx)]))
}

pub struct NfTree {
    t: PartialTree,
    open: BTreeMap<u32, Option<NfLeaf>>,
}

impl NfTree {
    fn from_witness(leaves: &[(u32, Option<NfLeaf>)], sibs: &[(u8, u32, H)]) -> R<Self> {
        let hashed: Vec<(u32, H)> = leaves.iter().map(|(i, l)| (*i, nf_hash(l))).collect();
        Ok(NfTree { t: PartialTree::from_witness(DEPTH, &hashed, sibs)?, open: leaves.iter().copied().collect() })
    }

    fn get(&self, i: u32) -> R<Option<NfLeaf>> {
        self.open.get(&i).copied().ok_or(BatchRejected("nullifier leaf not in the witness"))
    }

    fn set(&mut self, i: u32, l: Option<NfLeaf>) {
        self.open.insert(i, l);
        self.t.set(i, nf_hash(&l));
    }

    fn root(&self) -> H {
        self.t.root()
    }

    /// Inserts v after the low leaf, whose interval (value, next) must contain it; a nullifier already in the tree
    /// has no such leaf, so a double spend fails here.
    fn insert(&mut self, v: H, low: u32, count: &mut u32) -> R<()> {
        ensure(v != ZERO, "zero nullifier")?;
        let l = self.get(low)?.ok_or(BatchRejected("low nullifier leaf empty"))?;
        ensure(l.value < v && (l.next == ZERO || v < l.next), "nullifier present or wrong low leaf")?;
        let i = *count;
        ensure(i < u32::MAX, "nullifier tree full")?;
        ensure(self.get(i)?.is_none(), "nullifier slot taken")?;
        self.set(i, Some(NfLeaf { value: v, next: l.next, next_idx: l.next_idx }));
        self.set(low, Some(NfLeaf { value: l.value, next: v, next_idx: i }));
        *count += 1;
        Ok(())
    }

    fn holds(&self, i: u32, v: &H) -> R<bool> {
        Ok(matches!(self.get(i)?, Some(l) if l.value == *v))
    }
}

pub struct NoteIn {
    pub pos: u32,
    pub value: u64,
    pub pk: H,
    pub rho: H,
    pub nk: H,
    pub low: u32,
    pub sig: [u8; 64],
}

pub struct NoteOut {
    pub value: u64,
    pub pk: H,
    pub nkc: H,
    pub rho: H,
}

pub struct JoinSplit {
    pub ins: Vec<NoteIn>,
    pub outs: Vec<NoteOut>,
    pub wd: u64,
    pub dest: Vec<u8>,
}

/// A deposit into a note of its amount, opened to the operator: (pk, nkc, rho).
pub struct NoteDeposit {
    pub outpoint: [u8; 36],
    pub amount: u64,
    pub dep: Vec<u8>,
    pub note: (H, H, H),
}

pub struct NoteRequest {
    pub outpoint: [u8; 36],
    pub bond: u64,
    pub req: Vec<u8>,
    /// the low leaf for its nullifier, or the leaf that already holds it
    pub aux: u32,
}

pub struct NotesBatch {
    pub bid: H,
    pub old_value: u64,
    pub seq: u32,
    pub cm_count: u32,
    pub nf_count: u32,
    pub cm_leaves: Vec<(u32, H)>,
    pub cm_sibs: Vec<(u8, u32, H)>,
    pub nf_leaves: Vec<(u32, Option<NfLeaf>)>,
    pub nf_sibs: Vec<(u8, u32, H)>,
    pub deposits: Vec<NoteDeposit>,
    pub joinsplits: Vec<JoinSplit>,
    pub requests: Vec<NoteRequest>,
    /// the bond note's opening; T_rest's beneficiary is its commitment (0^32 without bonds)
    pub benef: (H, H, H),
}

fn append(cm: &mut PartialTree, count: &mut u32, c: H) -> R<()> {
    ensure(*count < u32::MAX && cm.leaf(*count)? == ZERO, "commitment slot taken")?;
    cm.set(*count, c);
    *count += 1;
    Ok(())
}

/// A forced withdrawal of one note (SPEC §4.5 with REQ_LEN 239): honoured if signed, standard, at least dust, the
/// note is at pos and its nullifier is new; every rejection is provable from the witness.
fn honour(b: &NotesBatch, q: &NoteRequest, cm: &PartialTree, nf: &mut NfTree, nf_count: &mut u32) -> R<Option<(H, u64, Vec<u8>)>> {
    let r = &q.req;
    let pk: H = r[32..64].try_into().unwrap();
    let value = u64::from_le_bytes(r[64..72].try_into().unwrap());
    let pos = u32::from_le_bytes(r[72..76].try_into().unwrap());
    let dl = r[76] as usize;
    if dl > 34 || &r[0..32] != &b.bid {
        return Ok(None);
    }
    let dest = r[77..77 + dl].to_vec();
    let (rho, nk): (H, H) = (r[175..207].try_into().unwrap(), r[207..239].try_into().unwrap());
    if value < DUST || !standard_dest(&dest) || !verify_schnorr(&pk, r[111..175].try_into().unwrap(), &T_REQ.hash(&[&r[0..111]])) {
        return Ok(None);
    }
    let c = commitment(&b.bid, value, &pk, &nk_commit(&nk), &rho);
    if cm.leaf(pos)? != c {
        return Ok(None);
    }
    let n = nullifier(&nk, &c, pos);
    if nf.holds(q.aux, &n)? {
        return Ok(None);
    }
    nf.insert(n, q.aux, nf_count)?;
    Ok(Some((n, value, dest)))
}

pub fn run_notes(b: &NotesBatch, lift: &mut Lift) -> R<Transition> {
    let bid = &b.bid;
    let mut cm = PartialTree::from_witness(DEPTH, &b.cm_leaves, &b.cm_sibs)?;
    let mut nf = NfTree::from_witness(&b.nf_leaves, &b.nf_sibs)?;
    ensure(b.nf_count >= 1, "no sentinel")?;
    let old_root = state_root(&cm.root(), b.cm_count, &nf.root(), b.nf_count);
    let (mut cm_count, mut nf_count) = (b.cm_count, b.nf_count);
    let (mut da_nf, mut da_cm): (Vec<H>, Vec<H>) = (Vec::new(), Vec::new());
    let (mut dep_recs, mut dsum) = (Vec::new(), 0u64);
    for d in &b.deposits {
        ensure(d.dep.len() == DEP_LEN && &d.dep[0..32] == bid, "deposit record")?;
        let c = commitment(bid, d.amount, &d.note.0, &d.note.1, &d.note.2);
        ensure(d.dep[32..64] == c, "deposit commitment mismatch")?;
        append(&mut cm, &mut cm_count, c)?;
        dep_recs.extend_from_slice(&d.outpoint);
        dep_recs.extend_from_slice(&u64b(d.amount));
        dep_recs.extend_from_slice(&d.dep);
        dsum = dsum.checked_add(d.amount).ok_or(BatchRejected("deposit overflow"))?;
    }
    let mut wds: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut sigs: Vec<([u8; 32], [u8; 32], [u8; 64])> = Vec::new();
    for js in &b.joinsplits {
        ensure((1..=2).contains(&js.ins.len()) && js.outs.len() <= 2, "join-split shape")?;
        let (mut nfs, mut vin) = (Vec::new(), 0u64);
        for i in &js.ins {
            let c = commitment(bid, i.value, &i.pk, &nk_commit(&i.nk), &i.rho);
            ensure(cm.leaf(i.pos)? == c, "note not in the tree")?;
            let n = nullifier(&i.nk, &c, i.pos);
            nf.insert(n, i.low, &mut nf_count)?;
            nfs.push(n);
            vin = vin.checked_add(i.value).ok_or(BatchRejected("value overflow"))?;
        }
        let (mut cms, mut vout) = (Vec::new(), js.wd);
        for o in &js.outs {
            let c = commitment(bid, o.value, &o.pk, &o.nkc, &o.rho);
            append(&mut cm, &mut cm_count, c)?;
            cms.push(c);
            vout = vout.checked_add(o.value).ok_or(BatchRejected("value overflow"))?;
        }
        ensure(vin == vout, "value not conserved")?;
        if js.wd > 0 {
            ensure(js.wd >= DUST && standard_dest(&js.dest), "non-standard withdrawal")?;
            wds.push((js.wd, js.dest.clone()));
        } else {
            ensure(js.dest.is_empty(), "destination without a withdrawal")?;
        }
        let msg = spend_msg(bid, &nfs, &cms, js.wd, &js.dest);
        sigs.extend(js.ins.iter().map(|i| (i.pk, msg, i.sig)));
        da_nf.extend(nfs);
        da_cm.extend(cms);
    }
    ensure(verify_schnorr_batch(&sigs, lift), "bad join-split signature")?;
    let (mut req_recs, mut rsum, mut honoured) = (Vec::new(), 0u64, Vec::new());
    for q in &b.requests {
        ensure(q.req.len() == REQ_LEN, "request length")?;
        let r = honour(b, q, &cm, &mut nf, &mut nf_count)?;
        honoured.push(r.is_some());
        if let Some((n, value, dest)) = r {
            da_nf.push(n);
            wds.push((value, dest));
        }
        req_recs.extend_from_slice(&q.outpoint);
        req_recs.extend_from_slice(&u64b(q.bond));
        req_recs.extend_from_slice(&q.req);
        rsum = rsum.checked_add(q.bond).ok_or(BatchRejected("bond overflow"))?;
    }
    let beneficiary = if rsum > 0 {
        let c = commitment(bid, rsum, &b.benef.0, &b.benef.1, &b.benef.2);
        append(&mut cm, &mut cm_count, c)?;
        da_cm.push(c);
        c
    } else {
        ZERO
    };
    let wd_total = wds.iter().try_fold(0u64, |s, (a, _)| s.checked_add(*a)).ok_or(BatchRejected("withdrawal overflow"))?;
    let payouts = collate(&wds)?;
    let wd_hash = if wds.is_empty() { ZERO } else { sha(&[&payouts]) };
    let new_value = (b.old_value as i128) + (dsum as i128) + (rsum as i128) - (wd_total as i128);
    ensure((0..=u64::MAX as i128).contains(&new_value), "value out of range")?;
    let new_value = new_value as u64;
    let new_root = state_root(&cm.root(), cm_count, &nf.root(), nf_count);
    // DA: the new nullifiers (16 B) and the new commitments that are not in deposit records, each in insertion order
    let mut da = Vec::new();
    varint(&mut da, da_nf.len() as u64);
    da_nf.iter().for_each(|n| da.extend_from_slice(&n[..NF_LEN]));
    varint(&mut da, da_cm.len() as u64);
    da_cm.iter().for_each(|c| da.extend_from_slice(c));
    let mut t_rest = Vec::with_capacity(32 * 7 + 28);
    for p in [
        &old_root[..],
        &new_root,
        &u64b(b.old_value),
        &u64b(new_value),
        &u32b(b.seq),
        &sha(&[&dep_recs]),
        &sha(&[&req_recs]),
        &wd_hash,
        &u64b(wd_total),
        &sha(&[&da]),
        &beneficiary,
    ] {
        t_rest.extend_from_slice(p);
    }
    let th = sha(&[&t_rest]);
    Ok(Transition { pi: sha(&[bid, &th]), th, t_rest, honoured, da, payouts })
}

// Input: bid[32] u64 old_value u32 seq u32 cm_count u32 nf_count
//   list (u32 pos, [32] cm)                      commitment leaves (0^32: empty)
//   list (u8 lvl, u32 pos, [32] node)            commitment siblings
//   list (u32 pos, u8 present, [32] value, [32] next, u32 next_idx)   nullifier leaves
//   list (u8 lvl, u32 pos, [32] node)            nullifier siblings
//   list deposit (outpoint[36] u64 amount bytes dep [32] pk [32] nkc [32] rho)
//   list join-split (list in (u32 pos u64 value [32] pk [32] rho [32] nk u32 low [64] sig)
//                    list out (u64 value [32] pk [32] nkc [32] rho) u64 wd bytes dest)
//   list request (outpoint[36] u64 bond bytes req u32 aux)
//   [32] benef_pk [32] benef_nkc [32] benef_rho
pub fn parse(input: &[u8]) -> R<NotesBatch> {
    let c = &mut Cur(input);
    let out = |c: &mut Cur| -> R<NoteOut> { Ok(NoteOut { value: c.u64()?, pk: c.arr()?, nkc: c.arr()?, rho: c.arr()? }) };
    let sib = |c: &mut Cur| -> R<(u8, u32, H)> { Ok((c.u8()?, c.u32()?, c.arr()?)) };
    let batch = NotesBatch {
        bid: c.arr()?,
        old_value: c.u64()?,
        seq: c.u32()?,
        cm_count: c.u32()?,
        nf_count: c.u32()?,
        cm_leaves: c.list(|c| Ok((c.u32()?, c.arr()?)))?,
        cm_sibs: c.list(sib)?,
        nf_leaves: c.list(|c| {
            let (i, present) = (c.u32()?, c.u8()?);
            let l = NfLeaf { value: c.arr()?, next: c.arr()?, next_idx: c.u32()? };
            ensure(present <= 1 && (present == 1 || l == NfLeaf { value: ZERO, next: ZERO, next_idx: 0 }), "empty leaf")?;
            Ok((i, if present == 1 { Some(l) } else { None }))
        })?,
        nf_sibs: c.list(sib)?,
        deposits: c.list(|c| {
            Ok(NoteDeposit { outpoint: c.arr()?, amount: c.u64()?, dep: c.bytes()?, note: (c.arr()?, c.arr()?, c.arr()?) })
        })?,
        joinsplits: c.list(|c| {
            Ok(JoinSplit {
                ins: c.list(|c| {
                    Ok(NoteIn { pos: c.u32()?, value: c.u64()?, pk: c.arr()?, rho: c.arr()?, nk: c.arr()?, low: c.u32()?, sig: c.arr()? })
                })?,
                outs: c.list(out)?,
                wd: c.u64()?,
                dest: c.bytes()?,
            })
        })?,
        requests: c.list(|c| Ok(NoteRequest { outpoint: c.arr()?, bond: c.u64()?, req: c.bytes()?, aux: c.u32()? }))?,
        benef: (c.arr()?, c.arr()?, c.arr()?),
    };
    ensure(c.0.is_empty(), "trailing input")?;
    Ok(batch)
}

pub fn journal(input: &[u8], hints: &[[u8; 32]]) -> R<[u8; 32]> {
    Ok(run_notes(&parse(input)?, &mut Lift::Hint(hints.iter()))?.pi)
}

pub fn hints(input: &[u8]) -> Vec<[u8; 32]> {
    let mut lift = Lift::Sqrt(Vec::new());
    let _ = parse(input).and_then(|b| run_notes(&b, &mut lift));
    match lift {
        Lift::Sqrt(ys) => ys,
        Lift::Hint(_) => unreachable!(),
    }
}
