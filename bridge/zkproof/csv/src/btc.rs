//! What a forced burn needs of Bitcoin: transaction parsing, txids and the framework's taproot forms
//! (`covlib.form_spk`). The guest re-does `cert_auth` (SPEC §5.4) on transactions that the request's outpoint
//! fixes by txid, so everything here is strict: any deviation from the one encoding Bitcoin Core accepts is
//! a parse failure, never a different reading.
use k256::elliptic_curve::{group::Group, point::{AffineCoordinates, DecompactPoint}, PrimeField};
use k256::{AffinePoint, FieldBytes, ProjectivePoint, Scalar};

use crate::{sha, H};

/// The largest serialization a forced burn may name (deterministic: a txid fixes the bytes, so a larger one is
/// rejected for every operator), so that a request cannot make the settler hash a megabyte.
pub const MAX_TX: usize = 100_000;

pub struct TxIn {
    pub txid: H,
    pub vout: u32,
    pub script_sig: Vec<u8>,
}

pub struct TxOut {
    pub value: u64,
    pub spk: Vec<u8>,
}

pub struct Tx {
    pub vin: Vec<TxIn>,
    pub vout: Vec<TxOut>,
}

struct P<'a>(&'a [u8]);

impl<'a> P<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    /// CompactSize, minimal encodings only (as Bitcoin Core's ReadCompactSize).
    fn size(&mut self) -> Option<usize> {
        let n = match self.take(1)?[0] {
            0xfd => {
                let v = u16::from_le_bytes(self.take(2)?.try_into().unwrap()) as u64;
                (v >= 0xfd).then_some(v)?
            }
            0xfe => {
                let v = self.u32()? as u64;
                (v > 0xffff).then_some(v)?
            }
            0xff => {
                let v = self.u64()?;
                (v > 0xffff_ffff).then_some(v)?
            }
            b => b as u64,
        };
        // no count or length can exceed what is left
        (n <= self.0.len() as u64).then_some(n as usize)
    }
}

/// A transaction's non-witness serialization (the bytes its txid hashes). Refuses the segwit marker (a mined
/// transaction has an input, so its legacy form never starts with a zero count), non-minimal sizes and trailing
/// bytes.
pub fn parse_tx(b: &[u8]) -> Option<Tx> {
    if b.len() > MAX_TX {
        return None;
    }
    let p = &mut P(b);
    p.take(4)?;
    let nin = p.size()?;
    if nin == 0 {
        return None;
    }
    let mut vin = Vec::with_capacity(nin);
    for _ in 0..nin {
        let txid: H = p.take(32)?.try_into().unwrap();
        let vout = p.u32()?;
        let n = p.size()?;
        let script_sig = p.take(n)?.to_vec();
        p.take(4)?;
        vin.push(TxIn { txid, vout, script_sig });
    }
    let nout = p.size()?;
    let mut vout = Vec::with_capacity(nout);
    for _ in 0..nout {
        let value = p.u64()?;
        let n = p.size()?;
        vout.push(TxOut { value, spk: p.take(n)?.to_vec() });
    }
    p.take(4)?;
    p.0.is_empty().then_some(Tx { vin, vout })
}

/// The txid in internal byte order, as an outpoint carries it.
pub fn txid(b: &[u8]) -> H {
    sha(&[&sha(&[b])])
}

/// test_framework.key's tweak_add_pubkey, x coordinate only: lift_x(p) + t·G; None if p is not a valid x-only key,
/// t ≥ n, or the sum is the point at infinity.
pub fn tweak_add(p: &H, t: &H) -> Option<H> {
    let pt: AffinePoint = Option::from(AffinePoint::decompact(FieldBytes::from_slice(p)))?;
    let t: Scalar = Option::from(Scalar::from_repr(*FieldBytes::from_slice(t)))?;
    let q = ProjectivePoint::from(pt) + ProjectivePoint::GENERATOR * t;
    if bool::from(q.is_identity()) {
        return None;
    }
    Some(q.to_affine().x().into())
}

fn tap_tweak(p: &H, root: &H) -> H {
    let t = sha(&[b"TapTweak"]);
    sha(&[&t, &t, p, root])
}

/// form(N, d, R) = 0x5120 ‖ TAPTWEAK(DATATWEAK(N, d), R), with DATATWEAK(N, d) = N + H(N ‖ d)·G (`covlib.form_spk`).
pub fn form_spk(n: &H, data: &H, root: &H) -> Option<[u8; 34]> {
    let k = tweak_add(n, &sha(&[n, data]))?;
    let q = tweak_add(&k, &tap_tweak(&k, root))?;
    let mut spk = [0u8; 34];
    spk[0] = 0x51;
    spk[1] = 0x20;
    spk[2..].copy_from_slice(&q);
    Some(spk)
}

/// covlib's NUMS-derived internal keys of the certificate and verifier outputs (base_key("cert"),
/// base_key("verifier")); bridge/test_shielded.py checks them against covlib.
pub const N_CERT: H = hex32("f7b0ed8ba3bf7d79f7ba741b10268691cf70f782220ef186c9da23b4c557acb9");
pub const N_VER: H = hex32("36c80c967ddc939fc6942e56593cbd1b1778d90c52f806d8fe254f35b44f03ce");

const fn hex32(s: &str) -> H {
    let b = s.as_bytes();
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nib(b[2 * i]) << 4) | nib(b[2 * i + 1]);
        i += 1;
    }
    out
}

const fn nib(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("hex"),
    }
}

/// The serializations a forced burn's certificate check reads: X, V (empty when X is V) and G_v.
pub struct Chain<'a> {
    pub x: &'a [u8],
    pub v: &'a [u8],
    pub g: &'a [u8],
}

/// The certificate check of a forced burn (`cert_auth` in Rust), from the request's values and the three
/// serializations the request's outpoint fixes by txid. X created the request UTXO; it is V itself (`via_t` None)
/// or a transaction T whose input `via_t` spends an output of V. V has one input, spending output 0 of G_v with an
/// empty scriptSig; G_v's output 0 is VSPK(ppk) under VERIFY_ROOT, so V ran a verify leaf; V's output j, not its
/// last (the prover's change), is the certificate form(N_cert, h, cr). Err: the serializations do not match their
/// txids (the operator's error: the right ones exist). Ok(false): they match and the request does not fit.
#[allow(clippy::too_many_arguments)]

pub fn certified(
    out_txid: &H,
    via_t: Option<u32>,
    ch: &Chain,
    ppk: &H,
    vroot: &H,
    j: u32,
    h: &H,
    cr: &H,
) -> crate::R<bool> {
    use crate::ensure;
    ensure(txid(ch.x) == *out_txid, "X is not the request's transaction")?;
    let Some(x) = parse_tx(ch.x) else { return Ok(false) };
    let v = match via_t {
        None => x,
        Some(i) => {
            let Some(inp) = x.vin.get(i as usize) else { return Ok(false) };
            ensure(txid(ch.v) == inp.txid, "V is not the transaction X spends")?;
            let Some(v) = parse_tx(ch.v) else { return Ok(false) };
            v
        }
    };
    if v.vin.len() != 1 || v.vin[0].vout != 0 || !v.vin[0].script_sig.is_empty() {
        return Ok(false);
    }
    ensure(txid(ch.g) == v.vin[0].txid, "G_v is not the transaction V spends")?;
    let Some(g) = parse_tx(ch.g) else { return Ok(false) };
    let Some(want) = form_spk(&N_VER, ppk, vroot) else { return Ok(false) };
    if g.vout.first().map(|o| o.spk.as_slice()) != Some(&want[..]) {
        return Ok(false);
    }
    if j as usize + 1 >= v.vout.len() {
        return Ok(false);
    }
    let Some(cert) = form_spk(&N_CERT, h, cr) else { return Ok(false) };
    Ok(v.vout[j as usize].spk == cert)
}
