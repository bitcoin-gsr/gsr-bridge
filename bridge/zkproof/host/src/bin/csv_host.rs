//! Host of the Shielded CSV module's guests (`csv_step`, `csv_settle`; docs/notes/shielded-csv.md).
//!
//! * `csv-host ids`: the two image IDs, hex.
//! * `csv-host exec-step <input>` / `exec-settle <input>`: the guest in the executor, every `env::verify` an
//!   unresolved assumption (its claim only); prints the journal and cycles, for the native-vs-guest check.
//! * `csv-host prove-step <input> <out-dir> [receipt.bin]...` / `prove-settle <input> <out-dir> [receipt.bin]...`:
//!   prove the guest succinctly, resolving each assumption with the step receipt whose journal it names (any
//!   receipt not needed is ignored); verifies the result natively and writes `receipt.bin` (bincode
//!   SuccinctReceipt), `journal` (hex) and `stats.json` (cycles and the time of each stage).
//! * `csv-host verify-step <receipt.bin> <journal-hex>`: does the receipt verify under the step image with this
//!   journal (what a receiver checks)? Exit code 0 if so.
use std::{fs, path::Path, time::Instant};

use anyhow::{bail, ensure, Context, Result};
use bridge_methods::{CSV_SETTLE_ELF, CSV_SETTLE_ID, CSV_STEP_ELF, CSV_STEP_ID};
use risc0_zkvm::{
    get_prover_server, recursion,
    sha::{Digest, Digestible},
    ExecutorEnv, ExecutorImpl, InnerReceipt, MaybePruned, Output, ProverOpts, Receipt, ReceiptClaim, Session,
    SuccinctReceipt, VerifierContext,
};

fn hexid(id: [u32; 8]) -> String {
    hex::encode(Digest::from(id).as_bytes())
}

fn step_id() -> [u8; 32] {
    Digest::from(CSV_STEP_ID).as_bytes().try_into().unwrap()
}

/// The claims (image, journal) a guest input verifies, from the native program.
fn claims(settle: bool, input: &[u8]) -> Result<Vec<([u8; 32], [u8; 32])>> {
    let mut c = csv_core::Claims::default();
    if settle {
        let b = csv_core::settle::parse(input).map_err(|r| anyhow::anyhow!(r.0))?;
        csv_core::settle::run_program(&b, &mut c, &mut csv_core::Lift::Sqrt(Vec::new())).map_err(|r| anyhow::anyhow!(r.0))?;
    } else {
        let s = csv_core::step::parse_step(input).map_err(|r| anyhow::anyhow!(r.0))?;
        csv_core::step::run_step(&s, &mut c).map_err(|r| anyhow::anyhow!(r.0))?;
    }
    Ok(c.0)
}

fn session(settle: bool, input: &[u8], cl: &[([u8; 32], [u8; 32])]) -> Result<Session> {
    let mut b = ExecutorEnv::builder();
    b.write_frame(input);
    if settle {
        let hints: Vec<u8> = csv_core::settle::hints(input).concat();
        b.write_frame(&hints);
    }
    for (image, j) in cl {
        b.add_assumption(ReceiptClaim::ok(Digest::from_bytes(*image), j.to_vec()));
    }
    let elf = if settle { CSV_SETTLE_ELF } else { CSV_STEP_ELF };
    Ok(ExecutorImpl::from_elf(b.build()?, elf)?.run()?)
}

fn exec(settle: bool, path: &str) -> Result<()> {
    let input = fs::read(path)?;
    let cl = claims(settle, &input)?;
    let s = session(settle, &input, &cl)?;
    let j = &s.journal.as_ref().context("no journal")?.bytes;
    println!(
        "{}",
        serde_json::json!({"journal": hex::encode(j), "cycles_user": s.user_cycles, "cycles_total": s.total_cycles,
                           "segments": s.segments.len(), "assumptions": cl.len()})
    );
    Ok(())
}

fn prove(settle: bool, path: &str, out: &Path, receipts: &[String]) -> Result<()> {
    fs::create_dir_all(out)?;
    let input = fs::read(path)?;
    let total = Instant::now();
    let cl = claims(settle, &input)?;
    let mut have: Vec<(Vec<u8>, SuccinctReceipt<ReceiptClaim>)> = Vec::new();
    for p in receipts {
        let r: SuccinctReceipt<ReceiptClaim> = bincode::deserialize(&fs::read(p).with_context(|| p.clone())?)?;
        let j = r.claim.as_value()?.output.as_value()?.as_ref().context("no output")?.journal.as_value()?.clone();
        have.push((j, r));
    }
    let mut needed = Vec::new();
    for (image, j) in &cl {
        ensure!(*image == step_id(), "an assumption under another image");
        let r = have.iter().find(|(hj, _)| hj == j).with_context(|| format!("no receipt with journal {}", hex::encode(j)))?;
        needed.push(r.1.clone());
    }
    let t = Instant::now();
    let session = session(settle, &input, &cl)?;
    let execute_s = t.elapsed().as_secs_f64();
    let journal = session.journal.as_ref().context("no journal")?.bytes.clone();
    let ctx = VerifierContext::default();
    let prover = get_prover_server(&ProverOpts::succinct())?;
    let t = Instant::now();
    let mut segs = Vec::new();
    for s in &session.segments {
        segs.push(prover.prove_segment(&ctx, &s.resolve()?)?);
    }
    let (assumptions, _): (Vec<_>, Vec<_>) = session.assumptions.iter().cloned().unzip();
    let output = MaybePruned::Value(Some(Output { journal: MaybePruned::Pruned(journal.digest()), assumptions: assumptions.into() }));
    let last = segs.last_mut().context("empty session")?;
    ensure!(last.claim.output.digest() == output.digest(), "final segment output differs from the session output");
    last.claim.output = output;
    let segment_s = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let mut succinct = recursion::lift(&segs[0])?;
    for s in &segs[1..] {
        succinct = recursion::join(&succinct, &recursion::lift(s)?)?;
    }
    let lift_join_s = t.elapsed().as_secs_f64();
    let mut resolve_s = Vec::new();
    for r in &needed {
        let t = Instant::now();
        succinct = recursion::resolve(&succinct, r)?;
        resolve_s.push(t.elapsed().as_secs_f64());
    }
    let total_s = total.elapsed().as_secs_f64();
    let image = if settle { CSV_SETTLE_ID } else { CSV_STEP_ID };
    Receipt::new(InnerReceipt::Succinct(succinct.clone()), journal.clone()).verify(image).context("native verification")?;
    let bin = bincode::serialize(&succinct)?;
    fs::write(out.join("receipt.bin"), &bin)?;
    fs::write(out.join("journal"), hex::encode(&journal))?;
    let stats = serde_json::json!({
        "guest": if settle { "csv_settle" } else { "csv_step" },
        "image_id": hexid(image),
        "assumptions": needed.len(),
        "cycles_user": session.user_cycles,
        "cycles_total": session.total_cycles,
        "segments": session.segments.len(),
        "po2": session.segments.iter().map(|s| s.resolve().map(|x| x.po2()).unwrap_or(0)).collect::<Vec<_>>(),
        "execute_seconds": execute_s,
        "segment_proving_seconds": segment_s,
        "lift_join_seconds": lift_join_s,
        "resolve_seconds": resolve_s,
        "total_seconds": total_s,
        "seal_bytes": succinct.seal.len() * 4,
        "receipt_bincode_bytes": bin.len(),
        "journal": hex::encode(&journal),
    });
    fs::write(out.join("stats.json"), serde_json::to_string_pretty(&stats)?)?;
    println!("{stats}");
    Ok(())
}

fn verify_step(path: &str, journal_hex: &str) -> Result<()> {
    let r: SuccinctReceipt<ReceiptClaim> = bincode::deserialize(&fs::read(path)?)?;
    let journal = hex::decode(journal_hex)?;
    Receipt::new(InnerReceipt::Succinct(r), journal).verify(CSV_STEP_ID).context("the receipt does not verify")?;
    println!("ok");
    Ok(())
}

fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("ids") => println!(
            "{}",
            serde_json::json!({"csv_step": hexid(CSV_STEP_ID), "csv_settle": hexid(CSV_SETTLE_ID)})
        ),
        Some("exec-step") if a.len() == 3 => exec(false, &a[2])?,
        Some("exec-settle") if a.len() == 3 => exec(true, &a[2])?,
        Some("prove-step") if a.len() >= 4 => prove(false, &a[2], Path::new(&a[3]), &a[4..])?,
        Some("prove-settle") if a.len() >= 4 => prove(true, &a[2], Path::new(&a[3]), &a[4..])?,
        Some("verify-step") if a.len() == 4 => verify_step(&a[2], &a[3])?,
        _ => bail!(
            "usage: csv-host ids | exec-step <input> | exec-settle <input> | prove-step <input> <out> [receipt]... \
             | prove-settle <input> <out> [receipt]... | verify-step <receipt> <journal-hex>"
        ),
    }
    Ok(())
}
