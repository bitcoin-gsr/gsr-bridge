//! Host of the Shielded CSV module's guests (`csv_step`, `csv_settle`; docs/notes/shielded-csv.md).
//!
//! * `csv-host ids`: the two image IDs, hex.
//! * `csv-host exec-step <input>` / `exec-settle <input>`: the guest in the executor, every `env::verify` an
//!   unresolved assumption (its claim only); prints the journal and cycles, for the native-vs-guest check.
//! * `csv-host prove-step <input> <out-dir> [receipt.bin]...` / `prove-settle <input> <out-dir> [receipt.bin]...`:
//!   prove the guest succinctly, resolving each assumption with the step receipt whose journal it names (any
//!   receipt not needed is ignored); verifies the result natively and writes `receipt.bin` (bincode
//!   SuccinctReceipt), `journal` (hex) and `stats.json` (cycles and the time of each stage).
//!   prove-settle also writes the receipt re-proven under the `sha-256-padded` suite (`receipt.json`, `seal.bin`,
//!   as bridge-host's `prove`), the shape the settle leaves' verifier accepts.
//! * `csv-host verify-step <receipt.bin> <journal-hex>`: does the receipt verify under the step image with this
//!   journal (what a receiver checks)? Exit code 0 if so.
//! * `csv-host agg-prove <out-dir> <step-dir>...`: the Q13 aggregation over step claims (each dir holds a
//!   `prove-step` result), for a shared verifier V that certifies forced burns; writes its padded receipt.
use std::{fs, path::Path, time::Instant};

use anyhow::{bail, ensure, Context, Result};
use bridge_methods::{AGGREGATE_ELF, AGGREGATE_ID, CSV_SETTLE_ELF, CSV_SETTLE_ID, CSV_STEP_ELF, CSV_STEP_ID};
use risc0_zkvm::{
    get_prover_server, recursion,
    sha::{Digest, Digestible},
    AssumptionReceipt, ExecutorEnv, ExecutorImpl, InnerReceipt, MaybePruned, Output, ProverOpts, Receipt, ReceiptClaim,
    Session, SuccinctReceipt, SuccinctReceiptVerifierParameters, VerifierContext,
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
        serde_json::json!({"journal": hex::encode(j), "cycles_user": s.user_cycles, "cycles_paging": s.paging_cycles,
                           "cycles_reserved": s.reserved_cycles, "cycles_total": s.total_cycles,
                           "segments": s.segments.len(), "assumptions": cl.len()})
    );
    Ok(())
}

fn prove(settle: bool, path: &str, out: &Path, receipts: &[String]) -> Result<()> {
    fs::create_dir_all(out)?;
    let input = fs::read(path)?;
    let total = Instant::now();
    let cl = claims(settle, &input)?;
    // a succinct receipt's claim carries the journal's digest only
    let mut have: Vec<(Digest, SuccinctReceipt<ReceiptClaim>)> = Vec::new();
    for p in receipts {
        let r: SuccinctReceipt<ReceiptClaim> = bincode::deserialize(&fs::read(p).with_context(|| p.clone())?)?;
        let jd = r.claim.as_value()?.output.as_value()?.as_ref().context("no output")?.journal.digest();
        have.push((jd, r));
    }
    for (image, j) in &cl {
        ensure!(*image == step_id(), "an assumption under another image");
        let jd = j.to_vec().digest();
        ensure!(have.iter().any(|(hj, _)| *hj == jd), "no receipt with journal {}", hex::encode(j));
    }
    let t = Instant::now();
    let session = session(settle, &input, &cl)?;
    // resolve takes the head of the claim's assumption list, which is the session's order (not the guest's call order)
    let mut needed = Vec::new();
    for (a, _) in &session.assumptions {
        let r = have.iter().find(|(_, r)| r.claim.digest() == a.claim).context("no receipt for an assumption")?;
        needed.push(r.1.clone());
    }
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
    if settle {
        return write_padded(out, &succinct, &journal, CSV_SETTLE_ID.into(), stats);
    }
    fs::write(out.join("stats.json"), serde_json::to_string_pretty(&stats)?)?;
    println!("{stats}");
    Ok(())
}

/// bridge-host's receipt.json, read by risc0-succinct/tools.
fn receipt_json(
    receipt: &SuccinctReceipt<ReceiptClaim>,
    params: &SuccinctReceiptVerifierParameters,
    journal: &[u8],
) -> Result<serde_json::Value> {
    let claim = receipt.claim.as_value()?;
    let output = claim.output.as_value()?.as_ref().context("claim has no output")?;
    let (sys_exit, user_exit) = claim.exit_code.into_pair();
    Ok(serde_json::json!({
        "hashfn": receipt.hashfn,
        "control_id": receipt.control_id.to_string(),
        "control_inclusion_proof": {
            "index": receipt.control_inclusion_proof.index,
            "digests": receipt.control_inclusion_proof.digests.iter().map(|d| d.to_string()).collect::<Vec<_>>(),
        },
        "control_root": params.control_root.to_string(),
        "inner_control_root": params.inner_control_root.map(|d| d.to_string()),
        "proof_system_info": std::str::from_utf8(&params.proof_system_info.0)?,
        "circuit_info": std::str::from_utf8(&params.circuit_info.0)?,
        "verifier_parameters": receipt.verifier_parameters.to_string(),
        "claim_digest": receipt.claim.digest().to_string(),
        "claim": {
            "input": claim.input.digest().to_string(),
            "pre": claim.pre.digest().to_string(),
            "post": claim.post.digest().to_string(),
            "sys_exit": sys_exit,
            "user_exit": user_exit,
            "output": claim.output.digest().to_string(),
            "journal_digest": output.journal.digest().to_string(),
            "assumptions_digest": output.assumptions.digest().to_string(),
        },
        "journal": hex::encode(journal),
    }))
}

/// bridge-host's `write_padded`: re-prove under the `sha-256-padded` suite, verify natively, write the files.
fn write_padded(
    out: &Path,
    succinct: &SuccinctReceipt<ReceiptClaim>,
    journal: &[u8],
    image: Digest,
    mut stats: serde_json::Value,
) -> Result<()> {
    let t = Instant::now();
    let (receipt, params) = recursion::identity_sha256_padded(succinct)?;
    stats["identity_sha256_padded_seconds"] = t.elapsed().as_secs_f64().into();
    stats["seal_words"] = receipt.seal.len().into();
    let vctx = VerifierContext::empty()
        .with_suites(VerifierContext::default_hash_suites())
        .with_succinct_verifier_parameters(params.clone());
    Receipt::new(InnerReceipt::Succinct(receipt.clone()), journal.to_vec())
        .verify_with_context(&vctx, image)
        .context("native verification of the padded receipt")?;
    println!("{stats}");
    fs::write(out.join("stats.json"), serde_json::to_string_pretty(&stats)?)?;
    fs::write(out.join("journal.bin"), journal)?;
    fs::write(out.join("seal.bin"), bytemuck::cast_slice::<u32, u8>(&receipt.seal))?;
    fs::write(out.join("receipt.json"), serde_json::to_string_pretty(&receipt_json(&receipt, &params, journal)?)?)?;
    Ok(())
}

/// The aggregation guest over step claims: records STEP_ID ‖ journal, each an assumption closed by its receipt.
fn agg_prove(out: &Path, dirs: &[String]) -> Result<()> {
    fs::create_dir_all(out)?;
    let (mut claims, mut receipts) = (Vec::new(), Vec::new());
    for d in dirs {
        let r: SuccinctReceipt<ReceiptClaim> = bincode::deserialize(&fs::read(Path::new(d).join("receipt.bin"))?)?;
        let journal = hex::decode(fs::read_to_string(Path::new(d).join("journal"))?.trim())?;
        claims.extend_from_slice(&step_id());
        claims.extend_from_slice(&journal);
        receipts.push(AssumptionReceipt::from(Receipt::new(InnerReceipt::Succinct(r), journal)));
    }
    let mut b = ExecutorEnv::builder();
    b.write_frame(&claims);
    for r in receipts {
        b.add_assumption(r);
    }
    let t = Instant::now();
    let info = get_prover_server(&ProverOpts::succinct())?.prove(b.build()?, AGGREGATE_ELF)?;
    let stats = serde_json::json!({
        "image_id": hexid(AGGREGATE_ID),
        "claims": dirs.len(),
        "cycles_user": info.stats.user_cycles,
        "segments": info.stats.segments,
        "aggregate_succinct_seconds": t.elapsed().as_secs_f64(),
    });
    write_padded(out, info.receipt.inner.succinct()?, &info.receipt.journal.bytes, AGGREGATE_ID.into(), stats)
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
        Some("agg-prove") if a.len() >= 4 => agg_prove(Path::new(&a[2]), &a[3..])?,
        _ => bail!(
            "usage: csv-host ids | exec-step <input> | exec-settle <input> | prove-step <input> <out> [receipt]... \
             | prove-settle <input> <out> [receipt]... | verify-step <receipt> <journal-hex> \
             | agg-prove <out> <step-dir>..."
        ),
    }
    Ok(())
}
