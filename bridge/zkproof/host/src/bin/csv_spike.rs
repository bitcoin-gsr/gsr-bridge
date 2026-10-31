//! Phase 0 spikes for the Shielded CSV module (docs/notes/shielded-csv.md, measurements/shielded_csv_spikes.json).
//!
//! * `csv-spike step <out-dir> <nodes> <schnorr 0|1> [prev-dir]...`: one client step (`csv_spike_step`). It executes
//!   the guest, proves its segments, lifts and joins them, resolves one assumption per previous step with that
//!   step's succinct receipt, verifies the result natively and writes `receipt.bin` (bincode) and `step.json`
//!   (out_root, journal, cycles and the time of each stage). Run it under `/usr/bin/time -l` for peak memory.
//! * `csv-spike exec <nodes> <schnorr> <k>`: the same guest in the executor with k unresolved assumptions (cycles).
//! * `csv-spike poseidon <n>`: cycles of n Poseidon-Goldilocks permutations in the guest (`csv_spike_poseidon`).
use std::{fs, path::Path, time::Instant};

use anyhow::{bail, ensure, Context, Result};
use bridge_methods::{CSV_SPIKE_POSEIDON_ELF, CSV_SPIKE_STEP_ELF, CSV_SPIKE_STEP_ID};
use risc0_zkvm::{
    get_prover_server, recursion,
    sha::{Digest, Digestible},
    ExecutorEnv, ExecutorImpl, InnerReceipt, MaybePruned, Output, ProverOpts, Receipt, ReceiptClaim, SuccinctReceipt,
    VerifierContext,
};

fn id() -> [u8; 32] {
    Digest::from(CSV_SPIKE_STEP_ID).as_bytes().try_into().unwrap()
}

fn input(nodes: u32, schnorr: u8, out_roots: &[[u8; 32]]) -> Vec<u8> {
    let mut v = id().to_vec();
    v.extend_from_slice(&nodes.to_le_bytes());
    v.push(schnorr);
    out_roots.iter().for_each(|r| v.extend_from_slice(r));
    v
}

/// The guest's out_root, computed natively (the guest's hash chain without the signature check).
fn out_root(nodes: u32, out_roots: &[[u8; 32]]) -> [u8; 32] {
    let mut acc = bridge_core::sha(&[b"csv-spike"]);
    for r in out_roots {
        acc = bridge_core::sha(&[&acc, r]);
    }
    for i in 0..nodes {
        acc = node(&acc, i);
    }
    acc
}

/// The guest's node hash: two compressions from a fixed midstate over acc ‖ i ‖ zeros and the padding.
fn node(acc: &[u8; 32], i: u32) -> [u8; 32] {
    use sha2::digest::generic_array::GenericArray;
    let mut b = [0u8; 128];
    b[..32].copy_from_slice(acc);
    b[32..36].copy_from_slice(&i.to_le_bytes());
    b[64] = 0x80;
    b[120..].copy_from_slice(&((128u64 + 64) * 8).to_be_bytes());
    let mut st = [0x6a09e667u32, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    sha2::compress256(&mut st, &[*GenericArray::from_slice(&b[..64]), *GenericArray::from_slice(&b[64..])]);
    let mut out = [0u8; 32];
    for (c, w) in out.chunks_exact_mut(4).zip(st) {
        c.copy_from_slice(&w.to_be_bytes());
    }
    out
}

fn journal_of(root: &[u8; 32]) -> [u8; 32] {
    bridge_core::sha(&[&id(), root])
}

fn step(out: &Path, nodes: u32, schnorr: u8, prevs: &[String]) -> Result<()> {
    fs::create_dir_all(out)?;
    let mut roots = Vec::new();
    let mut receipts: Vec<SuccinctReceipt<ReceiptClaim>> = Vec::new();
    for p in prevs {
        let st: serde_json::Value = serde_json::from_slice(&fs::read(Path::new(p).join("step.json"))?)?;
        roots.push(<[u8; 32]>::try_from(hex::decode(st["out_root"].as_str().context("out_root")?)?.as_slice())?);
        receipts.push(bincode::deserialize(&fs::read(Path::new(p).join("receipt.bin"))?)?);
    }
    let total = Instant::now();
    // the executor only records each assumption's claim; the receipts close them below (resolve)
    let mut b = ExecutorEnv::builder();
    b.write_frame(&input(nodes, schnorr, &roots));
    for r in &roots {
        b.add_assumption(ReceiptClaim::ok(Digest::from(CSV_SPIKE_STEP_ID), journal_of(r).to_vec()));
    }
    let t = Instant::now();
    let session = ExecutorImpl::from_elf(b.build()?, CSV_SPIKE_STEP_ELF)?.run()?;
    let execute_s = t.elapsed().as_secs_f64();
    let journal = session.journal.as_ref().context("no journal")?.bytes.clone();
    let root = out_root(nodes, &roots);
    ensure!(journal == journal_of(&root), "journal differs from the native out_root");

    let ctx = VerifierContext::default();
    let prover = get_prover_server(&ProverOpts::succinct())?;
    let t = Instant::now();
    let mut segs = Vec::new();
    for s in &session.segments {
        segs.push(prover.prove_segment(&ctx, &s.resolve()?)?);
    }
    let (assumptions, _): (Vec<_>, Vec<_>) = session.assumptions.iter().cloned().unzip();
    let output = MaybePruned::Value(Some(Output {
        journal: MaybePruned::Pruned(journal.digest()),
        assumptions: assumptions.into(),
    }));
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
    for r in &receipts {
        let t = Instant::now();
        succinct = recursion::resolve(&succinct, r)?;
        resolve_s.push(t.elapsed().as_secs_f64());
    }
    let total_s = total.elapsed().as_secs_f64();
    let receipt = Receipt::new(InnerReceipt::Succinct(succinct.clone()), journal.clone());
    receipt.verify(CSV_SPIKE_STEP_ID).context("native verification")?;
    let bin = bincode::serialize(&succinct)?;
    fs::write(out.join("receipt.bin"), &bin)?;
    let stats = serde_json::json!({
        "image_id": hex::encode(id()),
        "nodes": nodes,
        "schnorr": schnorr == 1,
        "assumptions": receipts.len(),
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
        "out_root": hex::encode(root),
        "journal": hex::encode(&journal),
    });
    fs::write(out.join("step.json"), serde_json::to_string_pretty(&stats)?)?;
    println!("{stats}");
    Ok(())
}

fn exec(nodes: u32, schnorr: u8, k: usize) -> Result<()> {
    let roots: Vec<[u8; 32]> = (0..k).map(|i| bridge_core::sha(&[&(i as u32).to_le_bytes()])).collect();
    let mut b = ExecutorEnv::builder();
    b.write_frame(&input(nodes, schnorr, &roots));
    for r in &roots {
        b.add_assumption(ReceiptClaim::ok(Digest::from(CSV_SPIKE_STEP_ID), journal_of(r).to_vec()));
    }
    let s = ExecutorImpl::from_elf(b.build()?, CSV_SPIKE_STEP_ELF)?.run()?;
    println!(
        "{}",
        serde_json::json!({"nodes": nodes, "schnorr": schnorr == 1, "assumptions": k, "cycles_user": s.user_cycles,
                           "cycles_total": s.total_cycles, "segments": s.segments.len()})
    );
    Ok(())
}

fn poseidon(n: u32) -> Result<()> {
    let env = ExecutorEnv::builder().write_frame(&n.to_le_bytes()).build()?;
    let s = ExecutorImpl::from_elf(env, CSV_SPIKE_POSEIDON_ELF)?.run()?;
    let j = &s.journal.as_ref().context("journal")?.bytes;
    let cycles = u64::from_le_bytes(j[..8].try_into()?);
    println!(
        "{}",
        serde_json::json!({"permutations": n, "cycles_in_loop": cycles, "cycles_per_permutation": cycles as f64 / n as f64,
                           "cycles_user": s.user_cycles})
    );
    Ok(())
}

fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("id") => println!("{}", hex::encode(id())),
        Some("step") if a.len() >= 5 => step(Path::new(&a[2]), a[3].parse()?, a[4].parse()?, &a[5..])?,
        Some("exec") if a.len() == 5 => exec(a[2].parse()?, a[3].parse()?, a[4].parse()?)?,
        Some("poseidon") if a.len() == 3 => poseidon(a[2].parse()?)?,
        _ => bail!("usage: csv-spike id | step <out-dir> <nodes> <schnorr> [prev-dir]... | exec <nodes> <schnorr> <k> | poseidon <n>"),
    }
    Ok(())
}
