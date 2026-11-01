#!/usr/bin/env python3
"""Turn wallet/demo/out/steps.json (run_demo.py) into the walkthrough video.

  python3 wallet/demo/render.py [--voice bm_george] [--speed 1.0]   writes wallet/demo/out/bridge-walkthrough.mp4
  python3 wallet/demo/render.py --tts say [--voice Samantha] [--rate 172]

One frame per narrated sentence: the step's slide (parties, technical notes, the step's transaction or message, the
bridge's outputs on L1, the account tree), with the sentence as a caption and the parts it talks about outlined.
Slides are HTML rendered by headless Chrome; the narration is Kokoro-82M (kokoro_tts.py, run under wallet/demo/.venv)
or macOS `say`; ffmpeg joins them. Also writes the captions as bridge-walkthrough.srt.
"""
import argparse
import html
import json
import os
import re
import shutil
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from PIL import Image

HERE = Path(__file__).resolve().parent
OUT = HERE / "out"
FRAMES = OUT / "frames"
CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
W, H, FPS = 1920, 1080, 30
GAP, STEP_GAP, CARD = 0.45, 0.9, 3.5     # seconds after a sentence, after a step's last sentence, title/end cards

CHIPS = {"setup": "Setup", "genesis": "Genesis", "deposit": "Deposit", "pay": "Pay off-chain", "prove": "Prove",
         "settle": "Settle", "gone": "Operator gone", "freeze": "Freeze", "rebuild": "Rebuild", "exit": "Exit",
         "recap": "Recap"}
VENV_PY = HERE / ".venv" / "bin" / "python"
# pronunciations: `say` spells letters only when they are spaced out; Kokoro spells acronyms itself (and reads a
# spaced "A" as the article), and takes phonemes as [word](/ipa/)
KOKORO_SPEECH = [(r"\b0xC2\b", "C 2"), (r"\bregtest\b", "[regtest](/ɹˈɛɡtɛst/)"),
                 (r"\bzkVM\b", "[zkVM](/zˈiː kˈA vˈiː ˈɛm/)")]     # British voices say "zed"
SPEECH = [(r"\bGSR\b", "G S R"), (r"\bID\b", "I D"), (r"\bDA\b", "D A"), (r"\bOP_TX\b", "OP T X"),
          (r"\bOP_RETURN\b", "OP return"), (r"\bzkVM\b", "Z K V M"), (r"\b0xC2\b", "C 2"), (r"\bL1\b", "L 1"),
          (r"\bL2\b", "L 2"), (r"\bsats\b", "sats")]

CSS = """
:root { --bg:#0c0f15; --panel:#141922; --panel2:#1a2030; --line:#262e40; --ink:#e8ecf4; --muted:#8a93a8; --dim:#566078;
  --head:#f7931a; --deposit:#3fbf7f; --frozen:#5b9dff; --payout:#c084fc; --coin:#7c8599; --data:#6b7385; --hl:#ffd166;
  --alice:#ff8fa3; --bob:#64d2ff; --operator:#f7931a; }
* { box-sizing:border-box; }
body { margin:0; width:1920px; height:1080px; background:var(--bg); color:var(--ink); overflow:hidden; position:relative;
  font:21px/1.35 -apple-system, "SF Pro Text", "Helvetica Neue", Arial, sans-serif; }
.mono, code { font-family:"SF Mono", Menlo, monospace; }
header { height:92px; display:flex; align-items:center; gap:20px; padding:0 48px; border-bottom:1px solid var(--line); }
.brand { color:var(--muted); font-size:17px; letter-spacing:.04em; }
.stepno { font:600 18px/1 "SF Mono", Menlo, monospace; color:var(--muted); border:1px solid var(--line);
  border-radius:8px; padding:8px 11px; }
h1 { font-size:36px; margin:0; font-weight:700; letter-spacing:-.01em; }
.meta { margin-left:auto; color:var(--muted); font-size:18px; text-align:right; line-height:1.5; }
.meta b { color:var(--ink); font-variant-numeric:tabular-nums; }
.badge { display:inline-block; padding:2px 10px; border-radius:20px; font-size:15px; font-weight:600;
  background:#2a2112; color:var(--head); border:1px solid #5a4218; }
.chips { display:flex; gap:7px; padding:12px 48px 0; }
.chip { flex:1; text-align:center; font-size:14px; padding:6px 0; border-radius:6px; background:var(--panel); color:var(--dim); }
.chip.done { color:var(--muted); background:var(--panel2); }
.chip.cur { background:var(--head); color:#15100a; font-weight:700; }
main { display:grid; grid-template-columns:520px 1fr; gap:22px; padding:16px 48px 0; height:770px; }
.col { display:flex; flex-direction:column; gap:18px; min-height:0; }
.card { background:var(--panel); border:1px solid var(--line); border-radius:14px; padding:16px 20px; min-height:0;
  transition:none; }
.card h2 { margin:0 0 10px; font-size:14px; letter-spacing:.09em; text-transform:uppercase; color:var(--muted); font-weight:600; }
.hl { outline:3px solid var(--hl); outline-offset:2px; box-shadow:0 0 0 9px rgba(255,209,102,.13); }
.dim { color:var(--muted); } .small { font-size:16px; }
.num { font-variant-numeric:tabular-nums; text-align:right; white-space:nowrap; }
/* parties */
table { border-collapse:collapse; width:100%; }
.parties td, .parties th { padding:7px 4px; }
.parties th { font-size:13px; color:var(--dim); text-transform:uppercase; letter-spacing:.08em; font-weight:600; text-align:right; }
.parties th:first-child { text-align:left; }
.parties tr.hl td { background:rgba(255,209,102,.07); }
.parties tr.hl { outline-offset:0; }
.who { display:flex; align-items:center; gap:10px; font-weight:600; }
.dot { width:12px; height:12px; border-radius:50%; display:inline-block; flex:none; }
.pend { display:block; font-size:15px; color:var(--hl); }
/* tech */
.tech ul { margin:0; padding:0; list-style:none; }
.tech li { font:15.5px/1.42 "SF Mono", Menlo, monospace; color:#c9d1e3; padding:6px 0 6px 16px; position:relative;
  overflow-wrap:anywhere;
  border-bottom:1px solid #1e2533; }
.tech li:last-child { border-bottom:0; }
.tech li::before { content:""; position:absolute; left:0; top:15px; width:6px; height:6px; border-radius:50%; background:var(--dim); }
/* transaction flow */
.stage { flex:none; height:392px; display:flex; flex-direction:column; }
.flow { display:grid; grid-template-columns:minmax(0,1fr) 46px 300px 46px minmax(0,1fr); align-items:center; flex:1; min-height:0; }
.side { display:flex; flex-direction:column; gap:12px; justify-content:center; }
.arrow { color:var(--dim); font-size:34px; text-align:center; }
.utxo { background:var(--panel2); border:1px solid var(--line); border-left:6px solid var(--coin); border-radius:10px; padding:10px 14px; }
.utxo .t { display:flex; justify-content:space-between; gap:12px; font-weight:600; }
.utxo .s { font:14.5px/1.35 "SF Mono", Menlo, monospace; color:var(--muted); margin-top:3px; }
.utxo .s > span:first-child { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; min-width:0; }
.k-head { border-left-color:var(--head); } .k-deposit { border-left-color:var(--deposit); }
.k-frozen { border-left-color:var(--frozen); } .k-payout { border-left-color:var(--payout); }
.k-data { border-left-color:var(--data); } .k-coin { border-left-color:var(--coin); }
.txbox { background:#1d1a13; border:1px solid #4a3a1c; border-radius:14px; padding:16px 18px; text-align:center; }
.txbox .l { font-size:23px; font-weight:700; }
.txbox .s { font:15px/1.5 "SF Mono", Menlo, monospace; color:var(--muted); }
.txbox .w { font-size:20px; margin-top:6px; color:var(--ink); }
.conf { font-size:14px; color:var(--deposit); white-space:nowrap; }
.conf.zero { color:var(--hl); }
/* bottom row */
.bottom { display:grid; grid-template-columns:500px 1fr; gap:18px; flex:1; min-height:0; }
.l1list { display:flex; flex-direction:column; gap:10px; }
.trees { display:grid; gap:16px; }
.trees.two { grid-template-columns:1fr 1fr; }
.tree { border-radius:10px; padding:4px; }
.tree .cap { font-size:15px; color:var(--muted); margin-bottom:6px; }
.tree .cap code { color:var(--ink); }
.tree td { padding:5px 6px; font-size:18px; border-bottom:1px solid #1f2635; }
.tree th { font-size:12.5px; color:var(--dim); text-transform:uppercase; letter-spacing:.08em; font-weight:600; padding:3px 6px; text-align:left; }
.tree th.num { text-align:right; }
.tree tr.chg td { color:var(--hl); }
.empty { color:var(--dim); font-style:italic; padding:8px 0; }
/* special panels */
.kv { display:grid; grid-template-columns:200px 1fr; gap:10px 18px; font-size:20px; }
.kv .k { color:var(--muted); }
.kv code { font-size:18px; }
.msgcard { background:var(--panel2); border:1px solid var(--line); border-left:6px solid var(--alice); border-radius:12px; padding:16px 22px; }
.pipe { display:grid; grid-template-columns:1fr 40px 1.2fr 40px 1fr; align-items:center; gap:0; }
.timeline { position:relative; height:150px; margin:70px 40px 0; }
.mark.first { transform:none; text-align:left; } .mark.first .tick { margin-left:0; }
.mark.last { transform:translateX(-100%); text-align:right; } .mark.last .tick { margin-right:0; }
.span { position:absolute; left:0; right:0; top:-46px; text-align:center; color:var(--muted); font-size:18px; }
.bar { position:absolute; left:0; right:0; top:52px; height:10px; border-radius:6px; background:linear-gradient(90deg,#2a3346,#3a4a66); }
.mark { position:absolute; top:24px; transform:translateX(-50%); text-align:center; font-size:15px; width:240px; }
.mark .tick { width:4px; height:40px; margin:0 auto 6px; border-radius:2px; background:var(--muted); }
.mark.bad .tick { background:#ff6b6b; } .mark.ok .tick { background:var(--deposit); }
.mark .lbl { margin-top:44px; }
.da { display:grid; grid-template-columns:1fr 1fr; gap:16px; }
.ent { font:15px/1.6 "SF Mono", Menlo, monospace; color:#c9d1e3; }
.check { margin-top:14px; font-size:20px; color:var(--deposit); }
.txs td { padding:7px 8px; border-bottom:1px solid #1f2635; font-size:18px; }
.txs th { font-size:13px; color:var(--dim); text-transform:uppercase; letter-spacing:.08em; text-align:left; padding:4px 8px; }
/* caption */
.caption { position:absolute; left:48px; right:48px; bottom:26px; height:136px; background:#090c12; border:1px solid var(--line);
  border-radius:16px; padding:0 34px; font-size:30px; line-height:1.38; display:flex; align-items:center; gap:22px; }
.caption .bar2 { width:6px; align-self:stretch; margin:22px 0; border-radius:3px; background:var(--head); flex:none; }
/* title / end cards */
.cardpage { display:flex; flex-direction:column; justify-content:center; height:1080px; padding:0 160px; }
.cardpage h1 { font-size:76px; letter-spacing:-.02em; }
.cardpage p { font-size:30px; color:var(--muted); max-width:1400px; }
.cardpage .row { display:flex; gap:14px; margin-top:30px; flex-wrap:wrap; }
.cardpage .row span { padding:8px 16px; border-radius:24px; background:var(--panel2); border:1px solid var(--line); font-size:22px; }
"""

COLORS = {"alice": "var(--alice)", "bob": "var(--bob)", "operator": "var(--operator)", "?": "var(--dim)"}


def esc(s):
    return html.escape(str(s))


def m(n):
    return "—" if n is None else f"{n:,}"


def short(h, n=8):
    return f"{h[:n]}…{h[-6:]}" if len(h) > n + 8 else h


def hlc(ids, *names):
    return " hl" if any(n in ids for n in names) else ""


# ---------------------------------------------------------------------------- panels
def parties(step, ids):
    rows = []
    for who in ("alice", "bob", "operator"):
        p = step["parties"][who]
        pend = p.get("l2_pending")
        l2 = m(p["l2"]) if p["l2"] is not None else '<span class="dim">no account</span>'
        if pend is not None and pend != p["l2"]:
            l2 += f'<span class="pend">→ {pend:,} pending</span>'
        l1 = m(p["l1"]) if p["l1"] else '<span class="dim">0</span>'
        rows.append(f'<tr class="{hlc(ids, "p-" + who).strip()}"><td><span class="who"><span class="dot" '
                    f'style="background:{COLORS[who]}"></span>{who.title()}</span></td>'
                    f'<td class="num">{l1}</td><td class="num">{l2}</td></tr>')
    return (f'<div class="card"><h2>Parties · sats</h2><table class="parties"><tr><th></th><th>L1</th>'
            f'<th>off-chain</th></tr>{"".join(rows)}</table></div>')


def tech(step, ids):
    if not step["tech"]:
        return ""
    lis = "".join(f"<li>{esc(t)}</li>" for t in step["tech"])
    h = "What each party needed" if step["id"] == "recap" else "Technically"
    return f'<div class="card tech{hlc(ids, "tech")}" style="flex:1"><h2>{h}</h2><ul>{lis}</ul></div>'


def utxo(o, cls="", extra=""):
    conf = ""
    if "conf" in o:
        conf = f'<span class="conf{" zero" if not o["conf"] else ""}">{o["conf"]:,} conf</span>' if o["conf"] \
            else '<span class="conf zero">mempool</span>'
    sub = o.get("sub") or o.get("note") or ""
    return (f'<div class="utxo k-{o["kind"]}{cls}"{extra}><div class="t"><span>{esc(o["label"])}</span>'
            f'<span class="num">{m(o["value"])}</span></div><div class="s" style="display:flex;justify-content:space-between;'
            f'gap:10px"><span>{esc(sub)}</span>{conf}</div></div>')


def flow(tx, ids):
    ins = []
    for i, x in enumerate(tx["vin"]):
        w = x["witness"]
        sub = x.get("path", "")
        if x.get("leaf"):
            sub += f" · witness {w['bytes']:,} B"
        if x["nseq"] not in (0xffffffff, 0xfffffffe):
            sub += f" · nSeq {x['nseq']}"
        ins.append(utxo({**x, "sub": sub}, hlc(ids, f"in{i}")))
    outs = [utxo({**x, "sub": x.get("note", "")}, hlc(ids, f"out{i}")) for i, x in enumerate(tx["vout"])]
    vo = f'<div class="s">varops {tx["varops"]:,} / {tx["budget"]:,}</div>' if tx.get("varops") else ""
    return (f'<div class="flow"><div class="side">{"".join(ins)}</div><div class="arrow">→</div>'
            f'<div class="txbox{hlc(ids, "tx")}"><div class="l">{esc(tx["label"])}</div>'
            f'<div class="s">{short(tx["txid"], 10)}</div><div class="w"><b>{tx["weight"]:,}</b> WU</div>'
            f'<div class="s">fee {tx["fee"]:,} sats</div>{vo}</div>'
            f'<div class="arrow">→</div><div class="side">{"".join(outs)}</div></div>')


def stage(step, ids, data):
    sid = step["id"]
    if step.get("tx"):
        body, title = flow(step["tx"], ids), "Transaction on L1"
    elif sid == "setup":
        title = "Bridge parameters"
        rows = [("accounts", f"D = 8 → up to 256 leaves in the account tree"),
                ("T_op", "144 blocks: after that anyone may settle (settle_any)"),
                ("T_freeze", "1,008 blocks without a settlement: anyone may freeze"),
                ("K", "144 blocks to honour a forced withdrawal request"),
                ("deposit refund", "R = 144 blocks"),
                ("verifier", f"{step.get('verifier', '')} (inside the head's settle leaves)")]
        body = '<div class="kv">' + "".join(f'<div class="k">{esc(k)}</div><div>{esc(v)}</div>' for k, v in rows) + "</div>"
    elif sid == "pay":
        g = step["msg"]
        title = "Off-chain message · no L1 transaction"
        body = (f'<div class="msgcard{hlc(ids, "msg")}"><div class="kv">'
                f'<div class="k">transfer</div><div>Alice → Operator, into the next batch</div>'
                f'<div class="k">from</div><div>leaf {g["from"]} (Alice)</div>'
                f'<div class="k">to</div><div><code>{short(g["to"])}</code> (Bob: no leaf yet → leaf {g["bob_idx"]})</div>'
                f'<div class="k">amount</div><div>{g["amount"]:,} sats</div>'
                f'<div class="k">nonce</div><div>{g["nonce"]}</div>'
                f'<div class="k">signature</div><div><code>{short(g["sig"], 16)}</code> (BIP 340, Alice\'s L2 key)</div>'
                f'</div></div>')
    elif sid == "prove":
        p = step["proof"]
        title = "Proof · off-chain"
        if data["real"]:
            mid = (f'<div class="txbox{hlc(ids, "proof")}"><div class="l">RISC Zero zkVM</div>'
                   f'<div class="s">ledger program · image {short(p["image_id"])}</div>'
                   f'<div class="w"><b>{p["seconds"]:.0f} s</b> on CPU</div>'
                   f'<div class="s">{p.get("cycles_user", 0):,} cycles · {p.get("segments", "?")} segment(s)</div></div>')
            right = (f'<div class="utxo k-data"><div class="t"><span>journal pi</span></div><div class="s">{short(p["pi"], 12)}</div></div>'
                     f'<div class="utxo k-data" style="margin-top:12px"><div class="t"><span>proof</span><span class="num">'
                     f'{p["item_bytes"]:,} B</span></div><div class="s">{p["items"]} witness items</div></div>')
        else:
            mid = (f'<div class="txbox{hlc(ids, "proof")}"><div class="l">ledger program</div>'
                   f'<div class="s">stand-in: oracle signs pi</div></div>')
            right = f'<div class="utxo k-data"><div class="t"><span>pi</span></div><div class="s">{short(p["pi"], 12)}</div></div>'
        left = ('<div class="utxo k-head"><div class="t"><span>Head #0 state</span></div><div class="s">old root, value, seq</div></div>'
                '<div class="utxo k-deposit" style="margin-top:12px"><div class="t"><span>Batch</span></div>'
                f'<div class="s">1 deposit · 1 transfer · DA {p["da_bytes"]} B</div></div>')
        body = (f'<div class="pipe" style="flex:1"><div>{left}</div><div class="arrow">→</div>{mid}'
                f'<div class="arrow">→</div><div>{right}</div></div>')
    elif sid == "gone":
        e = step["early"]
        title = "Waiting out T_freeze · no settlement"
        hb = e["height"] + 1 - e["age"]
        cur_age = step["height"] - hb + 1
        pct = lambda a: f"{min(100, a / 1008 * 100):.2f}%"  # noqa: E731
        body = (f'<div class="timeline"><div class="bar"></div>'
                f'<div class="span">T_freeze = 1,008 blocks ≈ 1 week of no settlement</div>'
                f'<div class="mark first" style="left:0%"><div class="tick"></div>head #1 confirmed<br><span class="dim">height {hb:,}</span></div>'
                f'<div class="mark bad{hlc(ids, "early")}" style="left:{pct(e["age"])}"><div class="tick"></div>'
                f'freeze at age {e["age"]}: refused<br><code class="dim">{esc(e["reason"])}</code></div>'
                f'<div class="mark ok last" style="left:{pct(cur_age)}"><div class="tick"></div>age {cur_age:,}: freeze leaf open'
                f'<br><span class="dim">height {step["height"] + 1:,}</span></div></div>')
    elif sid == "rebuild":
        title = "Bob's recovery data · read from L1"
        cards = []
        for d in step["da"]:
            ents = "".join(f'<div>leaf {x["idx"]}: {"new key " + short(x["pk"], 6) + ", " if x["new"] else ""}'
                           f'{x["bal"]:,} sats{", nonce +" + str(x["nonce_delta"]) if x["nonce_delta"] else ""}</div>'
                           for x in d["entries"])
            cards.append(f'<div class="utxo k-data"><div class="t"><span>{esc(d["tx"])} · {esc(d["where"])}</span>'
                         f'<span class="num">{d["bytes"]} B</span></div><div class="ent" style="margin-top:6px">{ents}</div></div>')
        body = (f'<div class="{hlc(ids, "da").strip()}" style="border-radius:12px"><div class="da">{"".join(cards)}</div></div>'
                f'<div class="check">✓ replayed root <code>{short(step["tree"]["root"], 10)}</code> = the root the frozen pool '
                f'commits to</div>')
    elif sid == "recap":
        title = "Every transaction in this walkthrough"
        rows = "".join(f'<tr><td>{esc(t["label"])}</td><td class="mono small dim">{short(t["txid"], 10)}</td>'
                       f'<td class="num">{t["weight"]:,} WU</td><td class="num">{t["fee"]:,} sats</td>'
                       f'<td class="num dim">{m(t["height"])}</td></tr>' for t in step["txs"])
        body = (f'<table class="txs{hlc(ids, "txs")}"><tr><th>transaction</th><th>txid</th><th class="num">weight</th>'
                f'<th class="num">fee</th><th class="num">height</th></tr>{rows}</table>')
    else:
        title, body = "", ""
    return f'<div class="card stage"><h2>{esc(title)}</h2>{body}</div>'


def tree_table(t, ids, key, changed=()):
    if not t["leaves"]:
        return f'<div class="tree{hlc(ids, key)}"><div class="cap">{esc(t["label"])}</div><div class="empty">no accounts</div></div>'
    rows = "".join(f'<tr class="{"chg" if x["idx"] in changed else ""}"><td class="num" style="text-align:left">{x["idx"]}</td>'
                   f'<td><span class="who"><span class="dot" style="background:{COLORS.get(x["who"], "var(--dim)")}"></span>'
                   f'{esc(x["who"].title())}</span></td><td class="num">{x["bal"]:,}</td><td class="num">{x["nonce"]}</td></tr>'
                   for x in t["leaves"])
    return (f'<div class="tree{hlc(ids, key)}"><div class="cap">{esc(t["label"])} · root <code>{short(t["root"], 6)}</code></div>'
            f'<table><tr><th>leaf</th><th>owner</th><th class="num">sats</th><th class="num">nonce</th></tr>{rows}</table></div>')


def bottom(step, ids):
    outs = "".join(utxo(o) for o in step["l1"]) or '<div class="empty">no bridge outputs yet</div>'
    l1 = f'<div class="card{hlc(ids, "l1")}"><h2>Bridge outputs on L1</h2><div class="l1list">{outs}</div></div>'
    t, p = step["tree"], step.get("pending")
    if p:
        cur = {x["idx"]: (x["bal"], x["nonce"]) for x in t["leaves"]}
        changed = {x["idx"] for x in p["leaves"] if cur.get(x["idx"]) != (x["bal"], x["nonce"])}
        trees = f'<div class="trees two">{tree_table(t, ids, "tree")}{tree_table(p, ids, "pending", changed)}</div>'
    else:
        trees = f'<div class="trees">{tree_table(t, ids, "tree")}</div>'
    return f'<div class="bottom">{l1}<div class="card"><h2>Account tree</h2>{trees}</div></div>'


def page(body):
    return f'<!doctype html><html><head><meta charset="utf-8"><style>{CSS}</style></head><body>{body}</body></html>'


def slide(data, k, step, sentence, ids):
    steps = data["steps"]
    chips = "".join(f'<div class="chip{" cur" if i == k else " done" if i < k else ""}">{esc(CHIPS.get(s["id"], s["id"]))}</div>'
                    for i, s in enumerate(steps))
    verifier = "RISC Zero proof" if data["real"] else "stand-in verifier"
    return page(
        f'<header><span class="stepno">{k + 1:02d} / {len(steps):02d}</span><h1>{esc(step["title"])}</h1>'
        f'<div class="meta">regtest · height <b>{step["height"]:,}</b><br><span class="badge">{verifier}</span></div></header>'
        f'<div class="chips">{chips}</div>'
        f'<main><div class="col">{parties(step, ids)}{tech(step, ids)}</div>'
        f'<div class="col">{stage(step, ids, data)}{bottom(step, ids)}</div></main>'
        f'<div class="caption"><div class="bar2"></div><div>{esc(sentence)}</div></div>')


def title_card(data):
    v = "a RISC Zero proof" if data["real"] else "the stand-in verifier"
    tags = ["Deposit", "Off-chain payment", "Onboarding without an L1 coin", f"Settlement with {v}",
            "Operator disappears", "Unilateral exit"]
    return page(f'<div class="cardpage"><div class="brand">gsr-bridge/v1 · regtest · GSR soft fork (Tapleaf 0xc2, OP_TX)</div>'
                f'<h1>A walkthrough of the bridge</h1><p>Alice deposits and pays Bob off-chain; the Operator settles; the '
                f'Operator disappears and Bob exits on his own. Every transaction is real, broadcast and mined.</p>'
                f'<div class="row">{"".join(f"<span>{esc(t)}</span>" for t in tags)}</div></div>')


def end_card(data):
    n = len(data["txs"])
    return page(f'<div class="cardpage"><h1>That was the whole lifecycle</h1><p>{n} L1 transactions, recorded by '
                f'<code>wallet/demo/run_demo.py</code> and rendered by <code>wallet/demo/render.py</code>.</p></div>')


# ---------------------------------------------------------------------------- media
def sig2(m):
    n = int(m.group().replace(",", ""))
    return f"{round(n, 2 - len(str(n))):,}"


def narration(sentence):
    """Amounts as spoken and captioned: two significant digits (the slides keep the exact numbers)."""
    return re.sub(r"\b\d[\d,]*\d\b(?=\s+(?:bytes|sats|weight units|items|seconds)\b)", sig2, sentence)


def speech(text, rules=SPEECH):
    for a, b in rules:
        text = re.sub(a, b, text)
    return text


def duration(path):
    r = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(path)],
                       capture_output=True, text=True, check=True)
    return float(r.stdout.strip())


def shoot(html_path, png_path):
    """Headless Chrome sometimes lays the page out in a viewport shorter than --window-size, so render taller and
    crop to the frame."""
    with tempfile.TemporaryDirectory() as prof:
        subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--force-device-scale-factor=1",
                        f"--window-size={W},{H + 200}", f"--user-data-dir={prof}", "--virtual-time-budget=500",
                        f"--screenshot={png_path}", html_path.as_uri()], capture_output=True, check=True)
    Image.open(png_path).crop((0, 0, W, H)).save(png_path)


def srt_time(t):
    ms = int(round(t * 1000))
    return f"{ms // 3600000:02d}:{ms // 60000 % 60:02d}:{ms // 1000 % 60:02d},{ms % 1000:03d}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tts", choices=["kokoro", "say"], default="kokoro")
    ap.add_argument("--voice", help="Kokoro: bm_george (default), af_heart, am_michael, ...; say: Samantha (default)")
    ap.add_argument("--speed", type=float, default=1.0, help="Kokoro speed")
    ap.add_argument("--rate", type=int, default=172, help="say: words per minute")
    ap.add_argument("--frames-only", action="store_true", help="render the PNGs, no audio or video")
    a = ap.parse_args()
    a.voice = a.voice or {"kokoro": "bm_george", "say": "Samantha"}[a.tts]
    if a.tts == "kokoro" and not a.frames_only and not VENV_PY.exists():
        raise SystemExit(f"no Kokoro venv: uv venv {HERE / '.venv'} --python 3.12 && uv pip install --python "
                         f"{HERE / '.venv'} kokoro==0.9.4 soundfile en_core_web_sm@https://github.com/explosion/"
                         "spacy-models/releases/download/en_core_web_sm-3.8.0/en_core_web_sm-3.8.0-py3-none-any.whl")
    data = json.loads((OUT / "steps.json").read_text())
    if FRAMES.exists():
        shutil.rmtree(FRAMES)
    FRAMES.mkdir(parents=True)

    # frames: title card, one per sentence, end card
    items = [{"name": "000-title", "html": title_card(data), "say": None, "pause": CARD}]
    for k, step in enumerate(data["steps"]):
        for j, (sentence, ids) in enumerate(step["say"]):
            sentence = narration(sentence)
            last = j == len(step["say"]) - 1
            items.append({"name": f"{k + 1:02d}-{j + 1:02d}-{step['id']}", "html": slide(data, k, step, sentence, ids),
                          "say": sentence, "pause": STEP_GAP if last else GAP, "fade_in": j == 0, "fade_out": last})
    items.append({"name": "999-end", "html": end_card(data), "say": None, "pause": CARD})
    for it in items:
        (FRAMES / f"{it['name']}.html").write_text(it["html"])
        if it["say"]:
            it["wav"] = FRAMES / f"{it['name']}.{'wav' if a.tts == 'kokoro' else 'aiff'}"

    def frame(it):
        shoot(FRAMES / f"{it['name']}.html", FRAMES / f"{it['name']}.png")
        if it["say"] and a.tts == "say" and not a.frames_only:
            subprocess.run(["say", "-v", a.voice, "-r", str(a.rate), "-o", str(it["wav"]), speech(it["say"])],
                           check=True)
        return it
    with ThreadPoolExecutor(6) as ex:
        frames = ex.map(frame, items)
        if a.tts == "kokoro" and not a.frames_only:     # one process, so the model loads once
            jobs = FRAMES / "kokoro-jobs.json"
            jobs.write_text(json.dumps([{"text": speech(it["say"], KOKORO_SPEECH), "out": str(it["wav"])}
                                        for it in items if it["say"]]))
            subprocess.run([str(VENV_PY), str(HERE / "kokoro_tts.py"), str(jobs), "--voice", a.voice,
                            "--speed", str(a.speed)], check=True, stdout=subprocess.DEVNULL,
                           env={**os.environ, "OMP_NUM_THREADS": "4"})     # Chrome has the other cores
        items = list(frames)
    print(f"{len(items)} frames", flush=True)
    if a.frames_only:
        return
    for it in items:
        if it["say"]:
            it["audio"] = duration(it["wav"])

    # one segment per frame, then concatenate (same codec parameters, so -c copy)
    segs, srt, t = [], [], 0.0
    for i, it in enumerate(items):
        dur = it.get("audio", 0) + it["pause"]
        seg = FRAMES / f"{it['name']}.mp4"
        vf = [f"fps={FPS}", "format=yuv420p"]
        if it.get("fade_in") or it["say"] is None:
            vf.append("fade=t=in:st=0:d=0.35")
        if it.get("fade_out") or it["say"] is None:
            vf.append(f"fade=t=out:st={dur - 0.35:.3f}:d=0.35")
        cmd = ["ffmpeg", "-y", "-v", "error", "-loop", "1", "-framerate", str(FPS), "-i", str(FRAMES / f"{it['name']}.png")]
        if it["say"]:
            cmd += ["-i", str(it["wav"])]
        else:
            cmd += ["-f", "lavfi", "-i", "anullsrc=r=44100:cl=mono"]
        cmd += ["-t", f"{dur:.3f}", "-vf", ",".join(vf), "-af", "apad", "-c:v", "libx264", "-preset", "medium",
                "-tune", "stillimage", "-crf", "20", "-c:a", "aac", "-b:a", "128k", "-ar", "44100", "-ac", "1",
                "-shortest", str(seg)]
        subprocess.run(cmd, check=True)
        segs.append(seg)
        if it["say"]:
            srt.append(f"{len(srt) + 1}\n{srt_time(t)} --> {srt_time(t + it['audio'])}\n{it['say']}\n")
        t += duration(seg)
    lst = FRAMES / "segments.txt"
    lst.write_text("".join(f"file '{s.name}'\n" for s in segs))
    joined, video = FRAMES / "joined.mp4", OUT / "bridge-walkthrough.mp4"
    subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "concat", "-safe", "0", "-i", str(lst), "-c", "copy",
                    str(joined)], check=True)
    # one loudness for the whole narration (Kokoro's raw output is about 9 dB quieter than `say`)
    subprocess.run(["ffmpeg", "-y", "-v", "error", "-i", str(joined), "-c:v", "copy", "-af",
                    "loudnorm=I=-16:TP=-1.5:LRA=11", "-c:a", "aac", "-b:a", "128k", "-ar", "44100",
                    "-movflags", "+faststart", str(video)], check=True)
    (OUT / "bridge-walkthrough.srt").write_text("\n".join(srt))
    print(f"{video} · {duration(video) / 60:.1f} min", flush=True)


if __name__ == "__main__":
    main()
