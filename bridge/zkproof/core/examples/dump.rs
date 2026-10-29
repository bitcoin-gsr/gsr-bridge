//! Native run of the guest's code: `dump <input.bin>` prints, per bridge, T_rest, th and pi as JSON, or the
//! rejection. `difftest.py` compares T_rest and th byte for byte with ledger.py (the guest's journal holds
//! only the pi values).
use bridge_core::{parse, run_program};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let input = std::fs::read(std::env::args().nth(1).expect("usage: dump <input.bin>")).expect("read input");
    let result = parse(&input).and_then(|bs| bs.iter().map(run_program).collect::<Result<Vec<_>, _>>());
    match result {
        Ok(ts) => {
            let rows: Vec<String> = ts
                .iter()
                .map(|t| format!(r#"{{"t_rest":"{}","th":"{}","pi":"{}"}}"#, hex(&t.t_rest), hex(&t.th), hex(&t.pi)))
                .collect();
            println!(r#"{{"ok":true,"bridges":[{}]}}"#, rows.join(","));
        }
        Err(r) => println!(r#"{{"ok":false,"error":"{}"}}"#, r.0),
    }
}
