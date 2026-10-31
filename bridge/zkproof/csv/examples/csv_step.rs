//! Native run of a Shielded CSV client step (`bridge/shielded.py::run_step`): `csv_step <input.bin | ->` prints the
//! journal, the output root and slots, the new state and the claims the step verifies (each needs a receipt when
//! proven) as JSON, or the rejection.
use csv_core::{step, Claims};
use std::io::Read;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let path = std::env::args().nth(1).expect("usage: csv_step <input.bin | ->");
    let mut input = Vec::new();
    if path == "-" {
        std::io::stdin().read_to_end(&mut input).expect("read stdin");
    } else {
        input = std::fs::read(&path).expect("read input");
    }
    let mut claims = Claims::default();
    match step::parse_step(&input).and_then(|s| step::run_step(&s, &mut claims)) {
        Ok(o) => {
            let cl: Vec<String> = claims.0.iter().map(|(i, j)| format!(r#"["{}","{}"]"#, hex(i), hex(j))).collect();
            let slots: Vec<String> = o.slots.iter().map(|s| format!(r#""{}""#, hex(s))).collect();
            let e = &o.essence;
            println!(
                r#"{{"ok":true,"journal":"{}","out_root":"{}","slots":[{}],"bal":{},"spent_root":"{}","spent_count":{},"tx_hash":"{}","claims":[{}]}}"#,
                hex(&o.journal),
                hex(&o.out_root),
                slots.join(","),
                e.bal,
                hex(&e.spent_root),
                e.spent_count,
                hex(&o.partial.tx_hash),
                cl.join(",")
            );
        }
        Err(r) => println!(r#"{{"ok":false,"error":"{}"}}"#, r.0),
    }
}
