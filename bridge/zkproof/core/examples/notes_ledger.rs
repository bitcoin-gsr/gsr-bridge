//! Native run of the notes module's program (`bridge/notes.py::run_program`): `notes_ledger <input.bin | ->` prints
//! T_rest, th, pi, the DA blob, the payouts and the request results as JSON, or the rejection.
use bridge_core::{notes, Lift};
use std::io::Read;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let path = std::env::args().nth(1).expect("usage: notes_ledger <input.bin | ->");
    let mut input = Vec::new();
    if path == "-" {
        std::io::stdin().read_to_end(&mut input).expect("read stdin");
    } else {
        input = std::fs::read(&path).expect("read input");
    }
    match notes::parse(&input).and_then(|b| notes::run_notes(&b, &mut Lift::Sqrt(Vec::new()))) {
        Ok(t) => {
            let honoured: Vec<&str> = t.honoured.iter().map(|&h| if h { "true" } else { "false" }).collect();
            println!(
                r#"{{"ok":true,"t_rest":"{}","th":"{}","pi":"{}","da":"{}","payouts":"{}","honoured":[{}]}}"#,
                hex(&t.t_rest),
                hex(&t.th),
                hex(&t.pi),
                hex(&t.da),
                hex(&t.payouts),
                honoured.join(",")
            );
        }
        Err(r) => println!(r#"{{"ok":false,"error":"{}"}}"#, r.0),
    }
}
