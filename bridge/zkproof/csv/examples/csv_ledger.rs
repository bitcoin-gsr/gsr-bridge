//! Native run of the Shielded CSV settlement program (`bridge/shielded.py::run_program`): `csv_ledger <input.bin | ->`
//! prints T_rest, th, pi, the DA blob, the payouts, the request results and the step claims it verifies (each
//! needs a receipt when proven) as JSON, or the rejection.
use csv_core::{settle, Claims, Lift};
use std::io::Read;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let path = std::env::args().nth(1).expect("usage: csv_ledger <input.bin | ->");
    let mut input = Vec::new();
    if path == "-" {
        std::io::stdin().read_to_end(&mut input).expect("read stdin");
    } else {
        input = std::fs::read(&path).expect("read input");
    }
    let mut claims = Claims::default();
    match settle::parse(&input).and_then(|b| settle::run_program(&b, &mut claims, &mut Lift::Sqrt(Vec::new()))) {
        Ok(t) => {
            let honoured: Vec<&str> = t.honoured.iter().map(|&h| if h { "true" } else { "false" }).collect();
            let cl: Vec<String> = claims.0.iter().map(|(i, j)| format!(r#"["{}","{}"]"#, hex(i), hex(j))).collect();
            println!(
                r#"{{"ok":true,"t_rest":"{}","th":"{}","pi":"{}","da":"{}","payouts":"{}","honoured":[{}],"claims":[{}]}}"#,
                hex(&t.t_rest),
                hex(&t.th),
                hex(&t.pi),
                hex(&t.da),
                hex(&t.payouts),
                honoured.join(","),
                cl.join(",")
            );
        }
        Err(r) => println!(r#"{{"ok":false,"error":"{}"}}"#, r.0),
    }
}
