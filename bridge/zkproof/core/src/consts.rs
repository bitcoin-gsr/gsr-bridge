// Code-version constants of gsr-bridge/v1 (bridge.N_W, bridge.W_ROOT); compiled into the guest so the
// image ID fixes them. `difftest.py` checks them against covenants.py before every run.
pub const N_W: [u8; 32] = hex32("cf70b042c92f367ebcdde48ebd81ee6e9a8ecb7d087282ea0dfcfc37d215cd2d");
pub const W_ROOT: [u8; 32] = hex32("a681d56049b619d5ff42aedf459ee26dbb6540c640942c604a4505980faf59c0");

const fn hex32(s: &str) -> [u8; 32] {
    const fn nib(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("hex"),
        }
    }
    let b = s.as_bytes();
    assert!(b.len() == 64);
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = nib(b[2 * i]) << 4 | nib(b[2 * i + 1]);
        i += 1;
    }
    out
}
