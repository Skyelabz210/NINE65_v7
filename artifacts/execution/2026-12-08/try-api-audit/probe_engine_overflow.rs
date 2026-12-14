use exact_transcendentals::cordic::{HyperbolicCordic, CordicEngine};
fn main() {
    let h = HyperbolicCordic::default();
    let c = CordicEngine::default();
    let s: i64 = 1 << 30;
    for k in [1i64, 10, 20, 21, 22, 23, 24, 25, 30, 40, 44, 45, 50, 100, 1000, 8_000_000_000] {
        for sign in [1i64, -1] {
            let arg = sign * k.saturating_mul(s);
            let r = std::panic::catch_unwind(|| h.exp(arg));
            println!("exp({}*2^30) -> {:?}", sign * k, r);
        }
    }
    for arg in [i64::MAX, i64::MIN, i64::MIN + 1, i64::MAX - 1] {
        let r = std::panic::catch_unwind(|| h.exp(arg));
        println!("exp({arg}) -> {:?}", r);
        let r = std::panic::catch_unwind(|| c.sincos(arg));
        println!("sincos({arg}) -> {:?}", r);
        let r = std::panic::catch_unwind(|| h.ln(arg));
        println!("ln({arg}) -> {:?}", r);
    }
    let r = std::panic::catch_unwind(|| h.ln(i64::MAX - s));
    println!("ln(MAX-S) -> {:?}", r);
    let r = std::panic::catch_unwind(|| h.ln(i64::MAX - s + 1));
    println!("ln(MAX-S+1) -> {:?}", r);
    // bit_reverse probe
    let bits: usize = std::env::args().count() - 1; // 0
    let r = std::panic::catch_unwind(|| 0usize.reverse_bits() >> (usize::BITS as usize - bits));
    println!("bit_reverse(0, 0) -> {:?}", r);
}
