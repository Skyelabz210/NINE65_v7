//! Trusted local process adapter, with a strict one-operation-per-line protocol.
use exact_transcendentals::order34::Order34Source;
use std::io::{self, BufRead};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut source = None::<Order34Source>;
    for line in io::stdin().lock().lines() {
        let line = line?;
        let (command, n) = line
            .split_once(' ')
            .ok_or("expected 'start N' or 'add N'")?;
        let n: i128 = n.parse()?;
        match command {
            "start" if source.is_none() => source = Some(Order34Source::descend(n)),
            "add" => source.as_mut().ok_or("missing source")?.advance_by(n),
            _ => return Err("unexpected operation".into()),
        }
        let s = source.as_ref().ok_or("missing source")?;
        let p = s
            .phases(&s.primary(), Some(&s.star()))
            .map_err(|_| "local event admission failed")?;
        println!("{} {}", p.order34, p.order10);
    }
    Ok(())
}
