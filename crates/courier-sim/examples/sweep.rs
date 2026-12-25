//! Runs random worlds for a time and reports the seeds that fail.
//!
//! `cargo run --release -p courier-sim --example sweep -- [seconds] [first seed]`

use courier_sim::sweep::{run, Stats};
use std::panic::catch_unwind;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn main() {
    let mut args = std::env::args().skip(1).map(|a| a.parse::<u64>());
    let mut number = |default| match args.next() {
        None => default,
        Some(Ok(n)) => n,
        Some(Err(_)) => {
            eprintln!("usage: sweep [seconds] [first seed]");
            std::process::exit(2);
        }
    };
    let (seconds, first) = (number(60), number(0));
    let end = Instant::now() + Duration::from_secs(seconds);
    let next = Arc::new(AtomicU64::new(first));
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get().min(8));
    let workers: Vec<_> = (0..threads)
        .map(|_| {
            let next = next.clone();
            std::thread::spawn(move || {
                let (mut all, mut failed) = (Stats::default(), Vec::new());
                while Instant::now() < end {
                    let seed = next.fetch_add(1, Relaxed);
                    match catch_unwind(|| run(seed)) {
                        Ok(s) => all += s,
                        Err(_) => failed.push(seed),
                    }
                }
                (all, failed)
            })
        })
        .collect();
    let (mut all, mut failed) = (Stats::default(), Vec::new());
    for w in workers {
        if let Ok((s, f)) = w.join() {
            all += s;
            failed.extend(f);
        }
    }
    println!("seeds from {first}: {all}");
    if !failed.is_empty() {
        failed.sort_unstable();
        println!("{} failed seeds: {failed:?}", failed.len());
        std::process::exit(1);
    }
    println!("no failed seed");
}
