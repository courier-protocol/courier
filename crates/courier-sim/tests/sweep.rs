//! Random worlds. The example `sweep` runs more seeds.

use courier_sim::sweep::{run, Stats};

fn seeds(range: std::ops::Range<u64>) -> Stats {
    let mut all = Stats::default();
    for s in range {
        all += run(s);
    }
    all
}

#[test]
fn seeds_0_to_31() {
    let threads: Vec<_> = (0..4)
        .map(|i| std::thread::spawn(move || seeds(i * 8..(i + 1) * 8)))
        .collect();
    let mut all = Stats::default();
    for t in threads {
        all += t.join().expect("a property does not hold");
    }
    // The sweep is of no use if the worlds do nothing.
    assert!(all.sessions > 1000 && all.uplinks > 200, "{all}");
    assert!(all.downlinks > 100 && all.reboots > 20, "{all}");
    assert!(
        all.server_restarts > 20 && all.gateway_restarts > 20,
        "{all}"
    );
}

#[test]
fn the_same_seed_gives_the_same_run() {
    assert_eq!(run(5), run(5));
}

/// Three deliveries of `message_2` failed at the only gateway, and `EID_hs` does not change. The
/// device gets its keys with the next handshake after 72 h. See `courier_sim::sweep::run`.
#[test]
fn first_handshake_after_three_failed_deliveries() {
    assert_eq!(run(104_584).late_handshakes, 1);
}
