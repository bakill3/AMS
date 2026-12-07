//! Wall-clock benchmarks for the cryptographic core, natively. The browser runs the same
//! code as wasm, which is slower; see docs/BENCHMARKS.md for how to read these numbers.
//!
//!   cargo run --release --locked --example bench [-- --json]
//!
//! Each figure is the median of several runs, so one slow run (a context switch, a cache
//! miss) does not move it. Fixed group sizes and message sizes make runs comparable.

use ams_core::mls::MlsClient;
use ams_core::olm::{InboundGroup, OlmAccount, OutboundGroupSession};
use std::time::Instant;

fn median(mut samples: Vec<f64>) -> f64 {
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    samples[samples.len() / 2]
}

/// Median of `runs` timings of `f`, in milliseconds.
fn time_ms(runs: usize, mut f: impl FnMut()) -> f64 {
    median(
        (0..runs)
            .map(|_| {
                let t = Instant::now();
                f();
                t.elapsed().as_secs_f64() * 1e3
            })
            .collect(),
    )
}

/// A group of `n` members created by one commit, with every member joined.
fn group(n: usize, tag: &str) -> (MlsClient, Vec<MlsClient>) {
    let creator = MlsClient::new(&format!("u0/{tag}")).unwrap();
    creator.create_group(tag).unwrap();
    let others: Vec<MlsClient> = (1..n).map(|i| MlsClient::new(&format!("u{i}/{tag}")).unwrap()).collect();
    if !others.is_empty() {
        let kps: Vec<String> = others.iter().map(|c| c.key_package().unwrap()).collect();
        let out = creator.add_members(tag, &kps).unwrap();
        creator.merge_pending_commit(tag).unwrap();
        let all: Vec<_> = std::iter::once(creator.leaf()).chain(others.iter().map(MlsClient::leaf)).collect();
        for c in &others {
            c.join_from_welcome(out.welcome.as_deref().unwrap(), |_| Ok(all.clone())).unwrap();
        }
    }
    (creator, others)
}

fn main() {
    let json = std::env::args().any(|a| a == "--json");
    let mut rows: Vec<(String, f64, &str)> = Vec::new();
    let mut row = |name: String, value: f64, unit: &'static str| {
        if !json {
            println!("{name:<58} {value:>10.3} {unit}");
        }
        rows.push((name, value, unit));
    };

    row(
        "MLS client and key package (hybrid suite)".into(),
        time_ms(15, || {
            let c = MlsClient::new("b/k").unwrap();
            c.key_package().unwrap();
        }),
        "ms",
    );

    for n in [2usize, 8, 32, 128] {
        let kps_for =
            |tag: &str| -> Vec<String> { (1..n).map(|i| MlsClient::new(&format!("x{i}/{tag}")).unwrap().key_package().unwrap()).collect() };
        // Members' key packages are made before the clock starts: only the creator's work counts.
        row(
            format!("MLS create group of {n} in one commit"),
            median(
                (0..5)
                    .map(|i| {
                        let tag = format!("c{n}-{i}");
                        let kps = kps_for(&tag);
                        let c = MlsClient::new(&format!("o/{tag}")).unwrap();
                        let t = Instant::now();
                        c.create_group(&tag).unwrap();
                        c.add_members(&tag, &kps).unwrap();
                        c.merge_pending_commit(&tag).unwrap();
                        t.elapsed().as_secs_f64() * 1e3
                    })
                    .collect(),
            ),
            "ms",
        );

        let tag = format!("g{n}");
        let (alice, others) = group(n, &tag);
        let bob = &others[0];
        let payload = vec![7u8; 1024];
        row(
            format!("MLS encrypt 1 KiB in a group of {n}"),
            time_ms(51, || {
                alice.encrypt(&tag, &payload).unwrap();
            }),
            "ms",
        );
        // The parts of a send that are not MLS itself: reading the group's state (epoch()
        // does nothing else) and the whole-client snapshot the browser saves after every
        // encrypt and decrypt.
        row(
            format!("MLS read group state (epoch), group of {n}"),
            time_ms(51, || {
                alice.epoch(&tag).unwrap();
            }),
            "ms",
        );
        row(
            format!("MLS whole-client snapshot, group of {n}"),
            time_ms(21, || {
                alice.snapshot().unwrap();
            }),
            "ms",
        );
        row(
            format!("MLS encrypt 1 KiB + snapshot (browser send), group of {n}"),
            time_ms(21, || {
                alice.encrypt(&tag, &payload).unwrap();
                alice.snapshot().unwrap();
            }),
            "ms",
        );
        // Only the receiver's processing is timed; each sample needs a fresh message.
        row(
            format!("MLS decrypt 1 KiB in a group of {n}"),
            median(
                (0..51)
                    .map(|_| {
                        let m = alice.encrypt(&tag, &payload).unwrap();
                        let t = Instant::now();
                        bob.process(&tag, &m, &[alice.leaf()]).unwrap();
                        t.elapsed().as_secs_f64() * 1e3
                    })
                    .collect(),
            ),
            "ms",
        );
        // A member rotating its own leaf, and a receiver applying that commit. bob stays in
        // step; the other members fall behind, which does not affect alice's or bob's cost.
        let (mut send, mut recv) = (Vec::new(), Vec::new());
        for _ in 0..9 {
            let t = Instant::now();
            let out = alice.self_update(&tag).unwrap();
            alice.merge_pending_commit(&tag).unwrap();
            send.push(t.elapsed().as_secs_f64() * 1e3);
            let t = Instant::now();
            bob.process(&tag, &out.commit, &[alice.leaf()]).unwrap();
            recv.push(t.elapsed().as_secs_f64() * 1e3);
        }
        row(format!("MLS update commit, sender, group of {n}"), median(send), "ms");
        row(format!("MLS update commit, receiver, group of {n}"), median(recv), "ms");
        row(format!("MLS snapshot size, group of {n}"), alice.snapshot().unwrap().len() as f64 / 1024.0, "KiB");
    }

    // Olm (v3 one-to-one) and Megolm (v3 group).
    let alice = OlmAccount::new();
    let mut bob = OlmAccount::new();
    bob.generate_one_time_keys(1);
    let otk = bob.one_time_keys().into_values().next().unwrap();
    let mut a = alice.create_outbound_session(&bob.identity_keys().curve25519, &otk).unwrap();
    let first = a.encrypt(b"hi").unwrap();
    let (mut b, _) = bob.create_inbound_session(&alice.identity_keys().curve25519, &first.body).unwrap();
    a.decrypt(&b.encrypt(b"ok").unwrap()).unwrap();
    let payload = vec![7u8; 1024];
    row(
        "Olm encrypt + decrypt 1 KiB".into(),
        time_ms(201, || {
            let m = a.encrypt(&payload).unwrap();
            b.decrypt(&m).unwrap();
        }),
        "ms",
    );
    let mut out = OutboundGroupSession::new();
    let mut inb = InboundGroup::new(&out.session_key()).unwrap();
    row(
        "Megolm encrypt + decrypt 1 KiB".into(),
        time_ms(201, || {
            let m = out.encrypt(&payload);
            inb.decrypt(&m).unwrap();
        }),
        "ms",
    );

    if json {
        let body: Vec<String> = rows.iter().map(|(n, v, u)| format!("{{\"name\":{n:?},\"value\":{v:.4},\"unit\":{u:?}}}")).collect();
        println!("[{}]", body.join(","));
    }
}
