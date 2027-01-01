//! Long random runs of the record layer against a hostile network, checked
//! against a small reference model. A run is fully decided by its seed, except
//! for the session keys, so a failure can be run again.

use aegis_zero::{server_handshake, AegisError, ClientHandshake, IdentitySecretKey, Session};

const RUNS: u64 = 100;
const STEPS: usize = 300;

/// xorshift64*: enough to pick operations, and the same on every platform.
struct Random(u64);

impl Random {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize % bound
    }
}

/// What one side has sent, and how far the other side has got.
#[derive(Default)]
struct Wire {
    /// The bytes on the network, and what they carry (`None` closes).
    records: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    delivered: usize,
    closed: bool,
}

impl Wire {
    fn peer_has_closed(&self) -> bool {
        self.closed && self.delivered == self.records.len()
    }
}

fn channel(identity: &IdentitySecretKey) -> [Session; 2] {
    let (pending, hello) = ClientHandshake::start().expect("start");
    let (server, reply) = server_handshake(identity, &hello, b"chaos").expect("server");
    let client = pending
        .finish(&identity.public_key(), &reply, b"chaos")
        .expect("client");
    [client, server]
}

fn run(identity: &IdentitySecretKey, seed: u64) {
    let mut random = Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let mut ends = channel(identity);
    // `wires[i]` carries what `ends[i]` sends. Its index is also the AAD.
    let mut wires = [Wire::default(), Wire::default()];

    for step in 0..STEPS {
        let from = random.below(2);
        let to = 1 - from;
        let at = format!("seed {seed}, step {step}");
        match random.below(16) {
            // Send data.
            0..=4 => {
                let data = vec![random.below(256) as u8; random.below(48)];
                match ends[from].seal(&data, &[from as u8]) {
                    Ok(record) => {
                        assert!(!wires[from].closed, "sealed after close: {at}");
                        wires[from].records.push((record, Some(data)));
                    }
                    Err(error) => {
                        assert!(wires[from].closed, "{error}: {at}");
                        assert_eq!(error, AegisError::Closed, "{at}");
                    }
                }
            }
            // Close, rarely, so that runs stay interesting.
            5 if random.below(6) == 0 => match ends[from].close(&[from as u8]) {
                Ok(record) => {
                    assert!(!wires[from].closed, "closed twice: {at}");
                    wires[from].records.push((record, None));
                    wires[from].closed = true;
                }
                Err(error) => assert_eq!(error, AegisError::Closed, "{at}"),
            },
            // The network behaves: the next record arrives.
            5..=10 => {
                let next = wires[from].delivered;
                if let Some((record, data)) = wires[from].records.get(next) {
                    let got = ends[to]
                        .open(record, &[from as u8])
                        .unwrap_or_else(|error| panic!("{error}: {at}"));
                    assert_eq!(got.as_deref(), data.as_ref(), "{at}");
                    wires[from].delivered += 1;
                }
            }
            // The network attacks: any record ever sent, by either side, as it
            // is or damaged. Only the expected one may get through, and here it
            // is never delivered unharmed.
            _ => {
                let source = random.below(2);
                let count = wires[source].records.len();
                if count == 0 {
                    continue;
                }
                let index = random.below(count);
                let mut record = wires[source].records[index].0.clone();
                let mut aad = [source as u8];
                let damage = random.below(6);
                let spot = random.below(record.len());
                match damage {
                    0 => record[spot] ^= 1 << random.below(8),
                    1 => record.truncate(spot),
                    2 => record.push(0),
                    3 => aad[0] ^= 1,
                    _ => {}
                }
                let expected = source == from && index == wires[from].delivered;
                if damage >= 4 && expected {
                    continue;
                }
                assert!(
                    ends[to].open(&record, &aad).is_err(),
                    "accepted a forged, replayed or misplaced record: {at}"
                );
            }
        }
        // Each side knows the stream ended exactly when the close has arrived.
        for side in 0..2 {
            assert_eq!(
                ends[1 - side].peer_closed(),
                wires[side].peer_has_closed(),
                "{at}"
            );
        }
    }
}

#[test]
fn a_hostile_network_never_changes_what_arrives() {
    let identity = IdentitySecretKey::from_seed(&[7; 64]);
    // The nightly job raises this a long way.
    let runs = std::env::var("AEGIS_CHAOS_RUNS")
        .ok()
        .and_then(|runs| runs.parse().ok())
        .unwrap_or(RUNS);
    for seed in 0..runs {
        run(&identity, seed);
    }
}
