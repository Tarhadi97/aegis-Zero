# Handshake admission control

`aegis_zero::admission::AdmissionController` provides process-local limits for applications that perform expensive AEGIS handshakes.

## Example

```rust
use aegis_zero::admission::{AdmissionConfig, AdmissionController};
use std::time::Duration;

let admission = AdmissionController::new(AdmissionConfig {
    max_in_flight: 128,
    max_sources: 16_384,
    per_source_burst: 8,
    refill_interval: Duration::from_secs(1),
    source_idle_timeout: Duration::from_secs(300),
    max_source_id_len: 64,
})?;
let source_id = "normalized-client-address";
let _permit = admission.try_acquire(source_id)?;
// Hold _permit while running server_handshake(...).
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Integration requirements

- Derive a normalized source key at the transport boundary. Do not pass arbitrary headers, credentials, or unbounded client metadata.
- Acquire a permit before invoking `server_handshake`, and hold it until that operation completes.
- Apply a transport-level handshake deadline. This module does not spawn threads, wait for capacity, or cancel a handshake.
- Bound accepted sockets, input frame size, connection lifetime, and per-source traffic at the network layer too.
- Treat `RateLimited`, `AtCapacity`, and `SourceTableFull` as rejection signals; do not retry in a tight loop.
- Share controller clones across worker threads in one process. Each process or replica has independent limits; distributed deployments need an upstream shared limiter.
- This controller is not a substitute for firewall rules, load shedding, DDoS protection, or independent cryptographic review.

## State lifecycle

The source table has a fixed maximum size. Entries idle longer than `source_idle_timeout` are evicted when a new admission is attempted. If the table is full and no entry has expired, new sources are rejected. Tokens refill using monotonic `Instant`. State is in memory and resets on process restart. A permit releases its global slot on drop; applications must not intentionally forget permits.
