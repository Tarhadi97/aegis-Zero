# Handshake admission integration requirements

The `AdmissionController` is a process-local resource gate. It is not a network
firewall, a distributed rate limiter, or a substitute for transport-level
timeouts. Integrators must satisfy every requirement below before exposing a
handshake endpoint.

## 1. Derive a trustworthy source identifier

- Derive the source identifier from the accepted socket's peer address or from
  an authenticated upstream proxy boundary.
- Never trust arbitrary client-supplied headers such as `X-Forwarded-For`.
  If a reverse proxy is used, accept forwarding metadata only from explicitly
  trusted proxy addresses and validate the complete proxy chain.
- Normalize IPv4 and IPv6 representations consistently before calling
  `try_acquire`. Decide explicitly whether IPv4-mapped IPv6 addresses map to
  the same bucket as their IPv4 address.
- Bound the identifier length before admission. Do not include raw request
  paths, tokens, usernames, or other attacker-controlled high-cardinality data.
- Account for NAT and shared egress: a per-address limit can affect many
  legitimate users behind one address. Add authenticated account or tenant
  fairness controls separately; do not replace network-source limits with
  user-controlled identifiers.

## 2. Hold the permit for the complete expensive operation

Acquire a permit before parsing or verifying expensive handshake material.
Keep it alive until the handshake succeeds or fails and all handshake work has
stopped. Rust's drop semantics release the reservation when the permit leaves
scope.

Do not release the permit merely because a handler has queued work for another
thread or task. If work continues asynchronously, move the permit into that
work item and retain it until completion or cancellation has actually stopped
the operation.

## 3. Enforce independent transport and service limits

The controller does not enforce any of the following. The application must
implement and test them independently:

- Maximum accepted sockets and total connections.
- Handshake deadline, read/write timeout, and cancellation.
- Bounded task queues and bounded per-connection memory.
- Maximum frame/request sizes before allocation.
- Global, per-tenant, and upstream rate limits across all processes and hosts.
- Backpressure and fair scheduling under overload.
- Connection closure and cleanup after handshake or authentication failure.

A permit does not interrupt a blocked socket operation. A handler that can block
indefinitely can exhaust all admission slots even though the controller itself
is functioning as designed.

## 4. Understand process-local scope

Cloned controllers share one in-process state. Separate processes, containers,
hosts, or regions do not share counters or token buckets. Deployments with more
than one process need an upstream distributed control or a gateway that enforces
global limits. Do not describe this type as a distributed limiter.

## 5. Fail closed and observe overload

Treat `StateUnavailable` as an admission failure. Do not bypass the controller
when its state cannot be read. Map capacity, rate-limit, and source-table
exhaustion to bounded responses; avoid exposing internal details to remote
clients.

Record non-secret metrics for admitted/rejected handshakes, rejection reason,
active permits, source-table pressure, handshake duration, and timeout counts.
Do not log credentials, private keys, session secrets, or full handshake
payloads. Alert on sustained saturation and unexpected source-table churn.

## 6. Minimum integration test matrix

Before deployment, test:

1. Global capacity under concurrent requests.
2. Per-source burst and refill behavior.
3. Source-table exhaustion and idle eviction.
4. Permit release after success, error, panic/unwind where enabled, and
   cancellation.
5. Deadline expiry while a handshake is in progress.
6. Connection and queue bounds under slow-client load.
7. Multiple processes/hosts to prove that any claimed global limit is actually
   enforced by the selected upstream component.
8. Spoofed forwarding headers and IPv4/IPv6 normalization.

## Security boundary

Passing these tests demonstrates only the tested integration behavior. It does
not establish resistance to volumetric DDoS, distributed abuse, compromised
proxies, or attacks against the application and network infrastructure.
