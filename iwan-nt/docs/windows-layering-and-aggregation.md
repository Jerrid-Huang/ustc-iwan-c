# Windows layering and WAN aggregation

Status: design for porting the Linux L1/L2/L3 split and the WAN-aggregation
feature to iwan-nt. It changes user-mode structure, the driver control ABI
and the driver session table; the wire stays exactly as Linux emits it
(T_AGG_ID 0x11 is already in `src/common/protocol.h` and is a no-op for
servers that do not know it).

## 1. Current Windows shape

- One kernel driver (`iwan_nt.sys`) is the whole data plane: NDIS miniport,
  WSK UDP transport, OPEN/ECHO handshake, session table, keepalive, link
  state. The handshake lives in the driver, not in user mode.
- User mode (`iwannt-ctl.exe`) is a test/diagnostic tool: it drives the
  driver through IOCTLs (`iwan_nt_ioctl.h`, device 0x8394) and prints
  counters. It never builds frames; `open` only dry-runs the OPEN builder.
- The transport carries one session today (`SET_SESSION` copies
  Sid/Token/Encrypted/Key into `IWAN_NT_INGRESS_SESSION`; `SET_PEER` +
  `START_PEER` hand credentials to the driver, which runs OPEN/ECHO).

So the Linux "front end / L1 daemon / L2 agent" split does not exist: the
front end is a debug tool, and the plane is inside the driver. The port is
therefore mostly about *adding a service boundary* and *making the plane
multi-route*, not about moving packet code.

## 2. Target layering on Windows

| Linux | Windows | owner |
|---|---|---|
| L3 `iwan` front end | `iwan.exe` (win-ui) + `iwannt-ctl.exe` | user |
| L1 `iwand-tun` daemon | `iwan-ui-svc.exe` (existing Go service, LocalSystem) | SYSTEM |
| L2 `iwand-socks` agent | in-process inside `iwan.exe` (no separate process) | user |
| plane_* workers | the driver (`iwan_nt.sys`) | kernel |

Rules carried over from Linux:

1. **The front end never opens the driver.** It speaks to the L1 service
   over a named pipe and prints state; it links no session code (the Linux
   criterion "`bin/iwan` must not contain `plane_*` symbols" becomes "the
   front end must not include `iwan_nt_ioctl.h`").
2. **L1 owns the driver handle, address/route/MTU configuration and the
   route set.** It parses the profile, probes routes, starts sessions and
   reports status. It runs as LocalSystem so it can create the miniport,
   set routes and open the WSK socket.
3. **L2 runs inside the L1 service process.** Windows has no network
   namespaces, so there is no separate per-user `iwan-l2.exe`; the SOCKS5
   agent is one more component of the existing service, which already
   holds the unsealed profile and opens the outer sessions itself. The GUI
   is a thin client that starts, stops and observes it over the broker.
   The earlier plan put L2 in `iwan.exe`; that was dropped because the
   password is sealed with the service account's DPAPI scope and the
   broker pipe is writable by Interactive Users, so handing the plaintext
   to the GUI would have exposed every tunnel password to any interactive
   process. The agent is NEW code (`iwan-win-ui` had no SOCKS layer): the
   Linux userspace socks path (`src/socks/*`, ~5.7k lines C: SOCKS5
   CONNECT, the userspace OPEN handshake, DATA framing, per-connection
   route pinning) is ported to Go, not moved. It needs no driver change
   because it opens its own outer UDP sessions, exactly like `iwan socks`
   on Linux.
4. **IPC = the existing named-pipe broker.** The Windows client already
   ships a JSON broker over `\\.\pipe\iwan-ui` between the GUI and the
   service; keep that framing (the Linux `struct iwan_req`/AF_UNIX layout
   stays a Linux detail) and extend the JSON with the route array and
   per-route state. The pipe ACL stays SYSTEM + Administrators + the owning
   user.

### What L1 does per profile

```
parse the Linux .conf profile ([Server <name>] blocks)
for each route: PING the endpoint (PT_PING_REQ, 24-byte frame, 3 s)
if Aggregate = off and routes > 1: sort by RTT, install route 0
if Aggregate = on: require identical inner IP + inner IPv6, MTU = min,
                  gateway = majority (warn on split)
for each installed route: SET_PEER + START_PEER on its own session slot
configure the adapter: address/prefix, route to the inner gateway, MTU
poll GET_STATS/GET_LEASE: publish status.json + pipe events
on link down (driver reports peer loss): re-handshake the next route
```

### Config format (unified with Linux)

The Windows profile IS the Linux `.conf`, not an ini-derived variant:
`[Server <name>]` blocks with `Endpoint = host:port`, `User`, `Pass`,
optional `Salt`; `Aggregate = on|off`; one route per server block, times
every egress NIC. The L1 service (the Go `iwan-ui-svc.exe`) parses it with
`iwan-win-ui/internal/conf`, a Go port of `iwan-linux/src/common/conf.c`
with the same acceptance and error classes; the GUI uses the same package,
so display, validation and the service cannot disagree.

The PING probe is a plain UDP socket in L1 (source port per route, as on
Linux); it does not need the driver. Only OPEN/ECHO/DATA stay in the
driver.

## 3. Multi-route driver

Needed for aggregation (and for `Aggregate = off` failover): the transport
must hold up to 8 sessions, one per route, each with its own WSK socket,
peer address and handshake state.

- DONE (b166fb2): `IWAN_NT_CREDENTIALS_ABI` carries `RouteIndex` (176)
  and `AggregationId` (180), 176 -> 184 bytes; the size is the version
  marker (the driver refuses a shorter buffer) and a `_Static_assert`
  keeps it honest.
- `driver/iwan_nt_transport.c`: `IWAN_NT_TRANSPORT` becomes an array of
  route slots (`IWAN_NT_MAX_ROUTES 8`) plus a shared TX path. Each slot
  owns a `WSK_SOCKET`, peer address, session and handshake timers.
- `driver/iwan_nt_session.c`: `IwanNtSessionBuildOpen` gains
  `AggregationId` in `IWAN_NT_SESSION_OPEN` and emits `T_AGG_ID` (0x11,
  4-byte BE value) right after ENCRYPT **only when it is non-zero**; the
  capacity guard grows by 6 bytes in that case and the zero case stays
  byte-identical to today. WIRE CONSTRAINT: the production reference
  server answers an OPEN carrying an unknown TLV with a minimal ACK,
  sid 0 and no session (iwan-linux f98faa7 removed such a TLV for this
  reason), so `AggregationId` stays 0 unless the peer is known to group
  by T_AGG_ID (the in-tree iwan-server); it is never derived from
  `Aggregate = on`.
- DONE (b166fb2): `driver/iwan_nt_ingress.c` keys its table by
  (RouteIndex, Sid), so two routes cannot claim each other's frames; route
  0 with the old Sid behaves exactly as before.
- TX: one route per frame today. The ECF scheduler (mirroring
  `kernel/iwan_agg.c`: per-flow pinning, the rate-aware two-tier choice,
  weighted round robin for non-TCP) is IN SCOPE and lands after the
  multi-route transport; the wire does not change. The per-route MTU is
  route-attach plumbing, not scheduler state. See
  `docs/ecf-port-plan.md`.

## 4. Aggregation semantics (identical to Linux)

- `Aggregate = off` (default): probe every route once, install the lowest
  RTT, keep the rest in RTT order as backups; fail over on session loss.
  A single route skips probing (historical behaviour).
- `Aggregate = on`: every route is opened on its own slot. The profile
  key `AggregationId = <u32>` (default 0) is the switch for `T_AGG_ID`:
  0 never sends it (the reference deployment answers an unknown OPEN TLV
  with a minimal ACK and no session), and a non-zero value sends the same
  id on every route of a server known to group by it (the in-tree
  `iwan-server`; the Linux client never sends the TLV). With the default,
  the group is validated by the consistency check instead: all routes must
  agree on the inner address, the MTU is the minimum, and a split gateway
  is a warning (majority wins). A server that hands out a different lease
  per route fails the profile rather than silently degrading.
- TUN-plane only features on Linux (SO_BINDTODEVICE egress binding) do not
  map: Windows binds a route to a local address via `--bind-ip`
  (`IWAN_NT_ADDR_ABI`) instead.

## 5. Tests

Host tests (no driver needed, in `tests/`):

- `session_test.c` (done): OPEN with AggregationId 0 and non-zero; TLV
  order and the +6 capacity guard; salted/un-salted unchanged.
- `ingress_test.c` (done): two routes sharing one Sid.
- `peer_test.c`: keepalive on a route slot; a second route starting while
  the first is up (VM work; the peer state machine is already per-slot).
- `route_test.c` (done): slot table, SET_PEER/START_PEER/STOP_PEER
  sequencing, route selection, and cancellation of a timed-out stop.
- `agg_test.c` (done): the ECF scheduler ? flow-key parser (v4, v6 with
  extension headers, fragments), the two tiers with their exact scores and
  the 1 Gbit/s probe default, the ACK credit rule, per-bucket aging, head
  eviction, route purge and weighted round robin.
- `batch_test.c` (done): the (route, family) grouping of one flush, which
  is what keeps one provider call on one session.
- The profile parser, the route model/failover and the Aggregate=on
  consistency check are Go, not C host tests: `iwan-win-ui/internal/conf`,
  `internal/config`, `internal/iwan/routes_test.go`,
  `internal/iwan/aggregate_test.go`.

Driver-side (runbook). Everything below needs a Windows VM: the WSK
socket, the DISPATCH_LEVEL callbacks and the slot lifecycle cannot run on
the Linux host. The host tests cover the pure policy: the route table
(`route_test.c`), route-keyed ingress (`ingress_test.c`), the pipeline's
route attribution (`pipeline_test.c`), the ECF scheduler (`agg_test.c`)
and the flush grouping (`batch_test.c`).

1. Two UDP peers on the host, reachable on different addresses/ports. One
   profile with two `[Server]` blocks, both maps, the same
   `AggregationId` (or 0 for failover-only). The service issues, per
   route r: `SET_PEER` (28-byte `IWAN_NT_ADDR_ABI`, `RouteIndex = r`)
   then `START_PEER` (184-byte `IWAN_NT_CREDENTIALS_ABI`, same
   `RouteIndex`, `AggregationId` non-zero only against the in-tree
   server).
2. While both are up, `GET_STATS` must show a session (`SessionValid` is
   the OR over routes today; per-route stats are step 4+) and its receive
   counters must grow while route 1 carries traffic and route 0 is idle,
   which proves RX attribution; `SEND_CONTROL`/
   `GET_LEASE` must remain on route 0.
3. Stop the route-0 server process: after the peer data timeout
   (`IWAN_NT_PEER_DATA_TIMEOUT_MS`, 15 s) the route-0 session is
   cleared, `IwanNtTransportSelectRoute` returns the lowest-index
   route that still has a session (route 1 once its own ACK arrived),
   and inner TX must continue there. Stop the route-1 server with route 0
   up and confirm the reverse.
4. `STOP_PEER` with the 8-byte `IWAN_NT_ROUTE_ABI` must tear down only
   that slot; the other route's session and socket must survive, and a
   second `STOP_PEER` of the same route must succeed (no double close).

Aggregate = on (ECF scheduler). With more than one live route the
miniport pins every inner TCP flow and round-robins everything else; the
single-route path still selects one route per flush and never parses a
packet. The scheduler is fed by the peer ECHO RTT (every 2 s) and by
`SET_AGG_ROUTE`, and its counters are read with `iwannt-ctl agg`
(`GET_AGG_STATS`, one line per route).

5. `SET_AGG_ROUTE` (16-byte `IWAN_NT_AGG_ROUTE_ABI`: RouteIndex, RttUs,
   Weight, Flags, Reserved) must return STATUS_SUCCESS both before and
   after START_PEER, and must refuse RouteIndex >= 8, Flags != 0,
   Reserved != 0 and a shorter buffer with STATUS_INVALID_PARAMETER. A
   zero RttUs keeps the ECHO measurement; a zero Weight means 1.
6. One long TCP stream: every segment must leave on the same route ?
   one peer's packet counter grows by the stream, the other stays idle
   for that flow.
7. A second TCP stream while the first runs is already in the high tier
   (`active > 0`), so it may take the other route; a third follows the
   `(queued + 1) * 1e9 / rate` order.
8. A UDP flood: both peers receive in the weight ratio, which proves the
   weighted round robin; its bytes must not move the TCP backlog.
9. Route-down purge: stop one peer and, after the 15 s data timeout,
   confirm that its pinned flows are gone (a stream that was on it stalls
   instead of migrating, like Linux) and that a new flow is scheduled on
   the surviving route.
10. `iwannt-ctl agg` after each step above: both routes `live 1`, `picks`
    split by TCP flow (one per stream, no more), `rr_picks` following the
    weights, `tx_bytes` growing only with the TCP streams (UDP moves
    `rr_picks`, not `tx_bytes`), `rate_bps` non-zero after the first
    500 ms sample, `high_tier 1` once any flow is pinned, and a stopped
    route showing `live 0`, `flows 0` and zeroed
    `tx_bytes`/`acked_bytes`/`rate_bps` (the purge).
   Device close (`CloseHandle` on the control device, then unload) must
   not bugcheck with any number of slots running.
5. `Aggregate = on` against a server that groups by `T_AGG_ID`: both
   routes must receive the same inner lease; a server that hands out
   different leases fails the profile (the Go consistency check, not the
   driver). Against the reference deployment `AggregationId` stays 0.
6. A route whose socket fails to create (bad family/port) must fail only
   that `START_PEER`; route 0's tunnel must keep running. A route > 0
   started before `SET_PEER` is refused with
   `STATUS_INVALID_DEVICE_STATE` (`IwanNtRouteMayStart`); a second
   `START_PEER` of a live route is `STATUS_DEVICE_BUSY`.

## 6. Landing order

1. DONE: profile parser (.conf parity, Go) + RouteSet with PING-based
   selection and Aggregate = off failover (no driver change).
2. DONE (b166fb2): ABI `RouteIndex`/`AggregationId`, optional `T_AGG_ID`,
   route-keyed ingress, host tests.
3. DONE (4e47606): driver multi-route transport with per-slot WSK
   socket/peer/timer/session, `IWAN_NT_ADDR_ABI` at 28 bytes,
   `IWAN_NT_ROUTE_ABI` selector for CLEAR_SESSION/STOP_PEER,
   `driver/iwan_nt_route.c` table and route-tagged TX; single-route
   behaviour unchanged at `RouteIndex = 0`. The Windows VM runbook above
   is the remaining verification.
4. L1 service: DONE for the PING probe, install/failover and the
   Aggregate = on consistency check. The in-process L2 SOCKS port is
   deferred: it needs its own userspace TCP stack (see
   `iwan-win-ui/docs/socks-port-plan.md`).
5. DONE: ECF scheduling in the driver (no wire change). The pure
   scheduler and flow table (`iwan_nt_agg`, 3b3e4d1), its RX ACK observer,
   the per-packet TX pick with (route, family) grouping and
   `SET_AGG_ROUTE` (ca6d35e), and the `GET_AGG_STATS` snapshot (1f1c0a6)
   are committed. The service seeds the probed RTT, reads every route's
   lease, and shows the routes in the detail pane (iwan-win-ui ed74e92,
   27ba8d9). What remains is the Windows VM runbook above.

Out of scope for this port: IPv6 outer transport on Windows (the WSK
socket is v4 today), multi-NIC egress binding equivalent to
`SO_BINDTODEVICE`, and moving the handshake out of the driver (the Linux
kernel plane already keeps it there).
