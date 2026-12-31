# ECF scheduling in the Windows driver: implementation plan

Status: implementation plan for the ECF (Earliest Completion First) aggregate
scheduler inside `iwan_nt.sys`. Planning only: this document changes no code and
commits nothing. The Go L1 service (`iwan-win-ui`) and `iwannt-ctl.exe` are
out of scope except where they supply inputs or test the result.

Reference implementation: `/home/uker/my/software/iWAN/iwan-linux/kernel/iwan_agg.c`
(722 lines), its state in `kernel/iwan.h`, its userspace re-expression in
`src/tun/agg_sched.c` / `agg_sched.h`, its caller in `src/tun/proxy.c`
(`run_pump_agg`), and its test in `tests/agg_sched_test.c`.

The Windows side is described at `b166fb2` (HEAD when this was written) **plus**
the multi-route transport that is landing in the working tree uncommitted. Where
the plan depends on that landing it says so and cites the file it read; if the
landing changes shape, sections 3.4, 3.10 and 3.11 are the only ones to revisit.

---

## 0. Decisions at a glance

| # | Decision | Why |
|---|---|---|
| D1 | Port the **kernel** ECF (rate-aware) form, not the userspace pump form. | The driver sees inner TCP ACKs on the RX path (`driver/iwan_nt_ingress.c:183-210`), so the delivery-rate EWMA is computable; the userspace pump could not, which is why `src/tun/agg_sched.c:122-130` substitutes a flow-count proxy. |
| D2 | Split the port in two: a **kernel-free** policy/table module with host tests, and ~150 lines of WDK glue (lock, atomics, counters) in the transport. | Same shape as the repo's existing split (frame/ingress/ring are kernel-free and host-tested; transport/miniport are WDK-only), and the same split as Linux (pure `agg_sched.c` vs kernel `iwan_agg.c`). |
| D3 | The pick is **per inner TCP flow, not per packet**, and lives inside the flow-table spinlock exactly as `iwan_agg.c:461-519`. Non-TCP uses an atomic RR cursor and takes no lock. | `iwan_agg.c:340-395`: an established flow never moves; only a new flow is scored. |
| D4 | The scheduler object lives in the **transport**, because that is where route liveness, per-route sessions and the RX ACK all are; the miniport calls one pick API per staged packet. | `driver/iwan_nt_transport.c:237-277` is the only place that knows a route came up or went down. |
| D5 | The per-route inputs the driver cannot invent are read from user mode through a **new IOCTL** (`SET_AGG_ROUTE`: RTT, weight), never from a grown `IWAN_NT_CREDENTIALS_ABI`. | Linux gets them from netlink at `SESSION_UP` (`kernel/iwan_netlink.c:982-994`); the credentials ABI uses its size as a version marker (`driver/iwan_nt_ioctl.h:93-99`) and should not churn again. |
| D6 | Per-route counters go in a **new IOCTL/struct**, not into `IWAN_NT_STATS_ABI`. | `IWAN_NT_STATS_ABI` is a fixed 440 bytes with a `_Static_assert` (`driver/iwan_nt_ioctl.h:92`, `:359-360`). |
| D7 | The flow table is **preallocated once at PASSIVE_LEVEL**; the pick path never allocates. | The data path must not allocate (`driver/iwan_nt_tx.h:13-35`); Linux's `kzalloc(GFP_ATOMIC)` at `iwan_agg.c:495` has no acceptable Windows equivalent at DISPATCH_LEVEL. |

---

## 1. What kernel/iwan_agg.c actually does

Only the parts that decide a route are kept; carrier handling, MTU plumbing and
the netlink surface are summarised at the end because the port needs them as
inputs.

### 1.1 Flow identity

`struct iwan_flow_key` (`kernel/iwan.h:162-177`): `family` (4 or 6), `proto`,
`sport`, `dport`, and a union holding either two `__be32` or two `struct in6_addr`.
It is `memset` to zero before parsing (`iwan_agg.c:72`) and later compared and
hashed as `sizeof(*key)` (`iwan_agg.c:470`, `:43`), so padding is part of the
identity. The hash is `jhash(key, sizeof(*key), 0x9e3779b9u)`
(`iwan_agg.c:41-44`).

Only unfragmented TCP is a flow (`iwan_agg.c:65-130`):

- IPv4: `iph->protocol != IPPROTO_TCP` is rejected (`:83`); a fragment is
  rejected by `iph->frag_off & htons(IP_MF | IP_OFFSET)` (`:86-87`); ports come
  from `iph->ihl * 4` (`:88-96`).
- IPv6: the extension chain is walked with `ipv6_skip_exthdr`, and a fragment
  header or a negative offset rejects the packet (`:112-115`).
- Everything else (UDP, ICMP, fragments, IPv6 fragments/AH) returns -1 and is
  scheduled per packet, never pinned.

`iwan_flow_key_reverse` (`:132-145`) swaps ports and addresses, in place, on a
copy.

### 1.2 Per-flow state and the table

`struct iwan_flow` (`kernel/iwan.h:179-189`): `key`, `route_id`, `last_ms`,
`last_ack`, `ack_seen`. Table (`kernel/iwan.h:191-195`, constants `:158-160`):
open hashing, `IWAN_FLOW_BUCKETS = 1024`, `IWAN_FLOW_MAX = 16384`,
`IWAN_FLOW_TIMEOUT_MS = 120000`, one `spinlock_t` for the whole table. Flow
counters per route live beside it in `struct iwan_agg` (`kernel/iwan.h:202-225`):
`flow_count[32]` (updated only under `flows.lock`), `tx_bytes[32]` and
`acked_bytes[32]` (packet-path atomics), `rate_bps[32]`, `rate_window_bytes[32]`,
`rate_last_ms[32]` (under `flows.lock`), `rr` (atomic cursor), `min_mtu`.

### 1.3 What feeds RTT, rate and weight, and from which packets

| Input | Fed by | Where |
|---|---|---|
| `s->rtt_us` | user mode, netlink `IWAN_A_RTT_US` at `SESSION_UP`, from a pre-handshake PING; hot-updatable by another `SESSION_UP` | `kernel/iwan_netlink.c:982-994`; the client side is described in `docs/configuration.md:148` |
| `tx_bytes[route]` | **inner** TCP bytes only, one `atomic64_add(skb->len, ...)` per encapsulated packet, after the route was chosen | `iwan_agg.c:174-185`, called from `kernel/iwan_tx.c:1146` |
| `acked_bytes[route]`, `rate_window_bytes[route]` | **outer-wire inner TCP ACKs on the reverse flow**: a server-to-client ACK acknowledges client-to-server bytes, so the reverse key is looked up in the flow table and the delta is credited to *that flow's* route | `iwan_agg.c:523-573` |
| `rate_bps[route]` | EWMA of `window_bytes * 8 * 1000 / elapsed_ms`, gain 1/8 | `iwan_agg.c:250-267` |
| `flow_count[route]` | pinned-flow count, incremented/decremented on create, evict, purge, re-pin | `iwan_agg.c:48-61` |
| `weight` | netlink `IWAN_A_WEIGHT` (u16, default 1; the Linux client always sends 1) | `kernel/iwan.h:245`, `kernel/iwan_netlink.c:982`; `docs/configuration.md:148` |

The ACK delta rule is the whole of the rate estimator and it is easy to get
wrong, so it is quoted exactly (`iwan_agg.c:544-573`):

```c
if (iwan_tcp_ack_info(skb, &ack_seq, &payload_len)) {          /* :544 */
        iwan_flow_key_reverse(&key, &rev);                     /* :545 */
        ... hlist_for_each_entry(f, rhead, node) {             /* :549 */
                if (memcmp(&f->key, &rev, sizeof(rev))) continue;
                if (f->ack_seen) {
                        delta = ack_seq - f->last_ack;         /* :556 */
                        if (delta && delta < 0x80000000u) {    /* :557 */
                                atomic64_add(delta, &agg->acked_bytes[f->route_id]);
                                agg->rate_window_bytes[f->route_id] += delta;
                        }
                } else {
                        f->ack_seen = true;                    /* :562 first ACK primes only */
                }
                f->last_ack = ack_seq;
                rev_found = true;
        }
        if (rev_found && payload_len == 0) return;             /* :571 pure ACK is consumed */
}
```

`iwan_tcp_ack_info` (`iwan_agg.c:150-172`) requires `th->ack`, reads
`ntohl(th->ack_seq)` and computes `payload_len = skb->len - off - thl`. The whole
block is gated on the `ecf_metrics` module parameter (`iwan_agg.c:29-31`, checked
at `:156`) so the cost can be A/B-ed away.

The rate estimator (`iwan_agg.c:250-267`), verbatim in effect:

```c
if (!agg->rate_last_ms[rid]) { agg->rate_last_ms[rid] = now; return 0; }  /* :254-257 */
elapsed = now - agg->rate_last_ms[rid];
if (elapsed < 500) return agg->rate_bps[rid];                            /* :259-260 */
sample = div_u64(agg->rate_window_bytes[rid] * 8 * 1000, elapsed);       /* :261 bits/s */
agg->rate_bps[rid] = agg->rate_bps[rid] ?
        (agg->rate_bps[rid] * 7 + sample) / 8 : sample;                 /* :262-263 1/8 gain */
agg->rate_window_bytes[rid] = 0; agg->rate_last_ms[rid] = now;
```

So: **one sample per >= 500 ms window per route, EWMA gain 1/8, and the sample
is only computed when a score is asked for** (there is no timer). The first call
on a fresh route returns 0 and starts the window.

### 1.4 The low/high load split

`iwan_route_pick_ecf` (`iwan_agg.c:305-335`) sums, over usable routes,
`outstanding` (`tx - acked`, clamped at 0, `:269-275`) and the pinned-flow count,
and then (`:321`):

```c
high = total_out >= ((u64)ecf_high_kb * 1024) || active > 0;
```

`ecf_high_kb = 256` (`iwan_agg.c:37`, module parameter, 0644), so the threshold is
**256 KiB of unacknowledged uplink inner-TCP bytes**, *or* **any pinned TCP flow
at all**. `active > 0` is what makes the tier sticky in practice: the second TCP
flow of a session is already in the high tier even with no backlog.

### 1.5 The scores

`iwan_route_ecf_score` (`iwan_agg.c:277-304`), with `queued =
flow_count[route_id]` and `weight = max(weight, 1)` (`:281`):

```c
if (!rtt) return U64_MAX;                                        /* :285-286 unknown never wins */
if (high) {
        rate = iwan_route_rate_bps(...);
        if (!rate) rate = 1000000000ULL;                         /* :292-293 probe a new WAN */
        return div_u64((queued + 1) * 1000000000ULL, rate);      /* :294 */
}
rate = iwan_route_rate_bps(...);
inflight = iwan_route_outstanding(agg, s->route_id);             /* :297 */
if (rate) {
        if (inflight > (1ULL << 32)) inflight = 1ULL << 32;      /* :299-301 */
        return rtt + div_u64((inflight + 1500) * 8 * 1000000, rate);  /* :301 microseconds */
}
return div_u64(rtt * (weight + queued), weight);                 /* :303 no-rate fallback */
```

Three things to notice, because a port that misses them is wrong:

1. The **low tier is the rate-aware one** (`rtt + bytes/rate`), and the
   `rtt*(weight+queued)/weight` **queue-length proxy is the low-tier fallback**
   used only while a route has no rate sample.
2. The **high tier is capacity-based** (`(flows+1) x 1e9 / rate`): the time to
   push 1 Gbit per pinned flow at that route's measured rate, so at rate = 1e9 it
   degenerates to `flows + 1`. It is **not** in microseconds and the low tier is;
   the two are never compared because `high` is decided once per pick (`:310`,
   `:328`). A port that normalises them into one scale changes the policy.
3. A route with no RTT sample returns `U64_MAX` and can therefore only be
   reached through the round-robin fallback.

### 1.6 Tie-break and round-robin fallback

`iwan_route_pick_ecf` keeps the first strict minimum (`:329-332`: `if (score <
best_score)`), iterating `i = 0 .. IWAN_MAX_SESSIONS-1`, so **ties go to the
lowest route slot**. When every RTT is unknown `best` stays NULL and
`iwan_route_pick` falls through to weighted round-robin (`:355-375`):

```c
total += max_t(u16, READ_ONCE(s->weight), 1u);                    /* :359 */
cursor = (u32)atomic_inc_return(&agg->rr) % total;                /* :363 */
for (...) { w = max_t(u16, ..., 1u); if (cursor < acc + w) return s; acc += w; }
```

The cursor is **incremented before the modulo**, so the first packet of a run
never lands on slot 0 just because the counter started there. Weight 0 is
treated as 1. No live route returns NULL, which the TX path turns into a counted
drop (`kernel/iwan_tx.c:1097-1101`).

### 1.7 MTU and other route inputs

`iwan_agg_update_mtu` (`iwan_agg.c:610-638`) takes the minimum over every route's
`mtu`, stores `agg->min_mtu`, and **lowers** `dev->mtu` when the device is above
it (`:630-634`); it also sets `needed_headroom` to the outer overhead. It is
called on attach (`:701`), i.e. a route with a smaller MTU can only shrink the
aggregate NIC, never grow it back. `iwan_agg_attach` (`:681-704`) also resets
`tx_bytes`, `acked_bytes`, `rate_bps`, `rate_window_bytes`, `rate_last_ms` for the
new slot (`:690-694`) and forces `weight >= 1` (`:699-700`); `iwan_agg_detach`
purges every flow of the leaving route (`:718`).

`iwan_route_usable` (`iwan_agg.c:187-193`) is the liveness predicate:
`in_use && valid && enabled && iwan_hs_ready(s)`, all `READ_ONCE`, no lock.

---

## 2. What the Windows driver can observe

### 2.1 Signal availability

| Signal | Linux source | Windows source |
|---|---|---|
| inner 5-tuple on the uplink | `skb` in `ndo_start_xmit` | flat inner bytes in `IwanNtMiniportStagePacket`, `driver/iwan_nt_miniport.c:1386-1400` (`NdisGetDataBuffer` always yields contiguous bytes) |
| inner 5-tuple on the downlink | decrypted `skb` | decrypted inner in `IwanNtIngressRouteData`, `driver/iwan_nt_ingress.c:183-210`, with the arriving route in `Session->RouteIndex` (`driver/iwan_nt_ingress.h:57-66`) |
| inner TCP ACK seq + payload length | `iwan_tcp_ack_info`, `iwan_agg.c:150-172` | same fields, no `skb_transport_offset` needed: `ihl` and `doff` are computed directly |
| per-route outer RTT | netlink `IWAN_A_RTT_US`, one-shot at `SESSION_UP`; the in-kernel ECHO measurement (`kernel/iwan_hs.c:361-363`) never reaches the scheduler | **better**: measured in the driver per route every 2 s from ECHORESP, `driver/iwan_nt_peer.c:315-368`, `IWAN_NT_PEER_ECHO_MS 2000` at `driver/iwan_nt_peer.h:28` |
| route liveness | `iwan_route_usable`, `iwan_agg.c:187-193` | per-slot session valid (`IwanNtIngressGetSession`) **and** `Peer.State == IwanNtPeerUp` (`driver/iwan_nt_transport.c:245-261`) |
| weight | netlink `IWAN_A_WEIGHT` | **missing**: no field in any ABI |
| inner MTU per route | `iwan_agg_update_mtu` | **missing**: one adapter MTU fixed at init (`driver/iwan_nt_miniport.c:907`, `driver/iwan_nt_miniport.h:16-22`) |
| pinned-flow count, tx/acked bytes, rate EWMA | `struct iwan_agg` | none today; this plan adds them |
| monotonic clock | `iwan_now_ms()` = `ktime_get_mono_fast_ns()/NSEC_PER_MSEC`, `kernel/iwan.h:446-449` | `KeQueryInterruptTime()/10000`, `driver/iwan_nt_transport.c:200-208` |

### 2.2 What is missing, and what replaces it

- **No `skb`, no `pskb_may_pull`, no GSO in flight.** The TX path already has a
  contiguous inner packet (`miniport.c:1386-1400`), so the parser is a straight
  byte walk and there is no partial-checksum case to reason about: NDIS has no
  offload registered on this miniport (`driver/iwan_nt_miniport.h:34`), so the
  stack finalises checksums and hands down MTU-sized segments.
- **No qdisc, no queue to shape or reorder.** Our queues are the slot pool and
  the second-level ring (`driver/iwan_nt_tx.h:13-79`); the NBL is completed the
  moment the bytes are staged (`miniport.c:1544-1553`). The scheduler can only
  *choose*; it can never make TCP feel backpressure, unlike a Linux qdisc.
  Full-pool is reported as `NDIS_STATUS_RESOURCES` (`miniport.c:1455-1458`),
  which is adapter-wide, not per route.
- **No per-route netdev.** One adapter, one MTU, one link state
  (`miniport.c:433-438`), one address set. Everything the Linux aggregate does
  *per route* (MTU, carrier, headroom) has to be an adapter-wide decision made
  before the adapter starts.
- **Batched send.** One NDIS call stages up to `IWAN_NT_MINIPORT_SEND_BATCH 32`
  packets (`miniport.c:68`), and one batch shares **one frame header**, i.e. one
  sid/token/key/route: `IwanNtTransportSendInnerBatch` derives the route itself
  (`driver/iwan_nt_transport.c:1322`) and rejects a mixed family (`:1302-1319`).
  Per-packet routing therefore forces grouping by route before submission.
- **DISPATCH_LEVEL.** The send handler may run at DISPATCH
  (`miniport.c:1486-1488`), several CPUs can be inside it at once
  (`miniport.c:1509-1514`), and nothing may allocate or wait. The flow lock is
  therefore a `KSPIN_LOCK` acquired with `KeAcquireSpinLock` (the same form as
  `driver/iwan_nt_tx.c:53`).
- **The transport is single-slot at `b166fb2`**, the last commit: at that point
  `IwanNtTransportRouteLocked` returned one peer's index (`transport.c:55-64`) and
  a peer-down cleared *every* route's session (`transport.c:259-261`). The
  multi-route transport is landing in the working tree while this is written
  (uncommitted: `driver/iwan_nt_route.h/.c`, `tests/route_test.c`, and a rewritten
  `driver/iwan_nt_transport.h` / `driver/iwan_nt_tx.h`); section 3.10 records
  which parts of that contract the scheduler builds on and which two it still
  needs. Everything else in sections 1 and 2 is about the Linux reference and is
  independent of that landing.

---

## 3. Design

### 3.1 Module split

| File | WDK? | Contents |
|---|---|---|
| `driver/iwan_nt_sched.h` / `.c` (new) | no | key parser, flow table, per-route counters, rate EWMA, low/high decision, ECF pick, RR pick. No allocation, no locks, no kernel calls; **the caller serialises**. Time arrives as an argument. |
| `driver/iwan_nt_transport.c/.h` (extend) | yes | `IWAN_NT_SCHED` member + `KSPIN_LOCK`, per-route atomics, the pick/notify wrappers, route up/down transitions. |
| `driver/iwan_nt_ingress.c/.h` (extend) | no | one optional pre-delivery hook `IWAN_NT_INGRESS_DATA_NOTE` so the ACK observer never sees a dropped packet. |
| `driver/iwan_nt_miniport.c` (extend) | yes | call the pick per staged TCP packet, tag the item, group the batch by route. |
| `driver/iwan_nt_ioctl.h` (extend) | ABI | `SET_AGG_ROUTE` and `GET_AGG_STATS`, each with its own size constant and `_Static_assert`. |
| `tests/agg_test.c` (new) | host | parser, table, policy, ACK accounting, RR cursor. |

The name `sched` (not `agg`) avoids colliding with the wire `T_AGG_ID` vocabulary
that `AggregationId` already uses.

### 3.2 Structs

#define IWAN_NT_SCHED_ROUTES 8u   /* == IWAN_NT_INGRESS_ROUTE_MAX (ingress.h:46) */

```c
/* One inner TCP 5-tuple. Fixed layout, memset by the parser, hashed and
 * compared as sizeof(*Key) -- the same identity rule as Linux. */
typedef struct _IWAN_NT_AGG_KEY {
    uint8_t  Family;        /* 4 or 6 */
    uint8_t  Proto;         /* 6 */
    uint16_t Sport;         /* network order, compared only */
    uint16_t Dport;
    uint8_t  Saddr[16];     /* v4 in the first 4 bytes, rest zero */
    uint8_t  Daddr[16];
} IWAN_NT_AGG_KEY;          /* 38 bytes */

typedef struct _IWAN_NT_AGG_FLOW {
    IWAN_NT_AGG_KEY Key;
    uint64_t LastMs;
    uint32_t LastAck;
    uint16_t Route;
    uint8_t  AckSeen;
    uint8_t  Reserved;
    uint32_t Next;          /* bucket chain or free list, an index not a pointer */
} IWAN_NT_AGG_FLOW;         /* 60 bytes, 64 with alignment padding */

typedef struct _IWAN_NT_AGG_ROUTE {   /* fixed per-slot inputs from the caller */
    uint32_t RttUs;         /* 0 = unknown */
    uint16_t Weight;        /* >= 1, forced by SetRoute */
    uint8_t  Live;
    uint8_t  Reserved;
} IWAN_NT_AGG_ROUTE;

typedef struct _IWAN_NT_SCHED {
    /* caller-supplied storage, sized at init */
    IWAN_NT_AGG_FLOW *Flows;
    uint32_t *Buckets;      /* head index per bucket, 0 = empty */
    uint32_t FlowCapacity;
    uint32_t BucketCount;
    uint32_t FlowCount;
    uint32_t Spare;         /* next free entry, 0 = none */
    /* per-route ECF state, indices 0..IWAN_NT_SCHED_ROUTES-1 */
    IWAN_NT_AGG_ROUTE Route[IWAN_NT_SCHED_ROUTES];
    uint64_t TxBytes[IWAN_NT_SCHED_ROUTES];
    uint64_t AckedBytes[IWAN_NT_SCHED_ROUTES];
    uint64_t RateBps[IWAN_NT_SCHED_ROUTES];
    uint64_t RateWindowBytes[IWAN_NT_SCHED_ROUTES];
    uint64_t RateLastMs[IWAN_NT_SCHED_ROUTES];
    uint32_t FlowCounters[IWAN_NT_SCHED_ROUTES];
    uint32_t Rr;            /* weighted RR cursor, atomic on the kernel side */
    uint32_t HighKb;        /* 256, registry-overridable */
    uint8_t  Metrics;       /* 1 = do the ACK/byte accounting (A/B switch) */
    uint8_t  Disabled;      /* 1 = table allocation failed: route 0 sticky */
    uint16_t Reserved;
} IWAN_NT_SCHED;
```

`IWAN_NT_SCHED_ROUTES` is `IWAN_NT_INGRESS_ROUTE_MAX` (8) so one number sizes
every route-indexed array in the driver.

The key is **38 bytes** because it is the userspace `pump_agg_key` layout
(`agg_sched.h:27-33`), which is the one the host test and the fixture share. The
kernel's `struct iwan_flow_key` is 40 (`kernel/iwan.h:162-177`): its address union
forces 4-byte alignment, so two padding bytes sit after `dport`. Both are hashed
and compared as `sizeof` of their own type (`iwan_agg.c:43`, `:470`; `proxy.c:1795-1802`),
so the two keys identify the same flow but are not byte-compatible. Nothing on the
wire or in the ABI depends on the size.

Memory at the kernel defaults (1024 buckets, 16384 flows): 16384 x 64 B = 1.00 MB
plus 4 KB of buckets, one `ExAllocatePool2(POOL_FLAG_NON_PAGED)` block each, at
`IwanNtTransportInitialize` (PASSIVE, `transport.c:386-450`). With the userspace
pump's numbers (`proxy.c:1711-1713`: 512 buckets, 4096 flows) it is 256 KB. Both
are registry-overridable (`Parameters\AggFlowMax`, `Parameters\AggFlowBuckets`,
`Parameters\AggFlowTimeoutMs`, `Parameters\EcfHighKb`, `Parameters\EcfMetrics`).

### 3.3 The pure API

```c
/* 0 = pinnable unfragmented TCP, -1 = schedule per packet (non-TCP, any
 * fragment, truncated header, IPv6 chain the parser does not walk). */
int IwanNtAggFlowKey(const uint8_t *Packet, size_t Length, IWAN_NT_AGG_KEY *Key);

void IwanNtSchedInit(IWAN_NT_SCHED *S, IWAN_NT_AGG_FLOW *Flows, uint32_t FlowMax,
                     uint32_t *Buckets, uint32_t BucketMax, uint32_t HighKb,
                     uint8_t Metrics);
void IwanNtSchedReset(IWAN_NT_SCHED *S);              /* route attach: zero one slot */
void IwanNtSchedSetRoute(IWAN_NT_SCHED *S, uint32_t Route, uint32_t RttUs,
                         uint16_t Weight, int Live);

/* The decision. Caller holds the lock. Returns a route index, or -1 when no
 * route is live (the caller drops and counts, as iwan_tx.c:1097-1101 does). */
int IwanNtSchedPick(IWAN_NT_SCHED *S, const IWAN_NT_AGG_KEY *Key, uint64_t NowMs);
/* Non-TCP and unpinnable: weighted RR only, still under the caller's lock. */
int IwanNtSchedPickAny(IWAN_NT_SCHED *S);

void IwanNtSchedNoteTx(IWAN_NT_SCHED *S, uint32_t Route, size_t InnerLength);
/* AckSeq/PayloadLen from an inner TCP packet on the reverse flow. */
void IwanNtSchedNoteAck(IWAN_NT_SCHED *S, const uint8_t *Inner, size_t Length,
                        uint64_t NowMs);
void IwanNtSchedRouteDown(IWAN_NT_SCHED *S, uint32_t Route);   /* purge its flows */
void IwanNtSchedFlush(IWAN_NT_SCHED *S);
```

`IwanNtSchedPick` is the exact shape of `iwan_flow_lookup_or_create(..., create=true)`
(`iwan_agg.c:444-521`): expire the bucket's aged entries, compare the key, return
the pinned route while it is live, otherwise score (`1.5`), fall back to RR
(`1.6`), evict when full, insert, bump the route's flow counter. Keeping this one
function identical to the kernel one is what the fixture in section 5.3 checks.

### 3.4 Where the pick is called from

TX, inside `IwanNtMiniportStagePacket` (`miniport.c:1337-1428`), after the MTU
gate (`:1352-1355`) and after the egress prefix gate (`:1408-1421`), on the
already-copied flat bytes:

```c
/* transport.h, both <= DISPATCH. IWAN_NT_ROUTE_NONE when nothing is live. */
uint32_t IwanNtTransportAggPickRoute(PIWAN_NT_TRANSPORT Transport,
                                     const IWAN_NT_AGG_KEY *Key);
uint32_t IwanNtTransportAggPickAny(PIWAN_NT_TRANSPORT Transport);

/* miniport.c, in the stage loop */
if (IwanNtAggFlowKey(bytes, (size_t)length, &key) == 0) {
        route = IwanNtTransportAggPickRoute(&adapter->Transport, &key);
} else {
        route = IwanNtTransportAggPickAny(&adapter->Transport);
}
if (route == IWAN_NT_ROUTE_NONE) {
        /* no live route: drop and count, as kernel/iwan_tx.c:1097-1101 */
}
routeOf[count] = route;   /* grouping key, parallel to items[] */
count++;
```

The `int` return of the pure API is mapped to `IWAN_NT_ROUTE_NONE` here, so the
miniport never sees a negative route.

Picking after the gates is a deliberate improvement over Linux (which picks in
`iwan_xmit_session`, `iwan_tx.c:1067`, before the inner-header check at
`:1149-1158`): a packet that is going to be dropped must not consume a flow
table slot. It does not change which route a *sent* packet gets.

`IwanNtMiniportFlushBatch` (`miniport.c:1438-1461`) then groups the staged items
by the route the pick returned and calls
`IwanNtTransportSendInnerBatch(Transport, RouteIndex, Items, Count, Accepted)`
once per group, because a batch shares one frame header and therefore one
session (`transport.c:1328-1352`). No new item field is needed: the route is the
batch parameter and reaches the provider call through
`IWAN_NT_TX_SLOT.RouteIndex`, which the landing already added. The grouping is an
index array over the existing 32-item buffer, not a second array of items, and it
keeps a fast path: one distinct route means one call, exactly today's behaviour,
and the single-route profile never groups.

`IwanNtTransportSelectRoute` (`transport.h:399`) stays as the fallback when the
scheduler is `Disabled`; everything else routes through the pick.

### 3.5 RX: the ACK observer

`IwanNtIngressRouteData` (`ingress.c:170-211`) already has the decrypted inner
packet and the arriving route's session. Two changes, both small:

1. A new optional hook on `IWAN_NT_INGRESS`, next to `DataSink`
   (`ingress.h:121-127`), called at `ingress.c:201-207` **before** the sink and
   before every reject: it sees every decrypted inner packet, including the ones
   the miniport's MTU and prefix gates will later drop.
2. The transport installs a hook that calls `IwanNtSchedNoteAck(Sched, Inner,
   Length, NowMs)`.

Note what the route is *not*: the ACK credits the **reverse flow's** route, found
by reverse-key lookup, not the route the ACK arrived on. That is exactly Linux
(`iwan_agg.c:544-569`) and it is correct because TCP orders a flow's ACKs: the
ACK for bytes sent on route R is generated by the peer and credited to R, whatever
path it took back.

### 3.6 Route liveness, RTT and weight inputs

- Liveness is `IWAN_NT_ROUTE_TABLE`'s `HasSession && !Stopping`
  (`driver/iwan_nt_route.h`, with `SocketUp`/`PeerSet` for the diagnostics in
  `GET_AGG_STATS`), which the transport already maintains under `SessionLock`.
  That is the `iwan_route_usable` analogue (`iwan_agg.c:187-193`): a session is
  installed only while that route's peer is Up, and `Stopping` is the extra
  Windows state Linux has no equivalent for.
  RTT is published by `IwanNtTransportApplyPeerStateLocked`
  (`transport.c:237-277`), the single place that already turns `Peer.State`
  into an installed session. It runs at <= DISPATCH with `SessionLock` held, from
  both the receive callback and the peer timer. It gains, per route:
  `IwanNtSchedSetRoute(Sched, Peer.RouteIndex, Peer.DelayCurrent, Weight, Up)`.
  `Peer.DelayCurrent` is the last ECHORESP round trip in microseconds
  (`peer.c:345-352`), refreshed every 2 s, with a 60 s staleness guard
  (`IWAN_NT_PEER_RTT_MAX_US`, `peer.h:55`). A route that goes down gets
  `Live = 0` and `IwanNtSchedRouteDown`.
- Weight and the **startup** RTT come from user mode through the new
  `IWAN_NT_IOCTL_SET_AGG_ROUTE` (PASSIVE): `{ RouteIndex, RttUs, Weight }`. The Go L1
  already probes each route before the session exists (`routes.go:19-21`, 3 s
  timeout) and can hand the number in at `START_PEER` time; without it the first
  flows are round-robin spread until the first ECHORESP 2 s later, which is a
  visible startup difference from Linux.
- MTU stays a user-mode input (`Parameters\CarrierMtu`, `miniport.c:702-708`).
  The scheduler never touches it.

### 3.7 Locking, IRQL, lock order

| Object | Lock | IRQL |
|---|---|---|
| flow table + rate EWMA + flow counters + RR cursor | one `KSPIN_LOCK AggLock` in the transport, `KeAcquireSpinLock` | <= DISPATCH |
| `TxBytes`, `AckedBytes` | plain `uint64_t` fields written only under `AggLock`, so no `Interlocked*64` is needed; a stats read takes the lock for one snapshot | <= DISPATCH |
| `Route[].Live/RttUs/Weight` | written only under `SessionLock` in `ApplyPeerStateLocked`; read with `Volatile` loads from the pick | <= DISPATCH |
| session table (`IwanNtIngress.Routes`) and the route flag table (`IwanNtRouteTable`) | existing `SessionLock` (`transport.c:140`, and the landing's header comment) | <= DISPATCH |

**Lock order: `SessionLock` then `AggLock`, never the reverse.** The RX ACK path
already holds `SessionLock` (`transport.c:140`) when it reaches the ingress, so
it nests `AggLock` inside. The TX pick takes `AggLock` alone: the pick reads
`Route[]` volatile fields and never the session table, and
`IwanNtTransportSendInnerBatch` takes `SessionLock` only afterwards
(`transport.c:1321-1332`) to copy the sid/token/key. The miniport must not call
the pick while holding a transport lock.

### 3.8 Allocation rules

- PASSIVE only: `IwanNtSchedInit` allocates the entry array and bucket array
  once, in `IwanNtTransportInitialize`. On failure, `Disabled = 1` and the pick
  returns the lowest live route index: the tunnel still runs (today's
  single-route behaviour for a one-route profile) and a counter says why.
- Nothing on the pick, note, or route-up path allocates. No per-flow object is
  allocated at all: a flow is an entry in the preallocated array.
- `IwanNtSchedReset` and `IwanNtSchedRouteDown` never allocate or free; they
  unlink entries and zero counters.

### 3.9 Aging, eviction, route down

- **Aging is opportunistic, per bucket, on lookup** (`iwan_agg.c:462-469`): only
  the bucket being probed is swept, so an idle flow can outlive the timeout until
  its bucket is touched again. Port exactly this; do not add a sweep thread, and
  do not write a test that asserts an exact 120 s lifetime.
- **Eviction when the table is full**: Linux evicts `head->first` of the bucket
  (`iwan_agg.c:500-510`), which, because insertion is `hlist_add_head` (`:514`),
  is the *newest* entry, despite the comment saying oldest. Replicate it (it is a
  collision victim, not an LRU) and fix the comment in the new code; see
  section 9.
- **Route down** purges that route's flows and resets its rate state
  (`iwan_agg.c:706-722`, `:690-694`). A flow found pointing at a route that is no
  longer live is re-pinned rather than dropped (`iwan_agg.c:472-479`).
- **A flow never migrates while its route is live** (`iwan_agg.c:586-592`), which
  is the property that makes per-flow pinning worth anything: packets of one
  connection never cross routes with different RTT.

### 3.10 The multi-route transport contract

The multi-route transport is landing while this is written (uncommitted at the
time: `driver/iwan_nt_route.h/.c`, `tests/route_test.c`, and a rewritten
`driver/iwan_nt_transport.h` / `driver/iwan_nt_tx.h`). It already decided three of
the five points this scheduler needs, so the plan follows its header rather than
inventing a parallel contract:

Already provided, and the scheduler builds on it:

1. `IWAN_NT_TX_SLOT.RouteIndex` (`tx.h`, new) tags every slot and every
   `IWAN_NT_TX_QUEUE_FRAME`, and the submit callback takes `RouteIndex` instead
   of a `Remote`, so one shared pool can carry eight routes and frames of one
   route never enter another route's provider call.
2. `IwanNtTxSendBatch(Tx, RouteIndex, ...)`, `IwanNtTxSend`, `IwanNtTxSendRaw`,
   `IwanNtTxQueueFrame` all take the route explicitly, and
   `IwanNtTxWaitRouteIdle` exists for per-route teardown.
3. `IwanNtTransportSendInnerBatch(Transport, RouteIndex, Items, Count, Accepted)`
   is route-uniform by construction, and `IwanNtTransportSelectRoute()`
   (`transport.h:399`) is the phase-1 selector with the comment that the ECF
   scheduler *will replace this choice, not this plumbing*. That is exactly the
   seam this plan fills.
4. `IWAN_NT_ROUTE_TABLE` (`route.h`) holds the per-slot `PeerSet`, `SocketUp`,
   `HasSession`, `Stopping` flags under `SessionLock`, with a pure selector
   `IwanNtRouteSelect` already host-tested by `tests/route_test.c`. The pick's
   liveness input is these flags, not a private mirror.

Still needed, and the only places the scheduler touches the landing:

5. The receive callback must pass its own slot's `RouteIndex` to
   `IwanNtIngressReceiveWithView`, replacing `IwanNtTransportRouteLocked`
   (`transport.c:55-64`).
6. A per-route peer-down that clears only its own session: today
   `ApplyPeerStateLocked` clears every route (`transport.c:259-261`) via
   `IwanNtIngressClearSession`; the per-route form exists as
   `IwanNtIngressClearSessionAt` (`ingress.h:197-200`).

The miniport keeps reaching `&adapter->Transport.Tx` for slot claims
(`miniport.c:1367`, `:1377`, `:1389`, `:1391`, `:1416`, `:1418`); that stays valid
because the pool is still one shared object, and the plan does not change it.

### 3.11 Counters and ABI

Two new IOCTLs, each with its own size constant and `_Static_assert`, in the
style of `IWAN_NT_SESSION_STRUCT_SIZE` / `IWAN_NT_CREDENTIALS_STRUCT_SIZE`
(`ioctl.h:90-99`):

```c
#define IWAN_NT_IOCTL_SET_AGG_ROUTE   IWAN_NT_CTL_CODE(0x80bu)  /* PASSIVE */
#define IWAN_NT_IOCTL_GET_AGG_STATS   IWAN_NT_CTL_CODE(0x80cu)  /* PASSIVE */

/* Not called IWAN_NT_ROUTE_ABI: that name is already the 8-byte route
 * selector CLEAR_SESSION and STOP_PEER take (ioctl.h, with the landing). */
#define IWAN_NT_AGG_ROUTE_STRUCT_SIZE 16u

typedef struct _IWAN_NT_AGG_ROUTE_ABI {  /* SET_AGG_ROUTE */
    uint32_t RouteIndex;
    uint32_t RttUs;                     /* 0 = unknown */
    uint32_t Weight;                    /* 0 = keep 1 */
    uint32_t Reserved;
} IWAN_NT_AGG_ROUTE_ABI;                 /* 16, _Static_assert */

typedef struct _IWAN_NT_AGG_ROUTE_STATS {
    uint32_t RouteIndex;
    uint32_t Live;
    uint32_t RttUs;
    uint32_t Weight;
    uint32_t PinnedFlows;
    uint32_t Reserved;
    uint64_t TxBytes;                   /* inner TCP bytes, this route */
    uint64_t AckedBytes;
    uint64_t RateBps;                   /* EWMA, 0 = no sample yet */
    uint64_t Picks;                     /* new flows pinned here */
    uint64_t RrPicks;                   /* non-TCP/packets routed by RR here */
} IWAN_NT_AGG_ROUTE_STATS;               /* 24 + 5 x 8 = 64 */

typedef struct _IWAN_NT_AGG_STATS_ABI {
    uint32_t Count;                     /* routes reported, <= 8 */
    uint32_t FlowCount;
    uint32_t HighTier;                  /* current tier, for the runbook */
    uint32_t Disabled;
    IWAN_NT_AGG_ROUTE_STATS Routes[IWAN_NT_CREDENTIALS_ROUTE_MAX];
} IWAN_NT_AGG_STATS_ABI;                 /* 16 + 8 x 64 = 528 */
```

`iwannt-ctl stats` gains a per-route block; `docs/runbook.md` gains the reading
of it (section 5.2).

---

## 4. Non-TCP and fragments: the parity contract

These are not policy choices; they are the rules the two existing implementations
already agree on and a port must not invent.

| Case | Rule | Linux evidence |
|---|---|---|
| UDP/ICMP/any non-TCP | per-packet weighted RR, never pinned | `iwan_agg.c:339-376`, `agg_sched_test.c:137-138`, `:206-208` |
| IPv4 fragment (MF or offset) | unpinnable, RR | `iwan_agg.c:86-87`, `agg_sched_test.c:140-144` |
| IPv4 DF only | **not** a fragment, pinnable | `agg_sched_test.c:145-147` |
| IPv6 fragment header, AH, ESP | unpinnable, RR | `agg_sched.c:13-20`, `agg_sched_test.c:200-204` |
| IPv6 hop-by-hop/routing/dest-opts | walk them (8-header guard), then TCP | `agg_sched.c:81-92` |
| truncated anything | unpinnable, RR | `agg_sched.c:36-53`, `:67-92` |
| RR cursor | increment, then modulo total weight | `iwan_agg.c:363`, `agg_sched.c:151-152` |
| weight 0 | treated as 1 | `iwan_agg.c:359`, `agg_sched.c:148`, `agg_sched_test.c:276-279`, `:312-315` |
| no live route | return no route; caller drops and counts | `agg_sched.c:149-150`, `:163`; `iwan_tx.c:1097-1101` |

On Windows one case is **more common, not different**: the stack *does* fragment
a large local datagram at the adapter MTU, so the up-fragment with MF set really
does appear on the send path. `IwanNtFrameInnerSane` accepts inner fragments on
the receive side (`frame.c:110-119`), which is the same posture: reassembly
belongs to the stack, pinning does not.

---

## 5. Testability

### 5.1 Pure C host tests (Linux, no driver, no root)

`tests/agg_test.c`, registered in `tools/check-syntax.sh` next to the other
`run_host_test` lines (`tools/check-syntax.sh:62-73`) so it runs in the existing
pre-filter and under `--sanitize`. It mirrors `tests/agg_sched_test.c` case for
case and adds what the driver adds:

- **Parser** (`agg_sched_test.c:113-220`): v4 plain, v4 with options, UDP
  rejected, MF and offset rejected, DF accepted, short/short-IHL/long-total
  rejected, NULL arguments, v6 plain, one and two extension headers, fragment
  header rejected, jumbogram, not-IP.
- **Low tier** (`agg_sched_test.c:224-255`): lowest RTT wins even with flows on
  it; unknown RTT excluded; all unknown means no pick; dead routes excluded;
  ties to the lower index.
- **High tier** (`agg_sched_test.c:257-287`): the score formula with explicit
  weights, weight 0 as 1, and -- added -- the *rate-aware* form with a known
  rate, and the 1 Gbit/s probe default when a route has no sample.
- **RR** (`agg_sched_test.c:289-322`): 1/2/3 weights over six picks, dead route
  gets no share, single route with weight 0, no live route, NULL arguments.
- **Table** (new): 120 s timeout on the probed bucket, full-table eviction of the
  bucket head, route-down purge, `flow_counters` reconciliation, and the invariant
  that a lookup after eviction re-creates and re-pins.
- **ACK accounting** (new): first ACK primes only, delta 0 credits nothing,
  delta >= 0x80000000 credits nothing, in-order deltas accumulate, the reverse
  key finds the uplink flow, an ACK with payload still pins the forward flow.

### 5.2 What needs the Windows VM (runbook additions)

Add to `docs/runbook.md` as a new numbered section, after the two-server
failover steps the design doc already asks for
(`docs/windows-layering-and-aggregation.md:152-155`):

1. Two echo servers, one profile, `Aggregate = on`, two route slots up.
2. `iwannt-ctl stats agg` shows both routes `live=1` with an RTT from ECHORESP.
3. One TCP stream: every segment of that flow is sent on the same route
   (`Picks` on that route grows by one; the other route's `PinnedFlows` stays 0).
4. A second stream: it lands on the other route only because one flow is already
   pinned (the `active > 0` high-tier trigger), not because of RTT.
5. A UDP flood: each route's `RrPicks` grows in the weight ratio. `TxBytes`
   stays flat there, by design: it counts inner TCP bytes only
   (`iwan_agg.c:182-184`), which is also why it is a fair `rate_bps` numerator.
6. Kill one route: its `PinnedFlows` returns to 0, new flows avoid it, the
   established flow on it is re-pinned on a later packet of the same 5-tuple.
7. `pktmon` with the outer 5-tuple proves the split at the wire, which is the
   only evidence the counters cannot fake.

Cost checks ride on the existing instruments: `CostLock`-style counters exist for
the send pool (`tx.c:664-687`) and `CostEnter` covers the whole NDIS entry
(`miniport.c:1503-1505`), so the scheduler's lock wait is measured with the same
shape and reported in `GET_AGG_STATS` (add `CostPick`, `CostPickCount`) rather
than guessed.

### 5.3 A fixture that diffs three implementations on one input sequence

One text file, `tests/agg_vectors.txt`, generated -- not hand written -- by a
Linux tool built from `src/tun/agg_sched.c` plus the kernel formulas (a ~200-line
`tests/agg_vectors_gen.c` in iwan-linux), so the expected picks are produced by
the reference implementation rather than by the thing under test.

```
# header: profile, high_kb, flow_max, buckets, timeout_ms
profile kernel-ecf 256 16384 1024 120000
# route table: index live rtt_us weight flows rate_bps tx_bytes acked_bytes
R 0 1 10000 1 0 0 0 0
R 1 1 30000 1 0 0 0 0
# packet: now_ms key len family proto sport dport saddr daddr -> expected
P 1000 6 1400 4 6 40000 443 192.0.2.1 198.51.100.7 -> 0
A 1005 4 6 443 40000 198.51.100.7 192.0.2.1 ack 1 payload 0
P 1006 17 512 4 17 5353 53 192.0.2.1 198.51.100.7 -> 1
```

Three consumers, one file:

1. `tests/agg_test.c` (C, host, Linux) replays it against `IwanNtSchedPick` and
   the note functions. This is the check that runs on every commit.
2. The real driver replays it on the VM through a debug-only
   `IWAN_NT_IOCTL_AGG_REPLAY` (PASSIVE, `#if DBG`): the same sequence fed to the
   live scheduler, the picks printed. This is the check that proves the WDK
   build and the host build agree, and that the lock/wiring did not change a
   decision.
3. The Go test in `iwan-win-ui/internal/iwan` (a reserved third slot: today the
   Go side has the consistency check `aggregate.go:45-100` and the off-mode
   failover `routes.go:197-331`, but no ECF pick, so the file is what will let
   the L1 predict, and later audit, what the driver will do).

`profile kernel-ecf` versus `profile tun-ecf` in the header is what lets the same
file pin both the rate-aware kernel policy and the userspace proxy policy --
which is the honest way to express the divergence recorded in section 9.

---

## 6. Phases, in landing order

| Phase | Work | Size | Depends on |
|---|---|---|---|
| P0 | Freeze the contract: this document, the pure API in 3.3, the vector grammar in 5.3, and the Linux vector generator so the expected values exist before any Windows code. | 0.5 d | nothing |
| P1 | `driver/iwan_nt_sched.h/.c` + `tests/agg_test.c` + the `check-syntax.sh` line. No driver change, no adapter change: all policy proven on the host. | 2 d | P0 |
| P2 | Wiring: `IWAN_NT_SCHED` + `AggLock` in the transport, `Route[]` publication in `ApplyPeerStateLocked`, `SET_AGG_ROUTE` IOCTL, per-packet pick in `StagePacket`, per-route-group flush in `FlushBatch`, `SendInnerBatch(RouteIndex, ...)` per group, `SelectRoute` kept only as the `Disabled` fallback. | 2 d | P1, and the multi-slot transport for >1 route (already in the tree) |
| P3 | RX ACK accounting: the `DataNote` hook in the ingress, `IwanNtSchedNoteAck`, `EcfMetrics` switch, `TxBytes` on the TX path. | 1 d | P2 |
| P4 | `GET_AGG_STATS` + `iwannt-ctl` output + runbook section; the debug replay IOCTL. | 1 d | P2 |
| P5 | VM verification (5.2), the three-way fixture diff (5.3), and the cost measurement that decides whether P6 is needed at all. | 1 d | P2-P4 |
| P6 (optional, evidence-driven) | One-entry per-CPU flow cache to take the spinlock off the hot path; per-route send limit `min(PeerMtu, Mtu)`; weight in `SET_AGG_ROUTE` actually varying. | 1-2 d | P5 numbers |

Rough code size: `iwan_nt_sched.c` ~450 lines, `tests/agg_test.c` ~600,
transport glue ~150, miniport diff ~60, ingress diff ~25, ABI ~50.

---

## 7. Risks

| Risk | Why it is real | Mitigation |
|---|---|---|
| **Rate estimation without usable inner ACKs** | The estimator needs the reverse flow's table entry to exist when the ACK arrives (`iwan_agg.c:549-568`). If the uplink entry was evicted or never created (a downlink-only flow), the ACK credits nothing, `tx - ack` drifts up, and the low tier makes that route look progressively worse. Linux has the identical drift. | Keep the drift out of the *high* tier (it uses flow counts only, `iwan_agg.c:294`); reset `TxBytes`/`AckedBytes` on route attach (`iwan_agg.c:690-694`); expose both counters so the drift is visible; a `Parameters\EcfMetrics = 0` escape (the `ecf_metrics` analogue of `iwan_agg.c:29-31`) stops the accounting, which puts the low tier back on the queue-length proxy (`iwan_agg.c:303`) and the high tier on the 1 Gbit/s probe default (`:292-293`), not on the userspace formula. |
| **NDIS batching makes a per-packet decision expensive** | Up to 32 staged packets per call (`miniport.c:68`), each needing a hash over a 38-byte key, a table probe and a spinlock acquisition. The provider call cost is already the budget item (`tx.h:48-61`). | Non-TCP never takes the lock (atomic RR cursor, `iwan_agg.c:363`); the first TCP packet of a burst does the work and the next 31 find the entry; measure `CostPick` before optimising, then a 1-entry per-CPU cache (P6) if it dominates. |
| **Lock contention on one flow lock** | One global lock, several CPUs inside `SendNetBufferLists` at once (`miniport.c:1509-1514`), plus the RX ACK path nesting it under `SessionLock`. | Short critical sections (hash + probe + a few adds); documented lock order; `CostLock`-shaped instrumentation from day one; the per-CPU cache as the escape hatch. |
| **Flow-table memory** | 1 MB non-paged at the kernel defaults, allocated once, on every adapter. | Registry override; the userspace pump's 4096/512 numbers as the low setting; a clean degrade (`Disabled`) instead of a failed adapter when the allocation fails. |
| **Startup without RTT** | Until the first ECHORESP (2 s after the session comes up, `peer.h:28`) every route is unknown, so `IwanNtSchedPick` returns -1 and every new flow goes to RR (`iwan_agg.c:285-286`). Linux never has this window because the client probes first. | `SET_AGG_ROUTE` carries the L1's pre-handshake probe value (`routes.go:19-21`), sent at `START_PEER`; the ECHORESP value then takes over. |
| **Multi-slot landing coupling** | The scheduler needs per-route liveness, per-route submission and a per-route receive callback. The landing in the tree has the first two (route-tagged pool, `RouteIndex` in the submit callback, `IWAN_NT_ROUTE_TABLE`); the per-route receive index and per-route peer-down are still single (`transport.c:55-64`, `:259-261`). | Section 3.10 names the two remaining points; P2 can land behind a one-live-route fast path so ECF is testable while they are being finished. |
| **MTU asymmetry between routes** | The adapter advertises one MTU fixed at init (`miniport.c:907`), so a route with a smaller inner MTU will carry full-size packets the peer drops (`miniport.c:1214-1217`). | User-mode `CarrierMtu` from the minimum (`CheckAggregate` already computes it, `aggregate.go:60-77`); per-route send limit in P6. |
| **Two ways to lose the tier** | `high` is decided from *cumulative* bytes (`iwan_agg.c:318-321`), so a burst once seen keeps the session in the high tier until ACKs catch up. That is intended, but a reader will file it as a bug. | Say it in the comment and in the runbook: the tier is per-pick state, not per-second state. |

---

## 8. Non-goals, and what stays in user mode

Stays in user mode (the Go L1, `iwan-win-ui/internal/iwan`):

- **Initial RTT probes.** PT_PING_REQ, 3 s timeout, one per route
  (`routes.go:19-21`, `:239-248`); result handed to the driver by `SET_AGG_ROUTE`.
- **Route selection at startup and failover order.** `RouteSet.Start` /
  `Failover`, RTT-sorted backups (`routes.go:197-331`). The driver only reports
  liveness; it never chooses which routes exist.
- **`Aggregate = on` consistency checks**: identical inner IPv4/IPv6, MTU =
  minimum, gateway by majority with a warning (`aggregate.go:45-100`).
- **Weight policy** and the carrier MTU the adapter is initialised with
  (`Parameters\CarrierMtu`).
- **CSV/telemetry** aggregation of the new per-route counters.

Not in the port at all:

- No wire change. Each route stays an ordinary single session; `T_AGG_ID`
  remains opt-in only (`ioctl.h:164-173`).
- No flow migration for an established flow. Not on RTT change, not on weight
  change, not on a new route appearing (`iwan_agg.c:586-592`).
- No shaping, no pacing, no reordering buffer, no packet re-injection, no qdisc
  equivalent: Windows has no place to hold a packet and no way to signal
  per-route backpressure to TCP.
- No MTU arithmetic in the scheduler (section 1.7 is a user-mode input here).
- No per-route link state on the adapter: NDIS is told one link state
  (`miniport.c:433-438`); the per-route view lives in `GET_AGG_STATS`.
- Not moving the handshake out of the driver, not IPv6 outer transport, not a
  `SO_BINDTODEVICE` equivalent (`docs/windows-layering-and-aggregation.md:168-171`).

---

## 9. Discrepancies

Recorded rather than silently resolved. Each one is a decision the port has to
take explicitly.

**D-1. The userspace re-expression does not implement the kernel's tiers.**
`src/tun/agg_sched.h:52-64` and `agg_sched.c:122-130` present
`rtt*(weight+flows)/weight` as the kernel's *high-load* score and pure `rtt_us`
as its *low-load* score. In `kernel/iwan_agg.c` the queue-length proxy is the
**low-tier fallback used only while a route has no rate sample**
(`iwan_agg.c:303`), and the high tier is `(queued+1)*1e9/rate` (`:294`). The
userspace comment explains the swap correctly (it has no ACK tracking) but the
*mapping* is not the kernel's, so the two implementations agree only in the
no-rate regime, and even then only if the proxy is applied to the low tier.
Consequence: the port implements the kernel form (D1), and the fixture needs the
two `profile` values of section 5.3.

**D-2. The low tier differs even in the fallback case.** Kernel: `rtt +
(inflight + 1500)*8*1e6/rate` with a rate, `rtt*(weight+queued)/weight`
without (`iwan_agg.c:296-303`). Userspace: plain `rtt_us`, never the outstanding
term (`agg_sched.c:129`). `proxy.c:1714-1718` documents its own 1 s uplink window
as a stand-in for the kernel's unacked bytes, which is honest about the gap.

**D-3. The high-load trigger measures different things with the same number.**
Kernel: cumulative `tx - acked` >= 256 KiB, or any pinned flow
(`iwan_agg.c:321`, threshold `ecf_high_kb = 256` at `:37`). Userspace: 1 s
uplink bytes >= 256 KiB, or any pinned flow (`proxy.c:1868-1870`, `:1718`). Same
threshold, different units. The port uses the kernel's.

**D-4. The eviction comment is wrong in both implementations.**
`iwan_agg.c:500` says *evict the oldest entry of this bucket* but
`hlist_entry(head->first)` (`:503-504`) is the newest, since insertion is
`hlist_add_head` (`:514`). `proxy.c:1878-1880` has the same shape and the same
comment. Keep the behaviour (parity), state the truth in the Windows comment, and
do not let a test assert LRU semantics.

**D-5. Aging is not a timer.** `iwan_agg.c:462-469` sweeps only the bucket it is
about to probe, so `IWAN_FLOW_TIMEOUT_MS` is a lower bound on a flow's lifetime,
not a deadline. Nothing in the Linux tree reaps flows otherwise. The Windows port
inherits this precisely; a background reaper would be a behaviour change.

**D-6. `docs/windows-layering-and-aggregation.md` is already partly stale**
against the code it describes:

- `:114-116` asks for the session table to be keyed by `(RouteIndex, Sid)`;
  that landed in `b166fb2` (`driver/iwan_nt_ingress.h:57-73`,
  `driver/iwan_nt_ingress.c:49-61`).
- `:101` names `IWAN_NT_MAX_ROUTES 8`. At `b166fb2` the tree had only
  `IWAN_NT_INGRESS_ROUTE_MAX 8u` (`ingress.h:46`) and
  `IWAN_NT_CREDENTIALS_ROUTE_MAX 8u` (`ioctl.h:116`); the landing adds
  `IWAN_NT_ROUTE_MAX 8u` (`driver/iwan_nt_route.h`) and makes
  `IWAN_NT_MAX_ROUTES` an alias of it. Use those three, not a fourth number.
- `:117-120` describes TX as *phase 1 sends through the selected route only*; the
  transport already derives the route from the peer and refuses a mixed batch
  (`transport.c:1322`, `:1302-1319`), so the ECF change is grouping, not
  selection.
- `:141-155` lists `profile_test.c` and `routes_test.c` as C host tests in
  `tests/`, but no such files exist: that content is Go
  (`iwan-win-ui/internal/iwan/routes_test.go`, `aggregate_test.go`). The ECF
  tests must therefore say where they live: C in `iwan-nt/tests`, Go in
  `iwan-win-ui/internal/iwan`.
- `:118-120` puts `AGG_MTU` inside the ECF scheduler's scope. In Linux the
  aggregate MTU is *not* the scheduler: `iwan_agg_update_mtu` (`iwan_agg.c:610-638`)
  is called from route attach, and Windows fixes the MTU at adapter init
  (`miniport.c:907`, `miniport.h:16-22`). It has to be a user-mode input here.

---

## 10. Open questions

1. Weight: is a per-route weight ever going to differ from 1 on Windows? Linux's
   client always sends 1 (`docs/configuration.md:148`), and nothing measures NIC
   capacity. If yes, `SET_AGG_ROUTE` already carries it; if no, keep it in the policy
   for testability and never vary it.
2. Should the driver fall back to MIN_RTT-style stickiness (`iwan_agg.c:196-230`)
   when only one route is live, or keep RR? Linux RRs a single live route with
   weight 1, which is the same thing; the difference only shows with two live
   routes and no RTT.
3. Does the first `SET_AGG_ROUTE` need to arrive before `START_PEER` (to avoid the
   2 s unknown-RTT window), or is the ECHORESP value enough for a first release?
   Recommendation: require it, because the window is exactly when the first flows
   are created.
4. Is `CostPick` worth an ABI field, or is the existing `CostEnter` plus a debug
   counter enough? Depends on P5's numbers.
