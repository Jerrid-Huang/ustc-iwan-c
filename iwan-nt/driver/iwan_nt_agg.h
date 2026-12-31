/*
 * ECF scheduler of the Windows aggregate transport (kernel-free).
 *
 * This module is the whole route-choice policy of WAN aggregation: the inner
 * TCP flow key, the per-flow pin table, the delivery-rate estimate fed by the
 * reverse-direction ACKs, the two-tier ECF score of kernel/iwan_agg.c and the
 * weighted round-robin fallback for everything that cannot be pinned.
 *
 * It has no WDK dependency, allocates nothing and reads no clock: the caller
 * passes the time and serialises the calls (transport: one spinlock). That is
 * what lets tests/agg_test.c run the policy on a Linux host.
 *
 * The port follows kernel/iwan_agg.c, not src/tun/agg_sched.c: the driver sees
 * inner TCP ACKs on RX, so the low tier is the rate-aware
 * rtt + (inflight + 1500) * 8e6 / rate form, and the userspace queue-length
 * proxy is only its no-rate fallback. See docs/ecf-port-plan.md.
 */
#ifndef IWAN_NT_AGG_H
#define IWAN_NT_AGG_H

#include <stddef.h>
#include <stdint.h>

/* One slot per route, the same number as IWAN_NT_INGRESS_ROUTE_MAX and
 * IWAN_NT_CREDENTIALS_ROUTE_MAX; the transport asserts the equality. */
#define IWAN_NT_AGG_ROUTES 8u

/* A free-list or bucket-chain terminator. The plan sketched 0 as "empty",
 * but entry 0 is a real flow, so the storage uses a sentinel instead and the
 * flow array is exactly FlowCapacity entries. */
#define IWAN_NT_AGG_NONE 0xffffffffu

#define IWAN_NT_AGG_TIMEOUT_MS 120000u   /* IWAN_FLOW_TIMEOUT_MS */
#define IWAN_NT_AGG_HIGH_KB 256u         /* ecf_high_kb default */
#define IWAN_NT_AGG_PROBE_RATE_BPS 1000000000ull

/* One inner TCP 5-tuple. The parser memsets it, so padding is part of the
 * identity; it is hashed and compared as sizeof(*Key), like Linux's
 * struct iwan_flow_key. Ports stay in wire order and are only compared. */
typedef struct _IWAN_NT_AGG_KEY {
    uint8_t Family;      /* 4 or 6 */
    uint8_t Proto;       /* 6 */
    uint16_t Sport;
    uint16_t Dport;
    uint8_t Saddr[16];   /* v4 in the first four bytes, rest zero */
    uint8_t Daddr[16];
} IWAN_NT_AGG_KEY;

_Static_assert(sizeof(IWAN_NT_AGG_KEY) == 38, "agg key layout changed");

/* One pinned flow. Next is a 0-based array index or IWAN_NT_AGG_NONE; there
 * is no per-flow allocation. */
typedef struct _IWAN_NT_AGG_FLOW {
    IWAN_NT_AGG_KEY Key;
    uint64_t LastMs;     /* last packet or ACK seen */
    uint32_t LastAck;    /* last ACK sequence credited */
    uint16_t Route;
    uint8_t AckSeen;     /* the first ACK primes LastAck only */
    uint8_t Reserved;
    uint32_t Next;
} IWAN_NT_AGG_FLOW;

_Static_assert(sizeof(IWAN_NT_AGG_FLOW) == 64, "agg flow layout changed");

/* Per-route inputs the caller owns. RttUs 0 means unknown and excludes the
 * route from the ECF tiers (round robin can still reach it). */
typedef struct _IWAN_NT_AGG_ROUTE {
    uint32_t RttUs;
    uint16_t Weight;
    uint8_t Live;
    uint8_t Reserved;
} IWAN_NT_AGG_ROUTE;

/* The scheduler state. The caller supplies the flow and bucket storage;
 * IwanNtSchedInit wires the free list and never allocates. */
typedef struct _IWAN_NT_SCHED {
    IWAN_NT_AGG_FLOW *Flows;
    uint32_t *Buckets;
    uint32_t FlowCapacity;
    uint32_t BucketCount;
    uint32_t FlowCount;
    uint32_t Spare;          /* next free entry, IWAN_NT_AGG_NONE when full */
    IWAN_NT_AGG_ROUTE Route[IWAN_NT_AGG_ROUTES];
    uint64_t TxBytes[IWAN_NT_AGG_ROUTES];      /* inner TCP bytes sent */
    uint64_t AckedBytes[IWAN_NT_AGG_ROUTES];
    uint64_t RateBps[IWAN_NT_AGG_ROUTES];      /* EWMA, 0 = no sample yet */
    uint64_t RateWindowBytes[IWAN_NT_AGG_ROUTES];
    uint64_t RateLastMs[IWAN_NT_AGG_ROUTES];   /* 0 = the window is unstarted */
    uint64_t Picks[IWAN_NT_AGG_ROUTES];        /* new flows pinned here */
    uint64_t RrPicks[IWAN_NT_AGG_ROUTES];      /* packets routed here by RR */
    uint32_t FlowCounters[IWAN_NT_AGG_ROUTES]; /* pinned flows per route */
    uint32_t Rr;             /* weighted RR cursor, incremented before modulo */
    uint32_t HighKb;
    uint32_t TimeoutMs;
    uint8_t Metrics;         /* 1 = account TX bytes and ACK deltas */
    uint8_t Disabled;        /* 1 = no table: stick to the lowest live route */
    uint16_t Reserved;
} IWAN_NT_SCHED;

/* Per-route snapshot, shaped like the future GET_AGG_STATS entry. */
typedef struct _IWAN_NT_AGG_ROUTE_STATS {
    uint32_t RouteIndex;
    uint32_t Live;
    uint32_t RttUs;
    uint32_t Weight;
    uint32_t PinnedFlows;
    uint32_t Reserved;
    uint64_t TxBytes;
    uint64_t AckedBytes;
    uint64_t RateBps;
    uint64_t Picks;
    uint64_t RrPicks;
} IWAN_NT_AGG_ROUTE_STATS;

_Static_assert(sizeof(IWAN_NT_AGG_ROUTE_STATS) == 64,
               "agg route stats layout changed");

typedef struct _IWAN_NT_AGG_SNAPSHOT {
    uint32_t Count;
    uint32_t FlowCount;
    uint32_t HighTier;
    uint32_t Disabled;
    IWAN_NT_AGG_ROUTE_STATS Routes[IWAN_NT_AGG_ROUTES];
} IWAN_NT_AGG_SNAPSHOT, *PIWAN_NT_AGG_SNAPSHOT;

_Static_assert(sizeof(IWAN_NT_AGG_SNAPSHOT) == 528,
               "agg snapshot layout changed");

/*
 * Parse an inner packet. Returns 0 for an unfragmented TCP packet whose ports
 * are readable (pinnable; Key is filled), and -1 for everything scheduled per
 * packet: non-TCP, an IPv4 fragment (MF or offset), an IPv6 fragment/AH/ESP
 * header, a truncated header, or a chain the walker does not follow.
 */
int IwanNtAggFlowKey(const uint8_t *Packet, size_t Length,
                     IWAN_NT_AGG_KEY *Key);

/* Swap ports and addresses of one key (the reverse-direction lookup). */
void IwanNtAggReverseKey(const IWAN_NT_AGG_KEY *In, IWAN_NT_AGG_KEY *Out);

/* Wire caller storage. HighKb 0 means IWAN_NT_AGG_HIGH_KB. A NULL array or a
 * zero size disables the scheduler (pick then sticks to the lowest live
 * route, which is the single-route behaviour); Disabled records why. */
void IwanNtSchedInit(IWAN_NT_SCHED *S, IWAN_NT_AGG_FLOW *Flows,
                     uint32_t FlowMax, uint32_t *Buckets,
                     uint32_t BucketMax, uint32_t HighKb, uint8_t Metrics);

/* Route attach/detach. ResetRoute purges the route's flows and zeroes its
 * counters; RouteDown additionally marks the route dead. */
void IwanNtSchedResetRoute(IWAN_NT_SCHED *S, uint32_t Route);
void IwanNtSchedSetRoute(IWAN_NT_SCHED *S, uint32_t Route, uint32_t RttUs,
                         uint16_t Weight, int Live);

/* The decision for one packet. Pick pins a new TCP flow (or reuses the pin of
 * a live route) and falls back to round robin when every RTT is unknown;
 * PickAny is round robin only (non-TCP, fragments). Both return a route index
 * or -1 when no route is live (the caller drops and counts). */
int IwanNtSchedPick(IWAN_NT_SCHED *S, const IWAN_NT_AGG_KEY *Key,
                    uint64_t NowMs);
int IwanNtSchedPickAny(IWAN_NT_SCHED *S);

/* Accounting. NoteTx counts inner TCP bytes after the route was chosen;
 * NoteAck parses an inner packet on the reverse direction, credits its ACK
 * delta to the uplink flow's route, and (when Route is a live route) pins or
 * refreshes the downlink flow. */
void IwanNtSchedNoteTx(IWAN_NT_SCHED *S, uint32_t Route, size_t InnerLength);
void IwanNtSchedNoteAck(IWAN_NT_SCHED *S, const uint8_t *Inner, size_t Length,
                        uint64_t NowMs, int Route);

/* Purge one route's flows and rate state, or the whole table. */
void IwanNtSchedRouteDown(IWAN_NT_SCHED *S, uint32_t Route);
void IwanNtSchedFlush(IWAN_NT_SCHED *S);

/* Counters for the status surface (no policy side effects). */
void IwanNtSchedSnapshot(const IWAN_NT_SCHED *S, IWAN_NT_AGG_SNAPSHOT *Out);

#endif /* IWAN_NT_AGG_H */