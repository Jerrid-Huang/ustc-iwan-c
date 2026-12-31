/*
 * ECF scheduler of the Windows aggregate transport: flow key, pin table,
 * delivery-rate estimate and the route choice. See iwan_nt_agg.h for the
 * contract and docs/ecf-port-plan.md for the mapping to kernel/iwan_agg.c.
 *
 * Everything here is plain C: the caller supplies storage and the clock and
 * serialises the calls.
 */
#include "iwan_nt_agg.h"

#include <string.h>

#define AGG_IPPROTO_TCP 6
#define AGG_V6_HOPBYHOP 0
#define AGG_V6_ROUTING 43
#define AGG_V6_FRAGMENT 44
#define AGG_V6_AH 51
#define AGG_V6_DSTOPTS 60
#define AGG_V6_MAX_EXTHDRS 8

static uint32_t
IwanNtAggHash(const IWAN_NT_AGG_KEY *Key)
{
    const uint8_t *p = (const uint8_t *)Key;
    uint32_t hash = 2166136261u;  /* FNV-1a; the kernel uses jhash */
    size_t i;

    for (i = 0; i < sizeof(*Key); i++) {
        hash ^= (uint32_t)p[i];
        hash *= 16777619u;
    }
    return hash;
}

void
IwanNtAggReverseKey(const IWAN_NT_AGG_KEY *In, IWAN_NT_AGG_KEY *Out)
{
    uint8_t tmp[16];

    if (In == NULL || Out == NULL)
        return;
    *Out = *In;
    Out->Sport = In->Dport;
    Out->Dport = In->Sport;
    memcpy(tmp, In->Saddr, sizeof(tmp));
    memcpy(Out->Saddr, In->Daddr, sizeof(Out->Saddr));
    memcpy(Out->Daddr, tmp, sizeof(Out->Daddr));
}

/*
 * Parse the inner IP header far enough to name an unfragmented TCP packet.
 * Returns 0 and fills Key/TcpOffset/IpEnd, or -1 when the packet cannot be
 * pinned (non-TCP, a fragment, a truncated header, an IPv6 chain the walker
 * does not follow). Mirrors src/tun/agg_sched.c:pump_agg_flowkey, which is the
 * stricter of the two Linux parsers and the one the host test pins.
 */
static int
ParseInnerTcp(const uint8_t *Packet, size_t Length, IWAN_NT_AGG_KEY *Key,
              size_t *TcpOffset, size_t *IpEnd)
{
    if (Packet == NULL || Length < 1u)
        return -1;
    if (Key != NULL)
        memset(Key, 0, sizeof(*Key));

    switch (Packet[0] >> 4) {
    case 4: {
        size_t ihl, total, frag;

        if (Length < 20u)
            return -1;
        ihl = (size_t)(Packet[0] & 0x0fu) * 4u;
        if (ihl < 20u || ihl > Length)
            return -1;
        total = ((size_t)Packet[2] << 8) | (size_t)Packet[3];
        if (total < ihl || total > Length)
            return -1;
        if (Packet[9] != (uint8_t)AGG_IPPROTO_TCP)
            return -1;
        /* MF or a non-zero offset: the later fragments carry no ports. */
        frag = ((size_t)Packet[6] << 8) | (size_t)Packet[7];
        if ((frag & 0x3fffu) != 0u)
            return -1;
        if (ihl + 4u > total)
            return -1;
        if (Key != NULL) {
            Key->Family = 4u;
            Key->Proto = (uint8_t)AGG_IPPROTO_TCP;
            memcpy(Key->Saddr, Packet + 12, 4);
            memcpy(Key->Daddr, Packet + 16, 4);
            Key->Sport = (uint16_t)(((uint16_t)Packet[ihl] << 8) |
                                    (uint16_t)Packet[ihl + 1u]);
            Key->Dport = (uint16_t)(((uint16_t)Packet[ihl + 2u] << 8) |
                                    (uint16_t)Packet[ihl + 3u]);
        }
        if (TcpOffset != NULL)
            *TcpOffset = ihl;
        if (IpEnd != NULL)
            *IpEnd = total;
        return 0;
    }
    case 6: {
        size_t end, off;
        uint8_t next;
        unsigned guard = 0;

        if (Length < 40u)
            return -1;
        /* Payload length 0 means a jumbogram: the buffer is the length. */
        if ((((size_t)Packet[4] << 8) | (size_t)Packet[5]) != 0u)
            end = 40u + (((size_t)Packet[4] << 8) | (size_t)Packet[5]);
        else
            end = Length;
        if (end > Length || end < 40u)
            return -1;
        next = Packet[6];
        off = 40u;
        while (next == (uint8_t)AGG_V6_HOPBYHOP ||
               next == (uint8_t)AGG_V6_ROUTING ||
               next == (uint8_t)AGG_V6_DSTOPTS) {
            size_t hlen;

            if (guard++ >= AGG_V6_MAX_EXTHDRS || off + 8u > end)
                return -1;
            hlen = ((size_t)Packet[off + 1u] + 1u) * 8u;
            if (off + hlen > end)
                return -1;
            next = Packet[off];
            off += hlen;
        }
        /* A fragment header (44), AH (51) or ESP stops here: unpinnable. */
        if (next != (uint8_t)AGG_IPPROTO_TCP || off + 4u > end)
            return -1;
        if (Key != NULL) {
            Key->Family = 6u;
            Key->Proto = (uint8_t)AGG_IPPROTO_TCP;
            memcpy(Key->Saddr, Packet + 8, 16);
            memcpy(Key->Daddr, Packet + 24, 16);
            Key->Sport = (uint16_t)(((uint16_t)Packet[off] << 8) |
                                    (uint16_t)Packet[off + 1u]);
            Key->Dport = (uint16_t)(((uint16_t)Packet[off + 2u] << 8) |
                                    (uint16_t)Packet[off + 3u]);
        }
        if (TcpOffset != NULL)
            *TcpOffset = off;
        if (IpEnd != NULL)
            *IpEnd = end;
        return 0;
    }
    default:
        return -1;
    }
}

int
IwanNtAggFlowKey(const uint8_t *Packet, size_t Length, IWAN_NT_AGG_KEY *Key)
{
    if (Key == NULL)
        return -1;
    return ParseInnerTcp(Packet, Length, Key, NULL, NULL);
}

/* Read an ACK sequence and the TCP payload length out of an inner packet the
 * parser already accepted. Returns 1 when the packet is a TCP ACK. */
static int
TcpAckInfo(const uint8_t *Packet, size_t TcpOffset, size_t IpEnd,
           uint32_t *AckSeq, uint32_t *PayloadLen)
{
    size_t thl;

    if (TcpOffset + 20u > IpEnd)
        return 0;
    if ((Packet[TcpOffset + 13u] & 0x10u) == 0u)
        return 0;
    thl = (size_t)(Packet[TcpOffset + 12u] >> 4) * 4u;
    if (thl < 20u || TcpOffset + thl > IpEnd)
        return 0;
    *AckSeq = ((uint32_t)Packet[TcpOffset + 8u] << 24) |
              ((uint32_t)Packet[TcpOffset + 9u] << 16) |
              ((uint32_t)Packet[TcpOffset + 10u] << 8) |
              (uint32_t)Packet[TcpOffset + 11u];
    *PayloadLen = (uint32_t)(IpEnd - TcpOffset - thl);
    return 1;
}

static void
FlowCountAdd(IWAN_NT_SCHED *S, uint16_t Route, int Delta)
{
    uint32_t count;

    if (S == NULL || Route >= (uint16_t)IWAN_NT_AGG_ROUTES)
        return;
    count = S->FlowCounters[Route];
    if (Delta > 0) {
        S->FlowCounters[Route] = count + 1u;
    } else {
        S->FlowCounters[Route] = count > 0u ? count - 1u : 0u;
    }
}

static void
ReleaseFlow(IWAN_NT_SCHED *S, uint32_t Index)
{
    S->Flows[Index].Next = S->Spare;
    S->Spare = Index;
}

static uint32_t
AllocFlow(IWAN_NT_SCHED *S)
{
    uint32_t index = S->Spare;

    if (index != IWAN_NT_AGG_NONE)
        S->Spare = S->Flows[index].Next;
    return index;
}

static uint64_t
RouteOutstanding(const IWAN_NT_SCHED *S, uint32_t Route)
{
    uint64_t tx = S->TxBytes[Route];
    uint64_t acked = S->AckedBytes[Route];

    return tx > acked ? tx - acked : 0u;
}

/* One rate sample per >= 500 ms window, EWMA gain 1/8, computed lazily when a
 * score asks for it (kernel/iwan_agg.c:250-267). RateLastMs 0 = unstarted. */
static uint64_t
RouteRateBps(IWAN_NT_SCHED *S, uint32_t Route, uint64_t NowMs)
{
    uint64_t elapsed, sample;

    if (S->RateLastMs[Route] == 0u) {
        S->RateLastMs[Route] = NowMs;
        return 0u;
    }
    elapsed = NowMs - S->RateLastMs[Route];
    if (elapsed < 500u)
        return S->RateBps[Route];
    sample = (S->RateWindowBytes[Route] * 8u * 1000u) / elapsed;
    S->RateBps[Route] = S->RateBps[Route] != 0u
        ? (S->RateBps[Route] * 7u + sample) / 8u
        : sample;
    S->RateWindowBytes[Route] = 0u;
    S->RateLastMs[Route] = NowMs;
    return S->RateBps[Route];
}

/*
 * kernel/iwan_agg.c:277-304.
 *
 * Low load: rtt + (inflight + 1500) * 8e6 / rate, the queue-length proxy
 * rtt * (weight + queued) / weight while the route has no rate sample.
 * High load: (queued + 1) * 1e9 / rate, with 1 Gbit/s probing a new route.
 * An unknown RTT (0) never wins; ties keep the lower index.
 */
static uint64_t
RouteScore(IWAN_NT_SCHED *S, uint32_t Route, uint64_t NowMs, int High)
{
    uint64_t rtt = (uint64_t)S->Route[Route].RttUs;
    uint64_t weight = S->Route[Route].Weight != 0u
        ? (uint64_t)S->Route[Route].Weight : 1u;
    uint64_t queued = (uint64_t)S->FlowCounters[Route];
    uint64_t rate, inflight;

    if (rtt == 0u)
        return 0xffffffffffffffffull;
    if (High != 0) {
        rate = RouteRateBps(S, Route, NowMs);
        if (rate == 0u)
            rate = IWAN_NT_AGG_PROBE_RATE_BPS;
        return ((queued + 1u) * 1000000000u) / rate;
    }
    rate = RouteRateBps(S, Route, NowMs);
    inflight = RouteOutstanding(S, Route);
    if (rate != 0u) {
        if (inflight > (1ull << 32))
            inflight = 1ull << 32;
        return rtt + ((inflight + 1500u) * 8u * 1000000u) / rate;
    }
    return (rtt * (weight + queued)) / weight;
}

static int
PickEcf(IWAN_NT_SCHED *S, uint64_t NowMs)
{
    uint64_t totalOut = 0u, bestScore = 0xffffffffffffffffull;
    uint32_t active = 0u, i;
    int high, best = -1;

    for (i = 0; i < IWAN_NT_AGG_ROUTES; i++) {
        if (S->Route[i].Live == 0u)
            continue;
        totalOut += RouteOutstanding(S, i);
        active += S->FlowCounters[i];
    }
    high = (totalOut >= ((uint64_t)S->HighKb * 1024u) || active > 0u) ? 1 : 0;
    for (i = 0; i < IWAN_NT_AGG_ROUTES; i++) {
        uint64_t score;

        if (S->Route[i].Live == 0u)
            continue;
        score = RouteScore(S, i, NowMs, high);
        if (score < bestScore) {
            best = (int)i;
            bestScore = score;
        }
    }
    return best;
}

/* kernel/iwan_agg.c:355-375: increment the cursor, then take the slot the
 * weight interval lands in. Weight 0 counts as 1. */
static int
PickRr(IWAN_NT_SCHED *S)
{
    uint32_t total = 0u, cursor, acc = 0u, i;

    for (i = 0; i < IWAN_NT_AGG_ROUTES; i++) {
        if (S->Route[i].Live == 0u)
            continue;
        total += S->Route[i].Weight != 0u ? (uint32_t)S->Route[i].Weight : 1u;
    }
    if (total == 0u)
        return -1;
    S->Rr += 1u;
    cursor = S->Rr % total;
    for (i = 0; i < IWAN_NT_AGG_ROUTES; i++) {
        uint32_t weight;

        if (S->Route[i].Live == 0u)
            continue;
        weight = S->Route[i].Weight != 0u ? (uint32_t)S->Route[i].Weight : 1u;
        if (cursor < acc + weight) {
            S->RrPicks[i] += 1u;
            return (int)i;
        }
        acc += weight;
    }
    return -1;
}

/* Age only the bucket about to be probed, exactly like the kernel: an idle
 * flow can outlive the timeout until its bucket is touched again. */
static void
AgeBucket(IWAN_NT_SCHED *S, uint32_t Bucket, uint64_t NowMs)
{
    uint32_t index = S->Buckets[Bucket];
    uint32_t prev = IWAN_NT_AGG_NONE;

    while (index != IWAN_NT_AGG_NONE) {
        IWAN_NT_AGG_FLOW *flow = &S->Flows[index];
        uint32_t next = flow->Next;

        if (NowMs - flow->LastMs > (uint64_t)S->TimeoutMs) {
            if (prev == IWAN_NT_AGG_NONE)
                S->Buckets[Bucket] = next;
            else
                S->Flows[prev].Next = next;
            FlowCountAdd(S, flow->Route, -1);
            ReleaseFlow(S, index);
            S->FlowCount -= 1u;
            index = next;
            continue;
        }
        prev = index;
        index = next;
    }
}

static int
LowestLive(const IWAN_NT_SCHED *S)
{
    uint32_t i;

    for (i = 0; i < IWAN_NT_AGG_ROUTES; i++) {
        if (S->Route[i].Live != 0u)
            return (int)i;
    }
    return -1;
}

int
IwanNtSchedPick(IWAN_NT_SCHED *S, const IWAN_NT_AGG_KEY *Key, uint64_t NowMs)
{
    uint32_t bucket, index, prev, next;
    int route;

    if (S == NULL || Key == NULL)
        return -1;
    if (S->Disabled != 0u)
        return LowestLive(S);
    bucket = IwanNtAggHash(Key) % S->BucketCount;
    AgeBucket(S, bucket, NowMs);

    /* The kernel's lookup: a live pin is reused, a dead route's flow is
     * dropped and the packet starts a new flow below. */
    index = S->Buckets[bucket];
    prev = IWAN_NT_AGG_NONE;
    while (index != IWAN_NT_AGG_NONE) {
        IWAN_NT_AGG_FLOW *flow = &S->Flows[index];

        if (memcmp(&flow->Key, Key, sizeof(*Key)) == 0) {
            if (flow->Route < (uint16_t)IWAN_NT_AGG_ROUTES &&
                S->Route[flow->Route].Live != 0u) {
                flow->LastMs = NowMs;
                return (int)flow->Route;
            }
            next = flow->Next;
            if (prev == IWAN_NT_AGG_NONE)
                S->Buckets[bucket] = next;
            else
                S->Flows[prev].Next = next;
            FlowCountAdd(S, flow->Route, -1);
            ReleaseFlow(S, index);
            S->FlowCount -= 1u;
            break;
        }
        prev = index;
        index = flow->Next;
    }

    route = PickEcf(S, NowMs);
    if (route < 0)
        route = PickRr(S);
    if (route < 0)
        return -1;

    if (S->FlowCount >= S->FlowCapacity) {
        /* Full: evict this bucket's head chain entry. Insertion is at the
         * head, so that is the newest entry, not the oldest -- exactly what
         * the kernel does (iwan_agg.c:500-510), despite its comment. */
        index = S->Buckets[bucket];
        if (index == IWAN_NT_AGG_NONE)
            return -1;  /* no victim in this bucket: the packet is dropped */
        next = S->Flows[index].Next;
        FlowCountAdd(S, S->Flows[index].Route, -1);
        S->Buckets[bucket] = next;
        ReleaseFlow(S, index);
        S->FlowCount -= 1u;
    }
    index = AllocFlow(S);
    if (index == IWAN_NT_AGG_NONE)
        return -1;
    {
        IWAN_NT_AGG_FLOW *flow = &S->Flows[index];

        flow->Key = *Key;
        flow->LastMs = NowMs;
        flow->LastAck = 0u;
        flow->Route = (uint16_t)route;
        flow->AckSeen = 0u;
        flow->Reserved = 0u;
        flow->Next = S->Buckets[bucket];
    }
    S->Buckets[bucket] = index;
    S->FlowCount += 1u;
    FlowCountAdd(S, (uint16_t)route, 1);
    S->Picks[route] += 1u;
    return route;
}

int
IwanNtSchedPickAny(IWAN_NT_SCHED *S)
{
    if (S == NULL)
        return -1;
    if (S->Disabled != 0u)
        return LowestLive(S);
    return PickRr(S);
}

void
IwanNtSchedNoteTx(IWAN_NT_SCHED *S, uint32_t Route, size_t InnerLength)
{
    if (S == NULL || S->Metrics == 0u || S->Disabled != 0u ||
        Route >= IWAN_NT_AGG_ROUTES)
        return;
    S->TxBytes[Route] += (uint64_t)InnerLength;
}

void
IwanNtSchedNoteAck(IWAN_NT_SCHED *S, const uint8_t *Inner, size_t Length,
                   uint64_t NowMs, int Route)
{
    IWAN_NT_AGG_KEY key, reverse;
    size_t tcpOffset = 0u, ipEnd = 0u;
    uint32_t ackSeq = 0u, payload = 0u;
    uint32_t bucket, index;
    int found = 0;

    if (S == NULL || Inner == NULL || S->Metrics == 0u || S->Disabled != 0u)
        return;
    if (ParseInnerTcp(Inner, Length, &key, &tcpOffset, &ipEnd) != 0)
        return;

    /* A server-to-client ACK acknowledges bytes sent on the reverse flow; the
     * delta is credited to THAT flow's route (kernel/iwan_agg.c:544-573). */
    if (TcpAckInfo(Inner, tcpOffset, ipEnd, &ackSeq, &payload) != 0) {
        IwanNtAggReverseKey(&key, &reverse);
        bucket = IwanNtAggHash(&reverse) % S->BucketCount;
        for (index = S->Buckets[bucket]; index != IWAN_NT_AGG_NONE;
             index = S->Flows[index].Next) {
            IWAN_NT_AGG_FLOW *flow = &S->Flows[index];

            if (memcmp(&flow->Key, &reverse, sizeof(reverse)) != 0)
                continue;
            if (flow->Route < (uint16_t)IWAN_NT_AGG_ROUTES) {
                if (flow->AckSeen != 0u) {
                    uint32_t delta = ackSeq - flow->LastAck;

                    if (delta != 0u && delta < 0x80000000u) {
                        S->AckedBytes[flow->Route] += (uint64_t)delta;
                        S->RateWindowBytes[flow->Route] += (uint64_t)delta;
                    }
                } else {
                    flow->AckSeen = 1u;  /* the first ACK primes only */
                }
                flow->LastAck = ackSeq;
            }
            flow->LastMs = NowMs;
            found = 1;
            break;
        }
        if (found != 0 && payload == 0u)
            return;  /* a pure ACK is consumed */
    }

    /* The packet continues on the downlink: pin or refresh its flow on the
     * route it arrived on, and re-pin one whose route is no longer live
     * (kernel/iwan_agg.c:594-616). */
    if (Route < 0 || Route >= (int)IWAN_NT_AGG_ROUTES)
        return;
    if (S->Route[Route].Live == 0u)
        return;
    bucket = IwanNtAggHash(&key) % S->BucketCount;
    for (index = S->Buckets[bucket]; index != IWAN_NT_AGG_NONE;
         index = S->Flows[index].Next) {
        IWAN_NT_AGG_FLOW *flow = &S->Flows[index];

        if (memcmp(&flow->Key, &key, sizeof(key)) != 0)
            continue;
        flow->LastMs = NowMs;
        if (flow->Route != (uint16_t)Route &&
            S->Route[flow->Route].Live == 0u) {
            FlowCountAdd(S, flow->Route, -1);
            flow->Route = (uint16_t)Route;
            FlowCountAdd(S, flow->Route, 1);
        }
        return;
    }
    if (S->FlowCount < S->FlowCapacity) {
        IWAN_NT_AGG_FLOW *flow;

        index = AllocFlow(S);
        if (index == IWAN_NT_AGG_NONE)
            return;
        flow = &S->Flows[index];
        flow->Key = key;
        flow->LastMs = NowMs;
        flow->LastAck = 0u;
        flow->Route = (uint16_t)Route;
        flow->AckSeen = 0u;
        flow->Reserved = 0u;
        flow->Next = S->Buckets[bucket];
        S->Buckets[bucket] = index;
        S->FlowCount += 1u;
        FlowCountAdd(S, flow->Route, 1);
    }
}

static void
PurgeRoute(IWAN_NT_SCHED *S, uint32_t Route)
{
    uint32_t bucket;

    for (bucket = 0; bucket < S->BucketCount; bucket++) {
        uint32_t index = S->Buckets[bucket];
        uint32_t prev = IWAN_NT_AGG_NONE;

        while (index != IWAN_NT_AGG_NONE) {
            IWAN_NT_AGG_FLOW *flow = &S->Flows[index];
            uint32_t next = flow->Next;

            if (flow->Route == (uint16_t)Route) {
                if (prev == IWAN_NT_AGG_NONE)
                    S->Buckets[bucket] = next;
                else
                    S->Flows[prev].Next = next;
                FlowCountAdd(S, flow->Route, -1);
                ReleaseFlow(S, index);
                S->FlowCount -= 1u;
            } else {
                prev = index;
            }
            index = next;
        }
    }
}

void
IwanNtSchedRouteDown(IWAN_NT_SCHED *S, uint32_t Route)
{
    if (S == NULL || Route >= IWAN_NT_AGG_ROUTES)
        return;
    if (S->Disabled == 0u)
        PurgeRoute(S, Route);
    S->Route[Route].Live = 0u;
    S->Route[Route].RttUs = 0u;
    S->TxBytes[Route] = 0u;
    S->AckedBytes[Route] = 0u;
    S->RateBps[Route] = 0u;
    S->RateWindowBytes[Route] = 0u;
    S->RateLastMs[Route] = 0u;
    S->FlowCounters[Route] = 0u;
}

void
IwanNtSchedResetRoute(IWAN_NT_SCHED *S, uint32_t Route)
{
    if (S == NULL || Route >= IWAN_NT_AGG_ROUTES)
        return;
    if (S->Disabled == 0u)
        PurgeRoute(S, Route);
    S->Route[Route].Live = 0u;
    S->Route[Route].RttUs = 0u;
    S->Route[Route].Weight = 1u;
    S->TxBytes[Route] = 0u;
    S->AckedBytes[Route] = 0u;
    S->RateBps[Route] = 0u;
    S->RateWindowBytes[Route] = 0u;
    S->RateLastMs[Route] = 0u;
    S->FlowCounters[Route] = 0u;
    S->Picks[Route] = 0u;
    S->RrPicks[Route] = 0u;
}

void
IwanNtSchedFlush(IWAN_NT_SCHED *S)
{
    uint32_t i;

    if (S == NULL || S->Disabled != 0u)
        return;
    for (i = 0; i < S->BucketCount; i++)
        S->Buckets[i] = IWAN_NT_AGG_NONE;
    for (i = 0; i < S->FlowCapacity; i++) {
        memset(&S->Flows[i].Key, 0, sizeof(S->Flows[i].Key));
        S->Flows[i].Route = 0u;
        S->Flows[i].LastMs = 0u;
        S->Flows[i].LastAck = 0u;
        S->Flows[i].AckSeen = 0u;
        S->Flows[i].Next = (i + 1u < S->FlowCapacity)
            ? i + 1u : IWAN_NT_AGG_NONE;
    }
    S->Spare = 0u;
    S->FlowCount = 0u;
    for (i = 0; i < IWAN_NT_AGG_ROUTES; i++)
        S->FlowCounters[i] = 0u;
}

void
IwanNtSchedInit(IWAN_NT_SCHED *S, IWAN_NT_AGG_FLOW *Flows,
                uint32_t FlowMax, uint32_t *Buckets,
                uint32_t BucketMax, uint32_t HighKb, uint8_t Metrics)
{
    uint32_t i;

    if (S == NULL)
        return;
    memset(S, 0, sizeof(*S));
    S->Flows = Flows;
    S->Buckets = Buckets;
    S->FlowCapacity = FlowMax;
    S->BucketCount = BucketMax;
    S->HighKb = HighKb != 0u ? HighKb : IWAN_NT_AGG_HIGH_KB;
    S->TimeoutMs = IWAN_NT_AGG_TIMEOUT_MS;
    S->Metrics = Metrics;
    S->Spare = IWAN_NT_AGG_NONE;
    for (i = 0; i < IWAN_NT_AGG_ROUTES; i++)
        S->Route[i].Weight = 1u;
    if (Flows == NULL || Buckets == NULL || FlowMax == 0u || BucketMax == 0u) {
        S->Disabled = 1u;
        return;
    }
    for (i = 0; i < BucketMax; i++)
        Buckets[i] = IWAN_NT_AGG_NONE;
    for (i = 0; i < FlowMax; i++) {
        memset(&Flows[i], 0, sizeof(Flows[i]));
        Flows[i].Next = (i + 1u < FlowMax) ? i + 1u : IWAN_NT_AGG_NONE;
    }
    S->Spare = 0u;
}

void
IwanNtSchedSetRoute(IWAN_NT_SCHED *S, uint32_t Route, uint32_t RttUs,
                    uint16_t Weight, int Live)
{
    if (S == NULL || Route >= IWAN_NT_AGG_ROUTES)
        return;
    S->Route[Route].RttUs = RttUs;
    S->Route[Route].Weight = Weight != 0u ? Weight : 1u;
    S->Route[Route].Live = Live != 0 ? 1u : 0u;
}

void
IwanNtSchedSnapshot(const IWAN_NT_SCHED *S, IWAN_NT_AGG_SNAPSHOT *Out)
{
    uint64_t totalOut = 0u;
    uint32_t active = 0u, i;

    if (Out == NULL)
        return;
    memset(Out, 0, sizeof(*Out));
    if (S == NULL)
        return;
    for (i = 0; i < IWAN_NT_AGG_ROUTES; i++) {
        if (S->Route[i].Live == 0u)
            continue;
        totalOut += RouteOutstanding(S, i);
        active += S->FlowCounters[i];
    }
    Out->Count = IWAN_NT_AGG_ROUTES;
    Out->FlowCount = S->FlowCount;
    Out->Disabled = S->Disabled;
    Out->HighTier = (totalOut >= ((uint64_t)S->HighKb * 1024u) || active > 0u)
        ? 1u : 0u;
    for (i = 0; i < IWAN_NT_AGG_ROUTES; i++) {
        IWAN_NT_AGG_ROUTE_STATS *r = &Out->Routes[i];

        r->RouteIndex = i;
        r->Live = S->Route[i].Live;
        r->RttUs = S->Route[i].RttUs;
        r->Weight = S->Route[i].Weight;
        r->PinnedFlows = S->FlowCounters[i];
        r->TxBytes = S->TxBytes[i];
        r->AckedBytes = S->AckedBytes[i];
        r->RateBps = S->RateBps[i];
        r->Picks = S->Picks[i];
        r->RrPicks = S->RrPicks[i];
    }
}