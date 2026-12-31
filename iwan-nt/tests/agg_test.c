/*
 * Host unit test for driver/iwan_nt_agg.c (the ECF scheduler).
 *
 * The driver cannot run on a host (WSK, NDIS), but the whole route-choice
 * policy is plain C: the inner flow key, the pin table, the ACK-fed rate
 * estimate, the two ECF tiers and the weighted round robin. This test pins
 * them to the numbers of the kernel implementation and to the parser rules of
 * src/tun/agg_sched.c.
 *
 *   gcc -std=c11 -Wall -Wextra -Werror -I driver tests/agg_test.c \
 *       driver/iwan_nt_agg.c -o /tmp/iwan_nt_agg_test
 */

#include <stdio.h>
#include <string.h>

#include "iwan_nt_agg.h"

static unsigned gChecks;
static unsigned gFailures;

#define CHECK(cond)                                                          \
    do {                                                                     \
        gChecks++;                                                           \
        if (!(cond)) {                                                       \
            gFailures++;                                                     \
            printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #cond);            \
        }                                                                    \
    } while (0)

#define CHECK_EQ(a, b)                                                       \
    do {                                                                     \
        long long va_ = (long long)(a);                                      \
        long long vb_ = (long long)(b);                                      \
        gChecks++;                                                           \
        if (va_ != vb_) {                                                    \
            gFailures++;                                                     \
            printf("FAIL %s:%d %s=%lld != %s=%lld\n", __FILE__, __LINE__,   \
                   #a, va_, #b, vb_);                                        \
        }                                                                    \
    } while (0)

/* ---- fixtures ---- */

typedef struct {
    IWAN_NT_SCHED S;
    IWAN_NT_AGG_FLOW Flows[16];
    uint32_t Buckets[8];
} FIXTURE;

static void
fixture_init(FIXTURE *f, uint32_t flowMax, uint32_t bucketMax, uint8_t metrics)
{
    memset(f, 0, sizeof(*f));
    IwanNtSchedInit(&f->S, f->Flows, flowMax, f->Buckets, bucketMax, 256u,
                    metrics);
}

/* The identity hash the scheduler uses; the aging test needs to place two
 * keys in different buckets on purpose. */
static uint32_t
test_hash(const IWAN_NT_AGG_KEY *Key)
{
    const uint8_t *p = (const uint8_t *)Key;
    uint32_t hash = 2166136261u;
    size_t i;

    for (i = 0; i < sizeof(*Key); i++) {
        hash ^= (uint32_t)p[i];
        hash *= 16777619u;
    }
    return hash;
}

static IWAN_NT_AGG_KEY
key4(uint16_t sport, uint16_t dport)
{
    IWAN_NT_AGG_KEY key;

    memset(&key, 0, sizeof(key));
    key.Family = 4u;
    key.Proto = 6u;
    key.Sport = sport;
    key.Dport = dport;
    key.Saddr[0] = 192u;
    key.Saddr[3] = 1u;
    key.Daddr[0] = 198u;
    key.Daddr[3] = 7u;
    return key;
}

/* IPv4 + TCP. ihlWords lets a test ask for IP options; frag is the
 * flags/offset field; payload bytes are zero. */
static size_t
mk_tcp4(uint8_t *p, size_t cap, unsigned ihlWords, uint16_t frag,
        uint16_t sport, uint16_t dport, uint32_t ackSeq, int ackFlag,
        size_t payload)
{
    size_t ihl = (size_t)ihlWords * 4u;
    size_t len = ihl + 20u + payload;

    memset(p, 0, cap);
    if (cap < len)
        return 0u;
    p[0] = (uint8_t)(0x40u | (ihlWords & 0x0fu));
    p[2] = (uint8_t)(len >> 8);
    p[3] = (uint8_t)(len & 0xffu);
    p[6] = (uint8_t)(frag >> 8);
    p[7] = (uint8_t)(frag & 0xffu);
    p[8] = 64u;
    p[9] = 6u;
    p[12] = 192u; p[13] = 0u; p[14] = 2u; p[15] = 1u;
    p[16] = 198u; p[17] = 51u; p[18] = 100u; p[19] = 7u;
    p[ihl + 0u] = (uint8_t)(sport >> 8);
    p[ihl + 1u] = (uint8_t)(sport & 0xffu);
    p[ihl + 2u] = (uint8_t)(dport >> 8);
    p[ihl + 3u] = (uint8_t)(dport & 0xffu);
    p[ihl + 8u] = (uint8_t)(ackSeq >> 24);
    p[ihl + 9u] = (uint8_t)(ackSeq >> 16);
    p[ihl + 10u] = (uint8_t)(ackSeq >> 8);
    p[ihl + 11u] = (uint8_t)(ackSeq & 0xffu);
    p[ihl + 12u] = 0x50u;  /* data offset 5 words */
    p[ihl + 13u] = ackFlag != 0 ? 0x10u : 0x00u;
    return len;
}

/* Swap the IPv4 source and destination of a built packet, so a test can make
 * the reverse direction of a flow. */
static void
swap_addrs(uint8_t *p)
{
    uint8_t tmp[4];

    memcpy(tmp, p + 12u, 4u);
    memcpy(p + 12u, p + 16u, 4u);
    memcpy(p + 16u, tmp, 4u);
}

/* IPv6 + extension bytes + TCP. The caller owns the chain: ext[0] is the
 * next header of the first extension header, and the last one points at TCP.
 * With extLen 0 the fixed header points at TCP. */
static size_t
mk_tcp6(uint8_t *p, size_t cap, uint8_t firstNext, const uint8_t *ext,
        size_t extLen, uint16_t sport, uint16_t dport, size_t payload)
{
    size_t len = 40u + extLen + 20u + payload;
    size_t plen = extLen + 20u + payload;
    size_t off = 40u + extLen;

    memset(p, 0, cap);
    if (cap < len)
        return 0u;
    p[0] = 0x60u;
    p[4] = (uint8_t)(plen >> 8);
    p[5] = (uint8_t)(plen & 0xffu);
    p[6] = firstNext;
    p[7] = 64u;
    p[8] = 0xfdu; p[23] = 0x01u;
    p[24] = 0xfdu; p[39] = 0x02u;
    if (extLen > 0u)
        memcpy(p + 40u, ext, extLen);
    p[off + 0u] = (uint8_t)(sport >> 8);
    p[off + 1u] = (uint8_t)(sport & 0xffu);
    p[off + 2u] = (uint8_t)(dport >> 8);
    p[off + 3u] = (uint8_t)(dport & 0xffu);
    p[off + 12u] = 0x50u;
    p[off + 13u] = 0x10u;
    return len;
}

static void
test_flowkey_v4(void)
{
    uint8_t pkt[160];
    IWAN_NT_AGG_KEY key;
    size_t n;

    n = mk_tcp4(pkt, sizeof(pkt), 5u, 0u, 40000u, 443u, 0u, 0, 0u);
    CHECK_EQ(IwanNtAggFlowKey(pkt, n, &key), 0);
    CHECK_EQ(key.Family, 4);
    CHECK_EQ(key.Proto, 6);
    CHECK_EQ(key.Sport, 40000);
    CHECK_EQ(key.Dport, 443);
    CHECK(key.Saddr[0] == 192u && key.Saddr[3] == 1u);
    CHECK(key.Daddr[0] == 198u && key.Daddr[3] == 7u);
    CHECK(key.Saddr[4] == 0u && key.Daddr[15] == 0u);

    /* IP options: the ports live after the option words. */
    n = mk_tcp4(pkt, sizeof(pkt), 6u, 0u, 1234u, 80u, 0u, 0, 0u);
    CHECK_EQ(IwanNtAggFlowKey(pkt, n, &key), 0);
    CHECK_EQ(key.Sport, 1234);
    CHECK_EQ(key.Dport, 80);

    /* UDP is scheduled per packet. */
    n = mk_tcp4(pkt, sizeof(pkt), 5u, 0u, 40000u, 53u, 0u, 0, 0u);
    pkt[9] = 17u;
    CHECK_EQ(IwanNtAggFlowKey(pkt, n, &key), -1);

    /* MF and a non-zero offset are both unpinnable; DF alone is fine. */
    n = mk_tcp4(pkt, sizeof(pkt), 5u, 0x2000u, 40000u, 443u, 0u, 0, 0u);
    CHECK_EQ(IwanNtAggFlowKey(pkt, n, &key), -1);
    n = mk_tcp4(pkt, sizeof(pkt), 5u, 0x0010u, 40000u, 443u, 0u, 0, 0u);
    CHECK_EQ(IwanNtAggFlowKey(pkt, n, &key), -1);
    n = mk_tcp4(pkt, sizeof(pkt), 5u, 0x4000u, 40000u, 443u, 0u, 0, 0u);
    CHECK_EQ(IwanNtAggFlowKey(pkt, n, &key), 0);

    /* Truncated or lying headers. */
    n = mk_tcp4(pkt, sizeof(pkt), 5u, 0u, 40000u, 443u, 0u, 0, 0u);
    CHECK_EQ(IwanNtAggFlowKey(pkt, 10u, &key), -1);
    CHECK_EQ(IwanNtAggFlowKey(pkt, n, NULL), -1);
    CHECK_EQ(IwanNtAggFlowKey(NULL, n, &key), -1);
    pkt[0] = 0x4fu;  /* IHL larger than the buffer */
    CHECK_EQ(IwanNtAggFlowKey(pkt, n, &key), -1);
    pkt[0] = 0x45u;
    pkt[2] = 0xffu;
    pkt[3] = 0xffu;  /* total length beyond the buffer */
    CHECK_EQ(IwanNtAggFlowKey(pkt, n, &key), -1);
    n = mk_tcp4(pkt, sizeof(pkt), 5u, 0u, 40000u, 443u, 0u, 0, 0u);
    pkt[2] = 0u;
    pkt[3] = 20u;  /* total length == IHL: the ports are cut off */
    CHECK_EQ(IwanNtAggFlowKey(pkt, n, &key), -1);
}

static void
test_flowkey_v6(void)
{
    uint8_t pkt[160];
    uint8_t ext[16];
    IWAN_NT_AGG_KEY key;
    size_t n;

    n = mk_tcp6(pkt, sizeof(pkt), 6u, NULL, 0u, 50000u, 443u, 0u);
    CHECK_EQ(IwanNtAggFlowKey(pkt, n, &key), 0);
    CHECK_EQ(key.Family, 6);
    CHECK_EQ(key.Sport, 50000);
    CHECK_EQ(key.Dport, 443);
    CHECK(key.Saddr[0] == 0xfdu && key.Saddr[15] == 0x01u);
    CHECK(key.Daddr[0] == 0xfdu && key.Daddr[15] == 0x02u);

    /* hop-by-hop -> TCP */
    memset(ext, 0, sizeof(ext));
    ext[0] = 6u;
    ext[1] = 0u;
    n = mk_tcp6(pkt, sizeof(pkt), 0u, ext, 8u, 50000u, 443u, 0u);
    CHECK_EQ(IwanNtAggFlowKey(pkt, n, &key), 0);
    CHECK_EQ(key.Sport, 50000);

    /* hop-by-hop -> dest opts -> TCP */
    memset(ext, 0, sizeof(ext));
    ext[0] = 60u;
    ext[1] = 0u;
    ext[8] = 6u;
    ext[9] = 0u;
    n = mk_tcp6(pkt, sizeof(pkt), 0u, ext, 16u, 50000u, 443u, 0u);
    CHECK_EQ(IwanNtAggFlowKey(pkt, n, &key), 0);
    CHECK_EQ(key.Sport, 50000);

    /* a fragment header stops the walk */
    n = mk_tcp6(pkt, sizeof(pkt), 44u, ext, 16u, 50000u, 443u, 0u);
    CHECK_EQ(IwanNtAggFlowKey(pkt, n, &key), -1);

    /* UDP over IPv6 is per-packet scheduled */
    n = mk_tcp6(pkt, sizeof(pkt), 17u, NULL, 0u, 50000u, 53u, 0u);
    pkt[6] = 17u;
    CHECK_EQ(IwanNtAggFlowKey(pkt, n, &key), -1);

    /* truncated header and a lying payload length */
    n = mk_tcp6(pkt, sizeof(pkt), 6u, NULL, 0u, 50000u, 443u, 0u);
    CHECK_EQ(IwanNtAggFlowKey(pkt, 20u, &key), -1);
    pkt[4] = 0x10u;
    pkt[5] = 0x00u;
    CHECK_EQ(IwanNtAggFlowKey(pkt, n, &key), -1);

    /* not IP at all */
    memset(pkt, 0xff, sizeof(pkt));
    CHECK_EQ(IwanNtAggFlowKey(pkt, 60u, &key), -1);
}

static void
test_low_tier(void)
{
    FIXTURE f;
    IWAN_NT_AGG_KEY key = key4(40000u, 443u);

    /* The lowest RTT wins while nothing is pinned and nothing is outstanding. */
    fixture_init(&f, 16u, 8u, 1u);
    IwanNtSchedSetRoute(&f.S, 0u, 30000u, 1u, 1);
    IwanNtSchedSetRoute(&f.S, 1u, 10000u, 1u, 1);
    IwanNtSchedSetRoute(&f.S, 2u, 20000u, 1u, 1);
    CHECK_EQ(IwanNtSchedPick(&f.S, &key, 1000u), 1);

    /* An unknown RTT is never 'fastest'. */
    fixture_init(&f, 16u, 8u, 1u);
    IwanNtSchedSetRoute(&f.S, 0u, 0u, 1u, 1);
    IwanNtSchedSetRoute(&f.S, 1u, 10000u, 1u, 1);
    IwanNtSchedSetRoute(&f.S, 2u, 20000u, 1u, 1);
    CHECK_EQ(IwanNtSchedPick(&f.S, &key, 1000u), 1);

    /* Every RTT unknown: the caller's documented cue to round robin, whose
     * cursor increments before the modulo, so the first pick is slot 1. */
    fixture_init(&f, 16u, 8u, 1u);
    IwanNtSchedSetRoute(&f.S, 0u, 0u, 1u, 1);
    IwanNtSchedSetRoute(&f.S, 1u, 0u, 1u, 1);
    IwanNtSchedSetRoute(&f.S, 2u, 0u, 1u, 1);
    CHECK_EQ(IwanNtSchedPick(&f.S, &key, 1000u), 1);

    /* Dead routes never win. */
    fixture_init(&f, 16u, 8u, 1u);
    IwanNtSchedSetRoute(&f.S, 0u, 5000u, 1u, 0);
    IwanNtSchedSetRoute(&f.S, 1u, 10000u, 1u, 1);
    IwanNtSchedSetRoute(&f.S, 2u, 20000u, 1u, 1);
    CHECK_EQ(IwanNtSchedPick(&f.S, &key, 1000u), 1);

    /* Ties go to the lower index. */
    fixture_init(&f, 16u, 8u, 1u);
    IwanNtSchedSetRoute(&f.S, 0u, 10000u, 1u, 1);
    IwanNtSchedSetRoute(&f.S, 1u, 10000u, 1u, 1);
    CHECK_EQ(IwanNtSchedPick(&f.S, &key, 1000u), 0);

    /* No live route: the caller drops and counts. */
    fixture_init(&f, 16u, 8u, 1u);
    CHECK_EQ(IwanNtSchedPick(&f.S, &key, 1000u), -1);
}

static void
test_high_tier(void)
{
    FIXTURE f;
    IWAN_NT_AGG_KEY key = key4(40000u, 443u);

    /* One pinned flow already means the high tier (active > 0). The score is
     * (queued + 1) * 1e9 / rate, so the 10 ms route with four flows loses to
     * the idle 20 ms route even at equal rates. */
    fixture_init(&f, 16u, 8u, 1u);
    IwanNtSchedSetRoute(&f.S, 0u, 10000u, 1u, 1);
    IwanNtSchedSetRoute(&f.S, 1u, 20000u, 1u, 1);
    f.S.FlowCounters[0] = 4u;
    f.S.RateBps[0] = 1000000000u;
    f.S.RateLastMs[0] = 1000u;
    f.S.RateBps[1] = 1000000000u;
    f.S.RateLastMs[1] = 1000u;
    CHECK_EQ(IwanNtSchedPick(&f.S, &key, 1200u), 1);

    /* No rate sample yet: a route is probed as 1 Gbit/s, so the score is
     * flows + 1. */
    fixture_init(&f, 16u, 8u, 1u);
    IwanNtSchedSetRoute(&f.S, 0u, 10000u, 1u, 1);
    IwanNtSchedSetRoute(&f.S, 1u, 20000u, 1u, 1);
    f.S.FlowCounters[0] = 4u;
    CHECK_EQ(IwanNtSchedPick(&f.S, &key, 1000u), 1);

    /* Unknown RTT stays out of the high tier too. */
    fixture_init(&f, 16u, 8u, 1u);
    IwanNtSchedSetRoute(&f.S, 0u, 0u, 1u, 1);
    IwanNtSchedSetRoute(&f.S, 1u, 20000u, 1u, 1);
    f.S.FlowCounters[1] = 9u;
    CHECK_EQ(IwanNtSchedPick(&f.S, &key, 1000u), 1);

    /* Ties keep the lower index in the high tier as well. */
    fixture_init(&f, 16u, 8u, 1u);
    IwanNtSchedSetRoute(&f.S, 0u, 10000u, 1u, 1);
    IwanNtSchedSetRoute(&f.S, 1u, 10000u, 1u, 1);
    f.S.FlowCounters[0] = 1u;
    f.S.FlowCounters[1] = 1u;
    f.S.RateBps[0] = 1000000000u;
    f.S.RateLastMs[0] = 1000u;
    f.S.RateBps[1] = 1000000000u;
    f.S.RateLastMs[1] = 1000u;
    CHECK_EQ(IwanNtSchedPick(&f.S, &key, 1200u), 0);

    /* 256 KiB of unacknowledged uplink is the other high-tier trigger; the
     * high score ignores RTT, so the lower RTT route does not win. */
    fixture_init(&f, 16u, 8u, 1u);
    IwanNtSchedSetRoute(&f.S, 0u, 30000u, 1u, 1);
    IwanNtSchedSetRoute(&f.S, 1u, 10000u, 1u, 1);
    f.S.TxBytes[0] = 262144u;
    f.S.RateBps[0] = 1000000000u;
    f.S.RateLastMs[0] = 1000u;
    f.S.RateBps[1] = 1000000000u;
    f.S.RateLastMs[1] = 1000u;
    CHECK_EQ(IwanNtSchedPick(&f.S, &key, 1200u), 0);

    /* Below the threshold with no pinned flow the low tier is back and the
     * lowest RTT wins again. */
    fixture_init(&f, 16u, 8u, 1u);
    IwanNtSchedSetRoute(&f.S, 0u, 30000u, 1u, 1);
    IwanNtSchedSetRoute(&f.S, 1u, 10000u, 1u, 1);
    f.S.TxBytes[0] = 262143u;
    CHECK_EQ(IwanNtSchedPick(&f.S, &key, 1000u), 1);
}

static void
test_rr(void)
{
    FIXTURE f;
    unsigned hits[4] = {0u, 0u, 0u, 0u};
    unsigned i;

    fixture_init(&f, 16u, 8u, 1u);
    IwanNtSchedSetRoute(&f.S, 0u, 10000u, 1u, 1);
    IwanNtSchedSetRoute(&f.S, 1u, 10000u, 2u, 1);
    IwanNtSchedSetRoute(&f.S, 2u, 10000u, 3u, 1);
    IwanNtSchedSetRoute(&f.S, 3u, 10000u, 9u, 0);  /* dead: no share */
    for (i = 0u; i < 6u; i++) {
        int route = IwanNtSchedPickAny(&f.S);

        CHECK(route >= 0);
        if (route >= 0)
            hits[route]++;
    }
    CHECK_EQ(hits[0], 1);
    CHECK_EQ(hits[1], 2);
    CHECK_EQ(hits[2], 3);
    CHECK_EQ(hits[3], 0);

    /* A single live route with weight 0 still gets every packet. */
    fixture_init(&f, 16u, 8u, 1u);
    IwanNtSchedSetRoute(&f.S, 0u, 10000u, 1u, 1);
    f.S.Route[0].Weight = 0u;
    for (i = 0u; i < 4u; i++)
        CHECK_EQ(IwanNtSchedPickAny(&f.S), 0);

    /* No live route, and no scheduler at all. */
    IwanNtSchedSetRoute(&f.S, 0u, 0u, 1u, 0);
    CHECK_EQ(IwanNtSchedPickAny(&f.S), -1);
    CHECK_EQ(IwanNtSchedPickAny(NULL), -1);
}

static void
test_table(void)
{
    FIXTURE f;
    IWAN_NT_AGG_KEY ka = key4(40000u, 443u);
    IWAN_NT_AGG_KEY kb = key4(40001u, 443u);
    IWAN_NT_AGG_KEY kc = key4(40002u, 443u);
    IWAN_NT_AGG_KEY kd = key4(40003u, 443u);
    IWAN_NT_AGG_KEY ke = key4(40004u, 443u);
    uint16_t sport;

    /* One bucket, two entries: insertion is at the head and the eviction
     * victim is the head, i.e. the NEWEST entry (the kernel's hlist_add_head
     * semantics), not the oldest as its comment says. */
    fixture_init(&f, 2u, 1u, 1u);
    IwanNtSchedSetRoute(&f.S, 0u, 10000u, 1u, 1);
    CHECK_EQ(IwanNtSchedPick(&f.S, &ka, 1000u), 0);
    CHECK_EQ(IwanNtSchedPick(&f.S, &kb, 1000u), 0);
    CHECK_EQ(f.S.Picks[0], 2);
    CHECK_EQ(f.S.FlowCount, 2);
    /* Still pinned: no new pick. */
    CHECK_EQ(IwanNtSchedPick(&f.S, &ka, 1010u), 0);
    CHECK_EQ(f.S.Picks[0], 2);
    /* Full: inserting kc evicts kb, the head. */
    CHECK_EQ(IwanNtSchedPick(&f.S, &kc, 1020u), 0);
    CHECK_EQ(f.S.Picks[0], 3);
    CHECK_EQ(f.S.FlowCount, 2);
    /* kb is gone (a new pick), and its re-insert evicts kc. */
    CHECK_EQ(IwanNtSchedPick(&f.S, &kb, 1030u), 0);
    CHECK_EQ(f.S.Picks[0], 4);
    CHECK_EQ(f.S.FlowCount, 2);

    /* Aging is per bucket and only on lookup: a flow in a bucket that is not
     * probed outlives the timeout. */
    fixture_init(&f, 4u, 2u, 1u);
    IwanNtSchedSetRoute(&f.S, 0u, 10000u, 1u, 1);
    f.S.TimeoutMs = 1000u;
    /* Pick a key in bucket 0 and one in bucket 1. */
    for (sport = 40000u; (test_hash(&ka) % 2u) != 0u && sport < 40100u;
         sport++) {
        ka = key4(sport, 443u);
    }
    if ((test_hash(&ka) % 2u) != 0u)
        ka = key4(40000u, 443u);
    kb = ka;
    for (sport = 40100u; (test_hash(&kb) % 2u) == (test_hash(&ka) % 2u) &&
         sport < 40200u; sport++)
        kb = key4(sport, 443u);
    CHECK_EQ(IwanNtSchedPick(&f.S, &ka, 0u), 0);
    CHECK_EQ(IwanNtSchedPick(&f.S, &kb, 0u), 0);
    CHECK_EQ(f.S.FlowCount, 2);
    CHECK_EQ(f.S.Picks[0], 2);
    /* 1001 ms later, probe kb's bucket: only kb ages; ka is still pinned. */
    kc = kb;
    kc.Sport = (uint16_t)(kc.Sport + 1u);
    for (sport = 40200u; (test_hash(&kc) % 2u) != (test_hash(&kb) % 2u) &&
         sport < 40300u; sport++)
        kc = key4(sport, 443u);
    CHECK_EQ(IwanNtSchedPick(&f.S, &kc, 1001u), 0);
    CHECK_EQ(f.S.FlowCount, 2);  /* one aged out, one created */
    CHECK_EQ(f.S.Picks[0], 3);
    /* Probing ka's bucket now ages ka too: a new pick, not a reuse. */
    CHECK_EQ(IwanNtSchedPick(&f.S, &ka, 1001u), 0);
    CHECK_EQ(f.S.Picks[0], 4);
    CHECK_EQ(f.S.FlowCount, 2);

    /* Route down purges that route's flows and zeroes its rate state. */
    fixture_init(&f, 16u, 8u, 1u);
    IwanNtSchedSetRoute(&f.S, 0u, 10000u, 1u, 1);
    CHECK_EQ(IwanNtSchedPick(&f.S, &ka, 1000u), 0);
    CHECK_EQ(IwanNtSchedPick(&f.S, &kb, 1000u), 0);
    IwanNtSchedNoteTx(&f.S, 0u, 100u);
    f.S.AckedBytes[0] = 40u;
    f.S.RateBps[0] = 123u;
    IwanNtSchedSetRoute(&f.S, 0u, 0u, 1u, 0);
    IwanNtSchedSetRoute(&f.S, 1u, 20000u, 1u, 1);
    CHECK_EQ(IwanNtSchedPick(&f.S, &kc, 1010u), 1);
    CHECK_EQ(f.S.FlowCount, 3);
    IwanNtSchedRouteDown(&f.S, 0u);
    CHECK_EQ(f.S.FlowCounters[0], 0);
    CHECK_EQ(f.S.FlowCount, 1);
    CHECK_EQ(f.S.TxBytes[0], 0);
    CHECK_EQ(f.S.AckedBytes[0], 0);
    CHECK_EQ(f.S.RateBps[0], 0);
    CHECK_EQ(f.S.Route[0].Live, 0);
    IwanNtSchedFlush(&f.S);
    CHECK_EQ(f.S.FlowCount, 0);
    CHECK_EQ(f.S.FlowCounters[1], 0);
    CHECK_EQ(IwanNtSchedPick(&f.S, &kd, 1020u), 1);
    (void)ke;
}

static void
test_ack(void)
{
    FIXTURE f;
    uint8_t fwd[64];
    uint8_t rev[64];
    uint8_t data[96];
    IWAN_NT_AGG_KEY key;
    size_t n;

    fixture_init(&f, 16u, 8u, 1u);
    IwanNtSchedSetRoute(&f.S, 0u, 10000u, 1u, 1);
    IwanNtSchedSetRoute(&f.S, 1u, 20000u, 1u, 1);
    n = mk_tcp4(fwd, sizeof(fwd), 5u, 0u, 40000u, 443u, 0u, 0, 0u);
    CHECK_EQ(IwanNtAggFlowKey(fwd, n, &key), 0);
    CHECK_EQ(IwanNtSchedPick(&f.S, &key, 1000u), 0);
    IwanNtSchedNoteTx(&f.S, 0u, 1000u);
    CHECK_EQ(f.S.TxBytes[0], 1000);

    /* The first ACK only primes. */
    n = mk_tcp4(rev, sizeof(rev), 5u, 0u, 443u, 40000u, 500u, 1, 0u);
    swap_addrs(rev);
    IwanNtSchedNoteAck(&f.S, rev, n, 1000u, 1);
    CHECK_EQ(f.S.AckedBytes[0], 0);
    /* A pure ACK is consumed: no downlink flow is pinned. */
    CHECK_EQ(f.S.FlowCount, 1);

    /* 400 new bytes credited to the uplink flow's route. */
    n = mk_tcp4(rev, sizeof(rev), 5u, 0u, 443u, 40000u, 900u, 1, 0u);
    swap_addrs(rev);
    IwanNtSchedNoteAck(&f.S, rev, n, 1010u, 1);
    CHECK_EQ(f.S.AckedBytes[0], 400);
    CHECK_EQ(f.S.RateWindowBytes[0], 400);
    CHECK_EQ(f.S.FlowCount, 1);

    /* A repeated ACK credits nothing. */
    IwanNtSchedNoteAck(&f.S, rev, n, 1020u, 1);
    CHECK_EQ(f.S.AckedBytes[0], 400);

    /* A data packet credits its ACK and pins the downlink flow on the route
     * it arrived on. */
    n = mk_tcp4(data, sizeof(data), 5u, 0u, 443u, 40000u, 1000u, 1, 10u);
    swap_addrs(data);
    IwanNtSchedNoteAck(&f.S, data, n, 1030u, 1);
    CHECK_EQ(f.S.AckedBytes[0], 500);
    CHECK_EQ(f.S.FlowCount, 2);
    CHECK_EQ(f.S.FlowCounters[0], 1);
    CHECK_EQ(f.S.FlowCounters[1], 1);

    /* A data packet whose flow is pinned to a dead route is re-pinned to the
     * route it arrived on. */
    IwanNtSchedSetRoute(&f.S, 1u, 0u, 1u, 0);
    n = mk_tcp4(data, sizeof(data), 5u, 0u, 443u, 40000u, 1100u, 1, 10u);
    swap_addrs(data);
    IwanNtSchedNoteAck(&f.S, data, n, 1040u, 0);
    CHECK_EQ(f.S.AckedBytes[0], 600);
    CHECK_EQ(f.S.FlowCounters[0], 2);
    CHECK_EQ(f.S.FlowCounters[1], 0);

    /* A delta of 2^31 or more is not a forward progress and is ignored. */
    n = mk_tcp4(rev, sizeof(rev), 5u, 0u, 443u, 40000u, 1100u + 0x80000000u,
                1, 0u);
    swap_addrs(rev);
    IwanNtSchedNoteAck(&f.S, rev, n, 1050u, 0);
    CHECK_EQ(f.S.AckedBytes[0], 600);

    /* Metrics disabled: neither counter moves, but the pin table still works. */
    fixture_init(&f, 16u, 8u, 0u);
    IwanNtSchedSetRoute(&f.S, 0u, 10000u, 1u, 1);
    n = mk_tcp4(fwd, sizeof(fwd), 5u, 0u, 40000u, 443u, 0u, 0, 0u);
    CHECK_EQ(IwanNtAggFlowKey(fwd, n, &key), 0);
    CHECK_EQ(IwanNtSchedPick(&f.S, &key, 1000u), 0);
    IwanNtSchedNoteTx(&f.S, 0u, 1000u);
    CHECK_EQ(f.S.TxBytes[0], 0);
    n = mk_tcp4(rev, sizeof(rev), 5u, 0u, 443u, 40000u, 900u, 1, 0u);
    swap_addrs(rev);
    IwanNtSchedNoteAck(&f.S, rev, n, 1010u, 0);
    CHECK_EQ(f.S.AckedBytes[0], 0);
}

static void
test_snapshot(void)
{
    FIXTURE f;
    IWAN_NT_AGG_SNAPSHOT snap;
    IWAN_NT_AGG_KEY ka = key4(40000u, 443u);
    IWAN_NT_AGG_KEY kb = key4(40001u, 443u);
    IWAN_NT_SCHED disabled;

    fixture_init(&f, 16u, 8u, 1u);
    IwanNtSchedSetRoute(&f.S, 0u, 10000u, 1u, 1);
    CHECK_EQ(IwanNtSchedPick(&f.S, &ka, 1000u), 0);
    CHECK_EQ(IwanNtSchedPick(&f.S, &kb, 1000u), 0);
    IwanNtSchedNoteTx(&f.S, 0u, 100u);
    IwanNtSchedSnapshot(&f.S, &snap);
    CHECK_EQ(snap.Count, 8);
    CHECK_EQ(snap.FlowCount, 2);
    CHECK_EQ(snap.HighTier, 1);
    CHECK_EQ(snap.Disabled, 0);
    CHECK_EQ(snap.Routes[0].RouteIndex, 0);
    CHECK_EQ(snap.Routes[0].Live, 1);
    CHECK_EQ(snap.Routes[0].RttUs, 10000);
    CHECK_EQ(snap.Routes[0].Weight, 1);
    CHECK_EQ(snap.Routes[0].PinnedFlows, 2);
    CHECK_EQ(snap.Routes[0].TxBytes, 100);
    CHECK_EQ(snap.Routes[0].Picks, 2);
    CHECK_EQ(snap.Routes[1].PinnedFlows, 0);

    /* No storage: the scheduler sticks to the lowest live route. */
    memset(&disabled, 0, sizeof(disabled));
    IwanNtSchedInit(&disabled, NULL, 0u, NULL, 0u, 0u, 1u);
    CHECK_EQ(disabled.Disabled, 1);
    IwanNtSchedSetRoute(&disabled, 1u, 10000u, 1u, 1);
    CHECK_EQ(IwanNtSchedPick(&disabled, &ka, 1000u), 1);
    CHECK_EQ(IwanNtSchedPickAny(&disabled), 1);
    IwanNtSchedSnapshot(&disabled, &snap);
    CHECK_EQ(snap.Disabled, 1);
}

int
main(void)
{
    test_flowkey_v4();
    test_flowkey_v6();
    test_low_tier();
    test_high_tier();
    test_rr();
    test_table();
    test_ack();
    test_snapshot();
    printf("agg_test: %u checks, %u failure%s\n", gChecks, gFailures,
           gFailures == 1u ? "" : "s");
    return gFailures == 0u ? 0 : 1;
}