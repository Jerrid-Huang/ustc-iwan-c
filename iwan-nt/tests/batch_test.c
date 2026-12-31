/*
 * Host unit test for driver/iwan_nt_batch.c.
 *
 * The multi-route send path groups one flush by (route, family) before it
 * submits, because one provider call carries one frame header. The index
 * bookkeeping is the fragile part, so it is pure and pinned here.
 *
 *   gcc -std=c11 -Wall -Wextra -Werror -I driver tests/batch_test.c \
 *       driver/iwan_nt_batch.c -o /tmp/iwan_nt_batch_test
 */

#include <stdio.h>
#include <string.h>

#include "iwan_nt_batch.h"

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

static void
test_single_group(void)
{
    const uint32_t keys[4] = { 3u, 3u, 3u, 3u };
    uint32_t order[4] = { 9u, 9u, 9u, 9u };
    IWAN_NT_BATCH_GROUP groups[IWAN_NT_BATCH_MAX];
    uint32_t n;

    n = IwanNtBatchGroup(keys, 4u, order, groups);
    CHECK_EQ(n, 1);
    CHECK_EQ(groups[0].Key, 3);
    CHECK_EQ(groups[0].Start, 0);
    CHECK_EQ(groups[0].Count, 4);
    CHECK_EQ(order[0], 0);
    CHECK_EQ(order[1], 1);
    CHECK_EQ(order[2], 2);
    CHECK_EQ(order[3], 3);
}

static void
test_interleaved(void)
{
    /* route | family << 16: two routes, each with both families. */
    const uint32_t keys[6] = { 0x00000u, 0x10000u, 0x00001u, 0x00000u,
                               0x10001u, 0x00001u };
    uint32_t order[6];
    IWAN_NT_BATCH_GROUP groups[IWAN_NT_BATCH_MAX];
    uint32_t n, g, i;

    n = IwanNtBatchGroup(keys, 6u, order, groups);
    CHECK_EQ(n, 4);
    /* First appearance order. */
    CHECK_EQ(groups[0].Key, 0x00000u);
    CHECK_EQ(groups[1].Key, 0x10000u);
    CHECK_EQ(groups[2].Key, 0x00001u);
    CHECK_EQ(groups[3].Key, 0x10001u);
    CHECK_EQ(groups[0].Count, 2);
    CHECK_EQ(groups[1].Count, 1);
    CHECK_EQ(groups[2].Count, 2);
    CHECK_EQ(groups[3].Count, 1);
    /* The order array is a permutation of 0..5. */
    {
        unsigned seen[6] = { 0u, 0u, 0u, 0u, 0u, 0u };

        for (i = 0u; i < 6u; i++) {
            CHECK(order[i] < 6u);
            if (order[i] < 6u)
                seen[order[i]]++;
        }
        for (i = 0u; i < 6u; i++)
            CHECK_EQ(seen[i], 1);
    }
    /* Every item sits in the run of its own key. */
    for (g = 0u; g < n; g++) {
        for (i = 0u; i < groups[g].Count; i++)
            CHECK_EQ(keys[order[groups[g].Start + i]], groups[g].Key);
    }
    /* Stability: group 0 lists items 0 and 3, in that order. */
    CHECK_EQ(order[groups[0].Start + 0u], 0);
    CHECK_EQ(order[groups[0].Start + 1u], 3);
}

static void
test_limits(void)
{
    uint32_t keys[IWAN_NT_BATCH_MAX];
    uint32_t order[IWAN_NT_BATCH_MAX];
    IWAN_NT_BATCH_GROUP groups[IWAN_NT_BATCH_MAX];
    uint32_t i;

    for (i = 0u; i < IWAN_NT_BATCH_MAX; i++)
        keys[i] = i;  /* every item its own group */
    CHECK_EQ(IwanNtBatchGroup(keys, IWAN_NT_BATCH_MAX, order, groups),
             IWAN_NT_BATCH_MAX);
    for (i = 0u; i < IWAN_NT_BATCH_MAX; i++) {
        CHECK_EQ(groups[i].Start, i);
        CHECK_EQ(groups[i].Count, 1);
        CHECK_EQ(order[i], i);
    }

    CHECK_EQ(IwanNtBatchGroup(keys, 0u, order, groups), 0);
    CHECK_EQ(IwanNtBatchGroup(NULL, 4u, order, groups), 0);
    CHECK_EQ(IwanNtBatchGroup(keys, 4u, NULL, groups), 0);
    CHECK_EQ(IwanNtBatchGroup(keys, 4u, order, NULL), 0);
    /* One past the staging batch size is refused, not truncated. */
    {
        uint32_t big[IWAN_NT_BATCH_MAX + 1u];

        for (i = 0u; i < IWAN_NT_BATCH_MAX + 1u; i++)
            big[i] = 0u;
        CHECK_EQ(IwanNtBatchGroup(big, IWAN_NT_BATCH_MAX + 1u, order,
                                  groups), 0);
    }
}

static void
test_eight_keys(void)
{
    const uint32_t keys[8] = { 7u, 1u, 7u, 3u, 1u, 3u, 7u, 1u };
    uint32_t order[8];
    IWAN_NT_BATCH_GROUP groups[IWAN_NT_BATCH_MAX];
    uint32_t n;

    n = IwanNtBatchGroup(keys, 8u, order, groups);
    CHECK_EQ(n, 3);
    CHECK_EQ(groups[0].Count, 3);  /* 7 at 0,2,6 */
    CHECK_EQ(groups[1].Count, 3);  /* 1 at 1,4,7 */
    CHECK_EQ(groups[2].Count, 2);  /* 3 at 3,5 */
    CHECK_EQ(order[groups[0].Start + 0u], 0);
    CHECK_EQ(order[groups[0].Start + 1u], 2);
    CHECK_EQ(order[groups[0].Start + 2u], 6);
    CHECK_EQ(order[groups[1].Start + 0u], 1);
    CHECK_EQ(order[groups[1].Start + 2u], 7);
}

int
main(void)
{
    test_single_group();
    test_interleaved();
    test_limits();
    test_eight_keys();
    printf("batch_test: %u checks, %u failure%s\n", gChecks, gFailures,
           gFailures == 1u ? "" : "s");
    return gFailures == 0u ? 0 : 1;
}