/*
 * Batch grouping for the multi-route send path (kernel-free).
 *
 * One provider call carries one frame header, so a batch handed to the
 * transport must belong to a single session (route) and a single inner family.
 * The miniport therefore groups the staged packets of one flush by their
 * (route, family) key before submitting. This module is that grouping: it is
 * pure so tests/batch_test.c can pin the index bookkeeping without a driver.
 */
#ifndef IWAN_NT_BATCH_H
#define IWAN_NT_BATCH_H

#include <stddef.h>
#include <stdint.h>

/* The miniport's staging batch size; Groups may never exceed this. */
#define IWAN_NT_BATCH_MAX 32u

typedef struct _IWAN_NT_BATCH_GROUP {
    uint32_t Key;    /* the caller's grouping key, e.g. route | family << 16 */
    uint32_t Start;  /* first slot of this group in Order */
    uint32_t Count;
} IWAN_NT_BATCH_GROUP;

/*
 * Group Keys[0..Count) into runs of equal key.
 *
 * Groups are ordered by first appearance, items keep their original relative
 * order inside a group, and Order[Groups[g].Start .. +Count) lists the item
 * indices of group g. Returns the number of groups (0 for bad arguments or
 * Count > IWAN_NT_BATCH_MAX). Uses only the caller's arrays; no allocation.
 */
uint32_t IwanNtBatchGroup(const uint32_t *Keys, uint32_t Count,
                          uint32_t *Order, IWAN_NT_BATCH_GROUP *Groups);

#endif /* IWAN_NT_BATCH_H */