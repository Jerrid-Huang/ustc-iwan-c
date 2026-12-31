/*
 * Batch grouping for the multi-route send path. See iwan_nt_batch.h.
 */
#include "iwan_nt_batch.h"

uint32_t
IwanNtBatchGroup(const uint32_t *Keys, uint32_t Count, uint32_t *Order,
                 IWAN_NT_BATCH_GROUP *Groups)
{
    uint32_t groupOf[IWAN_NT_BATCH_MAX];
    uint32_t used[IWAN_NT_BATCH_MAX];
    uint32_t groups = 0u;
    uint32_t next = 0u;
    uint32_t i, g;

    if (Keys == NULL || Order == NULL || Groups == NULL || Count == 0u ||
        Count > IWAN_NT_BATCH_MAX) {
        return 0u;
    }

    /* First pass: name the groups, count the members, remember each item. */
    for (i = 0u; i < Count; i++) {
        for (g = 0u; g < groups; g++) {
            if (Groups[g].Key == Keys[i])
                break;
        }
        if (g == groups) {
            if (groups == IWAN_NT_BATCH_MAX)
                return 0u;
            Groups[g].Key = Keys[i];
            Groups[g].Start = 0u;
            Groups[g].Count = 0u;
            groups++;
        }
        groupOf[i] = g;
        Groups[g].Count++;
    }

    /* Second pass: pack the groups back to back in the order array. */
    for (g = 0u; g < groups; g++) {
        Groups[g].Start = next;
        next += Groups[g].Count;
        used[g] = 0u;
    }
    for (i = 0u; i < Count; i++) {
        g = groupOf[i];
        Order[Groups[g].Start + used[g]] = i;
        used[g]++;
    }
    return groups;
}