/*
 * Host unit test for driver/iwan_nt_route.c.
 *
 * The multi-route transport cannot run on a host (WSK), but the small state
 * table that decides when a route may start, when it stops carrying traffic and
 * which route phase-1 TX uses is plain C. This test walks that table through the
 * sequence the control plane is expected to drive: SET_PEER, START_PEER,
 * session, STOP_PEER, start again.
 *
 *   gcc -std=c11 -Wall -Wextra -Werror -I driver tests/route_test.c \
 *       driver/iwan_nt_route.c -o /tmp/iwan_nt_route_test
 */

#include <stdio.h>
#include <string.h>

#include "iwan_nt_route.h"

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
        long long va = (long long)(a);                                       \
        long long vb = (long long)(b);                                       \
        gChecks++;                                                           \
        if (va != vb) {                                                      \
            gFailures++;                                                     \
            printf("FAIL %s:%d %s=%lld != %s=%lld\n", __FILE__, __LINE__,    \
                   #a, va, #b, vb);                                          \
        }                                                                    \
    } while (0)

int
main(void)
{
    IWAN_NT_ROUTE_TABLE table;
    int needsSocket = 0;

    IwanNtRouteReset(&table);

    /* Bad indices are refused everywhere, including the "no route" value. */
    CHECK_EQ(IwanNtRouteValid(0u), 1);
    CHECK_EQ(IwanNtRouteValid(IWAN_NT_ROUTE_MAX - 1u), 1);
    CHECK_EQ(IwanNtRouteValid(IWAN_NT_ROUTE_MAX), 0);
    CHECK_EQ(IwanNtRouteValid(IWAN_NT_ROUTE_NONE), 0);
    CHECK_EQ(IwanNtRouteSetPeer(&table, IWAN_NT_ROUTE_MAX), 0);
    CHECK_EQ(IwanNtRouteSetSocket(&table, IWAN_NT_ROUTE_MAX, 1), 0);
    CHECK_EQ(IwanNtRouteBeginStop(&table, IWAN_NT_ROUTE_MAX, &needsSocket), 0);
    CHECK_EQ(needsSocket, 0);
    IwanNtRouteEndStop(&table, IWAN_NT_ROUTE_MAX);
    CHECK_EQ(IwanNtRouteSelect(&table), IWAN_NT_ROUTE_NONE);
    CHECK_EQ(IwanNtRouteAnySession(&table), 0);

    /*
     * Route 0 starts without an address (manual session / adapter bring-up).
     * Routes above 0 are created lazily and need SET_PEER first.
     */
    CHECK_EQ(IwanNtRouteMayStart(&table, 0u), 1);
    CHECK_EQ(IwanNtRouteMayStart(&table, 1u), 0);
    CHECK_EQ(IwanNtRouteSetPeer(&table, 1u), 1);
    CHECK_EQ(table.Slots[1].PeerSet, 1);
    CHECK_EQ(IwanNtRouteMayStart(&table, 1u), 1);
    /* Replacing the address of a live slot is allowed. */
    CHECK_EQ(IwanNtRouteSetPeer(&table, 1u), 1);

    /* Socket transitions are recorded per slot. */
    CHECK_EQ(IwanNtRouteSetSocket(&table, 1u, 1), 1);
    CHECK_EQ(table.Slots[1].SocketUp, 1);
    CHECK_EQ(table.Slots[0].SocketUp, 0);
    CHECK_EQ(IwanNtRouteSetSocket(&table, 1u, 0), 1);
    CHECK_EQ(table.Slots[1].SocketUp, 0);
    CHECK_EQ(IwanNtRouteSetSocket(&table, 1u, 1), 1);

    /*
     * Session selection: route 0 wins whenever it has one, otherwise the
     * lowest route with a session. That is the phase-1 TX policy.
     */
    CHECK_EQ(IwanNtRouteSelect(&table), IWAN_NT_ROUTE_NONE);
    IwanNtRouteSetSession(&table, 3u, 1);
    CHECK_EQ(IwanNtRouteSelect(&table), 3u);
    CHECK_EQ(IwanNtRouteAnySession(&table), 1);
    IwanNtRouteSetSession(&table, 1u, 1);
    CHECK_EQ(IwanNtRouteSelect(&table), 1u);
    IwanNtRouteSetSession(&table, 0u, 1);
    CHECK_EQ(IwanNtRouteSelect(&table), 0u);
    IwanNtRouteSetSession(&table, 3u, 0);
    CHECK_EQ(IwanNtRouteSelect(&table), 0u);
    CHECK_EQ(IwanNtRouteAnySession(&table), 1);

    /*
     * A stop removes the route from selection and from starting before the
     * session is cleared, so no frame can be attributed to a slot whose socket
     * is about to disappear.
     */
    CHECK_EQ(IwanNtRouteBeginStop(&table, 0u, &needsSocket), 1);
    CHECK_EQ(needsSocket, 0);   /* no socket on route 0 in this table */
    CHECK_EQ(table.Slots[0].Stopping, 1);
    CHECK_EQ(IwanNtRouteMayStart(&table, 0u), 0);
    CHECK_EQ(IwanNtRouteSetPeer(&table, 0u), 0);
    CHECK_EQ(IwanNtRouteSelect(&table), 1u);
    IwanNtRouteSetSession(&table, 0u, 0);
    IwanNtRouteEndStop(&table, 0u);
    CHECK_EQ(table.Slots[0].Stopping, 0);
    CHECK_EQ(IwanNtRouteMayStart(&table, 0u), 1);

    /* Stopping a running socket asks the caller to tear it down. */
    CHECK_EQ(IwanNtRouteBeginStop(&table, 1u, &needsSocket), 1);
    CHECK_EQ(needsSocket, 1);
    CHECK_EQ(IwanNtRouteSelect(&table), IWAN_NT_ROUTE_NONE);
    IwanNtRouteEndStop(&table, 1u);
    CHECK_EQ(table.Slots[1].SocketUp, 0);
    CHECK_EQ(table.Slots[1].Stopping, 0);
    CHECK_EQ(table.Slots[1].PeerSet, 1);   /* address survives for restart */
    CHECK_EQ(table.Slots[1].HasSession, 0);
    CHECK_EQ(IwanNtRouteMayStart(&table, 1u), 1);

    /*
     * A stop that could not close its socket (sends still in flight) can be
     * abandoned: the route accepts traffic again and the socket stays up,
     * because closing it under a live send IRP is what must never happen.
     */
    CHECK_EQ(IwanNtRouteSetSocket(&table, 1u, 1), 1);
    CHECK_EQ(IwanNtRouteBeginStop(&table, 1u, &needsSocket), 1);
    CHECK_EQ(needsSocket, 1);
    CHECK_EQ(table.Slots[1].Stopping, 1);
    IwanNtRouteCancelStop(&table, 1u);
    CHECK_EQ(table.Slots[1].Stopping, 0);
    CHECK_EQ(table.Slots[1].SocketUp, 1);
    CHECK_EQ(IwanNtRouteMayStart(&table, 1u), 1);

    /*
     * The full documented sequence for an added route: SET_PEER, start the
     * socket, handshake up (session), stop, start again with the same address.
     */
    IwanNtRouteReset(&table);
    CHECK_EQ(IwanNtRouteSetPeer(&table, 2u), 1);
    CHECK_EQ(IwanNtRouteMayStart(&table, 2u), 1);
    CHECK_EQ(IwanNtRouteSetSocket(&table, 2u, 1), 1);
    IwanNtRouteSetSession(&table, 2u, 1);
    CHECK_EQ(IwanNtRouteSelect(&table), 2u);
    CHECK_EQ(IwanNtRouteBeginStop(&table, 2u, &needsSocket), 1);
    CHECK_EQ(needsSocket, 1);
    IwanNtRouteSetSession(&table, 2u, 0);
    IwanNtRouteEndStop(&table, 2u);
    CHECK_EQ(IwanNtRouteSetPeer(&table, 2u), 1);
    CHECK_EQ(IwanNtRouteMayStart(&table, 2u), 1);
    CHECK_EQ(IwanNtRouteSetSocket(&table, 2u, 1), 1);
    IwanNtRouteSetSession(&table, 2u, 1);
    CHECK_EQ(IwanNtRouteSelect(&table), 2u);

    /* A zeroed table is the reset table: route 0 is the only usable slot. */
    {
        IWAN_NT_ROUTE_TABLE zeroed;

        memset(&zeroed, 0, sizeof(zeroed));
        CHECK(memcmp(&zeroed, &table, sizeof(zeroed)) != 0);
        IwanNtRouteReset(&table);
        CHECK(memcmp(&zeroed, &table, sizeof(zeroed)) == 0);
        CHECK_EQ(IwanNtRouteAnySession(&table), 0);
        CHECK_EQ(IwanNtRouteSelect(&table), IWAN_NT_ROUTE_NONE);
    }

    if (gFailures != 0) {
        printf("route: %u failures\n", gFailures);
        return 1;
    }
    printf("route: %u checks, 0 failures\n", gChecks);
    return 0;
}
