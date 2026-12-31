#ifndef IWAN_NT_ROUTE_H
#define IWAN_NT_ROUTE_H

/*
 * Route-slot bookkeeping for the multi-route transport.
 *
 * The transport holds one slot per route, and every slot walks the same small
 * lifecycle: SET_PEER names it, START_PEER starts its socket and handshake, the
 * handshake installs a session, and STOP_PEER dismantles the socket. The flags
 * below are the parts of that lifecycle the data path and the control path have
 * to agree on, kept in one place so the sequencing can be tested on the host:
 * WSK cannot run there, but these decisions do not need a socket.
 *
 * The table is plain bytes and keeps no lock of its own. The transport
 * serializes writes with its session lock, because the receive path reads the
 * TX selection while a control request may be changing it.
 */

#include "iwan_nt_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Route slots the transport can carry. It mirrors IWAN_NT_CREDENTIALS_ROUTE_MAX
 * in iwan_nt_ioctl.h (the ABI bound) and IWAN_NT_INGRESS_ROUTE_MAX (the receive
 * table bound); _Static_asserts in iwan_nt_transport.c keep the three equal.
 */
#define IWAN_NT_ROUTE_MAX 8u

/* No route qualifies: a route value that cannot name a slot. */
#define IWAN_NT_ROUTE_NONE 0xFFFFFFFFu

/* One slot. Every flag is a byte, so a table has no padding surprises. */
typedef struct _IWAN_NT_ROUTE_SLOT {
    /* A remote address was stored by SET_PEER. Route 0 works without it. */
    uint8_t PeerSet;
    /* The datagram socket exists and is running. */
    uint8_t SocketUp;
    /* An ingress session is installed for this route. */
    uint8_t HasSession;
    /* STOP_PEER owns the slot: no start and no TX may enter. */
    uint8_t Stopping;
} IWAN_NT_ROUTE_SLOT;

typedef struct _IWAN_NT_ROUTE_TABLE {
    IWAN_NT_ROUTE_SLOT Slots[IWAN_NT_ROUTE_MAX];
} IWAN_NT_ROUTE_TABLE;

/* Zero the table: every route absent, no socket, no session. */
void
IwanNtRouteReset(
    IWAN_NT_ROUTE_TABLE *Table
    );

/* Nonzero when RouteIndex names a slot. */
int
IwanNtRouteValid(
    uint32_t RouteIndex
    );

/*
 * Record that SET_PEER named the slot. Returns 0 for an invalid index or a slot
 * a stop is dismantling; the caller turns that into a status.
 */
int
IwanNtRouteSetPeer(
    IWAN_NT_ROUTE_TABLE *Table,
    uint32_t RouteIndex
    );

/*
 * Nonzero when START_PEER may run now.
 *
 * Route 0 keeps the historical behaviour: it may start without SET_PEER,
 * because a manual SET_SESSION and the adapter bring-up do not install a peer
 * address. Routes above 0 are created lazily and need their address first,
 * which is what makes "SET_PEER then START_PEER" the documented sequence.
 */
int
IwanNtRouteMayStart(
    const IWAN_NT_ROUTE_TABLE *Table,
    uint32_t RouteIndex
    );

/* Record the socket transition. Returns 0 for an invalid index. */
int
IwanNtRouteSetSocket(
    IWAN_NT_ROUTE_TABLE *Table,
    uint32_t RouteIndex,
    int Up
    );

/*
 * Record session presence, from either the handshake or a manual SET_SESSION.
 * An invalid index is ignored: callers that accept one validate it first.
 */
void
IwanNtRouteSetSession(
    IWAN_NT_ROUTE_TABLE *Table,
    uint32_t RouteIndex,
    int Present
    );

/*
 * Begin STOP_PEER. Returns 0 for an invalid index. NeedsSocket tells the caller
 * whether there is a running socket to tear down; the slot refuses starts and
 * drops out of the TX selection until EndStop.
 */
int
IwanNtRouteBeginStop(
    IWAN_NT_ROUTE_TABLE *Table,
    uint32_t RouteIndex,
    int *NeedsSocket
    );

/*
 * Finish STOP_PEER: the socket is gone and the slot may start again. The peer
 * address stays, so a later START_PEER can reuse it; the session is cleared
 * because a stopped route cannot hold one.
 */
void
IwanNtRouteEndStop(
    IWAN_NT_ROUTE_TABLE *Table,
    uint32_t RouteIndex
    );

/*
 * Give up a stop that could not close the socket: the slot may be used again,
 * and the socket is still running. Used when a route teardown times out with
 * sends in flight; the next device stop does the full drain and closes it.
 */
void
IwanNtRouteCancelStop(
    IWAN_NT_ROUTE_TABLE *Table,
    uint32_t RouteIndex
    );

/*
 * The route phase-1 TX should use: the lowest one with a session that is not
 * stopping. IWAN_NT_ROUTE_NONE when no route has a session. Route 0 wins
 * whenever it has one, which is exactly the single-route behaviour.
 */
uint32_t
IwanNtRouteSelect(
    const IWAN_NT_ROUTE_TABLE *Table
    );

/* Nonzero when at least one route has a session. */
int
IwanNtRouteAnySession(
    const IWAN_NT_ROUTE_TABLE *Table
    );

#ifdef __cplusplus
}
#endif

#endif /* IWAN_NT_ROUTE_H */
