#include "iwan_nt_route.h"

#include <string.h>

/*
 * A slot pointer, or NULL when the index is outside the table. Every entry
 * point goes through this so the bound is checked once.
 */
static IWAN_NT_ROUTE_SLOT *
IwanNtRouteSlotAt(
    IWAN_NT_ROUTE_TABLE *Table,
    uint32_t RouteIndex
    )
{
    if (Table == NULL || RouteIndex >= IWAN_NT_ROUTE_MAX) {
        return NULL;
    }
    return &Table->Slots[RouteIndex];
}

void
IwanNtRouteReset(
    IWAN_NT_ROUTE_TABLE *Table
    )
{
    if (Table == NULL) {
        return;
    }
    memset(Table, 0, sizeof(*Table));
}

int
IwanNtRouteValid(
    uint32_t RouteIndex
    )
{
    return (RouteIndex < IWAN_NT_ROUTE_MAX) ? 1 : 0;
}

int
IwanNtRouteSetPeer(
    IWAN_NT_ROUTE_TABLE *Table,
    uint32_t RouteIndex
    )
{
    IWAN_NT_ROUTE_SLOT *slot = IwanNtRouteSlotAt(Table, RouteIndex);

    if (slot == NULL || slot->Stopping != 0) {
        return 0;
    }
    slot->PeerSet = 1;
    return 1;
}

int
IwanNtRouteMayStart(
    const IWAN_NT_ROUTE_TABLE *Table,
    uint32_t RouteIndex
    )
{
    const IWAN_NT_ROUTE_SLOT *slot;

    if (Table == NULL || RouteIndex >= IWAN_NT_ROUTE_MAX) {
        return 0;
    }
    slot = &Table->Slots[RouteIndex];
    if (slot->Stopping != 0) {
        return 0;
    }
    if (RouteIndex == 0 || slot->PeerSet != 0) {
        return 1;
    }
    return 0;
}

int
IwanNtRouteSetSocket(
    IWAN_NT_ROUTE_TABLE *Table,
    uint32_t RouteIndex,
    int Up
    )
{
    IWAN_NT_ROUTE_SLOT *slot = IwanNtRouteSlotAt(Table, RouteIndex);

    if (slot == NULL) {
        return 0;
    }
    slot->SocketUp = (Up != 0) ? 1 : 0;
    return 1;
}

void
IwanNtRouteSetSession(
    IWAN_NT_ROUTE_TABLE *Table,
    uint32_t RouteIndex,
    int Present
    )
{
    IWAN_NT_ROUTE_SLOT *slot = IwanNtRouteSlotAt(Table, RouteIndex);

    if (slot == NULL) {
        return;
    }
    slot->HasSession = (Present != 0) ? 1 : 0;
}

int
IwanNtRouteBeginStop(
    IWAN_NT_ROUTE_TABLE *Table,
    uint32_t RouteIndex,
    int *NeedsSocket
    )
{
    IWAN_NT_ROUTE_SLOT *slot = IwanNtRouteSlotAt(Table, RouteIndex);

    if (NeedsSocket != NULL) {
        *NeedsSocket = 0;
    }
    if (slot == NULL) {
        return 0;
    }
    if (NeedsSocket != NULL) {
        *NeedsSocket = (slot->SocketUp != 0) ? 1 : 0;
    }
    slot->Stopping = 1;
    return 1;
}

void
IwanNtRouteEndStop(
    IWAN_NT_ROUTE_TABLE *Table,
    uint32_t RouteIndex
    )
{
    IWAN_NT_ROUTE_SLOT *slot = IwanNtRouteSlotAt(Table, RouteIndex);

    if (slot == NULL) {
        return;
    }
    slot->SocketUp = 0;
    slot->Stopping = 0;
    slot->HasSession = 0;
}

void
IwanNtRouteCancelStop(
    IWAN_NT_ROUTE_TABLE *Table,
    uint32_t RouteIndex
    )
{
    IWAN_NT_ROUTE_SLOT *slot = IwanNtRouteSlotAt(Table, RouteIndex);

    if (slot == NULL) {
        return;
    }
    slot->Stopping = 0;
}

uint32_t
IwanNtRouteSelect(
    const IWAN_NT_ROUTE_TABLE *Table
    )
{
    uint32_t route;

    if (Table == NULL) {
        return IWAN_NT_ROUTE_NONE;
    }
    for (route = 0; route < IWAN_NT_ROUTE_MAX; route++) {
        const IWAN_NT_ROUTE_SLOT *slot = &Table->Slots[route];

        if (slot->HasSession != 0 && slot->Stopping == 0) {
            return route;
        }
    }
    return IWAN_NT_ROUTE_NONE;
}

int
IwanNtRouteAnySession(
    const IWAN_NT_ROUTE_TABLE *Table
    )
{
    uint32_t route;

    if (Table == NULL) {
        return 0;
    }
    for (route = 0; route < IWAN_NT_ROUTE_MAX; route++) {
        if (Table->Slots[route].HasSession != 0) {
            return 1;
        }
    }
    return 0;
}
