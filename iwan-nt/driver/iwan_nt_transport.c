#include "iwan_nt_transport.h"

#include "iwan_nt_types.h"

#include "iwan_nt_string.h"

#define IWAN_NT_TAG_SCRATCH 'tcSI'
#define IWAN_NT_TAG_SCHED 'cdHS'

/*
 * The route bound, the receive table bound and the ABI bound are three
 * independent constants because they live in three layers; a mismatch would let
 * a valid control request install a session no receive path can address.
 */
_Static_assert(IWAN_NT_MAX_ROUTES == IWAN_NT_ROUTE_MAX,
               "transport and route table bounds differ");
_Static_assert(IWAN_NT_MAX_ROUTES == IWAN_NT_INGRESS_ROUTE_MAX,
               "transport and ingress route bounds differ");
_Static_assert(IWAN_NT_MAX_ROUTES == IWAN_NT_CREDENTIALS_ROUTE_MAX,
               "transport and credentials route bounds differ");
_Static_assert(IWAN_NT_MAX_ROUTES == IWAN_NT_AGG_ROUTES,
               "transport and scheduler route bounds differ");
_Static_assert(sizeof(IWAN_NT_AGG_SNAPSHOT) == IWAN_NT_AGG_STATS_STRUCT_SIZE,
               "aggregate stats ABI size changed");

_IRQL_requires_max_(DISPATCH_LEVEL)
static uint64_t
IwanNtTransportNowMs(VOID);

_IRQL_requires_max_(DISPATCH_LEVEL)
static uint64_t
IwanNtTransportNowMicros(VOID);

_IRQL_requires_max_(DISPATCH_LEVEL)
static VOID
IwanNtTransportApplyPeerStateLocked(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _Inout_ PIWAN_NT_TRANSPORT_SLOT Slot
    );

_IRQL_requires_(DISPATCH_LEVEL)
static VOID
IwanNtTransportPeerTimerCallback(
    _In_ PIWAN_NT_TIMER Timer
    );

/* Receives the decrypted inner packet before the ingress delivers it. */
static VOID
IwanNtTransportAggNoteThunk(
    _In_opt_ void *Context,
    _In_reads_bytes_(Length) const uint8_t *Inner,
    _In_ size_t Length,
    _In_ unsigned Family,
    _In_ uint32_t RouteIndex
    );

static VOID
IwanNtTransportFreeSched(
    _Inout_ PIWAN_NT_TRANSPORT Transport
    );

/* Marks one route dead in the scheduler and drops its flows and counters. */
static VOID
IwanNtTransportAggPurge(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _In_ uint32_t RouteIndex
    );

/*
 * IRQL: DISPATCH_LEVEL, at the end of one receive callback. Whatever the data
 * sink staged is now one batch.
 */
static VOID
IwanNtTransportReceiveFlush(
    _In_opt_ void *Context
    )
{
    PIWAN_NT_TRANSPORT transport = (PIWAN_NT_TRANSPORT)Context;

    if (transport != NULL && transport->DataFlush != NULL) {
        transport->DataFlush(transport->DataFlushContext);
    }
}

/*
 * Adapter from one slot WSK datagram callback to the receive pipeline.
 *
 * IRQL: <= DISPATCH_LEVEL, inside that datagram receive lock. The pipeline
 * transforms the payload in place and never blocks, so this stays a straight
 * call; the counters it updates are read-only to everyone else here. The slot is
 * the callback context, so every datagram is attributed to the route whose
 * socket carried it instead of to whichever peer happens to be running.
 */
static BOOLEAN
IwanNtTransportReceiveChunk(
    _In_opt_ void *Context,
    _In_ PMDL Mdl,
    _In_ SIZE_T Offset,
    _In_ SIZE_T Length,
    _In_opt_ void *Reference
    )
{
    PIWAN_NT_TRANSPORT_SLOT slot = (PIWAN_NT_TRANSPORT_SLOT)Context;
    PIWAN_NT_TRANSPORT transport;
    IWAN_NT_RECEIVE_VIEW view;
    WSK_BUF buffer;
    PUCHAR contiguous = NULL;
    uint8_t *payload = NULL;
    KIRQL oldIrql;
    BOOLEAN direct;
    ULONGLONG rxStart;

    if (slot == NULL || Mdl == NULL || slot->Owner == NULL) {
        return FALSE;
    }
    transport = slot->Owner;
    rxStart = KeQueryInterruptTime();
    if (Length == 0 || Length > IWAN_NT_SCRATCH_BYTES) {
        /* Beyond the transform working size: counted as an oversize drop by
         * the socket layer, so the reference stays with the caller. */
        return FALSE;
    }

    /*
     * The frame transform works in place, so it needs the whole datagram under
     * one pointer. When the provider handed us one contiguous run we use it as
     * is and point NDIS at it; otherwise we copy into this slot scratch buffer
     * and tell the sink to copy into its own slot.
     */
    /*
     * WSK_BUF.Offset is a ULONG while the callback hands out SIZE_T, so the
     * narrowing is explicit here rather than hidden in an initializer.
     */
    buffer.Mdl = Mdl;
    buffer.Offset = (ULONG)Offset;
    buffer.Length = Length;

    direct = IwanNtWskDatagramContiguous(&buffer, &contiguous);
    if (direct) {
        payload = contiguous;
    } else {
        size_t copied = 0;

        if (slot->Scratch == NULL ||
            !IwanNtWskDatagramCopyBuffer(&buffer, slot->Scratch,
                                         slot->ScratchCapacity, &copied)) {
            return FALSE;
        }
        payload = slot->Scratch;
        Length = copied;
    }

    view.Mdl = Mdl;
    view.Offset = Offset;
    view.Length = Length;
    view.Reference = Reference;
    view.Datagram = &slot->Datagram;
    view.Taken = FALSE;

    /*
     * The control plane replaces a session at PASSIVE_LEVEL while datagrams
     * keep arriving, so the pipeline read needs the same lock the writers take.
     */
    KeAcquireSpinLock(&transport->SessionLock, &oldIrql);

    /*
     * Control frames feed the handshake of the route they arrived on and stop
     * there: they are the handshake, not payload. Everything else goes down the
     * data pipeline under the same route key.
     */
    if (slot->PeerReady &&
        IwanNtPeerWantsFrame(&slot->Peer, payload, Length)) {
        (VOID)IwanNtPeerOnFrame(
            &slot->Peer, payload, Length, IwanNtTransportNowMs(),
            IwanNtTransportNowMicros());
        IwanNtTransportApplyPeerStateLocked(transport, slot);
    } else {
        (VOID)IwanNtIngressReceiveWithView(
            &transport->Ingress, slot->RouteIndex,
            payload, Length, direct ? &view : NULL);
    }

    /*
     * Decapsulation plus the indication, per datagram. Together with the send
     * side numbers this says whether the receive half leaves anything on the
     * table worth attacking (see docs/throughput.md). Two slots can be here at
     * once, so the update stays inside the lock that serializes them.
     */
    transport->CostRx += (KeQueryInterruptTime() - rxStart);
    transport->CostRxCount++;

    KeReleaseSpinLock(&transport->SessionLock, oldIrql);
    IwanNtTransportDeliverSession(transport);

    if (!view.Taken) {
        /* Nothing downstream bound this datagram, so the reference is ours to
         * give back. Doing it after the lock keeps the provider call out of the
         * session critical section. */
        IwanNtWskDatagramReleaseReceive(&slot->Datagram, Reference);
        return TRUE;
    }
    return TRUE;
}

/*
 * Pool callback: hand one prepared batch to the socket of its route.
 *
 * IRQL: <= DISPATCH_LEVEL, called from the send path. The route is the tag the
 * pool carried from the frame; it selects both the socket and the endpoint, so
 * a provider call can never mix two routes.
 */
static NTSTATUS
IwanNtTransportSubmitSend(
    _In_opt_ void *Context,
    _In_ uint32_t RouteIndex,
    _In_ PWSK_BUF_LIST List,
    _In_ ULONG Messages,
    _In_ PIRP Irp
    )
{
    PIWAN_NT_TRANSPORT transport = (PIWAN_NT_TRANSPORT)Context;
    PIWAN_NT_TRANSPORT_SLOT slot;

    if (transport == NULL || RouteIndex >= IWAN_NT_MAX_ROUTES) {
        return STATUS_INVALID_PARAMETER;
    }
    slot = &transport->Slots[RouteIndex];
    /*
     * SET_PEER writes the address before it marks the slot as addressed, and a
     * replacement can only come from PASSIVE_LEVEL. A submit that catches the
     * old bytes sends to the old endpoint, which is what a peer change means;
     * this is the same race the single-route pool had with its one remote.
     */
    if (transport->Routes.Slots[RouteIndex].PeerSet == 0) {
        return STATUS_INVALID_DEVICE_STATE;
    }
    return IwanNtWskDatagramSubmitSendList(
        &slot->Datagram, List, Messages, &slot->Remote, Irp);
}

_IRQL_requires_max_(DISPATCH_LEVEL)
static uint64_t
IwanNtTransportNowMs(VOID)
{
    /*
     * Interrupt time is the monotonic clock every IRQL may read; 10,000 ticks
     * make a millisecond.
     */
    return (uint64_t)(KeQueryInterruptTime() / 10000u);
}

_IRQL_requires_max_(DISPATCH_LEVEL)
static uint64_t
IwanNtTransportNowMicros(VOID)
{
    /*
     * The echo tick rides on a microsecond clock because a local round trip is
     * far below a millisecond. KeQueryInterruptTime is per-CPU: each processor
     * tracks its own interrupt time, so a request built on one CPU and answered
     * on another can look like it came from the future and the sample is
     * dropped. KeQuerySystemTimePrecise is system wide (QPC backed), so the
     * subtraction is meaningful; 10 ticks make a microsecond.
     */
    LARGE_INTEGER now;

    KeQuerySystemTimePrecise(&now);
    return (uint64_t)(now.QuadPart / 10);
}

/*
 * Mirror one slot peer state into the data path and the route table.
 *
 * IRQL: <= DISPATCH_LEVEL, session lock held.
 * The peer is the only writer of its route session while it runs: when it
 * comes up the sid/token/key are installed under that route index, and when it
 * drops they are cleared, so a stale session can never encrypt with a key the
 * server has forgotten. The other routes are untouched.
 */
static VOID
IwanNtTransportApplyPeerStateLocked(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _Inout_ PIWAN_NT_TRANSPORT_SLOT Slot
    )
{
    IWAN_NT_INGRESS_SESSION session;
    IWAN_NT_INGRESS_SESSION installed;
    uint32_t route;
    BOOLEAN anyReady;
    BOOLEAN anyUp;

    if (Slot->Peer.State == IwanNtPeerUp) {
        IwanNtMemZero(&session, sizeof(session));
        session.RouteIndex = Slot->RouteIndex;
        session.Sid = Slot->Peer.Sid;
        session.Token = Slot->Peer.Token;
        session.Encrypted = (int)Slot->Peer.Encrypted;
        IwanNtMemCopy(session.Key, Slot->Peer.Key, sizeof(session.Key));

        if (!IwanNtIngressGetSession(&Transport->Ingress, Slot->RouteIndex,
                                     &installed) ||
            installed.Sid != session.Sid ||
            installed.Token != session.Token) {
            (VOID)IwanNtIngressSetSession(&Transport->Ingress, &session);
        }
        IwanNtRouteSetSession(&Transport->Routes, Slot->RouteIndex, 1);
    } else {
        if (IwanNtIngressGetSession(&Transport->Ingress, Slot->RouteIndex,
                                    &installed)) {
            IwanNtIngressClearSessionAt(&Transport->Ingress,
                                        Slot->RouteIndex);
        }
        IwanNtRouteSetSession(&Transport->Routes, Slot->RouteIndex, 0);
    }

    /*
     * Mirror the route into the scheduler (SessionLock -> AggLock). The ECHO
     * measurement is the only RTT the driver has; a SET_AGG_ROUTE value
     * overrides it until it is cleared. Going down purges that route's flows
     * and resets its rate and backlog counters.
     */
    {
        KIRQL aggIrql;
        uint32_t rtt;
        uint16_t weight;
        ULONG live = 0;
        BOOLEAN up = (BOOLEAN)(Slot->Peer.State == IwanNtPeerUp);

        KeAcquireSpinLock(&Transport->AggLock, &aggIrql);
        Transport->AggEchoUs[Slot->RouteIndex] = Slot->Peer.DelayCurrent;
        if (Transport->SchedReady) {
            if (up != FALSE) {
                rtt = Transport->AggRttUs[Slot->RouteIndex] != 0u
                    ? Transport->AggRttUs[Slot->RouteIndex]
                    : Transport->AggEchoUs[Slot->RouteIndex];
                weight = Transport->AggWeight[Slot->RouteIndex] != 0u
                    ? Transport->AggWeight[Slot->RouteIndex] : 1u;
                IwanNtSchedSetRoute(&Transport->Sched, Slot->RouteIndex, rtt,
                                    weight, 1);
            } else if (Transport->Sched.Route[Slot->RouteIndex].Live != 0u) {
                IwanNtSchedRouteDown(&Transport->Sched, Slot->RouteIndex);
            }
            for (route = 0; route < IWAN_NT_MAX_ROUTES; route++) {
                if (Transport->Sched.Route[route].Live != 0u) {
                    live++;
                }
            }
            InterlockedExchange(&Transport->AggLiveRoutes, (LONG)live);
        }
        KeReleaseSpinLock(&Transport->AggLock, aggIrql);
    }

    /*
     * Tell the adapter whether any handshake has a session. Only a peer that is
     * still running drives the link here: a STOP_PEER clears PeerReady before
     * this runs, so it cannot drop a link that a manual SET_SESSION just raised
     * (the old single-route comment explains why), and a backup route going down
     * must not flap the link while another route stays up.
     */
    anyReady = FALSE;
    anyUp = FALSE;
    for (route = 0; route < IWAN_NT_MAX_ROUTES; route++) {
        PIWAN_NT_TRANSPORT_SLOT probe = &Transport->Slots[route];

        if (probe->PeerReady) {
            anyReady = TRUE;
            if (probe->Peer.State == IwanNtPeerUp) {
                anyUp = TRUE;
            }
        }
    }
    if (anyReady) {
        LONG valid = (anyUp != FALSE) ? 1 : 0;

        if (Transport->SessionNotified != valid) {
            Transport->SessionNotified = valid;
            Transport->SessionPending = valid;
        }
    }
}

_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
IwanNtTransportDeliverSession(
    _Inout_ PIWAN_NT_TRANSPORT Transport
    )
{
    LONG pending = InterlockedExchange(&Transport->SessionPending, -1);

    if (pending >= 0 && Transport->SessionChanged != NULL) {
        Transport->SessionChanged(Transport->SessionChangedContext, (int)pending);
    }
}

_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
IwanNtTransportSetSessionCallback(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _In_opt_ IWAN_NT_TRANSPORT_SESSION_CHANGED Callback,
    _In_opt_ void *Context
    )
{
    /*
     * Written once at initialize time, before the transport can receive
     * anything; the readers are the receive path and the timers at DISPATCH.
     */
    Transport->SessionChanged = Callback;
    Transport->SessionChangedContext = Context;
    Transport->SessionNotified = 0;
    Transport->SessionPending = -1;
}

/*
 * Peer clock for one slot.
 *
 * IRQL: DISPATCH_LEVEL.
 * The timer callback runs here, so it needs one place to read the monotonic
 * millisecond clock that is legal above PASSIVE. The timer is embedded in the
 * slot, so the slot and its route come back from the timer pointer without a
 * second argument.
 */
_IRQL_requires_(DISPATCH_LEVEL)
static VOID
IwanNtTransportPeerTimerCallback(
    _In_ PIWAN_NT_TIMER Timer
    )
{
    PIWAN_NT_TRANSPORT_SLOT slot = CONTAINING_RECORD(
        Timer, IWAN_NT_TRANSPORT_SLOT, PeerTimer);
    PIWAN_NT_TRANSPORT transport;
    KIRQL oldIrql;
    size_t length;
    NTSTATUS status;
    BOOLEAN again;
    BOOLEAN running;

    if (slot->Owner == NULL) {
        return;
    }
    transport = slot->Owner;
    length = 0;
    again = FALSE;

    KeAcquireSpinLock(&transport->SessionLock, &oldIrql);
    if (slot->PeerReady &&
        IwanNtPeerTick(
            &slot->Peer,
            IwanNtTransportNowMs(),
            IwanNtTransportNowMicros(),
            slot->PeerScratch,
            sizeof(slot->PeerScratch),
            &length)) {
        /*
         * Hand the frame straight to the send pool. It carries its own header,
         * so it goes out raw: the peer already sealed it, on its own route.
         */
        status = IwanNtTxSendRaw(&transport->Tx, slot->RouteIndex,
                                 slot->PeerScratch, length);
        if (NT_SUCCESS(status)) {
            InterlockedIncrement64((volatile LONG64 *)&transport->ControlSent);
        } else {
            /*
             * The pool is full or the socket is gone. Count it and let the next
             * tick try again: a dropped keepalive is recoverable, a stuck timer
             * is not.
             */
            InterlockedIncrement64(
                (volatile LONG64 *)&transport->ControlSendFailed);
        }
    }
    IwanNtTransportApplyPeerStateLocked(transport, slot);
    again = slot->PeerReady;
    KeReleaseSpinLock(&transport->SessionLock, oldIrql);
    IwanNtTransportDeliverSession(transport);

    KeAcquireSpinLock(&transport->StateLock, &oldIrql);
    running = (BOOLEAN)(transport->State == IwanNtTransportRunning);
    KeReleaseSpinLock(&transport->StateLock, oldIrql);

    if (again && running) {
        IwanNtTimerArm(Timer, IWAN_NT_PEER_TICK_MS);
    }
}

_IRQL_requires_(PASSIVE_LEVEL)
static VOID
IwanNtTransportWaitForSends(
    _Inout_ PIWAN_NT_TRANSPORT Transport
    )
{
    PAGED_CODE();
    ExWaitForRundownProtectionRelease(&Transport->Rundown);
    ExRundownCompleted(&Transport->Rundown);
}

/*
 * Start one slot socket: attach the receive path first (the socket enables
 * the event callback inside Start, so a sink installed afterwards could race the
 * first datagram), then start it and record the transition.
 *
 * IRQL: PASSIVE_LEVEL.
 */
_IRQL_requires_(PASSIVE_LEVEL)
static NTSTATUS
IwanNtTransportStartSlot(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _Inout_ PIWAN_NT_TRANSPORT_SLOT Slot
    )
{
    NTSTATUS status;

    PAGED_CODE();

    IwanNtWskDatagramAttachReceive(
        &Slot->Datagram,
        IwanNtTransportReceiveChunk,
        IwanNtTransportReceiveFlush,
        Slot);

    status = IwanNtWskDatagramStart(
        &Slot->Datagram, &Transport->Wsk.ProviderNpi, Slot->SocketFamily);
    if (!NT_SUCCESS(status)) {
        IwanNtWskDatagramAttachReceive(
            &Slot->Datagram, NULL, NULL, NULL);
        return status;
    }

    IwanNtRouteSetSocket(&Transport->Routes, Slot->RouteIndex, 1);
    return STATUS_SUCCESS;
}

/*
 * Stop one slot socket and detach its receive path. The caller has already
 * drained every send of the route; closing under an in-flight IRP is not
 * recoverable. The route table only records the transition when the stop
 * succeeded, so a failure leaves the slot visible to the next device stop.
 *
 * IRQL: PASSIVE_LEVEL.
 */
_IRQL_requires_(PASSIVE_LEVEL)
static NTSTATUS
IwanNtTransportStopSlot(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _Inout_ PIWAN_NT_TRANSPORT_SLOT Slot
    )
{
    NTSTATUS status;

    PAGED_CODE();

    status = IwanNtWskDatagramStop(&Slot->Datagram);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    IwanNtWskDatagramAttachReceive(
        &Slot->Datagram, NULL, NULL, NULL);
    IwanNtRouteSetSocket(&Transport->Routes, Slot->RouteIndex, 0);
    return STATUS_SUCCESS;
}

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
IwanNtTransportInitialize(
    _Out_ PIWAN_NT_TRANSPORT Transport,
    _In_ ULONG SendLimit
    )
{
    NTSTATUS status;
    uint32_t route;

    PAGED_CODE();

    if (Transport == NULL || SendLimit == 0 || SendLimit > IWAN_NT_MAX_SENDS) {
        return STATUS_INVALID_PARAMETER;
    }

    RtlZeroMemory(Transport, sizeof(*Transport));
    ExInitializeRundownProtection(&Transport->Rundown);
    KeInitializeSpinLock(&Transport->StateLock);
    KeInitializeSpinLock(&Transport->SessionLock);
    KeInitializeSpinLock(&Transport->AggLock);
    IwanNtRouteReset(&Transport->Routes);
    Transport->State = IwanNtTransportUninitialized;
    Transport->SendLimit = SendLimit;

    status = IwanNtWskInitialize(&Transport->Wsk);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /*
     * One datagram object per route, initialized even when the slot is never
     * used: Initialize only allocates the lifecycle IRP, and having all of them
     * ready keeps the start and stop loops free of a second failure path.
     */
    for (route = 0; route < IWAN_NT_MAX_ROUTES; route++) {
        PIWAN_NT_TRANSPORT_SLOT slot = &Transport->Slots[route];

        slot->Owner = Transport;
        slot->RouteIndex = route;
        slot->SocketFamily = (uint16_t)AF_INET;
        Transport->AggWeight[route] = 1u;
        IwanNtTimerInitialize(&slot->PeerTimer,
                              IwanNtTransportPeerTimerCallback);
        status = IwanNtWskDatagramInitialize(&slot->Datagram);
        if (!NT_SUCCESS(status)) {
            while (route > 0) {
                route--;
                (VOID)IwanNtWskDatagramFinalize(
                    &Transport->Slots[route].Datagram);
            }
            IwanNtWskUninitialize(&Transport->Wsk);
            return status;
        }
    }

    IwanNtIngressInitialize(&Transport->Ingress);

    /*
     * The scratch buffers are non-paged because a receive callback may run at
     * DISPATCH_LEVEL; a paged buffer could not be touched there. One slice per
     * route: two callbacks can run on two CPUs at once, so a shared buffer would
     * be written by both.
     */
    Transport->Scratch = (uint8_t *)ExAllocatePool2(
        POOL_FLAG_NON_PAGED,
        (SIZE_T)IWAN_NT_SCRATCH_BYTES * IWAN_NT_MAX_ROUTES,
        IWAN_NT_TAG_SCRATCH);
    if (Transport->Scratch == NULL) {
        for (route = 0; route < IWAN_NT_MAX_ROUTES; route++) {
            (VOID)IwanNtWskDatagramFinalize(
                &Transport->Slots[route].Datagram);
        }
        IwanNtWskUninitialize(&Transport->Wsk);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    Transport->ScratchCapacity = IWAN_NT_SCRATCH_BYTES;
    for (route = 0; route < IWAN_NT_MAX_ROUTES; route++) {
        Transport->Slots[route].Scratch =
            Transport->Scratch + (SIZE_T)route * IWAN_NT_SCRATCH_BYTES;
        Transport->Slots[route].ScratchCapacity = IWAN_NT_SCRATCH_BYTES;
    }

    /*
     * The ECF scheduler needs roughly 1 MiB of non-paged memory and is optional
     * for a single-route profile: a failure disables it instead of failing the
     * adapter, so a machine under pool pressure still tunnels on one route.
     */
    Transport->SchedFlows = (IWAN_NT_AGG_FLOW *)ExAllocatePool2(
        POOL_FLAG_NON_PAGED,
        sizeof(IWAN_NT_AGG_FLOW) * (SIZE_T)IWAN_NT_SCHED_FLOWS,
        IWAN_NT_TAG_SCHED);
    Transport->SchedBuckets = (uint32_t *)ExAllocatePool2(
        POOL_FLAG_NON_PAGED,
        sizeof(uint32_t) * (SIZE_T)IWAN_NT_SCHED_BUCKETS,
        IWAN_NT_TAG_SCHED);
    if (Transport->SchedFlows == NULL || Transport->SchedBuckets == NULL) {
        /*
         * The scheduler is not optional for an aggregation-capable driver: a
         * profile may name several routes, and silently degrading every one of
         * them to route 0 would be invisible from user mode. Fail Initialize
         * instead, after undoing everything allocated so far.
         */
        IwanNtTransportFreeSched(Transport);
        ExFreePoolWithTag(Transport->Scratch, IWAN_NT_TAG_SCRATCH);
        Transport->Scratch = NULL;
        Transport->ScratchCapacity = 0;
        for (route = 0; route < IWAN_NT_MAX_ROUTES; route++) {
            (VOID)IwanNtWskDatagramFinalize(
                &Transport->Slots[route].Datagram);
        }
        IwanNtWskUninitialize(&Transport->Wsk);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    IwanNtSchedInit(&Transport->Sched, Transport->SchedFlows,
                    IWAN_NT_SCHED_FLOWS, Transport->SchedBuckets,
                    IWAN_NT_SCHED_BUCKETS, IWAN_NT_AGG_HIGH_KB, 1u);
    Transport->SchedReady = TRUE;
    InterlockedExchange(&Transport->AggLiveRoutes, 0);
    IwanNtIngressSetDataNote(&Transport->Ingress,
                             IwanNtTransportAggNoteThunk, Transport);

    status = IwanNtTxInitialize(
        &Transport->Tx, IwanNtTransportSubmitSend, Transport);
    if (!NT_SUCCESS(status)) {
        IwanNtTransportFreeSched(Transport);
        ExFreePoolWithTag(Transport->Scratch, IWAN_NT_TAG_SCRATCH);
        Transport->Scratch = NULL;
        Transport->ScratchCapacity = 0;
        for (route = 0; route < IWAN_NT_MAX_ROUTES; route++) {
            (VOID)IwanNtWskDatagramFinalize(
                &Transport->Slots[route].Datagram);
        }
        IwanNtWskUninitialize(&Transport->Wsk);
        return status;
    }

    Transport->State = IwanNtTransportStopped;
    return STATUS_SUCCESS;
}

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
IwanNtTransportStart(
    _Inout_ PIWAN_NT_TRANSPORT Transport
    )
{
    KIRQL oldIrql;
    NTSTATUS status;
    BOOLEAN reinitialize;
    BOOLEAN providerWasCaptured;
    BOOLEAN releaseProvider;
    uint32_t route;

    PAGED_CODE();

    if (Transport == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    /* Lifecycle callers serialize Start with Stop and Finalize. */
    KeAcquireSpinLock(&Transport->StateLock, &oldIrql);
    if (Transport->State != IwanNtTransportStopped) {
        KeReleaseSpinLock(&Transport->StateLock, oldIrql);
        return STATUS_INVALID_DEVICE_STATE;
    }
    reinitialize = Transport->RundownCompleted;
    providerWasCaptured = Transport->Wsk.ProviderCaptured;
    KeReleaseSpinLock(&Transport->StateLock, oldIrql);

    /* Provider capture is nonblocking and is deliberately outside the lock. */
    status = IwanNtWskCaptureProvider(&Transport->Wsk);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    /* ExReInitializeRundownProtection is PASSIVE/APC only, never DISPATCH. */
    if (reinitialize) {
        ExReInitializeRundownProtection(&Transport->Rundown);
    }

    releaseProvider = FALSE;
    KeAcquireSpinLock(&Transport->StateLock, &oldIrql);
    if (Transport->State != IwanNtTransportStopped) {
        releaseProvider = (BOOLEAN)!providerWasCaptured;
        KeReleaseSpinLock(&Transport->StateLock, oldIrql);
        if (releaseProvider) {
            IwanNtWskReleaseProvider(&Transport->Wsk);
        }
        return STATUS_INVALID_DEVICE_STATE;
    }
    Transport->RundownCompleted = FALSE;
    Transport->State = IwanNtTransportRunning;
    KeReleaseSpinLock(&Transport->StateLock, oldIrql);

    /* A restarted transport starts with empty ECF state. */
    KeAcquireSpinLock(&Transport->AggLock, &oldIrql);
    if (Transport->SchedReady) {
        IwanNtSchedFlush(&Transport->Sched);
        for (route = 0; route < IWAN_NT_MAX_ROUTES; route++) {
            IwanNtSchedSetRoute(&Transport->Sched, route, 0u, 1u, 0);
        }
        InterlockedExchange(&Transport->AggLiveRoutes, 0);
    }
    KeReleaseSpinLock(&Transport->AggLock, oldIrql);

    /*
     * Route 0 is the historical transport: its socket starts at adapter start,
     * and a failure there falls back to Stopped so the owner can retry. Routes
     * above 0 were created by their SET_PEER; a failure leaves only that slot
     * down, because making the adapter fail would take a working primary route
     * away with it.
     */
    status = IwanNtTransportStartSlot(Transport, &Transport->Slots[0]);
    if (!NT_SUCCESS(status)) {
        IwanNtWskReleaseProvider(&Transport->Wsk);
        KeAcquireSpinLock(&Transport->StateLock, &oldIrql);
        Transport->State = IwanNtTransportStopped;
        KeReleaseSpinLock(&Transport->StateLock, oldIrql);
        return status;
    }

    for (route = 1; route < IWAN_NT_MAX_ROUTES; route++) {
        if (Transport->Routes.Slots[route].PeerSet == 0 ||
            Transport->Routes.Slots[route].SocketUp != 0 ||
            !IwanNtRouteMayStart(&Transport->Routes, route)) {
            continue;
        }
        (VOID)IwanNtTransportStartSlot(Transport, &Transport->Slots[route]);
    }

    /*
     * Stop cancels every peer timer so no tick can outlive its socket. A
     * Pause/Restart pair (NDIS does this on its own, and any adapter
     * reconfiguration can trigger it) therefore leaves live sessions without a
     * clock; re-arm every handshake that is still running and has a socket.
     */
    for (route = 0; route < IWAN_NT_MAX_ROUTES; route++) {
        if (Transport->Slots[route].PeerReady &&
            Transport->Routes.Slots[route].SocketUp != 0) {
            IwanNtTimerArm(&Transport->Slots[route].PeerTimer,
                           IWAN_NT_PEER_TICK_MS);
        }
    }

    return STATUS_SUCCESS;
}

_IRQL_requires_(PASSIVE_LEVEL)
VOID
IwanNtTransportStop(
    _Inout_ PIWAN_NT_TRANSPORT Transport
    )
{
    KIRQL oldIrql;
    BOOLEAN waitForSends;
    uint32_t route;

    PAGED_CODE();

    if (Transport == NULL) {
        return;
    }

    waitForSends = FALSE;
    /* No tick may start after its socket closes underneath it. */
    for (route = 0; route < IWAN_NT_MAX_ROUTES; route++) {
        (VOID)IwanNtTimerCancel(&Transport->Slots[route].PeerTimer);
    }

    KeAcquireSpinLock(&Transport->StateLock, &oldIrql);
    if (Transport->State == IwanNtTransportRunning ||
        Transport->State == IwanNtTransportStopping) {
        Transport->State = IwanNtTransportStopping;
        waitForSends = (BOOLEAN)!Transport->RundownCompleted;
    } else if (Transport->State == IwanNtTransportStopped) {
        /* A newly initialized Stopped object still has an open rundown. */
        waitForSends = (BOOLEAN)!Transport->RundownCompleted;
    }
    KeReleaseSpinLock(&Transport->StateLock, oldIrql);

    if (waitForSends) {
        IwanNtTransportWaitForSends(Transport);
        Transport->RundownCompleted = TRUE;
    }

    /*
     * Drain the shared send pool first. Closing a socket cancels pending IRPs,
     * and a completion that lands after the pool is freed would be
     * unrecoverable, so the pool must be empty before any socket goes away.
     */
    (VOID)IwanNtTxWaitIdle(&Transport->Tx, IWAN_NT_TX_DRAIN_MS);

    /*
     * Stop every slot that still has a socket, in route order. A route that
     * STOP_PEER already dismantled is skipped: its table flag is clear, so the
     * socket is never closed twice.
     */
    for (route = 0; route < IWAN_NT_MAX_ROUTES; route++) {
        if (Transport->Routes.Slots[route].SocketUp != 0) {
            if (NT_SUCCESS(IwanNtTransportStopSlot(
                    Transport, &Transport->Slots[route])) &&
                Transport->Routes.Slots[route].Stopping != 0) {
                /*
                 * A STOP_PEER that timed out left the slot marked; the full
                 * drain above is what it was waiting for, so finish the stop
                 * and let the slot start again after a restart.
                 */
                IwanNtRouteEndStop(&Transport->Routes, route);
            }
        }
    }

    IwanNtWskReleaseProvider(&Transport->Wsk);

    KeAcquireSpinLock(&Transport->StateLock, &oldIrql);
    if (Transport->State == IwanNtTransportStopping) {
        Transport->State = IwanNtTransportStopped;
    }
    KeReleaseSpinLock(&Transport->StateLock, oldIrql);
}

_IRQL_requires_(PASSIVE_LEVEL)
VOID
IwanNtTransportFinalize(
    _Inout_ PIWAN_NT_TRANSPORT Transport
    )
{
    KIRQL oldIrql;
    BOOLEAN waitForSends;
    NTSTATUS status;
    uint32_t route;

    PAGED_CODE();

    if (Transport == NULL) {
        return;
    }

    KeAcquireSpinLock(&Transport->StateLock, &oldIrql);
    if (Transport->State == IwanNtTransportFinalized) {
        KeReleaseSpinLock(&Transport->StateLock, oldIrql);
        return;
    }

    /*
     * Stop every peer clock first: a tick that fires while a socket is being
     * finalized would submit into a pool whose transport is going away.
     */
    for (route = 0; route < IWAN_NT_MAX_ROUTES; route++) {
        (VOID)IwanNtTimerCancel(&Transport->Slots[route].PeerTimer);
    }

    /* Finalizing rejects new sends; the rundown wait closes all prior refs. */
    Transport->State = IwanNtTransportFinalizing;
    waitForSends = (BOOLEAN)!Transport->RundownCompleted;
    KeReleaseSpinLock(&Transport->StateLock, oldIrql);

    if (waitForSends) {
        IwanNtTransportWaitForSends(Transport);

        KeAcquireSpinLock(&Transport->StateLock, &oldIrql);
        Transport->RundownCompleted = TRUE;
        KeReleaseSpinLock(&Transport->StateLock, oldIrql);
    }

    /*
     * Finish every socket before deregistering WSK: after WskDeregister the
     * provider NPI is gone and a stuck socket could never be closed again.
     * Finalize is idempotent for a slot that already reached Finalized, so a
     * retry after a failure picks up where this attempt stopped.
     */
    (VOID)IwanNtTxWaitIdle(&Transport->Tx, IWAN_NT_TX_DRAIN_MS);

    for (route = 0; route < IWAN_NT_MAX_ROUTES; route++) {
        status = IwanNtWskDatagramFinalize(&Transport->Slots[route].Datagram);
        if (!NT_SUCCESS(status)) {
            /* Keep the WSK registration alive; the owner may retry Finalize. */
            KeAcquireSpinLock(&Transport->StateLock, &oldIrql);
            Transport->State = IwanNtTransportFinalizing;
            KeReleaseSpinLock(&Transport->StateLock, oldIrql);
            return;
        }
        IwanNtWskDatagramAttachReceive(
            &Transport->Slots[route].Datagram, NULL, NULL, NULL);
        IwanNtRouteSetSocket(&Transport->Routes, route, 0);
    }

    if (Transport->Scratch != NULL) {
        ExFreePoolWithTag(Transport->Scratch, IWAN_NT_TAG_SCRATCH);
        Transport->Scratch = NULL;
        Transport->ScratchCapacity = 0;
        for (route = 0; route < IWAN_NT_MAX_ROUTES; route++) {
            Transport->Slots[route].Scratch = NULL;
            Transport->Slots[route].ScratchCapacity = 0;
        }
    }

    IwanNtTransportFreeSched(Transport);
    IwanNtTxFinalize(&Transport->Tx);
    IwanNtWskUninitialize(&Transport->Wsk);

    KeAcquireSpinLock(&Transport->StateLock, &oldIrql);
    Transport->State = IwanNtTransportFinalized;
    KeReleaseSpinLock(&Transport->StateLock, oldIrql);
}

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
IwanNtTransportSendControl(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _In_reads_bytes_(Length) const uint8_t *Payload,
    _In_ size_t Length
    )
{
    KIRQL oldIrql;
    BOOLEAN running;
    NTSTATUS status;

    PAGED_CODE();

    if (Transport == NULL || Payload == NULL || Length == 0) {
        return STATUS_INVALID_PARAMETER;
    }
    if (Length > IWAN_NT_CONTROL_MAX) {
        return STATUS_INVALID_PARAMETER;
    }

    KeAcquireSpinLock(&Transport->StateLock, &oldIrql);
    running = (BOOLEAN)(Transport->State == IwanNtTransportRunning);
    KeReleaseSpinLock(&Transport->StateLock, oldIrql);
    if (!running) {
        return STATUS_INVALID_DEVICE_STATE;
    }

    /*
     * The manual control path stays on route 0. The in-kernel handshake does
     * not use it: each peer sends through the slot it belongs to.
     */
    status = IwanNtTxSendRaw(&Transport->Tx, 0u, Payload, Length);

    KeAcquireSpinLock(&Transport->StateLock, &oldIrql);
    if (NT_SUCCESS(status)) {
        Transport->ControlSent++;
    } else {
        Transport->ControlSendFailed++;
    }
    KeReleaseSpinLock(&Transport->StateLock, oldIrql);

    return status;
}

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
IwanNtTransportReadControl(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _Out_writes_bytes_opt_(Capacity) uint8_t *Out,
    _In_ size_t Capacity,
    _Out_ size_t *OutLength,
    _Out_opt_ size_t *Required
    )
{
    IWAN_NT_RING_RESULT result;
    size_t length = 0;
    KIRQL oldIrql;

    PAGED_CODE();

    if (Transport == NULL || OutLength == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    *OutLength = 0;

    if (Transport->ControlRingInitialized == FALSE) {
        return STATUS_NO_MORE_ENTRIES;
    }

    result = IwanNtRingPeekLength(&Transport->ControlRing, &length);
    if (result == IwanNtRingEmpty) {
        return STATUS_NO_MORE_ENTRIES;
    }
    if (result != IwanNtRingOk) {
        return STATUS_INVALID_DEVICE_STATE;
    }

    if (length > Capacity || Out == NULL) {
        /*
         * Leave the record in the ring: a caller that guessed the size wrong
         * retries instead of losing a control frame.
         */
        if (Required != NULL) {
            *Required = length;
        }
        return STATUS_BUFFER_TOO_SMALL;
    }

    result = IwanNtRingPop(&Transport->ControlRing, Out, Capacity, &length);
    if (result != IwanNtRingOk) {
        return STATUS_INVALID_DEVICE_STATE;
    }

    *OutLength = length;
    if (Required != NULL) {
        *Required = length;
    }

    KeAcquireSpinLock(&Transport->StateLock, &oldIrql);
    Transport->ControlRead++;
    KeReleaseSpinLock(&Transport->StateLock, oldIrql);

    return STATUS_SUCCESS;
}

_IRQL_requires_(PASSIVE_LEVEL)
VOID
IwanNtTransportGetStats(
    _In_ PIWAN_NT_TRANSPORT Transport,
    _Out_ IWAN_NT_STATS_ABI *Stats
    )
{
    IWAN_NT_INGRESS_COUNTERS ingress;
    KIRQL oldIrql;
    ULONG slot;

    PAGED_CODE();

    if (Transport == NULL || Stats == NULL) {
        return;
    }

    IwanNtIngressGetCounters(&Transport->Ingress, &ingress);

    Stats->Receives = ingress.Receives;
    Stats->Delivered = ingress.Delivered;
    Stats->BytesDelivered = ingress.BytesDelivered;
    Stats->QueuedControl = ingress.QueuedControl;
    Stats->DroppedNoSession = ingress.DroppedNoSession;
    Stats->DroppedMalformed = ingress.DroppedMalformed;
    Stats->DroppedBadInner = ingress.DroppedBadInner;
    Stats->DroppedControlFull = ingress.DroppedControlFull;
    Stats->DroppedControlTooLarge = ingress.DroppedControlTooLarge;
    Stats->DroppedControlNoRing = ingress.DroppedControlNoRing;
    Stats->DroppedNoSink = ingress.DroppedNoSink;
    Stats->DroppedSegrt = ingress.DroppedSegrt;
    Stats->DroppedUnknown = ingress.DroppedUnknown;

    Stats->TxAccepted = 0;
    Stats->TxRejected = 0;
    Stats->TxPending = (uint64_t)IwanNtTxPending(&Transport->Tx);
    Stats->TxQueued = (uint64_t)IwanNtTxQueueDepth(&Transport->Tx);
    Stats->TxQueueDrops = Transport->Tx.QueueDrops;
    Stats->TxMaxBatch = Transport->Tx.MaxBatch;
    Stats->TxBatches = (uint64_t)Transport->Tx.Batches;
    IwanNtTxGetCost(&Transport->Tx, &Stats->CostSeal, &Stats->CostSubmit,
                    &Stats->CostCount, &Stats->CostEnter,
                    &Stats->CostEnterCount, &Stats->CostLock,
                    &Stats->CostLockCount);
    Stats->RxIndicated = 0;
    Stats->RxDropped = 0;

    KeAcquireSpinLock(&Transport->StateLock, &oldIrql);
    /*
     * These socket counters are written by the callbacks without this lock; a
     * snapshot may catch one mid-update, which is acceptable for advisory
     * counters and is why they are documented as such rather than exact.
     */
    Stats->RxOversize = 0;
    Stats->RxSinkErrors = 0;
    for (slot = 0; slot < IWAN_NT_MAX_ROUTES; slot++) {
        Stats->RxOversize +=
            (uint64_t)Transport->Slots[slot].Datagram.OversizeDrops;
        Stats->RxSinkErrors +=
            (uint64_t)Transport->Slots[slot].Datagram.SinkErrors;
    }
    Stats->ControlRead = Transport->ControlRead;
    Stats->ControlSent = Transport->ControlSent;
    Stats->CostRx = Transport->CostRx;
    Stats->CostRxCount = Transport->CostRxCount;
    Stats->ControlSendFailed = Transport->ControlSendFailed;
    Stats->Running =
        (uint32_t)(Transport->State == IwanNtTransportRunning ? 1u : 0u);
    KeReleaseSpinLock(&Transport->StateLock, oldIrql);

    /*
     * SessionValid and the peer counters move under SessionLock: the receive
     * path and every peer timer update them.
     */
    KeAcquireSpinLock(&Transport->SessionLock, &oldIrql);
    {
        uint32_t route;
        uint32_t selected;
        uint64_t opens = 0;
        uint64_t echoes = 0;
        uint64_t echoAnswers = 0;
        uint64_t rejects = 0;
        uint64_t closes = 0;
        uint64_t foreign = 0;
        uint64_t timeouts = 0;
        BOOLEAN anyUp = FALSE;
        BOOLEAN anyReady = FALSE;

        selected = IwanNtRouteSelect(&Transport->Routes);
        if (selected >= IWAN_NT_MAX_ROUTES) {
            selected = 0;
        }
        for (route = 0; route < IWAN_NT_MAX_ROUTES; route++) {
            const IWAN_NT_PEER *peer = &Transport->Slots[route].Peer;

            opens += peer->Opens;
            echoes += peer->Echoes;
            echoAnswers += peer->EchoAnswers;
            rejects += peer->Rejects;
            closes += peer->Closes;
            foreign += peer->ForeignFrames;
            timeouts += peer->Timeouts;
            if (peer->State == IwanNtPeerUp) {
                anyUp = TRUE;
            }
            if (Transport->Slots[route].PeerReady) {
                anyReady = TRUE;
            }
        }

        Stats->SessionValid =
            (uint32_t)(IwanNtRouteAnySession(&Transport->Routes) != 0 ? 1u : 0u);
        Stats->PeerOpens = opens;
        Stats->PeerEchoes = echoes;
        Stats->PeerEchoAnswers = echoAnswers;
        Stats->PeerRejects = rejects;
        Stats->PeerCloses = closes;
        Stats->PeerForeign = foreign;
        Stats->PeerTimeouts = timeouts;
        Stats->PeerState = (uint32_t)(anyUp != FALSE ? 1u : 0u);
        Stats->PeerReady = (uint32_t)(anyReady != FALSE ? 1u : 0u);
        Stats->PeerDelayCurrent = Transport->Slots[selected].Peer.DelayCurrent;
        Stats->PeerDelayMinimum = Transport->Slots[selected].Peer.DelayMinimum;
        Stats->PeerDelayMaximum = Transport->Slots[selected].Peer.DelayMaximum;
    }
    /* PrefixCount and RxNotAllowed belong to the adapter, not the transport. */
    KeReleaseSpinLock(&Transport->SessionLock, oldIrql);

    Stats->TxInFlight = (uint32_t)IwanNtTxInFlight(&Transport->Tx);
    Stats->Reserved0 = 0;
}

_IRQL_requires_max_(DISPATCH_LEVEL)
BOOLEAN
IwanNtTransportTryAcquireSend(
    _Inout_ PIWAN_NT_TRANSPORT Transport
    )
{
    KIRQL oldIrql;
    BOOLEAN acquired;

    if (Transport == NULL ||
        !ExAcquireRundownProtection(&Transport->Rundown)) {
        return FALSE;
    }

    acquired = FALSE;
    KeAcquireSpinLock(&Transport->StateLock, &oldIrql);
    if (Transport->State == IwanNtTransportRunning &&
        Transport->OutstandingSends < Transport->SendLimit) {
        Transport->OutstandingSends++;
        acquired = TRUE;
    }
    KeReleaseSpinLock(&Transport->StateLock, oldIrql);

    if (!acquired) {
        ExReleaseRundownProtection(&Transport->Rundown);
    }

    return acquired;
}

_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
IwanNtTransportReleaseSend(
    _Inout_ PIWAN_NT_TRANSPORT Transport
    )
{
    KIRQL oldIrql;

    if (Transport == NULL) {
        return;
    }

    KeAcquireSpinLock(&Transport->StateLock, &oldIrql);
    NT_ASSERT(Transport->OutstandingSends != 0);
    if (Transport->OutstandingSends != 0) {
        Transport->OutstandingSends--;
    }
    KeReleaseSpinLock(&Transport->StateLock, oldIrql);

    ExReleaseRundownProtection(&Transport->Rundown);
}

_IRQL_requires_(PASSIVE_LEVEL)
VOID
IwanNtTransportSetSession(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _In_ const IWAN_NT_INGRESS_SESSION *Session
    )
{
    KIRQL oldIrql;

    PAGED_CODE();

    if (Transport == NULL || Session == NULL ||
        Session->RouteIndex >= IWAN_NT_MAX_ROUTES) {
        return;
    }

    KeAcquireSpinLock(&Transport->SessionLock, &oldIrql);
    IwanNtIngressSetSession(&Transport->Ingress, Session);
    IwanNtRouteSetSession(&Transport->Routes, Session->RouteIndex, 1);
    KeReleaseSpinLock(&Transport->SessionLock, oldIrql);
}

_IRQL_requires_(PASSIVE_LEVEL)
VOID
IwanNtTransportClearSession(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _In_ uint32_t RouteIndex
    )
{
    KIRQL oldIrql;

    PAGED_CODE();

    if (Transport == NULL || RouteIndex >= IWAN_NT_MAX_ROUTES) {
        return;
    }

    KeAcquireSpinLock(&Transport->SessionLock, &oldIrql);
    IwanNtIngressClearSessionAt(&Transport->Ingress, RouteIndex);
    IwanNtRouteSetSession(&Transport->Routes, RouteIndex, 0);
    KeReleaseSpinLock(&Transport->SessionLock, oldIrql);

    /* A route without a session cannot carry a flow: drop the pins and the
     * backlog estimate, exactly as a peer going down does. */
    IwanNtTransportAggPurge(Transport, RouteIndex);
}

_IRQL_requires_(PASSIVE_LEVEL)
VOID
IwanNtTransportSetDataSink(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _In_opt_ IWAN_NT_INGRESS_DATA_SINK Sink,
    _In_opt_ IWAN_NT_WSK_DATAGRAM_RECEIVE_FLUSH Flush,
    _In_opt_ void *Context
    )
{
    PAGED_CODE();

    if (Transport == NULL) {
        return;
    }

    Transport->DataFlush = Flush;
    Transport->DataFlushContext = Context;
    IwanNtIngressAttach(
        &Transport->Ingress, Transport->Ingress.ControlRing, Sink, Context);
}

_IRQL_requires_(PASSIVE_LEVEL)
VOID
IwanNtTransportSetControlRing(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _In_reads_bytes_opt_(StorageBytes) uint8_t *Storage,
    _In_ size_t StorageBytes
    )
{
    PAGED_CODE();

    if (Transport == NULL) {
        return;
    }

    if (Storage == NULL || StorageBytes == 0) {
        Transport->ControlRingInitialized = FALSE;
        IwanNtIngressAttach(&Transport->Ingress, NULL,
                            Transport->Ingress.DataSink,
                            Transport->Ingress.DataSinkContext);
        return;
    }

    if (!NT_SUCCESS(IwanNtRingInitialize(
            &Transport->ControlRing, Storage, StorageBytes))) {
        IwanNtIngressAttach(&Transport->Ingress, NULL,
                            Transport->Ingress.DataSink,
                            Transport->Ingress.DataSinkContext);
        Transport->ControlRingInitialized = FALSE;
        return;
    }

    Transport->ControlRingInitialized = TRUE;
    IwanNtIngressAttach(&Transport->Ingress, &Transport->ControlRing,
                        Transport->Ingress.DataSink,
                        Transport->Ingress.DataSinkContext);
}

_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
IwanNtTransportGetIngressCounters(
    _In_ PIWAN_NT_TRANSPORT Transport,
    _Out_ IWAN_NT_INGRESS_COUNTERS *Counters
    )
{
    if (Transport == NULL || Counters == NULL) {
        return;
    }

    IwanNtIngressGetCounters(&Transport->Ingress, Counters);
}

_IRQL_requires_(PASSIVE_LEVEL)
BOOLEAN
IwanNtTransportGetLocal(
    _In_ const IWAN_NT_TRANSPORT *Transport,
    _In_ uint32_t RouteIndex,
    _Out_ PIWAN_NT_SOCKADDR Local
    )
{
    PAGED_CODE();

    if (Transport == NULL || Local == NULL ||
        RouteIndex >= IWAN_NT_MAX_ROUTES) {
        return FALSE;
    }
    return IwanNtWskDatagramGetLocal(&Transport->Slots[RouteIndex].Datagram,
                                     Local);
}

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
IwanNtTransportSetPeer(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _In_ uint32_t RouteIndex,
    _In_ const IWAN_NT_SOCKADDR *Remote
    )
{
    KIRQL oldIrql;
    uint16_t family;
    BOOLEAN running;
    BOOLEAN stopping;
    NTSTATUS status;
    PIWAN_NT_TRANSPORT_SLOT slot;

    PAGED_CODE();

    if (Transport == NULL || Remote == NULL ||
        RouteIndex >= IWAN_NT_MAX_ROUTES) {
        return STATUS_INVALID_PARAMETER;
    }
    family = IwanNtAddrFamily(Remote);
    if (family == 0) {
        return STATUS_INVALID_PARAMETER;
    }
    slot = &Transport->Slots[RouteIndex];

    /*
     * The address is copied while no stop can invalidate the slot; the PeerSet
     * flag is published afterwards, so a submit either sees the old endpoint or
     * the complete new one, never a half-written address.
     */
    KeAcquireSpinLock(&Transport->SessionLock, &oldIrql);
    stopping = (BOOLEAN)(Transport->Routes.Slots[RouteIndex].Stopping != 0);
    if (!stopping) {
        slot->Remote = *Remote;
        slot->SocketFamily = family;
    }
    KeReleaseSpinLock(&Transport->SessionLock, oldIrql);
    if (stopping) {
        return STATUS_DEVICE_BUSY;
    }
    KeMemoryBarrier();
    if (!IwanNtRouteSetPeer(&Transport->Routes, RouteIndex)) {
        return STATUS_DEVICE_BUSY;
    }

    KeAcquireSpinLock(&Transport->StateLock, &oldIrql);
    running = (BOOLEAN)(Transport->State == IwanNtTransportRunning);
    KeReleaseSpinLock(&Transport->StateLock, oldIrql);

    if (!running) {
        /* The adapter start will create the socket with this family. */
        return STATUS_SUCCESS;
    }

    if (Transport->Routes.Slots[RouteIndex].SocketUp != 0) {
        /*
         * A socket cannot change family, so a peer in the other family needs a
         * new one. Only the socket is recycled: the session, the receive sink
         * and the slot scratch buffer survive.
         */
        if (IwanNtWskDatagramFamily(&slot->Datagram) == family) {
            return STATUS_SUCCESS;
        }
        (VOID)IwanNtTxWaitRouteIdle(
            &Transport->Tx, RouteIndex, IWAN_NT_TX_DRAIN_MS);
        (VOID)IwanNtTransportStopSlot(Transport, slot);
    }

    /*
     * Routes above 0 are created lazily by their first SET_PEER; route 0 was
     * already started by IwanNtTransportStart, so this normally only runs after
     * a family change.
     */
    status = IwanNtTransportStartSlot(Transport, slot);
    if (!NT_SUCCESS(status)) {
        if (RouteIndex == 0) {
            /*
             * Exactly the old single-socket behaviour: a Running transport with
             * no socket would report success and carry nothing, so route 0
             * takes the whole transport down. Other routes keep it running.
             */
            KeAcquireSpinLock(&Transport->StateLock, &oldIrql);
            Transport->State = IwanNtTransportStopped;
            KeReleaseSpinLock(&Transport->StateLock, oldIrql);
        }
        return status;
    }

    return STATUS_SUCCESS;
}

/*
 * The MTU the peer of the selected route stated in its acknowledgement.
 * Reported, not enforced: the adapter already fixed its own MTU at init, so a
 * smaller peer value can only narrow what the send path accepts.
 */
uint16_t
IwanNtTransportGetPeerMtu(
    _In_ PIWAN_NT_TRANSPORT Transport
    )
{
    KIRQL oldIrql;
    uint32_t route;
    uint16_t mtu;

    if (Transport == NULL) {
        return 0;
    }
    KeAcquireSpinLock(&Transport->SessionLock, &oldIrql);
    route = IwanNtRouteSelect(&Transport->Routes);
    if (route >= IWAN_NT_MAX_ROUTES) {
        mtu = 0;
    } else {
        mtu = Transport->Slots[route].Peer.MtuFromPeer;
    }
    KeReleaseSpinLock(&Transport->SessionLock, oldIrql);
    return mtu;
}

_IRQL_requires_max_(DISPATCH_LEVEL)
void
IwanNtTransportGetLease(
    _In_ PIWAN_NT_TRANSPORT Transport,
    _In_ uint32_t RouteIndex,
    _Out_ IWAN_NT_PEER_LEASE *Lease
    )
{
    KIRQL oldIrql;
    uint32_t route;

    if (Transport == NULL || Lease == NULL) {
        return;
    }

    KeAcquireSpinLock(&Transport->SessionLock, &oldIrql);
    route = RouteIndex;
    if (route >= IWAN_NT_MAX_ROUTES) {
        /* No slot named: report the selected route, the pre-slot behaviour. */
        route = IwanNtRouteSelect(&Transport->Routes);
    }
    if (route < IWAN_NT_MAX_ROUTES) {
        IwanNtPeerGetLease(&Transport->Slots[route].Peer, Lease);
    }
    KeReleaseSpinLock(&Transport->SessionLock, oldIrql);
}

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
IwanNtTransportStartPeer(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _In_ uint32_t RouteIndex,
    _In_reads_z_(64) const char *User,
    _In_reads_z_(64) const char *Password,
    _In_opt_z_ const char *Salt,
    _In_ uint16_t Mtu,
    _In_ uint32_t AggregationId
    )
{
    size_t length;
    KIRQL oldIrql;
    BOOLEAN running;
    NTSTATUS status;
    PIWAN_NT_TRANSPORT_SLOT slot;

    PAGED_CODE();

    if (Transport == NULL || User == NULL || Password == NULL || Mtu == 0 ||
        RouteIndex >= IWAN_NT_MAX_ROUTES) {
        return STATUS_INVALID_PARAMETER;
    }

    KeAcquireSpinLock(&Transport->StateLock, &oldIrql);
    running = (BOOLEAN)(Transport->State == IwanNtTransportRunning);
    KeReleaseSpinLock(&Transport->StateLock, oldIrql);
    if (!running) {
        return STATUS_INVALID_DEVICE_STATE;
    }

    if (!IwanNtRouteMayStart(&Transport->Routes, RouteIndex)) {
        /*
         * Route 0 always qualifies; an added route must have been named by
         * SET_PEER and must not be in the middle of a stop.
         */
        return STATUS_INVALID_DEVICE_STATE;
    }
    slot = &Transport->Slots[RouteIndex];

    if (Transport->Routes.Slots[RouteIndex].SocketUp == 0) {
        status = IwanNtTransportStartSlot(Transport, slot);
        if (!NT_SUCCESS(status)) {
            /* The route reports the provider error; route 0 is untouched. */
            return status;
        }
    }

    length = IwanNtStringLength(User);
    if (length >= sizeof(slot->Peer.User)) {
        return STATUS_INVALID_PARAMETER;
    }
    length = IwanNtStringLength(Password);
    if (length >= sizeof(slot->Peer.Password)) {
        return STATUS_INVALID_PARAMETER;
    }

    /*
     * Install the credentials under the lock the receive path takes: a second
     * START_PEER on the same route while the first is live would otherwise
     * reinitialise the peer under a datagram that is feeding it.
     */
    KeAcquireSpinLock(&Transport->SessionLock, &oldIrql);
    if (slot->PeerReady) {
        KeReleaseSpinLock(&Transport->SessionLock, oldIrql);
        return STATUS_DEVICE_BUSY;
    }
    if (!IwanNtPeerInitialize(&slot->Peer, User, Password, Mtu,
                              IwanNtTransportNowMs())) {
        KeReleaseSpinLock(&Transport->SessionLock, oldIrql);
        return STATUS_INVALID_PARAMETER;
    }
    if (!IwanNtPeerSetSalt(&slot->Peer, Salt)) {
        IwanNtPeerReset(&slot->Peer, IwanNtTransportNowMs());
        KeReleaseSpinLock(&Transport->SessionLock, oldIrql);
        return STATUS_INVALID_PARAMETER;
    }
    if (!IwanNtPeerSetRoute(&slot->Peer, RouteIndex, AggregationId)) {
        IwanNtPeerReset(&slot->Peer, IwanNtTransportNowMs());
        KeReleaseSpinLock(&Transport->SessionLock, oldIrql);
        return STATUS_INVALID_PARAMETER;
    }
    slot->PeerReady = TRUE;
    KeReleaseSpinLock(&Transport->SessionLock, oldIrql);

    /* From here the handshake runs on its own clock, not on arrivals. */
    IwanNtTimerArm(&slot->PeerTimer, IWAN_NT_PEER_TICK_MS);

    return STATUS_SUCCESS;
}

_IRQL_requires_(PASSIVE_LEVEL)
VOID
IwanNtTransportStopPeer(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _In_ uint32_t RouteIndex
    )
{
    KIRQL oldIrql;
    int needsSocket;
    PIWAN_NT_TRANSPORT_SLOT slot;
    ULONG64 deadline;

    PAGED_CODE();

    if (Transport == NULL || RouteIndex >= IWAN_NT_MAX_ROUTES) {
        return;
    }
    slot = &Transport->Slots[RouteIndex];

    /*
     * Stop the clock before the state: a tick that runs after PeerReady is
     * cleared would be harmless, but waiting for it here keeps the shutdown
     * sequence single-threaded.
     */
    (VOID)IwanNtTimerCancel(&slot->PeerTimer);

    needsSocket = FALSE;
    KeAcquireSpinLock(&Transport->SessionLock, &oldIrql);
    slot->PeerReady = FALSE;
    IwanNtPeerReset(&slot->Peer, IwanNtTransportNowMs());
    if (RouteIndex > 0) {
        /*
         * Mark the slot before the session disappears: a send that already
         * passed its session check is counted in TxActive and awaited below,
         * and a send that has not passed yet is refused from now on.
         */
        (VOID)IwanNtRouteBeginStop(&Transport->Routes, RouteIndex,
                                   &needsSocket);
    }
    IwanNtTransportApplyPeerStateLocked(Transport, slot);
    KeReleaseSpinLock(&Transport->SessionLock, oldIrql);
    IwanNtTransportDeliverSession(Transport);

    if (RouteIndex == 0) {
        /* Route 0 keeps its socket, exactly as the single-route transport did. */
        return;
    }

    /*
     * Wait for the sends that already hold the route. A close under an in-flight
     * IRP cannot be recovered from, so a timeout leaves the socket running for
     * the next device stop instead of forcing the close.
     */
    deadline = (ULONG64)KeQueryInterruptTime() +
               ((ULONG64)IWAN_NT_TX_DRAIN_MS * 10000u);
    while (InterlockedCompareExchange(&slot->TxActive, 0, 0) != 0) {
        LARGE_INTEGER interval;

        if ((ULONG64)KeQueryInterruptTime() >= deadline) {
            break;
        }
        interval.QuadPart = -10000LL;
        KeDelayExecutionThread(KernelMode, FALSE, &interval);
    }
    if (InterlockedCompareExchange(&slot->TxActive, 0, 0) != 0 ||
        !IwanNtTxWaitRouteIdle(&Transport->Tx, RouteIndex,
                               IWAN_NT_TX_DRAIN_MS)) {
        /*
         * The socket stays open because closing under an in-flight IRP is not
         * recoverable. Clearing the stop lets a later START_PEER reuse the
         * socket; the next device stop does a full pool drain and closes it.
         */
        IwanNtRouteCancelStop(&Transport->Routes, RouteIndex);
        return;
    }

    if (needsSocket != FALSE) {
        if (!NT_SUCCESS(IwanNtTransportStopSlot(Transport, slot))) {
            /* Leave the slot marked; device stop retries the close. */
            return;
        }
    }
    IwanNtRouteEndStop(&Transport->Routes, RouteIndex);
}

_IRQL_requires_max_(DISPATCH_LEVEL)
uint32_t
IwanNtTransportSelectRoute(
    _In_ PIWAN_NT_TRANSPORT Transport
    )
{
    KIRQL oldIrql;
    uint32_t route;

    if (Transport == NULL) {
        return IWAN_NT_ROUTE_NONE;
    }
    KeAcquireSpinLock(&Transport->SessionLock, &oldIrql);
    route = IwanNtRouteSelect(&Transport->Routes);
    KeReleaseSpinLock(&Transport->SessionLock, oldIrql);
    return route;
}

_IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS
IwanNtTransportSendInnerBatch(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _In_ uint32_t RouteIndex,
    _In_reads_(Count) const IWAN_NT_TX_ITEM *Items,
    _In_ ULONG Count,
    _Out_ PULONG Accepted
    )
{
    IWAN_NT_FRAME_HEADER header;
    uint8_t key[IWAN_NT_FRAME_KEY_LEN];
    IWAN_NT_INGRESS_SESSION session;
    PIWAN_NT_TRANSPORT_SLOT slot;
    unsigned family = 0;
    unsigned itemFamily;
    ULONG index;
    KIRQL oldIrql;
    BOOLEAN running;
    BOOLEAN sessionValid = FALSE;
    BOOLEAN encrypted;
    BOOLEAN stopping;
    NTSTATUS status;

    if (Accepted != NULL) {
        *Accepted = 0;
    }
    if (Transport == NULL || Items == NULL || Count == 0 || Accepted == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    if (RouteIndex >= IWAN_NT_MAX_ROUTES) {
        IwanNtTxAbandonItems(&Transport->Tx, Items, Count);
        return STATUS_INVALID_PARAMETER;
    }

    KeAcquireSpinLock(&Transport->StateLock, &oldIrql);
    running = (BOOLEAN)(Transport->State == IwanNtTransportRunning);
    KeReleaseSpinLock(&Transport->StateLock, oldIrql);
    if (!running) {
        IwanNtTxAbandonItems(&Transport->Tx, Items, Count);
        return STATUS_INVALID_DEVICE_STATE;
    }

    /*
     * One header serves the whole batch, so every packet has to agree on the
     * inner family. Checking up front keeps a mixed chain from being sent with
     * the wrong frame type.
     */
    for (index = 0; index < Count; index++) {
        if (Items[index].Inner == NULL || Items[index].InnerLength == 0) {
            IwanNtTxAbandonItems(&Transport->Tx, Items, Count);
            return STATUS_INVALID_PARAMETER;
        }
        itemFamily = IwanNtFrameInnerFamily(Items[index].Inner,
                                            Items[index].InnerLength);
        if (itemFamily != 4 && itemFamily != 6) {
            IwanNtTxAbandonItems(&Transport->Tx, Items, Count);
            return STATUS_INVALID_PARAMETER;
        }
        if (index == 0) {
            family = itemFamily;
        } else if (family != itemFamily) {
            IwanNtTxAbandonItems(&Transport->Tx, Items, Count);
            return STATUS_INVALID_PARAMETER;
        }
    }

    slot = &Transport->Slots[RouteIndex];
    KeAcquireSpinLock(&Transport->SessionLock, &oldIrql);
    stopping = (BOOLEAN)(Transport->Routes.Slots[RouteIndex].Stopping != 0);
    RtlZeroMemory(&session, sizeof(session));
    if (!stopping) {
        sessionValid = (BOOLEAN)(IwanNtIngressGetSession(
            &Transport->Ingress, RouteIndex, &session) != 0);
        if (sessionValid) {
            /*
             * From here to the decrement below this batch is visible to a
             * STOP_PEER, which waits for it before closing the socket.
             */
            InterlockedIncrement(&slot->TxActive);
        }
    }
    encrypted = (BOOLEAN)(session.Encrypted != 0);
    header.Sid = session.Sid;
    header.Token = session.Token;
    header.Encrypt = (uint8_t)(encrypted ? 1u : 0u);
    RtlCopyMemory(key, session.Key, sizeof(key));
    KeReleaseSpinLock(&Transport->SessionLock, oldIrql);

    if (!sessionValid) {
        /*
         * The caller already copied the packets into their slots, so a refused
         * batch has to hand them back: no session is the normal state right
         * after a restart, and leaking slots there would stall the first flood.
         */
        IwanNtTxAbandonItems(&Transport->Tx, Items, Count);
        return STATUS_INVALID_DEVICE_STATE;
    }

    if (family == 4) {
        header.Type = encrypted ? IWAN_NT_TYPE_DATA_ENC : IWAN_NT_TYPE_DATA;
    } else {
        header.Type = encrypted ? IWAN_NT_TYPE_DATA6_ENC : IWAN_NT_TYPE_DATA6;
    }

    status = IwanNtTxSendBatch(
        &Transport->Tx, RouteIndex, &header, encrypted ? key : NULL,
        Items, Count, Accepted);
    InterlockedDecrement(&slot->TxActive);
    return status;
}

_IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS
IwanNtTransportSendInner(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _In_ uint32_t RouteIndex,
    _In_reads_bytes_(InnerLength) const uint8_t *Inner,
    _In_ size_t InnerLength
    )
{
    IWAN_NT_FRAME_HEADER header;
    uint8_t key[IWAN_NT_FRAME_KEY_LEN];
    IWAN_NT_INGRESS_SESSION session;
    PIWAN_NT_TRANSPORT_SLOT slot;
    unsigned family;
    KIRQL oldIrql;
    BOOLEAN running;
    BOOLEAN sessionValid = FALSE;
    BOOLEAN encrypted;
    BOOLEAN stopping;
    NTSTATUS status;

    if (Transport == NULL || Inner == NULL || InnerLength == 0 ||
        RouteIndex >= IWAN_NT_MAX_ROUTES) {
        return STATUS_INVALID_PARAMETER;
    }

    KeAcquireSpinLock(&Transport->StateLock, &oldIrql);
    running = (BOOLEAN)(Transport->State == IwanNtTransportRunning);
    KeReleaseSpinLock(&Transport->StateLock, oldIrql);
    if (!running) {
        return STATUS_INVALID_DEVICE_STATE;
    }

    family = IwanNtFrameInnerFamily(Inner, InnerLength);
    if (family != 4 && family != 6) {
        return STATUS_INVALID_PARAMETER;
    }

    /*
     * The session belongs to the ingress object because both directions share
     * one definition of "ours"; reading it here needs no extra copy.
     */
    slot = &Transport->Slots[RouteIndex];
    KeAcquireSpinLock(&Transport->SessionLock, &oldIrql);
    stopping = (BOOLEAN)(Transport->Routes.Slots[RouteIndex].Stopping != 0);
    RtlZeroMemory(&session, sizeof(session));
    if (!stopping) {
        sessionValid = (BOOLEAN)(IwanNtIngressGetSession(
            &Transport->Ingress, RouteIndex, &session) != 0);
        if (sessionValid) {
            InterlockedIncrement(&slot->TxActive);
        }
    }
    encrypted = (BOOLEAN)(session.Encrypted != 0);
    header.Sid = session.Sid;
    header.Token = session.Token;
    header.Encrypt = (uint8_t)(encrypted ? 1u : 0u);
    RtlCopyMemory(key, session.Key, sizeof(key));
    KeReleaseSpinLock(&Transport->SessionLock, oldIrql);

    if (!sessionValid) {
        return STATUS_INVALID_DEVICE_STATE;
    }

    if (family == 4) {
        header.Type = encrypted ? IWAN_NT_TYPE_DATA_ENC : IWAN_NT_TYPE_DATA;
    } else {
        header.Type = encrypted ? IWAN_NT_TYPE_DATA6_ENC : IWAN_NT_TYPE_DATA6;
    }

    status = IwanNtTxSend(
        &Transport->Tx, RouteIndex, &header, encrypted ? key : NULL,
        Inner, InnerLength);
    InterlockedDecrement(&slot->TxActive);
    return status;
}

/*
 * Free the scheduler storage. Called by the failure paths of Initialize and by
 * Finalize; idempotent.
 */
static VOID
IwanNtTransportFreeSched(
    _Inout_ PIWAN_NT_TRANSPORT Transport
    )
{
    Transport->SchedReady = FALSE;
    if (Transport->SchedFlows != NULL) {
        ExFreePoolWithTag(Transport->SchedFlows, IWAN_NT_TAG_SCHED);
        Transport->SchedFlows = NULL;
    }
    if (Transport->SchedBuckets != NULL) {
        ExFreePoolWithTag(Transport->SchedBuckets, IWAN_NT_TAG_SCHED);
        Transport->SchedBuckets = NULL;
    }
    InterlockedExchange(&Transport->AggLiveRoutes, 0);
}

/* Publish the live-route count the miniport reads. Caller holds AggLock. */
static VOID
IwanNtTransportAggRecountLocked(
    _Inout_ PIWAN_NT_TRANSPORT Transport
    )
{
    ULONG live = 0;
    uint32_t route;

    for (route = 0; route < IWAN_NT_MAX_ROUTES; route++) {
        if (Transport->Sched.Route[route].Live != 0u) {
            live++;
        }
    }
    InterlockedExchange(&Transport->AggLiveRoutes, (LONG)live);
}

static VOID
IwanNtTransportAggPurge(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _In_ uint32_t RouteIndex
    )
{
    KIRQL oldIrql;

    if (Transport == NULL || RouteIndex >= IWAN_NT_MAX_ROUTES) {
        return;
    }
    KeAcquireSpinLock(&Transport->AggLock, &oldIrql);
    if (Transport->SchedReady) {
        IwanNtSchedSetRoute(&Transport->Sched, RouteIndex, 0u, 1u, 0);
        IwanNtSchedRouteDown(&Transport->Sched, RouteIndex);
        IwanNtTransportAggRecountLocked(Transport);
    }
    KeReleaseSpinLock(&Transport->AggLock, oldIrql);
}

/*
 * The RX observer the ingress calls before delivery: a server-to-client ACK is
 * the only evidence the ECF rate estimate has, and it must be seen even for a
 * packet the adapter is about to drop. Runs at IRQL <= DISPATCH under
 * SessionLock (the receive path), so AggLock nests inside it.
 */
static VOID
IwanNtTransportAggNoteThunk(
    _In_opt_ void *Context,
    _In_reads_bytes_(Length) const uint8_t *Inner,
    _In_ size_t Length,
    _In_ unsigned Family,
    _In_ uint32_t RouteIndex
    )
{
    PIWAN_NT_TRANSPORT transport = (PIWAN_NT_TRANSPORT)Context;
    KIRQL oldIrql;

    if (transport == NULL || Inner == NULL || Length < 20u ||
        RouteIndex >= IWAN_NT_MAX_ROUTES) {
        return;
    }
    /* Cheap IPv4 gate: only TCP feeds the estimator. IPv6 goes through the
     * scheduler's own extension-header walk. */
    if (Family == 4u && Inner[9] != 6u) {
        return;
    }
    KeAcquireSpinLock(&transport->AggLock, &oldIrql);
    if (transport->SchedReady) {
        IwanNtSchedNoteAck(&transport->Sched, Inner, Length,
                           IwanNtTransportNowMs(), (int)RouteIndex);
    }
    KeReleaseSpinLock(&transport->AggLock, oldIrql);
}

_IRQL_requires_max_(DISPATCH_LEVEL)
uint32_t
IwanNtTransportAggLiveRoutes(
    _In_ PIWAN_NT_TRANSPORT Transport
    )
{
    if (Transport == NULL) {
        return 0;
    }
    return (uint32_t)InterlockedCompareExchange(&Transport->AggLiveRoutes, 0, 0);
}

_IRQL_requires_max_(DISPATCH_LEVEL)
uint32_t
IwanNtTransportAggPickRoute(
    _In_ PIWAN_NT_TRANSPORT Transport,
    _In_ const IWAN_NT_AGG_KEY *Key
    )
{
    KIRQL oldIrql;
    int route = -1;

    if (Transport == NULL || Key == NULL) {
        return IWAN_NT_ROUTE_NONE;
    }
    KeAcquireSpinLock(&Transport->AggLock, &oldIrql);
    if (Transport->SchedReady) {
        route = IwanNtSchedPick(&Transport->Sched, Key,
                                IwanNtTransportNowMs());
    }
    KeReleaseSpinLock(&Transport->AggLock, oldIrql);
    return route < 0 ? IWAN_NT_ROUTE_NONE : (uint32_t)route;
}

_IRQL_requires_max_(DISPATCH_LEVEL)
uint32_t
IwanNtTransportAggPickAny(
    _In_ PIWAN_NT_TRANSPORT Transport
    )
{
    KIRQL oldIrql;
    int route = -1;

    if (Transport == NULL) {
        return IWAN_NT_ROUTE_NONE;
    }
    KeAcquireSpinLock(&Transport->AggLock, &oldIrql);
    if (Transport->SchedReady) {
        route = IwanNtSchedPickAny(&Transport->Sched);
    }
    KeReleaseSpinLock(&Transport->AggLock, oldIrql);
    return route < 0 ? IWAN_NT_ROUTE_NONE : (uint32_t)route;
}

_IRQL_requires_max_(DISPATCH_LEVEL)
void
IwanNtTransportAggNoteTx(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _In_ uint32_t RouteIndex,
    _In_ size_t Bytes
    )
{
    KIRQL oldIrql;

    if (Transport == NULL || Bytes == 0u || RouteIndex >= IWAN_NT_MAX_ROUTES) {
        return;
    }
    KeAcquireSpinLock(&Transport->AggLock, &oldIrql);
    if (Transport->SchedReady) {
        IwanNtSchedNoteTx(&Transport->Sched, RouteIndex, Bytes);
    }
    KeReleaseSpinLock(&Transport->AggLock, oldIrql);
}

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
IwanNtTransportSetAggRoute(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _In_ uint32_t RouteIndex,
    _In_ uint32_t RttUs,
    _In_ uint16_t Weight
    )
{
    KIRQL oldIrql;
    uint16_t effective;
    uint32_t rtt;

    PAGED_CODE();

    if (Transport == NULL || RouteIndex >= IWAN_NT_MAX_ROUTES) {
        return STATUS_INVALID_PARAMETER;
    }
    effective = Weight != 0u ? Weight : 1u;
    KeAcquireSpinLock(&Transport->AggLock, &oldIrql);
    Transport->AggRttUs[RouteIndex] = RttUs;
    Transport->AggWeight[RouteIndex] = effective;
    if (Transport->SchedReady &&
        Transport->Sched.Route[RouteIndex].Live != 0u) {
        rtt = RttUs != 0u ? RttUs : Transport->AggEchoUs[RouteIndex];
        IwanNtSchedSetRoute(&Transport->Sched, RouteIndex, rtt, effective, 1);
    }
    KeReleaseSpinLock(&Transport->AggLock, oldIrql);
    return STATUS_SUCCESS;
}

_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
IwanNtTransportGetAggStats(
    _In_ PIWAN_NT_TRANSPORT Transport,
    _Out_ PIWAN_NT_AGG_SNAPSHOT Snapshot
    )
{
    KIRQL oldIrql;

    if (Transport == NULL || Snapshot == NULL) {
        return;
    }
    RtlZeroMemory(Snapshot, sizeof(*Snapshot));
    KeAcquireSpinLock(&Transport->AggLock, &oldIrql);
    if (Transport->SchedReady) {
        IwanNtSchedSnapshot(&Transport->Sched, Snapshot);
    } else {
        Snapshot->Count = IWAN_NT_AGG_ROUTES;
        Snapshot->Disabled = 1u;
    }
    KeReleaseSpinLock(&Transport->AggLock, oldIrql);
}
