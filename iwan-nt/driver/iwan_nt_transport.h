#ifndef IWAN_NT_TRANSPORT_H
#define IWAN_NT_TRANSPORT_H

#include "iwan_nt_types.h"
#include "iwan_nt_wsk.h"
#include "iwan_nt_wsk_socket.h"
#include "iwan_nt_ingress.h"
#include "iwan_nt_peer.h"
#include "iwan_nt_route.h"
#include "iwan_nt_timer.h"
#include "iwan_nt_tx.h"
#include "iwan_nt_ioctl.h"
#include "iwan_nt_agg.h"

#ifdef __cplusplus
extern "C" {
#endif

#define IWAN_NT_MAX_SENDS 64UL

/*
 * Route slots the transport carries. It is the route bound the receive table,
 * the credentials ABI and the route table use; _Static_asserts in
 * iwan_nt_transport.c keep all of them equal.
 */
#define IWAN_NT_MAX_ROUTES IWAN_NT_ROUTE_MAX

/*
 * Scratch bytes for one received datagram. The in-place frame transform needs
 * contiguous memory, and a WSK datagram arrives as an MDL chain. Each slot owns
 * one buffer: the datagrams of two routes can be inside their callbacks at the
 * same time, so a single shared buffer would be written by two CPUs.
 */
#define IWAN_NT_SCRATCH_BYTES 2048UL

/* How long a stop waits for a route's in-flight datagrams before giving up. */
#define IWAN_NT_TX_DRAIN_MS 2000UL

/*
 * Scheduler storage, allocated once at Initialize: 16384 flows x 64 B = 1 MiB
 * and 16384 buckets x 4 B = 64 KiB, both non-paged because the pick runs at
 * DISPATCH_LEVEL. The plan's kernel default is 1024 buckets; one bucket per
 * flow keeps the chains short for the same order of memory.
 */
#define IWAN_NT_SCHED_FLOWS 16384u
#define IWAN_NT_SCHED_BUCKETS 16384u


/* The kernel handshake gained (1) or lost (0) its session. */
typedef VOID (*IWAN_NT_TRANSPORT_SESSION_CHANGED)(_In_opt_ void *Context,
                                                  _In_ int Valid);

typedef enum _IWAN_NT_TRANSPORT_STATE {
    IwanNtTransportUninitialized = 0,
    IwanNtTransportStopped,
    IwanNtTransportRunning,
    IwanNtTransportStopping,
    IwanNtTransportFinalizing,
    IwanNtTransportFinalized
} IWAN_NT_TRANSPORT_STATE;

/*
 * What the receive path hands to the data sink besides the bytes.
 *
 * The sink is the miniport, and it needs the provider's MDL to point NDIS at the
 * received buffer instead of a copy. Taken is the answer back: a sink that bound
 * the frame to Mdl sets it, and the reference then belongs to the sink and must
 * be released with IwanNtWskDatagramReleaseReceive. A sink that copied instead
 * leaves it clear, and the transport releases the reference itself.
 */
typedef struct _IWAN_NT_RECEIVE_VIEW {
    PMDL Mdl;
    SIZE_T Offset;      /* byte offset inside the MDL chain where the frame starts */
    SIZE_T Length;      /* datagram length in bytes, header included */
    void *Reference;    /* exactly what IwanNtWskDatagramReleaseReceive expects */
    PIWAN_NT_WSK_DATAGRAM Datagram; /* route socket that owns Reference */
    BOOLEAN Taken;      /* set by the sink when it kept the buffer */
} IWAN_NT_RECEIVE_VIEW, *PIWAN_NT_RECEIVE_VIEW;

typedef struct _IWAN_NT_TRANSPORT IWAN_NT_TRANSPORT, *PIWAN_NT_TRANSPORT;

/*
 * One route slot: the socket, the address it talks to, the handshake that owns
 * it and the session the handshake installs under this route index.
 *
 * The slot is embedded in the transport and is never allocated on its own. Its
 * mutable fields are protected by the transport session lock, except Datagram,
 * whose lifecycle calls are PASSIVE-only and serialized by the owning device,
 * and the immutable Owner/RouteIndex/Scratch fields written at initialize.
 */
typedef struct _IWAN_NT_TRANSPORT_SLOT {
    PIWAN_NT_TRANSPORT Owner;
    uint32_t RouteIndex;
    IWAN_NT_WSK_DATAGRAM Datagram;
    /* Peer endpoint in either family, and the family the socket speaks. */
    IWAN_NT_SOCKADDR Remote;
    uint16_t SocketFamily;
    /* This slot's slice of the transport scratch allocation. */
    uint8_t *Scratch;
    size_t ScratchCapacity;
    /*
     * The peer owns the handshake. It lives in the driver for the same reason
     * WireGuard's does: the socket belongs to the kernel, so the frames that
     * keep the session alive have to be produced and consumed here.
     */
    IWAN_NT_PEER Peer;
    BOOLEAN PeerReady;
    IWAN_NT_TIMER PeerTimer;
    /*
     * Control frames this slot's peer generates are built here. The buffer
     * lives in the slot because the timer callback runs at DISPATCH_LEVEL and
     * may not allocate; one buffer per slot keeps two peers from sharing it.
     */
    uint8_t PeerScratch[IWAN_NT_SESSION_CONTROL_MAX];
    /*
     * Sends that already passed the session check and have not returned from
     * the pool yet. A stop of this route waits for it to reach zero before the
     * socket closes, so no send IRP points at a closed provider handle.
     */
    volatile LONG TxActive;
} IWAN_NT_TRANSPORT_SLOT, *PIWAN_NT_TRANSPORT_SLOT;

/*
 * Locking, and why there is one session lock rather than one per slot.
 *
 * StateLock guards the lifecycle state, the send reservation counters and the
 * control counters. It is a leaf: nothing is acquired while it is held.
 *
 * SessionLock guards every slot's peer, its PeerReady flag, the route table
 * flags that mirror the peer/session lifecycle, and the ingress session table.
 * The WSK receive callback runs at DISPATCH_LEVEL and takes it after the
 * datagram's own ReceiveLock, so the order is: datagram ReceiveLock, then
 * SessionLock. The peer timer also takes SessionLock and submits a control
 * frame from inside it, which makes SessionLock -> Tx.Lock the one nested pair.
 * Tx.Lock is a leaf: its completion routine takes nothing else. StateLock is
 * never nested with SessionLock.
 *
 * AggLock guards the aggregate scheduler and its per-route inputs. It is the
 * only lock taken while SessionLock is held (the RX ACK observer and the peer
 * state mirror), and the TX pick takes it alone and never touches the session
 * table, so the order is SessionLock -> AggLock and never the reverse.
 *
 * One lock for all eight slots is deliberate. A route's peer state, its session
 * and the shared ingress table have to change together, the receive critical
 * section is copy/transform/queue with no provider call, and eight WAN links do
 * not produce enough parallel callbacks to pay for a lock order between slots.
 * Per-slot locks would also have to order against Tx.Lock for a slot teardown,
 * which is exactly where a mistake is unrecoverable.
 *
 * Lifecycle calls run at PASSIVE_LEVEL and are serialized by the owning device.
 * They take StateLock or SessionLock only for a state snapshot, and do their
 * blocking work (pool drain, socket stop/finalize) outside every spinlock.
 */
typedef struct _IWAN_NT_TRANSPORT {
    EX_RUNDOWN_REF Rundown;
    KSPIN_LOCK StateLock;
    KSPIN_LOCK SessionLock;
    IWAN_NT_TRANSPORT_STATE State;
    ULONG SendLimit;
    ULONG OutstandingSends;
    BOOLEAN RundownCompleted;
    IWAN_NT_WSK_CLIENT Wsk;
    /* One slot per route; route 0 is the pre-aggregation transport. */
    IWAN_NT_TRANSPORT_SLOT Slots[IWAN_NT_MAX_ROUTES];
    /*
     * Pure lifecycle flags for the same slots, kept separate so the ordering
     * rules can be unit-tested without WSK (tests/route_test.c). The transport
     * updates them under SessionLock.
     */
    IWAN_NT_ROUTE_TABLE Routes;
    /*
     * The aggregate ECF scheduler and its inputs. AggLock guards the scheduler
     * and every field below it; it is taken while SessionLock is held (peer
     * state changes, the RX ACK observer) or alone (the TX pick), so the one
     * legal order is SessionLock -> AggLock.
     */
    KSPIN_LOCK AggLock;
    IWAN_NT_SCHED Sched;
    IWAN_NT_AGG_FLOW *SchedFlows;
    uint32_t *SchedBuckets;
    BOOLEAN SchedReady;
    uint32_t AggRttUs[IWAN_NT_MAX_ROUTES];   /* 0 = use the ECHO measurement */
    uint32_t AggEchoUs[IWAN_NT_MAX_ROUTES];  /* last ECHO round trip, US */
    uint16_t AggWeight[IWAN_NT_MAX_ROUTES];  /* 0 = default 1 */
    /* Live route count, so TX can bypass the scheduler for a single route. */
    volatile LONG AggLiveRoutes;
    IWAN_NT_INGRESS Ingress;
    IWAN_NT_RING ControlRing;
    BOOLEAN ControlRingInitialized;
    /*
     * Non-paged: the WSK callbacks run at IRQL <= DISPATCH_LEVEL. One
     * IWAN_NT_SCRATCH_BYTES slice per slot follows the base pointer.
     */
    uint8_t *Scratch;
    size_t ScratchCapacity;
    /*
     * The consumer's batch boundary. The socket calls it once per receive
     * callback; the transport forwards it to whoever installed the data sink.
     */
    IWAN_NT_WSK_DATAGRAM_RECEIVE_FLUSH DataFlush;
    void *DataFlushContext;
    IWAN_NT_TX Tx;
    /*
     * Link state follows the sessions, and a session can appear from two
     * directions: a SET_SESSION IOCTL, or a handshake reaching Up. The transport
     * is the only place that sees both, so it is the one that tells the adapter;
     * without this the adapter stays Disconnected and the stack never hands it a
     * packet to send.
     */
    IWAN_NT_TRANSPORT_SESSION_CHANGED SessionChanged;
    void *SessionChangedContext;
    LONG SessionNotified;
    LONG SessionPending;   /* -1 = nothing to deliver */
    /*
     * Receive cost per datagram: decapsulation plus the indication, in 100 ns
     * units. Written under SessionLock from the receive path, read by the stats
     * query, which is why it lives beside the control counters rather than in a
     * per-CPU structure.
     */
    ULONG64 CostRx;
    ULONG64 CostRxCount;
    /* Control-plane counters; one writer each, see the getter below. */
    ULONG64 ControlSent;
    ULONG64 ControlSendFailed;
    ULONG64 ControlRead;
} IWAN_NT_TRANSPORT;

/* Lifecycle calls are serialized by the owning device and run at PASSIVE_LEVEL. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
IwanNtTransportInitialize(
    _Out_ PIWAN_NT_TRANSPORT Transport,
    _In_ ULONG SendLimit
    );

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
IwanNtTransportStart(
    _Inout_ PIWAN_NT_TRANSPORT Transport
    );

_IRQL_requires_(PASSIVE_LEVEL)
VOID
IwanNtTransportStop(
    _Inout_ PIWAN_NT_TRANSPORT Transport
    );

_IRQL_requires_(PASSIVE_LEVEL)
VOID
IwanNtTransportFinalize(
    _Inout_ PIWAN_NT_TRANSPORT Transport
    );

/*
 * Session state for the receive path. The session is what makes a datagram
 * "ours": sid, token and the encryption flag come from the user-mode control
 * plane after OPEN/OPEN_ACK. IRQL: PASSIVE_LEVEL; callers serialize against
 * Start/Stop because the receive path reads these fields.
 */
_IRQL_requires_(PASSIVE_LEVEL)
VOID
IwanNtTransportSetSession(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _In_ const IWAN_NT_INGRESS_SESSION *Session
    );

/* Remove the session of one route, leaving every other route in place. */
_IRQL_requires_(PASSIVE_LEVEL)
VOID
IwanNtTransportClearSession(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _In_ uint32_t RouteIndex
    );

/*
 * Delivers a session transition recorded by the receive path or a peer timer.
 * Must be called with no transport lock held: the callback reaches NDIS, which
 * may synchronously query the miniport, and an OID handler that took the session
 * lock here would deadlock the CPU that is holding it.
 */
_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
IwanNtTransportDeliverSession(
    _Inout_ PIWAN_NT_TRANSPORT Transport
    );

/* Called from DISPATCH_LEVEL when the kernel handshake gains or loses its
 * session, so the adapter can reflect the link state. */
_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
IwanNtTransportSetSessionCallback(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _In_opt_ IWAN_NT_TRANSPORT_SESSION_CHANGED Callback,
    _In_opt_ void *Context
    );

/* Decrypted inner packet destination and the control queue storage. */
_IRQL_requires_(PASSIVE_LEVEL)
VOID
IwanNtTransportSetDataSink(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _In_opt_ IWAN_NT_INGRESS_DATA_SINK Sink,
    _In_opt_ IWAN_NT_WSK_DATAGRAM_RECEIVE_FLUSH Flush,
    _In_opt_ void *Context
    );

_IRQL_requires_(PASSIVE_LEVEL)
VOID
IwanNtTransportSetControlRing(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _In_reads_bytes_opt_(StorageBytes) uint8_t *Storage,
    _In_ size_t StorageBytes
    );

_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
IwanNtTransportGetIngressCounters(
    _In_ PIWAN_NT_TRANSPORT Transport,
    _Out_ IWAN_NT_INGRESS_COUNTERS *Counters
    );

/*
 * Peer endpoint for one route, in either family. IRQL: PASSIVE_LEVEL.
 *
 * For route 0 this is the historical SET_PEER: the address is stored and, when
 * the socket is running in the other family, it is recycled (drain the sends,
 * stop, start with the new family; the session and the receive path survive).
 * Routes above 0 are created by their first SET_PEER + START_PEER, so a failed
 * start there reports a status without touching route 0.
 *
 * Returns the provider status when a needed socket cannot be created. For
 * route 0 the transport is Stopped in that case, exactly as before; for the
 * other routes only that slot stays down.
 */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
IwanNtTransportSetPeer(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _In_ uint32_t RouteIndex,
    _In_ const IWAN_NT_SOCKADDR *Remote
    );

/*
 * The address one route's socket is bound to. Route 0 is the historical
 * GET_LOCAL; the other slots are addressable for diagnostics. IRQL:
 * PASSIVE_LEVEL.
 */
_IRQL_requires_(PASSIVE_LEVEL)
BOOLEAN
IwanNtTransportGetLocal(
    _In_ const IWAN_NT_TRANSPORT *Transport,
    _In_ uint32_t RouteIndex,
    _Out_ PIWAN_NT_SOCKADDR Local
    );

/*
 * The MTU stated by the peer of the route TX would use (the lowest route with
 * a session), or 0 when no route has one. Takes SessionLock, so IRQL:
 * <= DISPATCH_LEVEL.
 */
uint16_t
IwanNtTransportGetPeerMtu(
    _In_ PIWAN_NT_TRANSPORT Transport
    );

_IRQL_requires_(PASSIVE_LEVEL)
/*
 * Copy out the lease one route's peer assigned. RouteIndex names the slot;
 * IWAN_NT_ROUTE_NONE reports the selected route (the lowest-index route with a
 * session), which is what the pre-slot callers expect. A slot with no peer
 * leaves the caller's lease zeroed. Takes SessionLock, so it may be called
 * from anywhere that can take a spinlock; IRQL: <= DISPATCH_LEVEL.
 */
void
IwanNtTransportGetLease(
    _In_ PIWAN_NT_TRANSPORT Transport,
    _In_ uint32_t RouteIndex,
    _Out_ IWAN_NT_PEER_LEASE *Lease
    );

/*
 * Install the credentials and start the handshake of one route.
 *
 * IRQL: PASSIVE_LEVEL.
 * Called once the peer address is known; from then on the driver keeps the
 * session up by itself and reports state changes through the control device.
 *
 * RouteIndex is the session-table key the handshake's session will be installed
 * under (0 for a profile that does not aggregate). Route 0 keeps the historical
 * behaviour: its socket was started by IwanNtTransportStart, so START_PEER
 * without SET_PEER still arms the handshake (the sends then fail until an
 * address arrives, exactly as before). Routes above 0 start their socket here
 * on first use and need their SET_PEER first.
 *
 * AggregationId is the OPEN TLV 0x11 group id, where 0 omits the TLV. Both come
 * from the credentials ABI; a zero-filled ABI therefore starts exactly the
 * single-route, no-TLV peer this code always started.
 */
NTSTATUS
IwanNtTransportStartPeer(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _In_ uint32_t RouteIndex,
    _In_reads_z_(64) const char *User,
    _In_reads_z_(64) const char *Password,
    _In_opt_z_ const char *Salt,
    _In_ uint16_t Mtu,
    _In_ uint32_t AggregationId
    );

/*
 * Stop one route's handshake. Route 0 keeps its socket, exactly as before.
 * Routes above 0 also stop and detach the socket, because they were created
 * lazily and have no other owner; the slot keeps its address so a later
 * START_PEER can start it again. If the route still has sends in flight, the
 * socket is left running rather than closed under an IRP; the next device stop
 * closes it after a full pool drain.
 */
_IRQL_requires_(PASSIVE_LEVEL)
VOID
IwanNtTransportStopPeer(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _In_ uint32_t RouteIndex
    );

/*
 * The route phase-1 TX uses: the lowest route with a session that is not
 * stopping, or IWAN_NT_ROUTE_NONE when no route has one. The miniport calls
 * this once per flush batch, so every packet of the batch travels the same
 * route; the ECF scheduler replaces this choice when more than one route is
 * live, not this plumbing.
 * IRQL: <= DISPATCH_LEVEL.
 */
_IRQL_requires_max_(DISPATCH_LEVEL)
uint32_t
IwanNtTransportSelectRoute(
    _In_ PIWAN_NT_TRANSPORT Transport
    );

/*
 * Number of routes the scheduler considers live. The miniport reads it once
 * per flush: with one live route it keeps the pre-aggregation path (one
 * IwanNtTransportSelectRoute for the whole batch) and never parses a packet.
 * IRQL: <= DISPATCH_LEVEL.
 */
_IRQL_requires_max_(DISPATCH_LEVEL)
uint32_t
IwanNtTransportAggLiveRoutes(
    _In_ PIWAN_NT_TRANSPORT Transport
    );

/*
 * Pick the route of one inner TCP flow (pinning it on the first packet) or of
 * one unpinnable packet (weighted round robin). Return IWAN_NT_ROUTE_NONE when
 * no route is live; the caller drops and counts.
 * IRQL: <= DISPATCH_LEVEL.
 */
_IRQL_requires_max_(DISPATCH_LEVEL)
uint32_t
IwanNtTransportAggPickRoute(
    _In_ PIWAN_NT_TRANSPORT Transport,
    _In_ const IWAN_NT_AGG_KEY *Key
    );

_IRQL_requires_max_(DISPATCH_LEVEL)
uint32_t
IwanNtTransportAggPickAny(
    _In_ PIWAN_NT_TRANSPORT Transport
    );

/*
 * Count inner TCP bytes that left on one route after a successful submit. The
 * scheduler turns the difference against the ACKed bytes into the ECF backlog.
 * IRQL: <= DISPATCH_LEVEL.
 */
_IRQL_requires_max_(DISPATCH_LEVEL)
void
IwanNtTransportAggNoteTx(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _In_ uint32_t RouteIndex,
    _In_ size_t Bytes
    );

/*
 * Store the user-mode ECF inputs of one route (SET_AGG_ROUTE). Zero RttUs keeps
 * the ECHO measurement, zero Weight means 1. The route does not have to exist.
 * IRQL: PASSIVE_LEVEL.
 */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
IwanNtTransportSetAggRoute(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _In_ uint32_t RouteIndex,
    _In_ uint32_t RttUs,
    _In_ uint16_t Weight
    );

/*
 * Copy the aggregate scheduler snapshot (GET_AGG_STATS) into Snapshot.
 *
 * IRQL: <= DISPATCH_LEVEL. Takes AggLock for one consistent copy: a counter may
 * lag the wire by one packet, but no field is ever torn. A scheduler without
 * storage reports Disabled = 1 and Count = IWAN_NT_AGG_ROUTES.
 */
_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
IwanNtTransportGetAggStats(
    _In_ PIWAN_NT_TRANSPORT Transport,
    _Out_ PIWAN_NT_AGG_SNAPSHOT Snapshot
    );

_IRQL_requires_max_(DISPATCH_LEVEL)
/*
 * Encapsulate and submit up to Count inner packets under one provider call.
 *
 * IRQL: <= DISPATCH_LEVEL.
 * The items are wrapped in a single frame header, so they all have to belong to
 * the same inner family and travel the same route; a mixed batch is rejected
 * rather than half sent.
 */
NTSTATUS
IwanNtTransportSendInnerBatch(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _In_ uint32_t RouteIndex,
    _In_reads_(Count) const IWAN_NT_TX_ITEM *Items,
    _In_ ULONG Count,
    _Out_ PULONG Accepted
    );

_IRQL_requires_max_(DISPATCH_LEVEL)
NTSTATUS
IwanNtTransportSendInner(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _In_ uint32_t RouteIndex,
    _In_reads_bytes_(InnerLength) const uint8_t *Inner,
    _In_ size_t InnerLength
    );

/*
 * Send one complete control datagram payload verbatim on route 0.
 *
 * IRQL: PASSIVE_LEVEL.
 * The caller builds the frame header, the 16-byte signature and every TLV;
 * this path copies the bytes into a send slot and submits them unchanged.
 * Returns STATUS_INVALID_DEVICE_STATE when the transport is not Running or no
 * peer is installed, STATUS_INSUFFICIENT_RESOURCES when the pool is full.
 */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
IwanNtTransportSendControl(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _In_reads_bytes_(Length) const uint8_t *Payload,
    _In_ size_t Length
    );

/*
 * Dequeue one complete control datagram payload.
 *
 * IRQL: PASSIVE_LEVEL.
 * Single consumer: the control device serializes callers. On
 * STATUS_BUFFER_TOO_SMALL the frame stays queued and Required receives its
 * length, so a caller can retry with a larger buffer without losing it.
 * Returns STATUS_NO_MORE_ENTRIES when the ring is empty.
 */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS
IwanNtTransportReadControl(
    _Inout_ PIWAN_NT_TRANSPORT Transport,
    _Out_writes_bytes_opt_(Capacity) uint8_t *Out,
    _In_ size_t Capacity,
    _Out_ size_t *OutLength,
    _Out_opt_ size_t *Required
    );

/*
 * Snapshot every counter the transport owns.
 *
 * IRQL: PASSIVE_LEVEL.
 * TxAccepted, TxRejected, RxIndicated and RxDropped belong to the adapter, so
 * they are left zero here; the control device overlays them from its counter
 * source and this module never has to know about the miniport.
 *
 * The peer counters are summed over the route slots, PeerState/PeerReady are
 * "any route", and the delay figures come from the selected route. The ABI has
 * no per-route shape yet; that arrives with the scheduler step.
 */
_IRQL_requires_(PASSIVE_LEVEL)
VOID
IwanNtTransportGetStats(
    _In_ PIWAN_NT_TRANSPORT Transport,
    _Out_ IWAN_NT_STATS_ABI *Stats
    );

/* These two routines reserve bounded send slots for future transport I/O. */
_IRQL_requires_max_(DISPATCH_LEVEL)
BOOLEAN
IwanNtTransportTryAcquireSend(
    _Inout_ PIWAN_NT_TRANSPORT Transport
    );

_IRQL_requires_max_(DISPATCH_LEVEL)
VOID
IwanNtTransportReleaseSend(
    _Inout_ PIWAN_NT_TRANSPORT Transport
    );

#ifdef __cplusplus
}
#endif

#endif
